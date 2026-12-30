//! Private S3/R2 objects. The object key, origin and signing credentials never
//! leave Meter. A capture ticket can only read one native file once.
use super::*;
use data_encoding::{BASE64, HEXLOWER};
use reqwest::{Client, Method};
use ring::hmac;
use serde::Serialize;
use std::{env, path::PathBuf, sync::OnceLock};
use tokio::sync::{Mutex, MutexGuard, Notify, Semaphore};

type Http<T> = std::result::Result<T, StatusCode>;
const BUSY: StatusCode = StatusCode::SERVICE_UNAVAILABLE;
const MISS: StatusCode = StatusCode::NOT_FOUND;
const BLOCK: usize = 1024 * 1024;
const LIMIT: usize = 32 * BLOCK;
static WRITER: Mutex<()> = Mutex::const_new(());
static READERS: Semaphore = Semaphore::const_new(8);
static SWEEP: Notify = Notify::const_new();

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Object {
    pub key: String,
    pub store: String,
    pub size: usize,
    blocks: Vec<String>,
}

pub(super) fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

impl Object {
    pub(super) fn valid(&self) -> bool {
        valid_id(&self.key)
            && digest(&self.store)
            && self.size <= LIMIT
            && self.blocks.len() == self.size.div_ceil(BLOCK)
            && self.blocks.iter().all(|s| digest(s))
    }
}

struct Bucket {
    client: Client,
    origin: String,
    region: String,
    bucket: String,
    access: String,
    secret: String,
    session: Option<String>,
    fingerprint: String,
}

fn client(ca: &str) -> Option<Client> {
    let path = env::var_os(ca).map(PathBuf::from);
    crate::http_client::builder_with_ca(path.as_deref())
        .ok()?
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(4))
        .timeout(Duration::from_secs(40))
        .build()
        .ok()
}

fn hmac(key: &[u8], s: &str) -> hmac::Tag {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), s.as_bytes())
}

fn configured() -> Option<&'static Bucket> {
    static STORE: OnceLock<Option<Bucket>> = OnceLock::new();
    STORE.get_or_init(Bucket::load).as_ref()
}

pub(super) fn enabled() -> bool {
    configured().is_some()
}

impl Bucket {
    fn load() -> Option<Self> {
        let get = |name: &str| {
            env::var(format!("METER_SNAPSHOT_{name}"))
                .ok()
                .filter(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_graphic()))
        };
        let origin = crate::commerce::https_origin(&get("ENDPOINT")?)
            .ok()?
            .origin()
            .ascii_serialization();
        let region = get("REGION")?;
        let bucket = get("BUCKET")?;
        let access = get("ACCESS_KEY_ID")?;
        let secret = get("SECRET_ACCESS_KEY")?;
        let session = get("SESSION_TOKEN");
        if !(3..=63).contains(&bucket.len())
            || bucket.contains("..")
            || bucket.starts_with(['.', '-'])
            || bucket.ends_with(['.', '-'])
            || !bucket
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-".contains(&b))
            || !region
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || !access.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return None;
        }
        let fingerprint = hash(format!("{origin}/{bucket}").as_bytes());
        Some(Self {
            client: client("METER_SNAPSHOT_CA")?,
            origin,
            region,
            bucket,
            access,
            secret,
            session,
            fingerprint,
        })
    }

    // Fixed path-style keys contain only unreserved ASCII. No URL, object key
    // or header from a visitor enters the canonical request.
    fn request(
        &self,
        method: Method,
        key: &str,
        bytes: Vec<u8>,
        range: Option<(usize, usize)>,
    ) -> Http<reqwest::RequestBuilder> {
        if !valid_id(key) {
            return Err(MISS);
        }
        let path = format!("/{}/ssmcp/v1/{key}", self.bucket);
        let time = time::OffsetDateTime::from_unix_timestamp(now() as i64).map_err(|_| BUSY)?;
        let date = format!(
            "{:04}{:02}{:02}",
            time.year(),
            time.month() as u8,
            time.day()
        );
        let stamp = format!(
            "{date}T{:02}{:02}{:02}Z",
            time.hour(),
            time.minute(),
            time.second()
        );
        let payload = hash(&bytes);
        let mut headers = std::collections::BTreeMap::from([
            (
                "host",
                self.origin.trim_start_matches("https://").to_owned(),
            ),
            ("x-amz-content-sha256", payload.clone()),
            ("x-amz-date", stamp.clone()),
        ]);
        if let Some(token) = &self.session {
            headers.insert("x-amz-security-token", token.clone());
        }
        if let Some((start, end)) = range {
            headers.insert("range", format!("bytes={start}-{end}"));
        }
        let names = headers.keys().copied().collect::<Vec<_>>().join(";");
        let fields = headers
            .iter()
            .map(|(k, v)| format!("{k}:{v}\n"))
            .collect::<String>();
        let canonical = format!("{method}\n{path}\n\n{fields}\n{names}\n{payload}");
        let scope = format!("{date}/{}/s3/aws4_request", self.region);
        let input = format!(
            "AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{}",
            hash(canonical.as_bytes())
        );
        let mut signed = hmac(format!("AWS4{}", self.secret).as_bytes(), &date);
        for s in [self.region.as_str(), "s3", "aws4_request", &input] {
            signed = hmac(signed.as_ref(), s);
        }
        let signature = HEXLOWER.encode(signed.as_ref());
        let auth = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={names}, Signature={signature}",
            self.access
        );
        let mut req = self
            .client
            .request(method, format!("{}{path}", self.origin))
            .header(header::AUTHORIZATION, auth);
        for (k, v) in headers {
            req = req.header(k, v);
        }
        Ok(req.body(bytes))
    }
}

async fn bounded(mut response: reqwest::Response, max: usize) -> Http<Vec<u8>> {
    let len = response.content_length().ok_or(BUSY)?;
    if len > max as u64 {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let mut data = Vec::with_capacity(len as usize);
    while let Some(chunk) = response.chunk().await.map_err(|_| BUSY)? {
        if chunk.len() + data.len() > len as usize {
            return Err(BUSY);
        }
        data.extend_from_slice(&chunk);
    }
    if data.len() != len as usize {
        return Err(BUSY);
    }
    Ok(data)
}

pub(super) async fn read(app: &App, q: &Value) -> Http<Value> {
    let _slot = READERS.try_acquire().map_err(|_| BUSY)?;
    let (_, info) = sharing::authorize(app, q).map_err(|e| e.status)?;
    let bucket = configured().ok_or(BUSY)?;
    let object = {
        let state = app.access.lock().map_err(|_| BUSY)?;
        state
            .store
            .exports()
            .get(q["id"].as_str().ok_or(MISS)?)
            .and_then(|e| e.object.clone())
            .filter(|o| o.store == bucket.fingerprint)
            .ok_or(MISS)?
    };
    let index = q["block"]
        .as_u64()
        .and_then(|i| usize::try_from(i).ok())
        .ok_or(MISS)?;
    let expected = object.blocks.get(index).ok_or(MISS)?;
    let offset = index * BLOCK;
    let end = (offset + BLOCK).min(object.size) - 1;
    let range = (object.size > BLOCK).then_some((offset, end));
    let response = bucket
        .request(Method::GET, &object.key, vec![], range)?
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .map_err(|_| BUSY)?;
    if response.status()
        != if range.is_some() {
            StatusCode::PARTIAL_CONTENT
        } else {
            StatusCode::OK
        }
    {
        return Err(BUSY);
    }
    let bytes = bounded(response, end + 1 - offset).await?;
    if &hash(&bytes) != expected || info["snapshot_size"] != object.size {
        return Err(BUSY);
    }
    sharing::authorize(app, q).map_err(|e| e.status)?;
    Ok(json!({"data": BASE64.encode(&bytes)}))
}

fn eligible(app: &App, state: &State, a: &Action) -> bool {
    a.status == Outcome::Pending
        && a.expires > now()
        && a.spec.kind == "publish"
        && a.spec.snapshot == Some(true)
        && a.spec.directory == Some(false)
        && a.approver == a.resource.owner
        && a.requester == a.resource.owner
        && app.allowed(&a.requester)
        && state.store.revision() == a.revision
        && state
            .store
            .export_allowed(&sharing::export(&a.spec, &a.resource), &a.resource, false)
}

// ssmcpd redeems the ticket over the authenticated loopback API. There is
// deliberately no caller-controlled device, path or account parameter.
pub(super) fn capture(app: &App, q: &Value) -> Http<Value> {
    let mut state = app.access.lock().map_err(|_| BUSY)?;
    let id = q["action"].as_str().ok_or(MISS)?;
    let ticket = q["ticket"].as_str().filter(|s| valid_id(s)).ok_or(MISS)?;
    let a = state
        .actions
        .get(id)
        .filter(|a| a.spec.ticket.as_deref() == Some(ticket) && eligible(app, &state, a))
        .ok_or(MISS)?;
    let r = &a.resource;
    let info = json!({"owner_key":receiver_key(&r.owner),"device":r.device,"path":r.path});
    state.actions.get_mut(id).ok_or(MISS)?.spec.ticket = None;
    Ok(info)
}

pub(super) struct Upload {
    _writer: MutexGuard<'static, ()>,
    pub object: Object,
}

pub(super) async fn stage(
    app: &Arc<App>,
    id: &str,
    subject: &str,
    form: &Submission,
) -> Http<Option<Upload>> {
    if form.decision != "approve" {
        return Ok(None);
    }
    let (ticket, writer) = {
        let mut state = app.access.lock().map_err(|_| BUSY)?;
        let Some(a) = state
            .actions
            .get(id)
            .filter(|a| a.spec.snapshot == Some(true) && a.spec.kind == "publish")
        else {
            return Ok(None);
        };
        if a.approver != subject || a.csrf != form.csrf {
            return Err(StatusCode::FORBIDDEN);
        }
        if !eligible(app, &state, a) {
            return Err(StatusCode::GONE);
        }
        let writer = WRITER.try_lock().map_err(|_| BUSY)?;
        let ticket = crate::random().map_err(|_| BUSY)?;
        state.actions.get_mut(id).ok_or(MISS)?.spec.ticket = Some(ticket.clone());
        (ticket, writer)
    };
    let bucket = configured().ok_or(BUSY)?;
    let response = client("METER_SNAPSHOT_RELAY_CA")
        .ok_or(BUSY)?
        .post(format!("{}/mcp/_shares/capture", app.settings.public_url))
        .header(header::CONTENT_TYPE, "application/json")
        .body(json!({"action":id,"ticket":ticket}).to_string())
        .send()
        .await
        .map_err(|_| BUSY)?;
    if response.status() != StatusCode::OK
        || response
            .headers()
            .get("x-ssmcp-capture")
            .is_none_or(|v| v != "1")
    {
        return Err(if response.status() == StatusCode::PAYLOAD_TOO_LARGE {
            response.status()
        } else {
            BUSY
        });
    }
    let bytes = bounded(response, LIMIT).await?;
    let obj = Object {
        key: crate::random().map_err(|_| BUSY)?,
        store: bucket.fingerprint.clone(),
        size: bytes.len(),
        blocks: bytes.chunks(BLOCK).map(hash).collect(),
    };
    {
        let mut state = app.access.lock().map_err(|_| BUSY)?;
        if !state
            .actions
            .get(id)
            .is_some_and(|a| a.spec.ticket.is_none() && eligible(app, &state, a))
        {
            return Err(StatusCode::GONE);
        }
        // Journal the object before PUT. A failed publish or a process restart
        // leaves only a delete job, never a public pointer to live content.
        state.store.stage_object(&obj).map_err(|_| BUSY)?;
    }
    for chunk in bytes.chunks(4 * BLOCK) {
        let status = crate::reserve_account(
            app.clone(),
            subject,
            crate::Usage {
                uploaded: true,
                bytes: chunk.len() as u64,
                username: None,
            },
        )
        .await
        .status();
        if !status.is_success() {
            return Err(status);
        }
    }
    let put = bucket
        .request(Method::PUT, &obj.key, bytes, None)?
        .send()
        .await
        .map_err(|_| BUSY)?;
    if put.status() != StatusCode::OK {
        return Err(BUSY);
    }
    Ok(Some(Upload {
        object: obj,
        _writer: writer,
    }))
}

pub(super) fn notify() {
    SWEEP.notify_one();
}

pub(crate) fn start(app: Arc<App>) {
    let Some(bucket) = configured() else { return };
    tokio::spawn(async move {
        loop {
            sweep(&app, bucket).await;
            tokio::select! {
                _ = SWEEP.notified() => (),
                _ = tokio::time::sleep(Duration::from_secs(60)) => (),
            }
        }
    });
}

async fn sweep(app: &App, bucket: &Bucket) {
    // Take the writer lock only for choosing queued keys. No active capture
    // can be mistaken for an orphan, even while the service is starting.
    let jobs = {
        let _writer = WRITER.lock().await;
        let Ok(mut state) = app.access.lock() else {
            return;
        };
        let Ok(directory) = app.directory.lock() else {
            return;
        };
        let Ok(keys) = state
            .store
            .retired_objects(&bucket.fingerprint, |id| directory.deleted(id))
        else {
            return;
        };
        keys
    };
    let mut deleted = vec![];
    for key in jobs {
        let Ok(req) = bucket.request(Method::DELETE, &key, vec![], None) else {
            continue;
        };
        if let Ok(response) = req.timeout(Duration::from_secs(8)).send().await
            && (response.status().is_success() || response.status() == MISS)
        {
            deleted.push(key);
            if deleted.len() >= 32
                && let Ok(mut state) = app.access.lock()
            {
                let _ = state.store.forget_objects(&deleted);
                deleted.clear();
            }
        }
    }
    if !deleted.is_empty()
        && let Ok(mut state) = app.access.lock()
    {
        let _ = state.store.forget_objects(&deleted);
    }
}
