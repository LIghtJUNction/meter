//! A relay may attest only to its own accounts. It cannot pass a caller's
//! bearer token to a peer or ask a peer to forward a second hop.

use crate::{App, commerce, http_client};
use axum::http::StatusCode;
use data_encoding::{BASE64, HEXLOWER};
use ring::hmac;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fs::{File, OpenOptions},
    os::{
        fd::AsRawFd,
        unix::fs::{FileExt, OpenOptionsExt},
    },
    path::PathBuf,
    result::Result,
    sync::{Mutex, OnceLock},
    time::Duration,
};

const ENDPOINT: &str = "/mcp/_shares/peer";
const MAX_RESPONSE: usize = 8 * 1024 * 1024;
const MAX_WRITE: usize = 256 * 1024;
const CLOCK_WINDOW: u64 = 15;
const MAX_IN_FLIGHT: usize = 32768;
const DENIED: StatusCode = StatusCode::FORBIDDEN;
const INVALID: StatusCode = StatusCode::BAD_REQUEST;
const UNAVAILABLE: StatusCode = StatusCode::SERVICE_UNAVAILABLE;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Claims {
    iss: String,
    aud: String,
    sub: String,
    name: String,
    issued: u64,
    nonce: String,
    request: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    payload: String,
    mac: String,
}

fn authority(value: &str) -> bool {
    let url = format!("https://{value}");
    value.len() <= 260
        && !value.ends_with('.')
        && commerce::https_origin(&url)
            .is_ok_and(|u| u.origin().ascii_serialization() == url && u.port() != Some(0))
}

fn local(app: &App) -> Result<&str, StatusCode> {
    app.settings
        .public_url
        .strip_prefix("https://")
        .ok_or(UNAVAILABLE)
}

// Never look up a secret by a caller-supplied environment variable name.
// Reject shared credentials between peers, including distinct variable names
// holding the same value. Each peer must have a separate trust relationship.
fn peers() -> &'static BTreeMap<String, hmac::Key> {
    static KEYS: OnceLock<BTreeMap<String, hmac::Key>> = OnceLock::new();
    KEYS.get_or_init(|| load_keys().unwrap_or_default())
}
fn key(peer: &str) -> Option<hmac::Key> {
    peers().get(peer).cloned()
}

fn load_keys() -> Option<BTreeMap<String, hmac::Key>> {
    let config: BTreeMap<String, String> =
        serde_json::from_str(&env::var("METER_SHARE_PEERS").ok()?).ok()?;
    let mut keys = BTreeMap::new();
    let mut distinct = BTreeSet::new();
    for (peer, var) in config {
        if !authority(&peer)
            || var.is_empty()
            || !var.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return None;
        }
        let secret = crate::token(&var).ok()?;
        if !distinct.insert(super::hash(secret.as_bytes())) {
            return None;
        }
        let root = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
        let pair = hmac::sign(&root, b"SSMCP share v1 POST /mcp/_shares/peer");
        keys.insert(peer, hmac::Key::new(hmac::HMAC_SHA256, pair.as_ref()));
    }
    Some(keys)
}

pub(super) fn configured(peer: &str) -> bool {
    key(peer).is_some()
}

fn account(name: &str) -> bool {
    commerce::valid_subject(name)
        || crate::username::normalize(name).is_ok()
        || name
            .strip_prefix("github-")
            .or_else(|| name.strip_prefix("gh-"))
            .is_some_and(|s| s.parse::<u64>().is_ok() && commerce::valid_subject(s))
}

// Only fixed operations enter the protocol. No caller may supply a command,
// environment, input stream or arguments to an owner-approved program.
fn operation(request: &Value, op: &str) -> Result<(), StatusCode> {
    for (field, value) in request.as_object().ok_or(INVALID)? {
        match field.as_str() {
            "op" | "path" => (),
            "offset" if op == "read" && value.is_u64() => (),
            "limit" if op == "read" && matches!(value.as_u64(), Some(1..=262144)) => (),
            "encoding" if op == "read" && matches!(value.as_str(), Some("text" | "base64")) => (),
            "args" if op == "exec" && value.as_object().is_some_and(|a| a.is_empty()) => (),
            "text" if op == "write" && value.as_str().is_some_and(|s| s.len() <= MAX_WRITE) => (),
            "base64"
                if op == "write"
                    && value.as_str().is_some_and(|s| {
                        s.len() <= MAX_WRITE.div_ceil(3) * 4
                            && BASE64
                                .decode(s.as_bytes())
                                .is_ok_and(|bytes| bytes.len() <= MAX_WRITE)
                    }) => {}
            _ => return Err(INVALID),
        }
    }
    if op == "write" && request.get("text").is_some() == request.get("base64").is_some() {
        return Err(INVALID);
    }
    Ok(())
}

fn destination(request: &Value, resolving: bool) -> Result<&str, StatusCode> {
    let op = request["op"].as_str().ok_or(INVALID)?;
    let path = request["path"].as_str().ok_or(INVALID)?;
    if path.len() > 4096 || path.contains('\\') || path.chars().any(char::is_control) {
        return Err(INVALID);
    }
    if !resolving && !matches!(op, "read" | "ls" | "stat" | "exec" | "write") {
        return Err(INVALID);
    }
    let peer = if !resolving && let Some(rest) = path.strip_prefix("/_shared/") {
        let mut parts = rest.split('/');
        let peer = parts.next().filter(|v| authority(v)).ok_or(INVALID)?;
        if (parts.clone().next().is_none() && !matches!(op, "ls" | "stat"))
            || parts.any(|s| s.is_empty() || s.starts_with('.'))
        {
            return Err(INVALID);
        }
        peer
    } else {
        let mut parts = path.strip_prefix("/_users/").ok_or(INVALID)?.split('/');
        let (owner, peer) = parts
            .next()
            .and_then(|s| s.split_once('@'))
            .ok_or(INVALID)?;
        if !account(owner) || !authority(peer) {
            return Err(INVALID);
        }
        if resolving {
            if op != "resolve" || parts.next().is_some() {
                return Err(INVALID);
            }
        } else {
            let device = parts
                .next()
                .and_then(|s| s.strip_prefix('~'))
                .ok_or(INVALID)?;
            if device.len() > 64
                || !device
                    .as_bytes()
                    .first()
                    .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
                || !device
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                || parts.clone().next().is_none_or(|s| s.starts_with('_'))
                || parts.any(|s| matches!(s, "" | "." | ".."))
            {
                return Err(INVALID);
            }
        }
        peer
    };
    operation(request, op)?;
    Ok(peer)
}

fn sign(key: &hmac::Key, claims: &Claims) -> Result<Value, StatusCode> {
    let payload = serde_json::to_string(claims).map_err(|_| INVALID)?;
    let mac = hmac::sign(key, payload.as_bytes());
    Ok(json!({"payload":payload, "mac":HEXLOWER.encode(mac.as_ref())}))
}

fn verify(
    audience: &str,
    envelope: Value,
    clock: u64,
    lookup: impl FnOnce(&str) -> Option<hmac::Key>,
) -> Result<Claims, StatusCode> {
    let Envelope { payload, mac } = serde_json::from_value(envelope).map_err(|_| DENIED)?;
    if payload.len() > 2 * 1024 * 1024 || mac.len() != 64 {
        return Err(DENIED);
    }
    let claims: Claims = serde_json::from_str(&payload).map_err(|_| DENIED)?;
    let key = lookup(&claims.iss).ok_or(DENIED)?;
    let tag = HEXLOWER.decode(mac.as_bytes()).map_err(|_| DENIED)?;
    hmac::verify(&key, payload.as_bytes(), &tag).map_err(|_| DENIED)?;
    if clock == 0
        || clock.abs_diff(claims.issued) > CLOCK_WINDOW
        || claims.aud != audience
        || claims.iss == audience
        || !commerce::valid_subject(&claims.sub)
        || !account(&claims.name)
        || claims.nonce.len() != 32
        || HEXLOWER.decode(claims.nonce.as_bytes()).is_err()
        || destination(&claims.request, claims.request["op"] == "resolve")? != audience
    {
        return Err(DENIED);
    }
    Ok(claims)
}

// Meter holds an exclusive lease on state_dir. Store only a timestamp and
// nonce fingerprint per slot, never names, paths, credentials or content.
// A restart during the clock window cannot make a used message valid again.
const SLOT: usize = 40;
struct Replay {
    file: File,
    active: BTreeMap<(u64, [u8; 32]), u64>,
    free: Vec<u64>,
}

impl Replay {
    fn open(directory: &File) -> crate::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(format!(
                "/proc/self/fd/{}/share-nonces.v1",
                directory.as_raw_fd()
            ))?;
        crate::private_file(&file)?;
        let len = file.metadata()?.len();
        if len > (SLOT * MAX_IN_FLIGHT) as u64 || len % SLOT as u64 != 0 {
            return Err("invalid share replay ledger".into());
        }
        let mut data = vec![0; len as usize];
        file.read_exact_at(&mut data, 0)?;
        let mut active = BTreeMap::new();
        for (index, slot) in data.as_chunks::<SLOT>().0.iter().enumerate() {
            let record = (
                u64::from_be_bytes(slot[..8].try_into()?),
                slot[8..].try_into()?,
            );
            if active.insert(record, (index * SLOT) as u64).is_some() {
                return Err("duplicate share nonce record".into());
            }
        }
        directory.sync_all()?;
        Ok(Self {
            file,
            active,
            free: Vec::new(),
        })
    }

    fn consume(&mut self, claims: &Claims, clock: u64) -> Result<(), StatusCode> {
        // The clock may have advanced while another worker synced the ledger.
        if clock == 0 || clock.abs_diff(claims.issued) > CLOCK_WINDOW {
            return Err(DENIED);
        }
        while self
            .active
            .first_key_value()
            .is_some_and(|((ts, _), _)| *ts < clock.saturating_sub(CLOCK_WINDOW))
        {
            if let Some((_, slot)) = self.active.pop_first() {
                self.free.push(slot);
            }
        }
        if self.active.len() >= MAX_IN_FLIGHT {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        let digest = ring::digest::digest(
            &ring::digest::SHA256,
            format!("{}\n{}", claims.iss, claims.nonce).as_bytes(),
        );
        let key = (
            claims.issued,
            digest.as_ref().try_into().map_err(|_| UNAVAILABLE)?,
        );
        if self.active.contains_key(&key) {
            return Err(DENIED);
        }
        let slot = self.free.pop().unwrap_or((self.active.len() * SLOT) as u64);
        self.active.insert(key, slot);
        let mut record = [0; SLOT];
        record[..8].copy_from_slice(&claims.issued.to_be_bytes());
        record[8..].copy_from_slice(digest.as_ref());
        self.file
            .write_all_at(&record, slot)
            .and_then(|_| self.file.sync_data())
            .map_err(|_| UNAVAILABLE)
    }
}

pub(super) fn incoming(app: &App, envelope: Value) -> Result<(String, String, Value), StatusCode> {
    static SEEN: Mutex<Option<Replay>> = Mutex::new(None);
    let clock = commerce::now();
    let claims = verify(local(app)?, envelope, clock, key)?;
    let mut cache = SEEN.lock().map_err(|_| UNAVAILABLE)?;
    if cache.is_none() {
        *cache = Some(Replay::open(&app.state_dir).map_err(|_| UNAVAILABLE)?);
    }
    cache
        .as_mut()
        .ok_or(UNAVAILABLE)?
        .consume(&claims, commerce::now())?;
    Ok((
        format!("{}@{}", claims.sub, claims.iss),
        format!("{}@{}", claims.name, claims.iss),
        claims.request,
    ))
}

fn client() -> Result<&'static reqwest::Client, StatusCode> {
    static CLIENT: OnceLock<Option<reqwest::Client>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            let ca = env::var_os("METER_SHARE_CA").map(PathBuf::from);
            http_client::builder_with_ca(ca.as_deref())
                .ok()?
                .https_only(true)
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .retry(reqwest::retry::never())
                .connect_timeout(Duration::from_secs(4))
                .timeout(Duration::from_secs(15))
                .build()
                .ok()
        })
        .as_ref()
        .ok_or(UNAVAILABLE)
}

async fn send(
    app: &App,
    actor: &str,
    mut request: Value,
    resolving: bool,
) -> Result<Value, StatusCode> {
    let aud = destination(&request, resolving)?.to_owned();
    // Normalize text writes before signing to bound the nested JSON encoding.
    if request["op"] == "write"
        && let Some(Value::String(text)) =
            request.as_object_mut().and_then(|map| map.remove("text"))
    {
        request["base64"] = json!(BASE64.encode(text.as_bytes()));
    }
    let iss = local(app)?;
    if iss == aud || !app.allowed(actor) {
        return Err(DENIED);
    }
    let key = key(&aud).ok_or(DENIED)?;
    let name = app
        .directory
        .lock()
        .map_err(|_| UNAVAILABLE)?
        .account(actor)
        .name();
    let claims = Claims {
        iss: iss.to_owned(),
        aud,
        sub: actor.to_owned(),
        name: if account(&name) {
            name
        } else {
            actor.to_owned()
        },
        issued: commerce::now(),
        nonce: crate::random().map_err(|_| UNAVAILABLE)?,
        request,
    };
    let mut response = client()?
        .post(format!("https://{}{ENDPOINT}", claims.aud))
        .header("content-type", "application/json")
        .body(sign(&key, &claims)?.to_string())
        .send()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    if response.status() != StatusCode::OK {
        return Err(if response.status().is_client_error() {
            DENIED
        } else {
            StatusCode::BAD_GATEWAY
        });
    }
    let max = if resolving { 1024 } else { MAX_RESPONSE };
    if response
        .content_length()
        .is_some_and(|len| len > max as u64)
    {
        return Err(StatusCode::BAD_GATEWAY);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?
    {
        if chunk.len() > max - body.len() {
            return Err(StatusCode::BAD_GATEWAY);
        }
        body.extend_from_slice(&chunk);
    }
    let result: Value = serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_GATEWAY)?;
    if !result.is_object() || (!resolving && !result["content"].is_array()) {
        return Err(StatusCode::BAD_GATEWAY);
    }
    Ok(result)
}

pub(super) async fn outbound(app: &App, actor: &str, request: Value) -> Result<Value, StatusCode> {
    if request["path"] == "/_shared" && matches!(request["op"].as_str(), Some("ls" | "stat")) {
        let mut data = json!({"kind":"directory","mode":"0500","path":"/_shared"});
        if request["op"] == "ls" {
            data["entries"]=Value::Array(peers().keys().map(|name|json!({"kind":"directory","mode":"0500","name":name,"path":format!("/_shared/{name}")})).collect());
        }
        return Ok(
            json!({"content":[{"type":"text","text":data.to_string()}],"structuredContent":data}),
        );
    }
    send(app, actor, request, false).await
}

pub(super) async fn resolve(app: &App, actor: &str, recipient: &str) -> Result<String, StatusCode> {
    let (_, expected) = recipient.split_once('@').ok_or(INVALID)?;
    let request = json!({"op":"resolve","path":format!("/_users/{recipient}")});
    let result = send(app, actor, request, true).await?;
    resolved(&result, expected)
}

fn resolved(result: &Value, expected: &str) -> Result<String, StatusCode> {
    let id = result["id"].as_str().ok_or(DENIED)?;
    let (subject, peer) = id.split_once('@').ok_or(DENIED)?;
    if peer != expected || !commerce::valid_subject(subject) {
        return Err(DENIED);
    }
    Ok(id.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims() -> Claims {
        Claims {
            iss: "visitor.example".into(),
            aud: "origin.example:8443".into(),
            sub: "147".into(),
            name: "alice".into(),
            issued: 1234,
            nonce: crate::random().unwrap(),
            request: json!({"op":"read","path":"/_users/owner@origin.example:8443/~phone/docs/例 子.txt","offset":4,"limit":262144,"encoding":"base64"}),
        }
    }

    fn fixture(issuer: &str) -> Option<hmac::Key> {
        (issuer == "visitor.example").then(|| hmac::Key::new(hmac::HMAC_SHA256, &[91; 32]))
    }

    #[test]
    fn authenticated_request_binds_the_whole_operation_and_exact_audience() {
        let c = claims();
        let key = fixture(&c.iss).unwrap();
        let msg = sign(&key, &c).unwrap();
        let opened = verify(&c.aud, msg.clone(), c.issued, fixture).unwrap();
        assert_eq!(opened.request, c.request);
        assert_eq!(opened.sub, c.sub);
        assert!(verify(&c.aud, msg.clone(), c.issued, |_| None).is_err());
        assert!(verify("origin.example", msg.clone(), c.issued, fixture).is_err());
        assert!(verify(&c.aud, msg.clone(), c.issued + CLOCK_WINDOW + 1, fixture).is_err());
        assert!(verify(&c.aud, msg.clone(), c.issued - CLOCK_WINDOW - 1, fixture).is_err());
        for (from, to) in [
            ("147", "148"),
            ("alice", "alice2"),
            ("docs", "pics"),
            ("262144", "131072"),
        ] {
            let mut changed = msg.clone();
            changed["payload"] = json!(msg["payload"].as_str().unwrap().replace(from, to));
            assert!(verify(&c.aud, changed, c.issued, fixture).is_err());
        }
        let mut c = c;
        c.request["path"] = json!("/_users/owner@third.example/~phone/docs");
        assert!(verify(&c.aud, sign(&key, &c).unwrap(), c.issued, fixture).is_err());
    }

    #[test]
    fn only_typed_operations_with_explicit_devices() {
        let mut req = claims().request;
        for op in ["stat", "ls", "read"] {
            assert_eq!(
                destination(&json!({"op":op, "path":req["path"]}), false).unwrap(),
                "origin.example:8443"
            );
        }
        for op in [
            "write",
            "append",
            "edit",
            "create",
            "share",
            "resolve",
            "read ; exec",
        ] {
            assert!(destination(&json!({"op":op, "path":req["path"]}), false).is_err());
        }
        for path in [
            "/_users/owner@a@b/~phone/path",
            "/_users/owner@origin.example/path",
            "/_users/owner@origin.example/~phone/_users/other",
            "/_users/owner@origin.example/~phone/../docs",
            "/_users/owner@origin.example/~phone/path//file",
            "/_hosts/phone/path",
        ] {
            assert!(
                destination(&json!({"op":"read","path":path}), false).is_err(),
                "{path}"
            );
        }
        for (field, value) in [
            ("limit", json!(262145)),
            ("offset", json!(-1)),
            ("encoding", json!("url")),
            ("command", json!("ls")),
        ] {
            let mut bad = req.clone();
            bad[field] = value;
            assert!(destination(&bad, false).is_err());
        }
        req["op"] = json!("stat");
        assert!(destination(&req, false).is_err());
    }

    #[test]
    fn active_operations_bind_an_exact_payload_and_never_forward_caller_commands() {
        for path in [
            "/_users/owner@origin.example:8443/~phone/docs/file.txt",
            "/_shared/origin.example:8443/file.txt~abcd",
        ] {
            for op in [
                json!({"op":"exec","path":path}),
                json!({"op":"exec","path":path,"args":{}}),
                json!({"op":"write","path":path,"text":"例 子"}),
                json!({"op":"write","path":path,"base64":BASE64.encode(&vec![42;MAX_WRITE])}),
            ] {
                let mut c = claims();
                c.request = op;
                let msg = sign(&fixture(&c.iss).unwrap(), &c).unwrap();
                assert_eq!(
                    verify(&c.aud, msg, c.issued, fixture).unwrap().request,
                    c.request
                );
            }
            for op in [
                json!({"op":"exec","path":path,"args":{"args":["foo"]}}),
                json!({"op":"exec","path":path,"args":[]}),
                json!({"op":"exec","path":path,"env":{"HOME":"/"}}),
                json!({"op":"exec","path":path,"cwd":"/"}),
                json!({"op":"exec","path":path,"stdin":"text"}),
                json!({"op":"exec","path":path,"sha256":"123"}),
                json!({"op":"exec","path":path,"command":"ls"}),
                json!({"op":"write","path":path,"text":"","base64":""}),
                json!({"op":"write","path":path,"text":"x".repeat(MAX_WRITE+1)}),
                json!({"op":"write","path":path,"base64":BASE64.encode(&vec![0;MAX_WRITE+1])}),
                json!({"op":"write","path":path,"base64":"?"}),
                json!({"op":"write","path":path,"mode":"0700","text":"x"}),
                json!({"op":"write","path":path,"text":"x","offset":1}),
            ] {
                assert!(destination(&op, false).is_err());
            }
        }
        for path in [
            "/_shared/origin.example:8443",
            "/_users/owner@origin.example:8443/~phone",
        ] {
            assert!(destination(&json!({"op":"exec","path":path}), false).is_err());
            assert!(destination(&json!({"op":"write","path":path,"text":"x"}), false).is_err());
        }
    }

    #[test]
    fn resolve_is_separate_and_pins_an_immutable_account_on_the_expected_relay() {
        let req = json!({"op":"resolve","path":"/_users/alice@localhost:4433"});
        assert_eq!(destination(&req, true).unwrap(), "localhost:4433");
        assert!(destination(&req, false).is_err());
        assert!(
            destination(
                &json!({"op":"resolve","path":"/_users/alice@localhost:4433/~phone"}),
                true
            )
            .is_err()
        );
        for origin in [
            "host/",
            "evil@host",
            "host?query",
            "HOST",
            "https://host",
            "host:0",
            "host:443",
            "host#fragment",
        ] {
            assert!(!authority(origin), "{origin}");
        }
        assert_eq!(
            resolved(&json!({"id":"123@localhost:4433"}), "localhost:4433").unwrap(),
            "123@localhost:4433"
        );
        for id in [
            "123@oregon.example",
            "alice@localhost:4433",
            "0123@localhost:4433",
            "123@a@localhost:4433",
        ] {
            assert!(resolved(&json!({"id":id}), "localhost:4433").is_err());
        }
    }

    #[test]
    fn nonces_are_consumed_once_and_kept_through_the_entire_validity_window() {
        let root = env::temp_dir().join(format!("meter-nonces-{}", crate::random().unwrap()));
        std::fs::create_dir(&root).unwrap();
        let dir = File::open(&root).unwrap();
        let mut cache = Replay::open(&dir).unwrap();
        let mut c = claims();
        cache.consume(&c, c.issued - CLOCK_WINDOW).unwrap();
        assert!(cache.consume(&c, c.issued).is_err());
        drop(cache);
        let mut cache = Replay::open(&dir).unwrap();
        assert!(cache.consume(&c, c.issued + CLOCK_WINDOW).is_err());
        c.issued += CLOCK_WINDOW + 1;
        c.nonce = crate::random().unwrap();
        cache.consume(&c, c.issued).unwrap();
        assert_eq!(cache.active.len(), 1);
        assert_eq!(cache.file.metadata().unwrap().len(), SLOT as u64);
        drop(cache);
        std::fs::remove_file(root.join("share-nonces.v1")).unwrap();
        std::fs::remove_dir(root).unwrap();
    }
}
