//! Explicitly gated, trusted loopback receiver bridge. No executable resource,
//! alias resolver, permission modification, or external publisher RPC is added.
use super::*;
use crate::{App, commerce::now, manage::escape};
use axum::{
    Form, Json, Router,
    extract::{DefaultBodyLimit, Path, State as ExtractState},
    http::{HeaderMap, StatusCode, Uri, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde_json::{Value, json};
use std::sync::Arc;

const REVIEW_BASE: &str = "/account/personal-routes/review";

pub(crate) struct Runtime {
    registry: Registry,
    flow: RegistrationFlow,
    approvals: BTreeMap<String, RegistrationConsent>,
}

impl Runtime {
    pub(crate) fn open(directory: &File) -> Result<Self> {
        Ok(Self {
            registry: Registry::open(directory, false)?,
            flow: RegistrationFlow::default(),
            approvals: BTreeMap::new(),
        })
    }

    fn reap(&mut self, time: u64) {
        self.flow.reap(time);
        self.approvals
            .retain(|nonce, _| self.flow.verified.contains_key(nonce));
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    // The connection ID includes a trusted receiver generation, not a
    // publisher-supplied device name. The receiver must provide it only while
    // the exact authenticated publisher lease has positive live channels.
    connection: String,
    channels: u32,
    device: String,
    declared_targets: BTreeMap<String, String>,
    legacy_devices: BTreeSet<String>,
}

impl Snapshot {
    fn live(self, owner: &str, origin: &str) -> Option<LiveLease> {
        if !hex(&self.connection, 32)
            || self.channels == 0
            || self.channels > 4096
            || !explicit_device(&self.device)
            || self.declared_targets.len() > 128
            || self.legacy_devices.len() > LIMIT
            || self.declared_targets.iter().any(|(target, key)| {
                target == "/"
                    || target.starts_with("/_")
                    || !hex(key, 32)
                    || !valid_resource(&Resource {
                        owner: owner.into(),
                        device: self.device.clone(),
                        path: target.clone(),
                    })
            })
            || self
                .legacy_devices
                .iter()
                .any(|device| device != "default" && !explicit_device(device))
        {
            return None;
        }
        Some(LiveLease {
            identity: LeaseIdentity {
                owner: owner.into(),
                origin: origin.into(),
                connection: self.connection,
                device: self.device,
            },
            declared_targets: self.declared_targets,
            legacy_devices: self.legacy_devices,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    publish_resource: String,
    lease: Snapshot,
    request: Request,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Issue {
        target: String,
    },
    Submit {
        nonce: String,
        manifest: Manifest,
        public_key: Vec<u8>,
        proof: Vec<u8>,
    },
    Commit {
        nonce: String,
    },
    Recover {
        nonce: String,
    },
}

fn recovery_route<'a>(
    runtime: &'a Runtime,
    ticket: &AwaitingCommit,
) -> Option<(&'a String, &'a Route)> {
    let manifest = &ticket.verified.manifest;
    if runtime.registry.failed
        || manifest.route_id.is_some()
        || manifest.expected_revision != runtime.registry.revision()
    {
        return None;
    }
    runtime.registry.state.routes.iter().find(|(_, route)| {
        !route.retired
            && route.owner == ticket.verified.owner
            && route.installation == ticket.verified.installation
            && route.mount_key == manifest.mount_key
            && route.device == manifest.device
            && route.target == manifest.target
    })
}

fn process(
    runtime: &mut Runtime,
    origin: &str,
    live: &LiveLease,
    request: Request,
    time: u64,
) -> std::result::Result<Value, StatusCode> {
    runtime.reap(time);
    let reject = |_| StatusCode::FORBIDDEN;
    match request {
        Request::Issue { target } => {
            let wire = runtime
                .flow
                .issue(&runtime.registry, live, &target, time)
                .map_err(reject)?;
            serde_json::from_slice(&wire).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
        }
        Request::Submit {
            nonce,
            manifest,
            public_key,
            proof,
        } => {
            if public_key.len() != 32 || proof.len() != 64 || !hex(&nonce, 32) {
                return Err(StatusCode::BAD_REQUEST);
            }
            let new = manifest.route_id.is_none();
            let receipt = runtime
                .flow
                .submit(live, &nonce, manifest, &public_key, &proof, time)
                .map_err(reject)?;
            let recover = runtime
                .flow
                .verified
                .get(&nonce)
                .is_some_and(|ticket| recovery_route(runtime, ticket).is_some());
            let review = new && !recover;
            Ok(
                json!({"receipt":receipt,"review_required":review,"recovery_available":recover,
                "review_url":review.then(||format!("{origin}{REVIEW_BASE}/{nonce}"))}),
            )
        }
        Request::Recover { nonce } => {
            let ticket = runtime
                .flow
                .verified
                .get(&nonce)
                .ok_or(StatusCode::NOT_FOUND)?;
            if ticket.lease != live.identity {
                return Err(StatusCode::FORBIDDEN);
            }
            // Unknown-response recovery is lookup only, using a newly
            // verified one-shot proof for the exact existing identity.
            let ticket = runtime
                .flow
                .verified
                .remove(&nonce)
                .ok_or(StatusCode::NOT_FOUND)?;
            runtime.approvals.remove(&nonce);
            if !live.accepts_mount(&ticket.target, &ticket.verified.manifest.mount_key) {
                return Err(StatusCode::FORBIDDEN);
            }
            let (id, route) = recovery_route(runtime, &ticket).ok_or(StatusCode::FORBIDDEN)?;
            Ok(json!({"route_id":id,"mount_key":route.mount_key,"installation":route.installation}))
        }
        Request::Commit { nonce } => {
            let ticket = runtime
                .flow
                .verified
                .get(&nonce)
                .ok_or(StatusCode::NOT_FOUND)?;
            if ticket.lease != live.identity {
                return Err(StatusCode::FORBIDDEN);
            }
            if !live.accepts_mount(&ticket.target, &ticket.verified.manifest.mount_key) {
                // A changed source on this exact lease consumes the old verified
                // commit ticket, so restoring its old key cannot revive it.
                runtime.flow.verified.remove(&nonce);
                runtime.approvals.remove(&nonce);
                return Err(StatusCode::FORBIDDEN);
            }
            if recovery_route(runtime, ticket).is_some() {
                // Do not blindly try another registration when an earlier
                // commit response was lost. Explicit recovery is read-only.
                return Ok(json!({"recovery_required":true}));
            }
            if ticket.verified.manifest.route_id.is_none()
                && !runtime.approvals.contains_key(&nonce)
            {
                return Ok(json!({"pending_owner":true}));
            }
            let approval = runtime.approvals.remove(&nonce);
            let result = runtime
                .flow
                .commit(&mut runtime.registry, live, &nonce, approval, time)
                .map_err(reject)?;
            // Only a committed route receipt, not an authorization token.
            Ok(
                json!({"route_id":result.route_id,"mount_key":result.mount_key,"installation":result.installation}),
            )
        }
    }
}

fn lock_then_authorize<T>(
    runtime: &std::sync::Mutex<Runtime>,
    authorized: impl FnOnce() -> bool,
    operation: impl FnOnce(&mut Runtime) -> std::result::Result<T, StatusCode>,
) -> std::result::Result<T, StatusCode> {
    let mut state = runtime
        .lock()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    if !authorized() {
        return Err(StatusCode::FORBIDDEN);
    }
    operation(&mut state)
}

async fn internal(
    ExtractState(app): ExtractState<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    Json(input): Json<Envelope>,
) -> Response {
    if app.personal_routes.is_none()
        || !app.settings.listen.ip().is_loopback()
        || !crate::site::standalone(&app)
    {
        return StatusCode::NOT_FOUND.into_response();
    }
    if uri.query().is_some() || headers.contains_key(header::ORIGIN) || !app.verify_meter(&headers)
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Some(owner) =
        crate::mcp_oauth::personal_route_publisher(&app, &headers, &input.publish_resource)
            .map(str::to_owned)
    else {
        return StatusCode::FORBIDDEN.into_response();
    };
    let Some(live) = input.lease.live(&owner, &app.settings.public_url) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    match tokio::task::spawn_blocking(move || {
        let runtime = app.personal_routes.as_ref().ok_or(StatusCode::NOT_FOUND)?;
        lock_then_authorize(
            runtime,
            // Do this after waiting for any prior durable operation, not before
            // the mutex. No code holds the directory lock while waiting on
            // Runtime; the exact current scope and owner are rechecked here.
            || {
                crate::mcp_oauth::personal_route_publisher(&app, &headers, &input.publish_resource)
                    == Some(owner.as_str())
            },
            |runtime| {
                process(
                    runtime,
                    &app.settings.public_url,
                    &live,
                    input.request,
                    now(),
                )
            },
        )
    })
    .await
    {
        Ok(Ok(value)) => private(Json(value).into_response()),
        Ok(Err(status)) => status.into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

fn private(mut response: Response) -> Response {
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("no-referrer"),
    );
    response
}

fn review_ticket<'a>(runtime: &'a Runtime, owner: &str, nonce: &str) -> Option<&'a AwaitingCommit> {
    runtime.flow.verified.get(nonce).filter(|ticket| {
        !runtime.registry.failed
            && ticket.lease.owner == owner
            && ticket.verified.manifest.route_id.is_none()
            && ticket.verified.manifest.expected_revision == runtime.registry.revision()
            && !runtime.approvals.contains_key(nonce)
            && recovery_route(runtime, ticket).is_none()
    })
}

async fn review(
    ExtractState(app): ExtractState<Arc<App>>,
    headers: HeaderMap,
    Path(nonce): Path<String>,
) -> Response {
    let Some(runtime) = app.personal_routes.as_ref() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(owner) = app.subject(&headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(csrf) = super::super::form_csrf(&app, &headers) else {
        return StatusCode::FORBIDDEN.into_response();
    };
    let Ok(mut state) = runtime.try_lock() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    state.reap(now());
    let Some(ticket) = review_ticket(&state, owner, &nonce) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let l = crate::site::Locale::current();
    let title = l.pick("确认个人目录身份", "Confirm personal directory identity");
    let body=format!("<h1>{title}</h1><p>{}</p><dl><dt>{}</dt><dd><code>{}</code></dd><dt>{}</dt><dd><code>{}</code></dd><dt>{}</dt><dd><code>{}</code></dd></dl><form method=\"post\" action=\"{REVIEW_BASE}/{}\"><input type=\"hidden\" name=\"csrf\" value=\"{}\"><input type=\"hidden\" name=\"receipt\" value=\"{}\"><label><input type=\"checkbox\" name=\"confirm\" value=\"yes\" required>{}</label><button>{}</button></form>",
        l.pick("确认仅注册此目录身份，不授予文件访问、工具执行或共享权限。","Confirm this directory identity only; this grants no file access, execution or sharing permissions."),
        l.pick("设备","Device"),escape(&ticket.lease.device),l.pick("目录目标","Directory target"),escape(&ticket.target),
        l.pick("安装公钥指纹","Installation public-key fingerprint"),escape(&ticket.verified.installation),
        escape(&nonce),escape(&csrf),escape(&ticket.verified.receipt),
        l.pick("我确认此设备和目录","I confirm this device and directory"),l.pick("确认","Confirm"));
    private(super::super::document(&app, title, &body))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    csrf: String,
    receipt: String,
    confirm: String,
}

async fn approve(
    ExtractState(app): ExtractState<Arc<App>>,
    headers: HeaderMap,
    Path(nonce): Path<String>,
    Form(input): Form<Approval>,
) -> Response {
    let Some(runtime) = app.personal_routes.as_ref() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(owner) = app.subject(&headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if input.confirm != "yes"
        || !super::super::visibility_form_origin(&app, &headers)
        || !super::super::verify_form_csrf(&app, &headers, &input.csrf)
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(mut state) = runtime.try_lock() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    state.reap(now());
    let Some(ticket) = review_ticket(&state, owner, &nonce) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if input.receipt != ticket.verified.receipt {
        return StatusCode::FORBIDDEN.into_response();
    }
    let consent = RegistrationConsent {
        owner: owner.into(),
        manifest_receipt: ticket.verified.receipt.clone(),
    };
    state.approvals.insert(nonce, consent);
    let l = crate::site::Locale::current();
    private(super::super::document(&app,l.pick("已确认","Confirmed"),
        l.pick("<h1>已确认</h1><p>等待原设备重新验证连接并提交注册。尚未授予访问权限。</p>",
        "<h1>Confirmed</h1><p>Waiting for the original publisher to recheck its live connection and commit registration. No access has been granted.</p>")))
}

pub(crate) fn routes() -> Router<Arc<App>> {
    Router::new()
        .route(
            "/internal/personal-route",
            post(internal).layer(DefaultBodyLimit::max(64 * 1024)),
        )
        .route(
            &format!("{REVIEW_BASE}/{{nonce}}"),
            get(review).post(approve).layer(DefaultBodyLimit::max(2048)),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::DirBuilderExt,
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
            mpsc,
        },
        time::Duration,
    };

    #[test]
    fn queued_operation_rechecks_expired_or_revoked_authority_after_registry_lock() {
        let path = std::env::temp_dir().join(format!("meter-route-wait-{}", random().unwrap()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let dir = File::open(&path).unwrap();
        let runtime = Arc::new(Mutex::new(Runtime {
            registry: Registry::open(&dir, true).unwrap(),
            flow: RegistrationFlow::default(),
            approvals: BTreeMap::new(),
        }));
        let credentials = crate::auth::Credentials::new(b"synthetic-route-queued-expiry-key");
        let token = credentials
            .sign("route-fixture", "123", Duration::from_secs(1))
            .unwrap();
        assert!(credentials.verify(&token).is_some());
        let held = runtime.lock().unwrap();
        let (started, wait) = mpsc::channel();
        let queued = runtime.clone();
        let owned_token = token.clone();
        let worker = std::thread::spawn(move || {
            started.send(()).unwrap();
            lock_then_authorize(
                &queued,
                || credentials.verify(&owned_token).is_some(),
                |_| -> std::result::Result<(), StatusCode> { panic!("expired operation executed") },
            )
        });
        wait.recv().unwrap();
        std::thread::sleep(Duration::from_secs(2));
        drop(held);
        assert_eq!(worker.join().unwrap(), Err(StatusCode::FORBIDDEN));
        let allowed = Arc::new(AtomicBool::new(true));
        let held = runtime.lock().unwrap();
        let queued = runtime.clone();
        let flag = allowed.clone();
        let (started, wait) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            started.send(()).unwrap();
            lock_then_authorize(
                &queued,
                || flag.load(Ordering::Acquire),
                |_| -> std::result::Result<(), StatusCode> { panic!("revoked operation executed") },
            )
        });
        wait.recv().unwrap();
        allowed.store(false, Ordering::Release);
        drop(held);
        assert_eq!(worker.join().unwrap(), Err(StatusCode::FORBIDDEN));
        assert_eq!(runtime.lock().unwrap().registry.revision(), 0);
        drop(runtime);
        fs::remove_dir_all(path).unwrap();
    }
}
