//! Browser-only WebAuthn for Meter's standalone GitHub-linked identities.
//! An OIDC frontend always keeps its original issuer and authentication policy.
use crate::{App, portal, random};
use axum::{
    Json, Router,
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use webauthn_rs::prelude::*;

const COOKIE: &str = "__Host-meter-webauthn";
const MAX_KEYS: usize = 8;
const MAX_PENDING: usize = 256;
const TTL: Duration = Duration::from_secs(180);

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Keys {
    handle: Uuid,
    credentials: Vec<Passkey>,
    admin: bool,
}

enum Ceremony {
    Enroll {
        subject: String,
        handle: Uuid,
        enrolled: bool,
        session_hash: [u8; 32],
        register: PasskeyRegistration,
    },
    Login {
        challenge: DiscoverableAuthentication,
        oauth: Option<[u8; 32]>,
    },
}

pub(super) struct Service {
    web: Webauthn,
    pending: Mutex<BTreeMap<String, (Instant, Ceremony)>>,
}

impl Service {
    pub(super) fn new(origin: &str) -> Option<Self> {
        let url = Url::parse(origin).ok()?;
        if url.scheme() != "https" || url.origin().ascii_serialization() != origin {
            return None;
        }
        let web = WebauthnBuilder::new(url.domain()?, &url)
            .ok()?
            .rp_name("SSMCP")
            .build()
            .ok()?;
        Some(Self {
            web,
            pending: Mutex::default(),
        })
    }

    fn remember(&self, id: String, flow: Ceremony) -> Option<()> {
        let mut pending = self.pending.lock().ok()?;
        pending.retain(|_, (at, _)| at.elapsed() < TTL);
        if pending.len() >= MAX_PENDING || pending.contains_key(&id) {
            return None;
        }
        pending.insert(id, (Instant::now(), flow));
        Some(())
    }

    fn take(&self, id: &str) -> Option<Ceremony> {
        let (created, flow) = self.pending.lock().ok()?.remove(id)?;
        (created.elapsed() < TTL).then_some(flow)
    }
}

pub(super) fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/account/passkeys", get(page))
        .route("/account/passkeys.js", get(script))
        .route("/account/passkeys/{action}", post(action))
}

// Substitute the login screen only after the standard authorization handler has
// validated the request and created the normal browser flow and PKCE state.
pub(super) async fn prefer(State(app): State<Arc<App>>, req: Request, next: Next) -> Response {
    let requested = req.method() == Method::GET
        && req.uri().path() == "/oauth/authorize"
        && app.passkeys.is_some()
        && app.publisher_frontend(req.headers()).is_none()
        && req.uri().query().is_some_and(|q| {
            form_urlencoded::parse(q.as_bytes()).any(|(k, v)| k == "login_hint" && v == "passkey")
        });
    let mut res = next.run(req).await;
    if requested
        && res.status() == StatusCode::SEE_OTHER
        && res
            .headers()
            .get(header::LOCATION)
            .is_some_and(|v| v.as_bytes() == crate::email_auth::login_path(&app).as_bytes())
    {
        res.headers_mut().insert(
            header::LOCATION,
            HeaderValue::from_static("/account/passkeys?login=1&oauth=1"),
        );
    }
    res
}

fn permitted(app: &App, id: &str) -> bool {
    id.parse::<u64>()
        .is_ok_and(|n| n > 0 && n.to_string() == id && app.github.allows_passkey_subject(n))
        && app.allowed(id)
}

fn matching(app: &App, id: &str, keys: &Keys) -> bool {
    !keys.credentials.is_empty() && (!app.is_admin(id) || keys.admin)
}

// This session is purpose-distinct from a GitHub login. Removing the key set
// invalidates its browser sessions. Registration still requires the primary IdP.
pub(super) fn subject<'a>(app: &App, token: &'a str) -> Option<&'a str> {
    app.passkeys.as_ref()?;
    let ("pk-web1", data) = app.sessions.verify(token)? else {
        return None;
    };
    let (id, handle) = data.split_once('~')?;
    if !permitted(app, id) {
        return None;
    }
    let directory = app.directory.lock().ok()?;
    let keys = directory.accounts().get(id)?.webauthn_keys.as_ref()?;
    (keys.handle.to_string() == handle && matching(app, id, keys)).then_some(id)
}

fn hash(token: &str) -> [u8; 32] {
    let mut result = [0; 32];
    result.copy_from_slice(ring::digest::digest(&ring::digest::SHA256, token.as_bytes()).as_ref());
    result
}

fn primary<'a>(app: &App, headers: &'a HeaderMap) -> Option<(&'a str, [u8; 32])> {
    let token = portal::cookie(headers, portal::COOKIE)?;
    let id = app
        .sessions
        .github_session(token)?
        .name()
        .strip_prefix("github-")?;
    permitted(app, id).then(|| (id, hash(token)))
}

fn browser_flow(app: &App, headers: &HeaderMap) -> Option<[u8; 32]> {
    if !app.protocol.pending_browser(headers) {
        return None;
    }
    Some(hash(portal::cookie(headers, "__Host-meter-mcp-flow")?))
}

async fn page(State(app): State<Arc<App>>, headers: HeaderMap, uri: Uri) -> Response {
    if app.passkeys.is_none() || app.publisher_frontend(&headers).is_some() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let locale = crate::site::Locale::current();
    let github = crate::manage::escape(app.github.login_path());
    let login = uri.query().is_some_and(|q| {
        form_urlencoded::parse(q.as_bytes()).any(|(k, v)| k == "login" && v == "1")
    });
    let content = if let Some((id, _)) = primary(&app, &headers).filter(|_| !login) {
        let Ok(directory) = app.directory.lock() else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let account = directory.account(id);
        let name = crate::manage::escape(&account.name());
        let count = account
            .webauthn_keys
            .as_ref()
            .map_or(0, |keys| keys.credentials.len());
        let reset = if count > 0 {
            locale.pick(
                r#"<p><button id="remove">移除全部通行密钥</button></p>"#,
                r#"<p><button id="remove">Remove all passkeys</button></p>"#,
            )
        } else {
            ""
        };
        format!(
            r#"<h1>{}</h1><p>{name} · {count} {}</p>
            <button id="enroll" class="primary">{}</button>{reset}<p><a href="/account">{}</a></p>"#,
            locale.pick("通行密钥", "Passkeys"),
            locale.pick("个已添加", "enrolled"),
            locale.pick("添加通行密钥", "Add passkey"),
            locale.pick("返回账户", "Back to account"),
        )
    } else if !login && app.subject(&headers).is_some() {
        format!(
            r#"<h1>{}</h1><p class="intro">{}</p>
            <p><a class="button primary" href="{github}">{}</a></p>"#,
            locale.pick("管理通行密钥", "Manage passkeys"),
            locale.pick(
                "添加或移除通行密钥前，请通过 GitHub 验证账户。",
                "Verify with GitHub before adding or removing passkeys."
            ),
            locale.pick("验证 GitHub 账户", "Verify GitHub account"),
        )
    } else {
        format!(
            r#"<header class="signin-heading"><h1>{}</h1><p>{}</p></header><div class="signin-methods"><button id="login" class="signin-primary primary"><span>{}</span><span aria-hidden="true">→</span></button></div>
            <nav class="signin-alternatives"><a href="{github}">{}</a><a href="/account">{}</a></nav>"#,
            locale.pick("通行密钥登录", "Passkey sign-in"),
            locale.pick(
                "使用本设备保存的生物识别或安全密钥直接登录。首次使用请先用 GitHub 登录后添加通行密钥。",
                "Sign in directly with your device passkey. First-time users: sign in with GitHub first to add a passkey."
            ),
            locale.pick("使用通行密钥验证", "Verify with passkey"),
            locale.pick("用 GitHub 登录", "GitHub"),
            locale.pick("其他登录方式", "Other sign-in methods"),
        )
    };
    let mut response = crate::site::localized_page(
        locale,
        locale.pick("通行密钥", "Passkeys"),
        &format!(
            r#"<div class="signin"><header class="signin-heading"><p class="signin-kicker"><a href="/account">← {}</a></p></header>{content}
        <p class="signin-notice" role="status" id="status"></p><script src="/account/passkeys.js" defer></script></div>"#,
            locale.pick("返回登录与账户", "Back to sign-in"),
        ),
    )
    .into_response();
    response.headers_mut().insert(header::CONTENT_SECURITY_POLICY,HeaderValue::from_static("default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"));
    response
}

async fn script() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        include_str!("passkeys.js"),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    #[serde(default)]
    oauth: bool,
    credential: Option<Value>,
}

async fn action(
    State(app): State<Arc<App>>,
    axum::extract::Path(action): axum::extract::Path<String>,
    headers: HeaderMap,
    Json(input): Json<Input>,
) -> Response {
    if app.passkeys.is_none()
        || app.publisher_frontend(&headers).is_some()
        || !app.check_origin(&headers)
        || headers
            .get("x-ssmcp-passkey")
            .is_none_or(|v| v.as_bytes() != b"1")
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let outcome =
        tokio::task::spawn_blocking(move || perform(&app, &headers, &action, input)).await;
    match outcome {
        Ok(Some(response)) => response,
        Ok(None) => StatusCode::BAD_REQUEST.into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

fn perform(app: &App, headers: &HeaderMap, action: &str, input: Input) -> Option<Response> {
    let service = app.passkeys.as_ref()?;
    if action == "remove" {
        let (id, _) = primary(app, headers)?;
        app.directory.lock().ok()?.store_passkeys(id, None).ok()?;
        return Some(Json(json!({"next":"/account/passkeys"})).into_response());
    }
    if action == "finish" {
        let ceremony = service.take(portal::cookie(headers, COOKIE)?)?;
        let mut response = complete(app, service, headers, ceremony, input.credential?)?;
        response.headers_mut().append(
            header::SET_COOKIE,
            HeaderValue::from_static(
                "__Host-meter-webauthn=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0",
            ),
        );
        return Some(response);
    }
    let (challenge, flow) = match action {
        "enroll" => {
            let (id, session_hash) = primary(app, headers)?;
            let account = {
                let mut dir = app.directory.lock().ok()?;
                dir.register_with_discovery(id, !app.hosted_admin()).ok()?;
                dir.account(id)
            };
            let name = account.name();
            let enrolled = account.webauthn_keys.is_some();
            let keys = account.webauthn_keys.unwrap_or_else(|| Keys {
                handle: Uuid::new_v4(),
                credentials: Vec::new(),
                admin: app.is_admin(id),
            });
            if keys.credentials.len() >= MAX_KEYS || (app.is_admin(id) && !keys.admin) {
                return None;
            }
            let exclude = keys
                .credentials
                .iter()
                .map(|k| k.cred_id().clone())
                .collect();
            let (challenge, register) = service
                .web
                .start_passkey_registration(keys.handle, &name, &name, Some(exclude))
                .ok()?;
            let mut value = serde_json::to_value(challenge).ok()?;
            value["publicKey"]["authenticatorSelection"]["residentKey"] = json!("required");
            value["publicKey"]["authenticatorSelection"]["requireResidentKey"] = json!(true);
            (
                value,
                Ceremony::Enroll {
                    subject: id.into(),
                    handle: keys.handle,
                    enrolled,
                    session_hash,
                    register,
                },
            )
        }
        "login" => {
            let oauth = if input.oauth {
                Some(browser_flow(app, headers)?)
            } else {
                None
            };
            let (challenge, challenge_state) =
                service.web.start_discoverable_authentication().ok()?;
            (
                serde_json::to_value(challenge).ok()?,
                Ceremony::Login {
                    challenge: challenge_state,
                    oauth,
                },
            )
        }
        _ => return None,
    };
    let id = random().ok()?;
    let cookie = HeaderValue::from_str(&format!(
        "{COOKIE}={id}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=180"
    ))
    .ok()?;
    service.remember(id, flow)?;
    Some(([(header::SET_COOKIE, cookie)], Json(challenge)).into_response())
}

fn complete(
    app: &App,
    service: &Service,
    headers: &HeaderMap,
    flow: Ceremony,
    reply: Value,
) -> Option<Response> {
    match flow {
        Ceremony::Enroll {
            subject: id,
            handle,
            enrolled,
            session_hash,
            register,
        } => {
            let (current, hash) = primary(app, headers)?;
            if current != id || hash != session_hash {
                return None;
            }
            let credential: RegisterPublicKeyCredential = serde_json::from_value(reply).ok()?;
            let key = service
                .web
                .finish_passkey_registration(&credential, &register)
                .ok()?;
            let mut dir = app.directory.lock().ok()?;
            if dir
                .accounts()
                .values()
                .filter_map(|a| a.webauthn_keys.as_ref())
                .any(|k| {
                    k.credentials
                        .iter()
                        .any(|saved| saved.cred_id() == key.cred_id())
                })
            {
                return None;
            }
            let existing = dir.accounts().get(&id)?.webauthn_keys.as_ref();
            if enrolled != existing.is_some() {
                return None;
            }
            let mut keys = existing.cloned().unwrap_or_else(|| Keys {
                handle,
                credentials: Vec::new(),
                admin: app.is_admin(&id),
            });
            if keys.credentials.len() >= MAX_KEYS
                || keys.handle != handle
                || (app.is_admin(&id) && !keys.admin)
            {
                return None;
            }
            keys.credentials.push(key);
            dir.store_passkeys(&id, Some(keys)).ok()?;
            Some(Json(json!({"next":"/account/passkeys"})).into_response())
        }
        Ceremony::Login { challenge, oauth } => {
            if oauth.is_some() && browser_flow(app, headers) != oauth {
                return None;
            }
            let assertion: PublicKeyCredential = serde_json::from_value(reply).ok()?;
            let (handle, credential_id) = service
                .web
                .identify_discoverable_authentication(&assertion)
                .ok()?;
            let mut dir = app.directory.lock().ok()?;
            let (id, mut keys) = dir.accounts().iter().find_map(|(id, a)| {
                let keys = a.webauthn_keys.as_ref()?;
                (keys.handle == handle && matching(app, id, keys))
                    .then(|| (id.clone(), keys.clone()))
            })?;
            let key = keys
                .credentials
                .iter_mut()
                .find(|k| k.cred_id().as_slice() == credential_id)?;
            let result = service
                .web
                .finish_discoverable_authentication_v2(&assertion, challenge, &*key)
                .ok()?;
            if !result.user_verified() {
                return None;
            }
            if key.update_credential(&result)? {
                dir.store_passkeys(&id, Some(keys)).ok()?;
            }
            drop(dir);
            if !permitted(app, &id) {
                return None;
            }
            let token = app
                .sessions
                .sign(
                    "pk-web1",
                    &format!("{id}~{handle}"),
                    Duration::from_secs(8 * 3600),
                )
                .ok()?;
            let cookie = portal::session("/account", &token, "")
                .headers()
                .get(header::SET_COOKIE)?
                .clone();
            let next = if oauth.is_some() {
                "/oauth/consent"
            } else {
                "/account"
            };
            Some(([(header::SET_COOKIE, cookie)], Json(json!({"next":next}))).into_response())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_time_browser_state_and_verified_identity() {
        let s = Service::new("https://relay.example.org").unwrap();
        let (options, challenge) = s.web.start_discoverable_authentication().unwrap();
        let body = serde_json::to_value(options).unwrap();
        assert_eq!(body["publicKey"]["userVerification"], "required");
        assert_eq!(body["publicKey"]["rpId"], "relay.example.org");
        s.remember(
            "first".into(),
            Ceremony::Login {
                challenge,
                oauth: None,
            },
        )
        .unwrap();
        assert!(s.take("wrong").is_none());
        assert!(s.take("first").is_some());
        assert!(s.take("first").is_none());
        assert!(Service::new("http://relay.example.org").is_none());
    }
}
