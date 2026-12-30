//! RFC 8628 resource-bound authorization using an existing account browser session.
use super::*;

pub(super) const GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:device_code";
const COOKIE: &str = "__Host-meter-device-flow";
const LIFETIME: u64 = 600;
const INTERVAL: u64 = 5;
const ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

#[derive(Default)]
struct Window {
    start: u64,
    used: u32,
}

impl Window {
    fn allow(&mut self, now: u64) -> bool {
        if now.saturating_sub(self.start) >= 60 {
            self.start = now;
            self.used = 0;
        }
        if self.used >= 120 {
            return false;
        }
        self.used += 1;
        true
    }
}

enum Decision {
    Pending,
    Approved(String),
    Denied,
}

struct Request {
    scope: Scope,
    terminal_approval: Option<TerminalApprovalV1>,
    client: String,
    client_name: String,
    device_name: String,
    owner: Option<String>,
    mobile: bool,
    user_code: String,
    resource: String,
    origin: String,
    prefix: String,
    expires: u64,
    next_poll: u64,
    interval: u64,
    decision: Decision,
}

struct BrowserFlow {
    approval_subject: Option<String>,
    device: String,
    expires: u64,
    verified: Option<VerifiedAccount>,
    identity_returned: bool,
}

#[derive(Default)]
pub(super) struct Devices {
    requests: BTreeMap<String, Request>,
    browsers: BTreeMap<String, BrowserFlow>,
    creation: Window,
    lookup: Window,
    account_lookups: BTreeMap<String, Window>,
}

impl Devices {
    fn prune(&mut self, now: u64) {
        // Keep a bounded expired record for one more authorization lifetime so
        // concurrent cleanup does not turn expired_token into invalid_grant.
        self.requests
            .retain(|_, request| request.expires.saturating_add(LIFETIME) > now);
        self.browsers.retain(|_, browser| {
            browser.expires > now && self.requests.contains_key(&browser.device)
        });
    }

    fn allow_lookup(&mut self, subject: Option<&str>, now: u64) -> bool {
        let Some(subject) = subject else {
            return self.lookup.allow(now);
        };
        self.account_lookups
            .retain(|_, window| now.saturating_sub(window.start) < 60);
        let key = hash(subject);
        if !self.account_lookups.contains_key(&key) && self.account_lookups.len() >= MAX_PENDING {
            return false;
        }
        self.account_lookups.entry(key).or_default().allow(now)
    }

    fn take(
        &mut self,
        code: &str,
        client: &str,
        resource: Option<&str>,
        origin: &str,
        prefix: &str,
        now: u64,
    ) -> std::result::Result<Grant, &'static str> {
        let key = hash(code);
        let request = self.requests.get_mut(&key).ok_or("invalid_grant")?;
        if request.client != client
            || request.origin != origin
            || request.prefix != prefix
            || resource.is_some_and(|resource| resource != request.resource)
        {
            return Err("invalid_grant");
        }
        if request.expires <= now {
            self.requests.remove(&key);
            return Err("expired_token");
        }
        if now < request.next_poll {
            request.interval = request.interval.saturating_add(5);
            request.next_poll = now.saturating_add(request.interval);
            return Err("slow_down");
        }
        request.next_poll = now.saturating_add(request.interval);
        let subject = match &request.decision {
            Decision::Pending => return Err("authorization_pending"),
            Decision::Denied => return Err("access_denied"),
            Decision::Approved(subject) => subject.clone(),
        };
        let grant = Grant {
            access_hashes: Vec::new(),
            owner_terminal_v1: request.terminal_approval.clone(),
            session_id: String::new(),
            client_label: String::new(),
            management: None,
            subject,
            client: request.client.clone(),
            scope: request.scope,
            resource: request.resource.clone(),
            expires: 0,
        };
        self.requests.remove(&key);
        self.browsers.retain(|_, browser| browser.device != key);
        Ok(grant)
    }
}

fn normalize(value: &str) -> Option<String> {
    if value.len() > 32 {
        return None;
    }
    let value: String = value
        .bytes()
        .filter(|byte| *byte != b'-' && *byte != b' ')
        .map(|byte| byte.to_ascii_uppercase() as char)
        .collect();
    (value.len() == 8 && value.bytes().all(|byte| ALPHABET.contains(&byte))).then_some(value)
}

fn short_code() -> Result<String> {
    let mut bytes = [0; 8];
    getrandom::fill(&mut bytes).map_err(|_| "device authorization randomness unavailable")?;
    Ok(bytes
        .iter()
        .map(|byte| ALPHABET[(byte & 31) as usize] as char)
        .collect())
}

fn display_code(value: &str) -> String {
    format!("{}-{}", &value[..4], &value[4..])
}

fn cookie(value: &str, lifetime: u64) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{COOKIE}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={lifetime}"
    ))
    .expect("device browser nonce is URL-safe")
}

fn page(prefix: &str, title: &str, body: &str) -> Response {
    let layout = if prefix == "/ssmcp/oauth" {
        crate::site::Layout::HostedOAuth
    } else {
        crate::site::Layout::Account
    };
    crate::site::document(title, layout, body).into_response()
}

fn publisher_name(resource: &str) -> Option<&str> {
    let idx = resource.find("/tunnel")?;
    resource[idx + "/tunnel".len()..]
        .strip_prefix('/')
        .filter(|name| !name.is_empty())
}

fn entry(prefix: &str, error: bool) -> Response {
    let l = crate::site::Locale::current();
    let message = if error {
        l.pick(
            r#"<p class="signin-notice" role="alert">设备码无效或已过期，请核对新设备显示的短码。</p>"#,
            r#"<p class="signin-notice" role="alert">The device code is invalid or expired. Check the code displayed on the new device.</p>"#,
        )
    } else {
        ""
    };
    let mut response = page(
        prefix,
        l.pick("设备码登录", "Device code sign-in"),
        &crate::ui_format!(
            l,
            r#"<div class="signin"><header class="signin-heading"><p class="signin-kicker">SSMCP · DEVICE</p><h1>设备码登录</h1><p>输入新设备或终端上显示的 8 位短码，或直接使用 SSMCP 安卓版扫码授权。</p></header>{message}<form class="signin-form" method="get" action="{prefix}/device"><label for="device-user-code">设备码</label><input id="device-user-code" name="user_code" required maxlength="9" autocomplete="off" autocapitalize="characters" spellcheck="false" placeholder="ABCD-EFGH"><button class="signin-primary primary" type="submit"><span>继续</span><span aria-hidden="true">→</span></button></form></div>"#,
            r#"<div class="signin"><header class="signin-heading"><p class="signin-kicker">SSMCP · DEVICE</p><h1>Device code sign-in</h1><p>Enter the 8-character code displayed on the new device, or scan the terminal QR code with SSMCP Android.</p></header>{message}<form class="signin-form" method="get" action="{prefix}/device"><label for="device-user-code">Device code</label><input id="device-user-code" name="user_code" required maxlength="9" autocomplete="off" autocapitalize="characters" spellcheck="false" placeholder="ABCD-EFGH"><button class="signin-primary primary" type="submit"><span>Continue</span><span aria-hidden="true">→</span></button></form></div>"#
        ),
    );
    if error {
        *response.status_mut() = StatusCode::BAD_REQUEST;
    }
    response
}

#[derive(Deserialize)]
pub(super) struct Start {
    owner_terminal: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
    resource: String,
    scope: Option<String>,
    device_name: Option<String>,
    approval_mode: Option<String>,
}

pub(super) fn supports_consumer_device_access(app: &App, headers: &HeaderMap) -> bool {
    app.settings.oauth_issuer_path.is_empty() && app.publisher_frontend(headers).is_none()
}

pub(super) async fn start(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    input: std::result::Result<Form<Start>, axum::extract::rejection::FormRejection>,
) -> Response {
    let Some((origin, prefix)) = browser_definition(&app, &headers, &uri) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if headers.contains_key(header::ORIGIN) && !same_origin_form(&headers, origin) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(Form(input)) = input else {
        return failure("invalid_request");
    };
    let credentials = match client_credentials(
        &headers,
        &Exchange {
            client_id: input.client_id,
            client_secret: input.client_secret,
            ..Exchange::default()
        },
    ) {
        Ok(value) => value,
        Err("invalid_request") => return failure("invalid_request"),
        Err(_) => return client_failure(&headers),
    };
    let Some(client) = client(&app, &credentials.client_id)
        .filter(|client| client.device_flow && client.authenticates(&credentials))
    else {
        return client_failure(&headers);
    };
    let Some(scope) = Scope::for_resource(&app.settings.public_url, &input.resource) else {
        return failure("invalid_target");
    };
    if scope == Scope::Mcp {
        // This standalone primary issuer is the only consumer flow implemented here.
        // Scoped mounts, hosted issuers, publisher-only frontends and terminal intents
        // retain their separate, existing browser flows.
        if prefix != "/oauth"
            || !supports_consumer_device_access(&app, &headers)
            || input.resource != format!("{origin}/mcp")
        {
            return failure("invalid_target");
        }
        if input.scope.as_deref() != Some("mcp") || input.owner_terminal.is_some() {
            return failure("invalid_scope");
        }
    } else if input
        .scope
        .as_deref()
        .is_some_and(|value| value != "publish")
    {
        return failure("invalid_scope");
    }
    let terminal_approval = if let Some(intent) = input.owner_terminal.as_deref() {
        if scope != Scope::Publish || intent != "1" || input.scope.as_deref() != Some("publish") {
            return failure("invalid_scope");
        }
        let Some(approval) = terminal_approval(
            &app,
            Scope::Publish,
            &input.resource,
            origin,
            prefix,
            &hash(&credentials.client_id),
        ) else {
            return failure("invalid_scope");
        };
        Some(approval)
    } else {
        None
    };
    let device_name = input.device_name.unwrap_or_else(|| match scope {
        Scope::Publish => "SSMCP Publisher".into(),
        Scope::Mcp => "SSMCP Relay Client".into(),
    });
    if !bounded(&device_name, 1, 100) {
        return failure("invalid_request");
    }
    let mobile = match input.approval_mode.as_deref() {
        None => false,
        Some("mobile") if scope == Scope::Publish && terminal_approval.is_none() => true,
        Some(_) => return failure("invalid_request"),
    };
    let owner = if scope == Scope::Publish
        && let Some(name) = publisher_name(&input.resource)
    {
        let Ok(directory) = app.directory.lock() else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        if directory.connection_name_status(name).0 == "invalid" {
            return failure("invalid_target");
        }
        mobile.then(|| directory.resolve_name(name)).flatten()
    } else {
        None
    };
    if mobile && owner.is_none() {
        return failure("mobile_confirmation_unavailable");
    }
    let Ok(mut devices) = app.protocol.devices.lock() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let now = crate::commerce::now();
    devices.prune(now);
    if devices.requests.len() >= MAX_PENDING || !devices.creation.allow(now) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, "60")],
            Json(json!({"error":"temporarily_unavailable"})),
        )
            .into_response();
    }
    let Ok(device_code) = nonce() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let user_code = loop {
        let Ok(code) = short_code() else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        if !devices
            .requests
            .values()
            .any(|request| request.user_code == code)
        {
            break code;
        }
    };
    let shown_code = display_code(&user_code);
    devices.requests.insert(
        hash(&device_code),
        Request {
            scope,
            terminal_approval,
            client: hash(&credentials.client_id),
            client_name: client.client_name,
            device_name,
            owner,
            mobile,
            user_code,
            resource: input.resource,
            origin: origin.to_owned(),
            prefix: prefix.to_owned(),
            expires: now + LIFETIME,
            next_poll: now + INTERVAL,
            interval: INTERVAL,
            decision: Decision::Pending,
        },
    );
    let verification_uri = format!("{origin}{prefix}/device");
    (
        [(header::PRAGMA, "no-cache")],
        Json(json!({
            "device_code": device_code, "user_code": shown_code,
            "verification_uri": verification_uri,
            "verification_uri_complete": format!("{verification_uri}?user_code={shown_code}"),
            "expires_in": LIFETIME, "interval": INTERVAL
        })),
    )
        .into_response()
}

/// Recipient-scoped read-only projection; no approval handle or code leaves this module.
pub(crate) fn notification_expiries(
    app: &App,
    subject: &str,
    origin: &str,
    prefix: &str,
) -> std::result::Result<Vec<u64>, StatusCode> {
    let devices = app
        .protocol
        .devices
        .try_lock()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let now = crate::commerce::now();
    Ok(devices
        .requests
        .values()
        .filter(|request| {
            request.mobile
                && request.owner.as_deref() == Some(subject)
                && request.origin == origin
                && request.prefix == prefix
                && request.expires > now
                && matches!(request.decision, Decision::Pending)
        })
        .map(|request| request.expires)
        .collect())
}

pub(crate) fn mobile_rows(app: &App, subject: &str, origin: &str, prefix: &str) -> Vec<Value> {
    let Ok(mut devices) = app.protocol.devices.lock() else {
        return Vec::new();
    };
    let now = crate::commerce::now();
    devices.prune(now);
    devices
        .requests
        .iter()
        .filter(|(_, request)| {
            request.mobile
                && request.owner.as_deref() == Some(subject)
                && request.origin == origin
                && request.prefix == prefix
                && request.expires > now
                && matches!(request.decision, Decision::Pending)
        })
        .map(|(id, request)| {
            json!({
                "id": id,
                "title": "允许新设备登录？",
                "detail": format!("设备名称「{}」。请确认这是你刚刚发起的登录。", request.device_name),
                "expires_at": request.expires,
                "mode": "tap"
            })
        })
        .collect()
}

pub(crate) fn mobile_decide(
    app: &App,
    subject: &str,
    id: &str,
    decision: &str,
    origin: &str,
    prefix: &str,
) -> std::result::Result<(), StatusCode> {
    if id.len() != 43
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        || !matches!(decision, "approve" | "deny")
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let Ok(mut devices) = app.protocol.devices.lock() else {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    };
    let now = crate::commerce::now();
    devices.prune(now);
    let name = {
        let request = devices
            .requests
            .get(id)
            .filter(|request| {
                request.mobile
                    && request.owner.as_deref() == Some(subject)
                    && request.origin == origin
                    && request.prefix == prefix
                    && request.expires > now
                    && matches!(request.decision, Decision::Pending)
            })
            .ok_or(StatusCode::GONE)?;
        if decision == "approve" {
            publisher_name(&request.resource).map(str::to_owned)
        } else {
            None
        }
    };
    if decision == "approve"
        && let Some(name) = name.as_deref()
    {
        let Ok(mut directory) = app.directory.lock() else {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        };
        directory
            .register_connection_with_discovery(subject, name, !app.hosted_admin())
            .map_err(|_| StatusCode::BAD_REQUEST)?;
    }
    devices
        .requests
        .get_mut(id)
        .expect("validated device")
        .decision = if decision == "approve" {
        Decision::Approved(subject.to_owned())
    } else {
        Decision::Denied
    };
    devices.browsers.retain(|_, browser| browser.device != id);
    Ok(())
}

pub(super) fn browser_key(
    protocol: &Flow,
    headers: &HeaderMap,
    origin: &str,
    prefix: &str,
) -> Option<String> {
    let key = portal::cookie(headers, COOKIE)?;
    let devices = protocol.devices.lock().ok()?;
    let browser = devices.browsers.get(key)?;
    let request = devices.requests.get(&browser.device)?;
    (browser.expires > crate::commerce::now()
        && request.expires > crate::commerce::now()
        && request.origin == origin
        && request.prefix == prefix
        && matches!(request.decision, Decision::Pending))
    .then(|| key.to_owned())
}

pub(super) async fn verify(State(app): State<Arc<App>>, headers: HeaderMap, uri: Uri) -> Response {
    let l = crate::site::Locale::current();
    let Some((origin, prefix)) = browser_definition(&app, &headers, &uri) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if let Some(query) = uri.query() {
        #[derive(Deserialize)]
        struct Query {
            user_code: String,
        }
        let code = (query.len() <= 256)
            .then(|| serde_urlencoded::from_str::<Query>(query).ok())
            .flatten()
            .and_then(|query| normalize(&query.user_code));
        let Ok(mut devices) = app.protocol.devices.lock() else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let now = crate::commerce::now();
        devices.prune(now);
        if !devices.allow_lookup(app.subject(&headers), now)
            || devices.browsers.len() >= MAX_PENDING
        {
            return (StatusCode::TOO_MANY_REQUESTS, [(header::RETRY_AFTER, "60")]).into_response();
        }
        let found = code.and_then(|code| {
            devices
                .requests
                .iter()
                .find(|(_, request)| {
                    request.user_code == code
                        && request.expires > now
                        && request.origin == origin
                        && request.prefix == prefix
                        && matches!(request.decision, Decision::Pending)
                })
                .map(|(key, request)| (key.clone(), request.expires))
        });
        let Some((device, expires)) = found else {
            return entry(prefix, true);
        };
        let Ok(key) = nonce() else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        devices.browsers.insert(
            key.clone(),
            BrowserFlow {
                approval_subject: None,
                device,
                expires,
                verified: None,
                identity_returned: false,
            },
        );
        drop(devices);
        // Start OIDC directly from the validated short link. Set both cookies
        // on the same response so the callback resumes this exact request.
        let mut response = if prefix == "/ssmcp/oauth"
            && app.subject(&headers).is_none()
            && let Some(frontend) = app.publisher_frontend(&headers)
        {
            identity_redirect(&app, frontend, &key)
        } else {
            Redirect::to(&format!("{prefix}/device")).into_response()
        };
        response.headers_mut().append(
            header::SET_COOKIE,
            cookie(&key, expires.saturating_sub(now)),
        );
        response.headers_mut().insert(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        );
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return response;
    }
    let Some(key) = browser_key(&app.protocol, &headers, origin, prefix) else {
        return entry(prefix, false);
    };
    let subject = app.subject(&headers);
    let Ok(mut devices) = app.protocol.devices.lock() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Some(browser) = devices.browsers.get(&key) else {
        return entry(prefix, true);
    };
    let Some(request) = devices.requests.get(&browser.device) else {
        return entry(prefix, true);
    };
    let Some(subject) = subject else {
        if prefix == "/ssmcp/oauth" {
            if browser.identity_returned {
                return page(
                    prefix,
                    l.pick("请重新登录", "Sign in again"),
                    l.pick("<h1>浏览器没有保留登录状态</h1><p>请允许此站点使用 Cookie，在同一浏览器中重试。</p><a href=/ssmcp/oauth/identity>重新登录 LMM API</a>", "<h1>Browser did not retain the session</h1><p>Allow cookies for this site and try again in the same browser.</p><a href=/ssmcp/oauth/identity>Sign in to LMM API again</a>"),
                );
            }
            if let Some(frontend) = app.publisher_frontend(&headers) {
                return identity_redirect(&app, frontend, &key);
            }
            return StatusCode::NOT_FOUND.into_response();
        }
        return Redirect::to(crate::email_auth::login_path(&app)).into_response();
    };
    let Ok(directory) = app.directory.lock() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let account = directory.account(subject);
    if prefix == "/ssmcp/oauth"
        && app
            .publisher_frontend(&headers)
            .is_some_and(|frontend| frontend.identity.profile_handles())
        && account.handle.is_none()
        && browser.verified.is_none()
    {
        if let Some(frontend) = app.publisher_frontend(&headers) {
            return identity_redirect(&app, frontend, &key);
        }
        return StatusCode::NOT_FOUND.into_response();
    }
    let account_name = browser
        .verified
        .as_ref()
        .filter(|identity| identity.subject == subject)
        .map(|identity| identity.handle.clone())
        .unwrap_or_else(|| account.name());
    let access = request.scope == Scope::Mcp;
    if access
        && browser
            .approval_subject
            .as_deref()
            .is_some_and(|bound| bound != subject)
    {
        return failure("invalid_request");
    }
    let terminal = request.terminal_approval.is_some();
    let (capability, approval, label) = if terminal {
        if browser
            .approval_subject
            .as_deref()
            .is_some_and(|bound| bound != subject)
        {
            return failure("invalid_request");
        }
        (
            l.pick(
                "发布所选终端，仅允许当前账号访问",
                "Publish the selected terminal; only this account may access it",
            ),
            "terminal",
            l.pick("允许发布终端", "Allow terminal publishing"),
        )
    } else if access {
        (
            l.pick("访问当前账号获准使用的中继资源；不授权发布资源或管理账号", "Access relay resources this account is authorized to use; does not grant publishing or account management"),
            "access",
            l.pick("允许访问资源", "Allow access to resources"),
        )
    } else {
        (
            l.pick(
                "发布此设备配置的资源",
                "Publish resources configured on this device",
            ),
            "approve",
            l.pick("确认登录", "Confirm sign-in"),
        )
    };
    let response = page(
        prefix,
        l.pick("确认设备登录", "Confirm device sign-in"),
        &crate::ui_format!(
            l,
            r#"<div class="signin auth-consent"><header class="signin-heading"><p class="signin-kicker">SSMCP · DEVICE</p><h1>确认设备登录</h1><p>请核对新设备显示的短码一致后再确认。</p></header><p class="auth-code-badge"><strong>{}</strong></p><dl class="auth-summary"><dt>当前账号</dt><dd><code>{}</code></dd><dt>申请设备</dt><dd>{}</dd><dt>应用</dt><dd>{}</dd><dt>连接地址</dt><dd><code>{}</code></dd><dt>权限范围</dt><dd>{capability}</dd></dl><form class="auth-actions" method="post" action="{prefix}/device"><input type=hidden name=flow value="{}"><button class="primary" name=decision value={approval}>{label}</button><button name=decision value=deny>拒绝</button></form></div>"#,
            r#"<div class="signin auth-consent"><header class="signin-heading"><p class="signin-kicker">SSMCP · DEVICE</p><h1>Confirm device sign-in</h1><p>Verify the short code matches the new device before approving.</p></header><p class="auth-code-badge"><strong>{}</strong></p><dl class="auth-summary"><dt>Current account</dt><dd><code>{}</code></dd><dt>Requesting device</dt><dd>{}</dd><dt>App</dt><dd>{}</dd><dt>Connection endpoint</dt><dd><code>{}</code></dd><dt>Permissions</dt><dd>{capability}</dd></dl><form class="auth-actions" method="post" action="{prefix}/device"><input type=hidden name=flow value="{}"><button class="primary" name=decision value={approval}>{label}</button><button name=decision value=deny>Deny</button></form></div>"#,
            display_code(&request.user_code),
            escape(&account_name),
            escape(&request.device_name),
            escape(&request.client_name),
            escape(&request.resource),
            escape(&key)
        ),
    );
    if access || terminal {
        devices
            .browsers
            .get_mut(&key)
            .expect("validated device browser")
            .approval_subject = Some(subject.to_owned());
    }
    response
}

#[derive(Deserialize)]
pub(super) struct Approval {
    flow: String,
    decision: String,
}

pub(super) async fn approve(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    Form(input): Form<Approval>,
) -> Response {
    let Some((origin, prefix)) = browser_definition(&app, &headers, &uri) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(subject) = app.subject(&headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if !same_origin_form(&headers, origin) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(key) = browser_key(&app.protocol, &headers, origin, prefix)
        .filter(|key| matches_secret(key, &input.flow))
    else {
        return failure("invalid_request");
    };
    if !matches!(
        input.decision.as_str(),
        "approve" | "access" | "terminal" | "deny"
    ) {
        return failure("invalid_request");
    }
    let Ok(mut devices) = app.protocol.devices.lock() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Some(browser) = devices.browsers.get(&key) else {
        return failure("invalid_request");
    };
    let Some(request) = devices.requests.get(&browser.device) else {
        return failure("invalid_request");
    };
    if request.expires <= crate::commerce::now() || !matches!(request.decision, Decision::Pending) {
        return failure("invalid_request");
    }
    let approved = match (
        request.scope,
        request.terminal_approval.is_some(),
        input.decision.as_str(),
    ) {
        (Scope::Mcp, false, "access" | "deny")
            if browser.approval_subject.as_deref() == Some(subject) =>
        {
            input.decision == "access"
        }
        (Scope::Publish, false, "approve") => true,
        (Scope::Publish, false, "deny") => false,
        (Scope::Publish, true, "terminal" | "deny")
            if browser.approval_subject.as_deref() == Some(subject) =>
        {
            input.decision == "terminal"
        }
        _ => return failure("access_denied"),
    };
    if approved
        && request.scope == Scope::Publish
        && let Some(name) = publisher_name(&request.resource)
    {
        let Ok(mut directory) = app.directory.lock() else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let verified_profiles = app
            .publisher_frontend(&headers)
            .is_some_and(|frontend| frontend.identity.profile_handles());
        let registration = if verified_profiles {
            if let Some(identity) = browser.verified.as_ref().filter(|identity| {
                identity.subject == subject && identity.handle.eq_ignore_ascii_case(name)
            }) {
                directory.set_verified_handle(subject, &identity.handle, identity.lmm_user)
            } else if directory.matches_name(subject, name) {
                Ok(())
            } else {
                return failure("account_handle_mismatch");
            }
        } else {
            directory.register_connection_with_discovery(subject, name, !app.hosted_admin())
        };
        if let Err(problem) = registration {
            return failure(match problem {
                crate::Problem::NameTaken => "connection_name_taken",
                crate::Problem::Invalid => "invalid_connection_name",
                crate::Problem::Limit => "connection_name_limit",
                _ => "server_error",
            });
        }
    }
    let device_key = browser.device.clone();
    devices
        .requests
        .get_mut(&device_key)
        .expect("validated device")
        .decision = if approved {
        Decision::Approved(subject.to_owned())
    } else {
        Decision::Denied
    };
    devices
        .browsers
        .retain(|_, browser| browser.device != device_key);
    let l = crate::site::Locale::current();
    let body = if approved {
        l.pick("<h1>已确认登录</h1><p>新设备将自动继续连接，可以关闭此页。</p>", "<h1>Sign-in approved</h1><p>The new device will continue automatically. You may close this page.</p>")
    } else {
        l.pick("<h1>已拒绝登录</h1><p>此设备码已失效，可以关闭此页。</p>", "<h1>Sign-in denied</h1><p>This device code is no longer valid. You may close this page.</p>")
    };
    let mut response = page(prefix, l.pick("设备登录", "Device sign-in"), body);
    response
        .headers_mut()
        .insert(header::SET_COOKIE, cookie("", 0));
    response
}

pub(super) fn redeem(
    app: &App,
    headers: &HeaderMap,
    uri: &Uri,
    input: &Exchange,
    client: &str,
) -> std::result::Result<Grant, Response> {
    let (origin, prefix) = browser_definition(app, headers, uri)
        .ok_or_else(|| StatusCode::NOT_FOUND.into_response())?;
    if input.assertion.is_some()
        || input.code.is_some()
        || input.refresh_token.is_some()
        || input.code_verifier.is_some()
        || input.redirect_uri.is_some()
    {
        return Err(failure("invalid_request"));
    }
    let code = input
        .device_code
        .as_deref()
        .filter(|code| verifier(code))
        .ok_or_else(|| failure("invalid_grant"))?;
    let mut devices = app
        .protocol
        .devices
        .lock()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE.into_response())?;
    devices
        .take(
            code,
            client,
            input.resource.as_deref(),
            origin,
            prefix,
            crate::commerce::now(),
        )
        .map_err(failure)
}

pub(super) async fn finish_identity(
    app: Arc<App>,
    headers: HeaderMap,
    uri: Uri,
    flow: String,
) -> Response {
    let Some(frontend) = app.publisher_frontend(&headers) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(callback) = uri
        .query()
        .filter(|query| query.len() <= 4096)
        .and_then(|query| serde_urlencoded::from_str::<crate::oidc::Callback>(query).ok())
    else {
        return failure("invalid_request");
    };
    let Ok(identity) = frontend
        .identity
        .finish(&app.sessions, &headers, &flow, callback)
        .await
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if !app.allowed(&identity.subject) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let verified = if frontend.identity.profile_handles() {
        let Some(handle) = identity
            .handle
            .as_deref()
            .and_then(|handle| crate::username::normalize(handle).ok())
        else {
            return failure("account_handle_required");
        };
        let lmm_user = if app.lmm_wallet.is_some() {
            let Some(user) = identity
                .provider_subject
                .parse::<i64>()
                .ok()
                .filter(|user| *user > 0 && user.to_string() == identity.provider_subject)
            else {
                return failure("invalid_request");
            };
            Some(user)
        } else {
            None
        };
        Some(VerifiedAccount {
            subject: identity.subject.clone(),
            handle,
            lmm_user,
        })
    } else {
        None
    };
    {
        let Ok(mut devices) = app.protocol.devices.lock() else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let Some(browser) = devices
            .browsers
            .get_mut(&flow)
            .filter(|browser| browser.expires > crate::commerce::now())
        else {
            return failure("invalid_request");
        };
        browser.verified = verified;
        browser.identity_returned = true;
    }
    let Ok(session) = app
        .sessions
        .issue_oidc_session(frontend.identity.issuer(), &identity.subject)
    else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let mut response = portal::session("/ssmcp/oauth/device", &session, "");
    response.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_str(&crate::oidc::cookie("")).expect("fixed OIDC cookie"),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (Devices, String) {
        let code = nonce().unwrap();
        let mut devices = Devices::default();
        devices.requests.insert(
            hash(&code),
            Request {
                scope: Scope::Publish,
                terminal_approval: None,
                client: "client".into(),
                client_name: "SSMCP".into(),
                device_name: "phone".into(),
                owner: None,
                mobile: false,
                user_code: "ABCDEFGH".into(),
                resource: "https://example.com/tunnel/alice".into(),
                origin: "https://example.com".into(),
                prefix: "/oauth".into(),
                expires: 700,
                next_poll: 105,
                interval: 5,
                decision: Decision::Pending,
            },
        );
        (devices, code)
    }

    fn take(
        devices: &mut Devices,
        code: &str,
        now: u64,
    ) -> std::result::Result<Grant, &'static str> {
        devices.take(code, "client", None, "https://example.com", "/oauth", now)
    }

    #[test]
    fn pending_slow_down_and_consumption_are_atomic() {
        let (mut devices, code) = fixture();
        assert!(matches!(
            take(&mut devices, &code, 105),
            Err("authorization_pending")
        ));
        assert!(matches!(take(&mut devices, &code, 106), Err("slow_down")));
        assert_eq!(devices.requests[&hash(&code)].interval, 10);
        devices.requests.get_mut(&hash(&code)).unwrap().decision = Decision::Approved("123".into());
        assert!(matches!(take(&mut devices, &code, 115), Err("slow_down")));
        let grant = take(&mut devices, &code, 130).unwrap();
        assert_eq!(grant.subject, "123");
        assert!(matches!(
            take(&mut devices, &code, 145),
            Err("invalid_grant")
        ));
    }

    #[test]
    fn expiry_denial_and_binding_do_not_issue_grants() {
        let (mut devices, code) = fixture();
        for (client, resource, origin, prefix) in [
            ("other", None, "https://example.com", "/oauth"),
            (
                "client",
                Some("https://example.com/tunnel/bob"),
                "https://example.com",
                "/oauth",
            ),
            ("client", None, "https://other.com", "/oauth"),
            ("client", None, "https://example.com", "/ssmcp/oauth"),
        ] {
            assert!(matches!(
                devices.take(&code, client, resource, origin, prefix, 105),
                Err("invalid_grant")
            ));
        }
        assert!(matches!(
            take(&mut devices, "ABCDEFGH", 105),
            Err("invalid_grant")
        ));
        devices.requests.get_mut(&hash(&code)).unwrap().decision = Decision::Denied;
        assert!(matches!(
            take(&mut devices, &code, 105),
            Err("access_denied")
        ));
        devices.prune(700);
        assert!(matches!(
            take(&mut devices, &code, 700),
            Err("expired_token")
        ));
    }

    #[test]
    fn anonymous_lookup_exhaustion_does_not_block_signed_in_accounts() {
        let mut devices = Devices::default();
        for _ in 0..120 {
            assert!(devices.allow_lookup(None, 100));
        }
        assert!(!devices.allow_lookup(None, 100));
        assert!(devices.allow_lookup(Some("123"), 100));
        for _ in 1..120 {
            assert!(devices.allow_lookup(Some("123"), 100));
        }
        assert!(!devices.allow_lookup(Some("123"), 100));
        assert!(devices.allow_lookup(Some("456"), 100));
        assert!(devices.allow_lookup(Some("123"), 160));
    }

    #[test]
    fn codes_and_lookup_budgets_are_bounded() {
        assert_eq!(normalize("abcd-efgh").as_deref(), Some("ABCDEFGH"));
        for bad in [
            "ABCD-EFG",
            "ABCD-EFGHI",
            "ABCD/EFGH",
            "ABCD\nEFGH",
            "OOOO-OOOO",
        ] {
            assert!(normalize(bad).is_none());
        }
        assert!(normalize(&short_code().unwrap()).is_some());
        let mut limit = Window::default();
        for _ in 0..120 {
            assert!(limit.allow(100));
        }
        assert!(!limit.allow(159));
        assert!(limit.allow(160));
    }
}
