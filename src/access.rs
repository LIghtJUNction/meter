//! Human-approved access changes and private, instance-local resource permissions.

mod collaboration;
mod demo;
mod inbox;
mod notification_outbox;
pub(super) use notification_outbox::start as start_notification_mail;
mod notification_preferences;
mod peer;
mod sharing;
mod snapshot;
pub(crate) use snapshot::start as start_snapshots;
mod store;
mod teams;

use std::{collections::HashMap, fmt::Write as _, fs::File, sync::Arc, time::Duration};

use axum::{
    Form, Json, Router,
    extract::{DefaultBodyLimit, Path, Query, State as ExtractState},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{App, Result, commerce::now, manage::escape};
use store::{Grant, Operation, PolicyChange, Resource, Store};

const ACTION_SECONDS: u64 = 600;
const CLIENT_SECONDS: u64 = 1800;
const MAX_ACTIONS: usize = 4096;
const MAX_ACCOUNT_ACTIONS: usize = 64;
const RETURN_COOKIE: &str = "__Host-meter-access-return";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ApiError {
    pub(super) status: StatusCode,
    pub(super) code: &'static str,
    pub(super) detail: String,
}

pub(super) type ApiResult<T> = std::result::Result<T, ApiError>;

impl ApiError {
    pub(super) fn new(status: StatusCode, code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            status,
            code,
            detail: detail.into(),
        }
    }

    pub(super) fn bad_request(code: &'static str, detail: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, detail)
    }

    pub(super) fn unauthorized(code: &'static str, detail: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, code, detail)
    }

    pub(super) fn forbidden(code: &'static str, detail: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, code, detail)
    }

    pub(super) fn not_found(code: &'static str, detail: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, code, detail)
    }

    pub(super) fn conflict(code: &'static str, detail: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, code, detail)
    }

    pub(super) fn locked(code: &'static str, detail: impl Into<String>) -> Self {
        Self::new(StatusCode::LOCKED, code, detail)
    }

    pub(super) fn too_many_requests(code: &'static str, detail: impl Into<String>) -> Self {
        Self::new(StatusCode::TOO_MANY_REQUESTS, code, detail)
    }

    pub(super) fn unavailable(code: &'static str, detail: impl Into<String>) -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, code, detail)
    }
}

impl From<StatusCode> for ApiError {
    fn from(status: StatusCode) -> Self {
        let code = match status {
            StatusCode::BAD_REQUEST => "bad_request",
            StatusCode::UNAUTHORIZED => "unauthorized",
            StatusCode::PAYMENT_REQUIRED => "quota_exceeded",
            StatusCode::FORBIDDEN => "forbidden",
            StatusCode::NOT_FOUND => "not_found",
            StatusCode::CONFLICT => "conflict",
            StatusCode::GONE => "gone",
            StatusCode::LOCKED => "resource_locked",
            StatusCode::TOO_MANY_REQUESTS => "too_many_requests",
            StatusCode::SERVICE_UNAVAILABLE => "service_unavailable",
            _ => "internal_error",
        };
        let detail = status
            .canonical_reason()
            .unwrap_or("request failed")
            .to_owned();
        Self::new(status, code, detail)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(json!({
                "status": self.status.as_u16(),
                "code": self.code,
                "detail": self.detail,
            })),
        )
            .into_response()
    }
}

pub(super) fn map_action_error(err: Box<dyn std::error::Error + Send + Sync>) -> ApiError {
    let message = err.to_string();
    match message.as_str() {
        "multiple shares, specify share_id" => {
            ApiError::conflict("ambiguous_share_revoke", message)
        }
        "share resource kind conflict" => ApiError::conflict("share_kind_conflict", message),
        "resource permissions changed; create a new request" => {
            ApiError::conflict("policy_revision_conflict", message)
        }
        "share not found" => ApiError::not_found("share_not_found", message),
        "resource is password-locked" => ApiError::locked("resource_locked", message),
        "only the resource owner may change access" | "resource access denied" => {
            ApiError::forbidden("action_forbidden", message)
        }
        "too many pending actions" => {
            ApiError::too_many_requests("too_many_pending_actions", message)
        }
        _ => ApiError::bad_request("invalid_action", message),
    }
}

pub(super) fn resolve_owner_api(
    app: &App,
    actor: &str,
    name: Option<&str>,
) -> ApiResult<(String, String)> {
    owner(app, actor, name).map_err(|status| match status {
        StatusCode::NOT_FOUND => ApiError::not_found("owner_not_found", "target account not found"),
        StatusCode::SERVICE_UNAVAILABLE => {
            ApiError::unavailable("directory_busy", "account directory is unavailable")
        }
        other => ApiError::from(other),
    })
}

pub(super) struct State {
    store: Store,
    teams: teams::Teams,
    demo: demo::Grants,
    actions: HashMap<String, Action>,
    browsers: HashMap<String, BrowserToken>,
}

struct BrowserToken {
    token: String,
    expires: u64,
}

#[derive(Clone)]
struct Action {
    requester: String,
    approver: String,
    client: String,
    resource: Resource,
    owner_name: String,
    spec: ActionSpec,
    resolved_group: Vec<String>,
    recipient: Option<String>,
    revision: u64,
    expires: u64,
    csrf: String,
    status: Outcome,
}

#[derive(Clone, PartialEq, Eq)]
enum Outcome {
    Pending,
    Approved(Option<String>),
    Rejected,
    Cancelled,
    Expired,
}

#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ActionSpec {
    snapshot: Option<bool>,
    #[serde(skip)]
    ticket: Option<String>,
    #[serde(skip)]
    object: Option<snapshot::Object>,
    sha256: Option<String>,
    visibility: Option<String>,
    share_id: Option<String>,
    directory: Option<bool>,
    #[serde(skip)]
    remote_id: Option<String>,
    #[serde(skip)]
    plan: Option<collaboration::Plan>,
    kind: String,
    visible: Option<bool>,
    mode: Option<String>,
    group: Option<Vec<String>>,
    user: Option<String>,
    permissions: Option<String>,
    expires_in: Option<u64>,
    question: Option<String>,
    #[serde(default)]
    choices: Vec<String>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AccessRequest {
    op: String,
    owner: Option<String>,
    device: Option<String>,
    path: Option<String>,
    permission: Option<String>,
    client: Option<String>,
    #[serde(default)]
    entries: Vec<Value>,
    action: Option<Value>,
    action_id: Option<String>,
}

impl State {
    pub(super) fn open(directory: &File) -> Result<Self> {
        Ok(Self {
            store: Store::open(directory)?,
            teams: teams::Teams::open(directory)?,
            demo: demo::Grants::default(),
            actions: HashMap::new(),
            browsers: HashMap::new(),
        })
    }

    fn reap(&mut self) {
        let clock = now();
        self.actions
            .retain(|_, action| action.expires + ACTION_SECONDS > clock);
        self.browsers.retain(|_, token| token.expires > clock);
    }

    fn insert(&mut self, action: Action) -> Result<String> {
        self.reap();
        if self.actions.len() >= MAX_ACTIONS
            || self
                .actions
                .values()
                .filter(|item| {
                    item.requester == action.requester
                        && item.expires > now()
                        && item.status == Outcome::Pending
                })
                .count()
                >= MAX_ACCOUNT_ACTIONS
        {
            return Err("too many pending human actions".into());
        }
        let id = crate::random()?;
        self.actions.insert(id.clone(), action);
        Ok(id)
    }
}

pub(super) fn prefix(app: &App) -> &'static str {
    if app.settings.oauth_issuer_path == "/ssmcp" {
        "/ssmcp/_"
    } else {
        "/_"
    }
}

/// Browser-only GET navigation aliases. POST form targets and MCP action
/// URLs continue to use prefix(), the authority-bearing protocol routes.
pub(super) fn service_browser_prefix(app: &App) -> &'static str {
    if hosted(app) { "/ssmcp/srv" } else { "/srv" }
}

pub(super) fn account_browser_prefix(app: &App) -> &'static str {
    if hosted(app) {
        "/ssmcp/account"
    } else {
        "/account"
    }
}

fn hosted(app: &App) -> bool {
    app.settings.oauth_issuer_path == "/ssmcp"
}

fn browser_page(app: &App) -> &'static str {
    if hosted(app) {
        crate::mounts::HOSTED_PAGE
    } else {
        "/account/mounts"
    }
}

fn document(app: &App, title: &str, body: &str) -> Response {
    crate::site::document(
        title,
        if hosted(app) {
            crate::site::Layout::HostedMounts
        } else {
            crate::site::Layout::Mounts
        },
        body,
    )
    .into_response()
}

// Only source-owned browser messages are translated. User-provided content
// and protocol summary/error identifiers keep their original representation.
fn browser_message<'a>(message: &'a str, l: crate::site::Locale) -> &'a str {
    if l == crate::site::Locale::Zh {
        return message;
    }
    match message {
        "确认来源校验未通过。请通过本站重新打开请求。" => {
            "The confirmation origin could not be verified. Reopen the request on this site."
        }
        "未发布快照。请检查设备是否在线、文件是否超过 32 MiB、权限、流量余额和私有存储配置。" => {
            "Snapshot not published. Check device connectivity, the 32 MiB file limit, permissions, traffic balance and private storage settings."
        }
        "提交未通过。请检查口令、两次输入是否一致或选择项；连续失败请稍后再试。" => {
            "Submission could not be verified. Check the password, the repeated password or selected option. Retry later after repeated failures."
        }
        "此请求不可执行。它可能已完成、已过期或资源权限已变化。" => {
            "This request cannot be executed. It may be completed, expired or affected by permission changes."
        }
        "暂时无法保存，请稍后重试。" => "Cannot save right now. Try again later.",
        "请填写接收人的跨站账号并选择单个文件的权限。" => {
            "Enter the recipient’s cross-site account and select permission for one file."
        }
        "快照仅支持单个只读文件。请检查中继的私有对象存储和接收人设置。" => {
            "Snapshots support one read-only file. Check relay private storage and recipient settings."
        }
        "请检查中继信任、接收账号的可见性和权限。执行授权还需填写程序的 SHA-256。" => {
            "Check relay trust, recipient visibility and permissions. Execute grants also require the program’s SHA-256."
        }
        "无法创建请求。请检查资源、接收人和权限。" => {
            "Cannot create the request. Check the resource, recipient and permissions."
        }
        "无法创建请求，请稍后重试。" => "Cannot create the request. Try again later.",
        _ => message,
    }
}

fn failure(app: &App, status: StatusCode, message: &str) -> Response {
    let l = crate::site::Locale::current();
    let mut response = document(
        app,
        l.pick("操作未完成", "Operation incomplete"),
        &crate::ui_format!(
            l,
            "<h1>操作未完成</h1><p>{}</p><p><a href=\"{}\">返回我的资源</a></p>",
            "<h1>Operation incomplete</h1><p>{}</p><p><a href=\"{}\">Back to mounts</a></p>",
            escape(browser_message(message, l)),
            browser_page(app)
        ),
    );
    *response.status_mut() = status;
    response
}

pub(super) fn routes(app: &App) -> Router<Arc<App>> {
    let base = prefix(app);
    let pages = service_browser_prefix(app);
    let accounts = account_browser_prefix(app);
    let human = Router::new()
        .route(&format!("{pages}/shares"), get(sharing::manage))
        .route(&format!("{accounts}/actions/{{id}}"), get(show_action))
        .route(&format!("{accounts}/resource"), get(resource_page))
        .route(&format!("{accounts}/profile"), get(profile_page))
        .route(&format!("{pages}/collaboration"), get(collaboration::page))
        .merge(if crate::site::standalone(app) {
            inbox::routes().merge(notification_preferences::routes())
        } else {
            Router::new()
        })
        .route(&format!("{base}/shares"), get(sharing::manage))
        .route(
            &format!("{base}/actions/{{id}}"),
            get(show_action).post(submit_action),
        )
        .route(
            &format!("{base}/resource"),
            get(resource_page).post(resource_action),
        )
        .route(
            &format!("{base}/profile"),
            get(profile_page).post(profile_action),
        )
        .route(
            &format!("{base}/collaboration"),
            get(collaboration::page).post(collaboration::submit),
        )
        .layer(DefaultBodyLimit::max(16 * 1024));
    // Signed file writes carry up to 256 KiB of data, including JSON escapes.
    // Keep the larger body limit local to authenticated receiver traffic.
    let internal_limit = DefaultBodyLimit::max(2 * 1024 * 1024);
    human
        .route("/internal/access", post(internal).layer(internal_limit))
        .route(
            "/internal/shares",
            post(sharing::internal).layer(internal_limit),
        )
}

fn hash(value: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(ring::digest::digest(&ring::digest::SHA256, value).as_ref())
}

fn client_key(token: &str) -> String {
    hash(format!("Bearer {token}").as_bytes())
}

fn valid_client(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(super) fn browser_token(app: &App, subject: &str, headers: &HeaderMap) -> Result<String> {
    let cookie =
        crate::portal::cookie(headers, crate::portal::COOKIE).ok_or("browser session required")?;
    let key = hash(format!("{subject}\n{cookie}").as_bytes());
    let mut state = app.access.lock().map_err(|_| "access state unavailable")?;
    state.reap();
    if let Some(token) = state.browsers.get(&key) {
        return Ok(token.token.clone());
    }
    if state.browsers.len() >= 4096 {
        return Err("browser client limit reached".into());
    }
    let token = crate::mcp_oauth::issue_access(
        app,
        subject,
        crate::mcp_oauth::Scope::Mcp,
        &format!("{}/mcp", app.settings.public_url),
        Duration::from_secs(CLIENT_SECONDS),
    )?;
    state.browsers.insert(
        key,
        BrowserToken {
            token: token.clone(),
            expires: now() + CLIENT_SECONDS - 5,
        },
    );
    Ok(token)
}

fn safe_return(app: &App, path: &str) -> bool {
    path.len() <= 4096
        && !path.chars().any(char::is_control)
        && [
            "/actions/",
            "/resource?",
            "/profile",
            "/collaboration",
            "/shares",
        ]
        .iter()
        .any(|suffix| path.starts_with(&format!("{}{suffix}", prefix(app))))
        && !path.contains('\\')
}

fn login(app: &App, destination: &str) -> Response {
    let target = if hosted(app) {
        "/ssmcp/mounts/login"
    } else {
        crate::email_auth::login_path(app)
    };
    let mut response = Redirect::to(target).into_response();
    if safe_return(app, destination)
        && let Ok(token) = app.sessions.sign(
            "access-return1",
            destination,
            Duration::from_secs(ACTION_SECONDS),
        )
        && let Ok(cookie) = HeaderValue::from_str(&format!(
            "{RETURN_COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={ACTION_SECONDS}"
        ))
    {
        response.headers_mut().append(header::SET_COOKIE, cookie);
    }
    response
}

pub(super) fn resume_login(app: &App, headers: &HeaderMap, response: &mut Response) {
    if response.status() != StatusCode::SEE_OTHER {
        return;
    }
    let Some(("access-return1", destination)) = crate::portal::cookie(headers, RETURN_COOKIE)
        .and_then(|token| app.sessions.verify_bounded(token, 8192))
    else {
        return;
    };
    if !safe_return(app, destination) {
        return;
    }
    if let Ok(location) = HeaderValue::from_str(destination) {
        response.headers_mut().insert(header::LOCATION, location);
        response.headers_mut().append(
            header::SET_COOKIE,
            HeaderValue::from_static(
                "__Host-meter-access-return=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0",
            ),
        );
    }
}

fn form_csrf(app: &App, headers: &HeaderMap) -> Result<String> {
    let cookie =
        crate::portal::cookie(headers, crate::portal::COOKIE).ok_or("browser session required")?;
    app.sessions.sign(
        "access-form1",
        &hash(cookie.as_bytes()),
        Duration::from_secs(ACTION_SECONDS),
    )
}

// Chromium can serialize the Origin of a same-origin navigation as null
// when the form page is served with Referrer-Policy: no-referrer. Keep
// exact Origin as the normal path and accept only an unambiguous browser
// navigation for this specific visibility workflow. The two existing CSRF
// checks and authenticated owner/action checks still govern each POST.
fn visibility_form_origin(app: &App, headers: &HeaderMap) -> bool {
    if ["sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest"]
        .into_iter()
        .any(|name| headers.get_all(name).iter().count() > 1)
    {
        return false;
    }
    if app.check_origin(headers) {
        return true;
    }
    // The compatibility branch is limited to the configured standalone
    // authority. It is not available on other hosts or the hosted relay.
    let mut hosts = headers.get_all(header::HOST).iter();
    if hosted(app)
        || !hosts.next().is_some_and(|host| {
            host.to_str().is_ok_and(|value| {
                value.eq_ignore_ascii_case(app.settings.public_url.trim_start_matches("https://"))
            })
        })
        || hosts.next().is_some()
    {
        return false;
    }
    let mut origins = headers.get_all(header::ORIGIN).iter();
    let origin = origins.next();
    let unique = |name: &'static str, expected: &'static str| {
        let mut values = headers.get_all(name).iter();
        values.next().is_some_and(|value| value == expected) && values.next().is_none()
    };
    origins.next().is_none()
        && origin.is_none_or(|value| value == "null")
        && unique("sec-fetch-site", "same-origin")
        && unique("sec-fetch-mode", "navigate")
        && unique("sec-fetch-dest", "document")
}

fn verify_form_csrf(app: &App, headers: &HeaderMap, token: &str) -> bool {
    let Some(cookie) = crate::portal::cookie(headers, crate::portal::COOKIE) else {
        return false;
    };
    app.sessions
        .verify(token)
        .is_some_and(|(kind, value)| kind == "access-form1" && value == hash(cookie.as_bytes()))
}

fn verify_form(app: &App, headers: &HeaderMap, token: &str) -> bool {
    app.check_origin(headers) && verify_form_csrf(app, headers, token)
}

fn receiver_key(subject: &str) -> String {
    if subject.starts_with("oidc-") {
        subject.to_owned()
    } else {
        format!("github:github-{subject}")
    }
}

fn owner(
    app: &App,
    actor: &str,
    name: Option<&str>,
) -> std::result::Result<(String, String), StatusCode> {
    let directory = app
        .directory
        .lock()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let subject = match name.filter(|value| !value.is_empty()) {
        None => actor.to_owned(),
        Some(name) if directory.matches_name(actor, name) => actor.to_owned(),
        Some(name) => directory.resolve_name(name).ok_or(StatusCode::NOT_FOUND)?,
    };
    if !directory.allowed(&subject) {
        return Err(StatusCode::NOT_FOUND);
    }
    let name = directory.account(&subject).name();
    Ok((subject, name))
}

fn operation(name: &str) -> Option<Operation> {
    Some(match name {
        "list" => Operation::List,
        "read" => Operation::Read,
        "traverse" => Operation::Traverse,
        "write" => Operation::Write,
        "create" => Operation::Create,
        "exec" => Operation::Exec,
        "inspect" => Operation::Inspect,
        _ => return None,
    })
}

pub(self) fn format_perm_bits(bits: u8) -> String {
    let b = bits & 7;
    let r = if b & 4 != 0 { 'r' } else { '-' };
    let w = if b & 2 != 0 { 'w' } else { '-' };
    let x = if b & 1 != 0 { 'x' } else { '-' };
    format!("{b} ({r}{w}{x})")
}

fn format_mode_breakdown(mode: u16, l: crate::site::Locale) -> String {
    let u = format_perm_bits(((mode >> 6) & 7) as u8);
    let g = format_perm_bits(((mode >> 3) & 7) as u8);
    let o = format_perm_bits((mode & 7) as u8);
    crate::ui_format!(
        l,
        "所有者 {u} · 组 {g} · 其他 {o}",
        "owner {u} · group {g} · others {o}"
    )
}

fn mode(value: &str) -> Result<u16> {
    if !(value.len() == 3 || (value.len() == 4 && value.starts_with('0')))
        || !value.bytes().all(|byte| (b'0'..=b'7').contains(&byte))
    {
        return Err("mode must contain three octal digits, optionally prefixed with 0".into());
    }
    Ok(u16::from_str_radix(value, 8)?)
}

/// Project the current caller's rights without inventing rights absent on the
/// publisher. The actor is the local owner of a mounted remote filesystem.
fn decorate_mode(
    entry: &mut Value,
    decision: &store::Decision,
    workload: Option<&crate::wag::Authorization>,
    resource: &Resource,
) -> bool {
    let directory = match entry["kind"].as_str() {
        Some("file") => false,
        Some("directory") => true,
        _ => return false,
    };
    let published = entry["mode"]
        .as_str()
        .filter(|value| {
            value.len() == 4
                && value.starts_with('0')
                && value.bytes().all(|byte| (b'0'..=b'7').contains(&byte))
        })
        .and_then(|value| u16::from_str_radix(value, 8).ok())
        .unwrap_or(0);
    let mut bits = if directory && decision.reason == "shared path scaffold" {
        store::READ | store::EXECUTE
    } else {
        decision.permissions
    };
    if !directory {
        bits &= !store::EXECUTE;
        if decision.exec_allowed {
            bits |= store::EXECUTE;
        }
    }
    if let Some(grant) = workload {
        for (bit, operation) in [
            (store::READ, if directory { "list" } else { "read" }),
            (store::WRITE, if directory { "create" } else { "write" }),
            (store::EXECUTE, if directory { "traverse" } else { "exec" }),
        ] {
            if !grant.allows(&resource.device, &resource.path, operation) {
                bits &= !bit;
            }
        }
    }
    let bits = u16::from(bits);
    entry["mode"] = json!(format!(
        "{:04o}",
        published & ((bits << 6) | (bits << 3) | bits)
    ));
    entry["locked"] = json!(decision.locked.is_some());
    if let Some(object) = entry.as_object_mut() {
        for field in [
            "resourceType",
            "permissions",
            "nativePermissions",
            "readOnly",
            "read_only",
        ] {
            object.remove(field);
        }
    }
    true
}

fn permissions(value: &str) -> Result<u8> {
    if value.len() == 1 && value.as_bytes()[0].is_ascii_digit() {
        let bits = value.as_bytes()[0] - b'0';
        if (1..=7).contains(&bits) {
            return Ok(bits);
        }
    }
    let bytes = value.as_bytes();
    if bytes.len() == 3
        && matches!(bytes[0], b'r' | b'-')
        && matches!(bytes[1], b'w' | b'-')
        && matches!(bytes[2], b'x' | b'-')
    {
        let bits = u8::from(bytes[0] == b'r') * 4
            + u8::from(bytes[1] == b'w') * 2
            + u8::from(bytes[2] == b'x');
        if bits != 0 {
            return Ok(bits);
        }
    }
    Err("permissions must be a nonempty rwx mask or an octal digit 1-7".into())
}

fn access_url(app: &App, name: &str, resource: &Resource) -> String {
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("owner", name)
        .append_pair("device", &resource.device)
        .append_pair("path", &resource.path)
        .finish();
    format!(
        "{}{}/resource?{query}",
        app.settings.public_url,
        prefix(app)
    )
}

fn browser_access_url(app: &App, name: &str, resource: &Resource) -> String {
    let url = access_url(app, name, resource);
    let authority = format!("{}{}/resource?", app.settings.public_url, prefix(app));
    url.strip_prefix(&authority)
        .map(|query| {
            format!(
                "{}{}/resource?{query}",
                app.settings.public_url,
                account_browser_prefix(app)
            )
        })
        .unwrap_or(url)
}

fn action_url(app: &App, id: &str) -> String {
    format!("{}{}/actions/{id}", app.settings.public_url, prefix(app))
}

fn action_reply(app: &App, id: &str, action: &Action) -> Value {
    json!({"status":"human_action_required","action_id":id,"url":action_url(app,id),
        "expires_at":action.expires,"summary":summary(action)})
}

fn summary(action: &Action) -> String {
    summary_localized(action, crate::site::Locale::Zh)
}
fn summary_localized(action: &Action, l: crate::site::Locale) -> String {
    if action.spec.plan.is_some() {
        return collaboration::description_localized(action, l);
    }
    let resource = format!(
        "{}/{}{}",
        action.owner_name, action.resource.device, action.resource.path
    );
    match action.spec.kind.as_str() {
        "visibility" => if action.spec.visible == Some(true) {
            l.pick("公开显示连接名", "Show connection name publicly")
        } else {
            l.pick("隐藏连接名", "Hide connection name")
        }
        .into(),
        "publish" => format!(
            "{} · {resource}",
            sharing::describe_localized(&action.spec, l)
        ),
        "revoke_link" => crate::ui_format!(
            l,
            "撤销 {resource} 的分享 · {} · {}",
            "Revoke share for {resource} · {} · {}",
            sharing::describe_localized(&action.spec, l),
            action.spec.share_id.as_deref().unwrap_or("")
        ),
        "permissions" => crate::ui_format!(
            l,
            "修改 {resource} 的访问权限",
            "Change access permissions for {resource}"
        ),
        "grant" => crate::ui_format!(
            l,
            "将 {resource} 授权给 {}（{}）",
            "Grant {resource} to {} ({})",
            action.spec.user.as_deref().unwrap_or(""),
            action.spec.permissions.as_deref().unwrap_or("")
        ),
        "revoke" => crate::ui_format!(
            l,
            "撤销 {} 对 {resource} 的授权",
            "Revoke access for {} to {resource}",
            action
                .spec
                .user
                .as_deref()
                .unwrap_or(l.pick("接收人不可用", "recipient unavailable"))
        ),
        "set_password" => {
            crate::ui_format!(l, "为 {resource} 设置口令", "Set password for {resource}")
        }
        "change_password" => crate::ui_format!(
            l,
            "修改 {resource} 的口令",
            "Change password for {resource}"
        ),
        "reset_password" => crate::ui_format!(
            l,
            "重置 {resource} 的口令，并使现有解锁失效",
            "Reset password for {resource} and invalidate existing unlocks"
        ),
        "remove_password" => crate::ui_format!(
            l,
            "移除 {resource} 的口令锁",
            "Remove password lock for {resource}"
        ),
        "unlock" => crate::ui_format!(
            l,
            "为发起请求的客户端解锁 {resource}，有效期30分钟",
            "Unlock {resource} for the requesting client for 30 minutes"
        ),
        "choice" | "confirm" => action
            .spec
            .question
            .clone()
            .unwrap_or_else(|| l.pick("请确认此操作", "Confirm this operation").into()),
        _ => l.pick("人工操作", "Human operation").into(),
    }
}

fn new_action(
    app: &App,
    state: &mut State,
    actor: &str,
    client: &str,
    resource: Resource,
    owner_name: String,
    mut spec: ActionSpec,
) -> Result<Value> {
    if !valid_client(client) {
        return Err("client identity is required".into());
    }
    let personal = matches!(spec.kind.as_str(), "confirm" | "choice" | "unlock");
    if !personal && actor != resource.owner {
        return Err("only the resource owner may change access".into());
    }
    let decision = state
        .store
        .check(actor, client, &resource, Operation::Inspect);
    if !decision.allowed && actor != resource.owner {
        return Err("resource access denied".into());
    }
    if spec.kind == "unlock" && actor != resource.owner && decision.reason == "name_only" {
        return Err("resource access denied".into());
    }
    if matches!(spec.kind.as_str(), "publish" | "revoke_link") {
        sharing::pending(state, &resource, &mut spec)?;
    }
    if !matches!(
        spec.kind.as_str(),
        "visibility"
            | "publish"
            | "revoke_link"
            | "permissions"
            | "grant"
            | "revoke"
            | "set_password"
            | "change_password"
            | "reset_password"
            | "remove_password"
            | "unlock"
            | "confirm"
            | "choice"
    ) {
        return Err("unknown human action".into());
    }
    if let Some(value) = &spec.mode {
        mode(value)?;
    }
    if spec.kind == "visibility" && spec.visible.is_none() {
        return Err("visible is required".into());
    }
    if spec.kind == "permissions" && spec.mode.is_none() && spec.group.is_none() {
        return Err("provide mode or group".into());
    }
    if spec
        .expires_in
        .is_some_and(|seconds| seconds > 365 * 24 * 60 * 60)
    {
        return Err("share lifetime must not exceed one year".into());
    }
    if spec.kind == "grant" {
        permissions(
            spec.permissions
                .as_deref()
                .ok_or("permissions are required")?,
        )?;
    }
    if matches!(spec.kind.as_str(), "confirm" | "choice")
        && spec
            .question
            .as_ref()
            .is_none_or(|text| text.trim().is_empty() || text.len() > 2048)
    {
        return Err("a question of at most 2048 bytes is required".into());
    }
    if spec.kind == "choice"
        && (!(2..=12).contains(&spec.choices.len())
            || spec
                .choices
                .iter()
                .any(|choice| choice.trim().is_empty() || choice.len() > 256)
            || spec
                .choices
                .iter()
                .enumerate()
                .any(|(index, value)| spec.choices[..index].contains(value)))
    {
        return Err("provide 2-12 distinct choices, each at most 256 bytes".into());
    }
    let (resolved_group, recipient) = {
        let directory = app
            .directory
            .lock()
            .map_err(|_| "account directory unavailable")?;
        if spec.kind == "visibility"
            && spec.visible == Some(true)
            && !app.hosted_admin()
            && directory.account(actor).discovery_setup_pending
            && directory.account(actor).public_handle().is_none()
        {
            return Err("choose a connection name first".into());
        }
        let group = spec.group.as_deref().unwrap_or_default();
        if group.len() > 128 {
            return Err("group has too many members".into());
        }
        let group = group
            .iter()
            .map(|name| directory.resolve_name(name).ok_or("group member not found"))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let recipient = if spec.kind == "revoke" {
            Some(
                revocation_recipient(
                    &directory,
                    &state.store.view(&resource).grants,
                    spec.user.as_deref().ok_or("recipient is required")?,
                )
                .ok_or("existing recipient grant not found")?,
            )
        } else if spec.kind == "grant" {
            Some(
                directory
                    .resolve_name(spec.user.as_deref().ok_or("recipient is required")?)
                    .ok_or("recipient not found")?,
            )
        } else {
            None
        };
        if spec.kind == "revoke" {
            // Retain the exact immutable recipient on Action::recipient.
            // Human-visible summary uses only an explicit current handle.
            spec.user = recipient
                .as_deref()
                .and_then(|id| recipient_handle(&directory, id));
        }
        (group, recipient)
    };
    let action = Action {
        requester: actor.to_owned(),
        approver: actor.to_owned(),
        client: client.to_owned(),
        resource,
        owner_name,
        spec,
        resolved_group,
        recipient,
        revision: state.store.revision(),
        expires: now() + ACTION_SECONDS,
        csrf: crate::random()?,
        status: Outcome::Pending,
    };
    let id = state.insert(action.clone())?;
    Ok(action_reply(app, &id, &action))
}

fn pending_unlock(
    app: &App,
    state: &mut State,
    actor: &str,
    client: &str,
    resource: Resource,
    name: String,
) -> Result<Value> {
    if let Some((id, action)) = state.actions.iter().find(|(_, item)| {
        item.requester == actor
            && item.client == client
            && item.resource == resource
            && item.spec.kind == "unlock"
            && item.status == Outcome::Pending
            && item.expires > now()
            && item.revision == state.store.revision()
    }) {
        return Ok(action_reply(app, id, action));
    }
    new_action(
        app,
        state,
        actor,
        client,
        resource,
        name,
        ActionSpec {
            kind: "unlock".into(),
            ..Default::default()
        },
    )
}

async fn internal(
    ExtractState(app): ExtractState<Arc<App>>,
    headers: HeaderMap,
    Json(query): Json<AccessRequest>,
) -> Response {
    if !app.verify_meter(&headers) {
        return ApiError::unauthorized(
            "meter_auth_failed",
            "missing or invalid internal meter key",
        )
        .into_response();
    }
    if headers.get_all(header::AUTHORIZATION).iter().count() != 1 {
        return ApiError::unauthorized(
            "authorization_header_invalid",
            "exactly one Authorization header is required",
        )
        .into_response();
    }
    if mcp_oauth_bearer_is_workload(&headers) {
        let Some(grant) = app.workload(&headers) else {
            return ApiError::unauthorized(
                "workload_token_invalid",
                "workload bearer token is invalid or expired",
            )
            .into_response();
        };
        if !app.allowed(&grant.owner) {
            return ApiError::unauthorized(
                "account_disabled",
                "workload owner account is disabled",
            )
            .into_response();
        }
        return match tokio::task::spawn_blocking(move || process_workload(&app, &grant, query))
            .await
        {
            Ok(Ok(value)) => Json(value).into_response(),
            Ok(Err(err)) => err.into_response(),
            Err(_) => ApiError::unavailable(
                "access_worker_unavailable",
                "access worker failed to execute request",
            )
            .into_response(),
        };
    }
    let Some(verified) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("Bearer"))
        .and_then(|(_, token)| app.receiver.verify(token))
        .filter(|(kind, _)| *kind == "gh-oauth1")
        .and_then(|(_, value)| value.split_once('~'))
    else {
        return ApiError::unauthorized("bearer_token_invalid", "invalid or expired bearer token")
            .into_response();
    };
    let (subject_str, grant) = verified;
    if !grant
        .split_once('~')
        .is_some_and(|(scope, _)| scope == "mcp")
    {
        return ApiError::unauthorized(
            "insufficient_scope",
            "bearer token lacks required mcp scope",
        )
        .into_response();
    }
    let subject = subject_str.to_owned();
    if !app.allowed(&subject) {
        return ApiError::unauthorized("account_disabled", "account is disabled").into_response();
    }
    if query.op == "federate" {
        return match peer::outbound(&app, &subject, query.action.unwrap_or_default()).await {
            Ok(result) => Json(result).into_response(),
            Err(status) => ApiError::from(status).into_response(),
        };
    }
    if query.op == "action"
        && let Some(raw) = query.action.as_ref()
    {
        if raw["kind"] == "publish" {
            return ApiError::bad_request(
                "invalid_action_kind",
                "publish cannot be submitted directly; use grant with visibility",
            )
            .into_response();
        }
        if let Ok(spec) = serde_json::from_value::<ActionSpec>(raw.clone())
            && sharing::external(&spec)
        {
            return match sharing::action(&app, &subject, &query, spec).await {
                Ok(value) => Json(value).into_response(),
                Err(err) => err.into_response(),
            };
        }
    }
    let result = tokio::task::spawn_blocking(move || process(&app, &subject, query)).await;
    match result {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err(err)) => err.into_response(),
        Err(_) => ApiError::unavailable(
            "access_worker_unavailable",
            "access worker failed to execute request",
        )
        .into_response(),
    }
}

fn mcp_oauth_bearer_is_workload(headers: &HeaderMap) -> bool {
    crate::mcp_oauth::bearer_value(headers).is_some_and(crate::wag::Service::is_token)
}

fn process_workload(
    app: &App,
    grant: &crate::wag::Authorization,
    query: AccessRequest,
) -> ApiResult<Value> {
    let (owner, name) = resolve_owner_api(app, &grant.owner, query.owner.as_deref())?;
    if owner != grant.owner {
        return Err(ApiError::forbidden(
            "workload_owner_mismatch",
            "workload credential cannot access another owner's namespace",
        ));
    }
    let client = query
        .client
        .as_deref()
        .filter(|value| valid_client(value))
        .ok_or_else(|| ApiError::bad_request("invalid_client_id", "valid client id is required"))?;
    if query.op == "resolve" {
        return Ok(json!({"owner_key":receiver_key(&owner),"name":name,"is_owner":false}));
    }
    if query.op == "users" {
        return Ok(json!({"path":"/_users","entries":[{
            "name":name,"path":format!("/_users/{name}"),"kind":"directory","mode":"0555"
        }]}));
    }
    // Workload credentials cannot approve changes, manage sharing or inspect human actions.
    if !matches!(query.op.as_str(), "check" | "decorate") {
        return Err(ApiError::forbidden(
            "workload_operation_forbidden",
            "workload credentials only permit resolve, users, check, and decorate operations",
        ));
    }
    let resource = Resource {
        owner: owner.clone(),
        device: query.device.unwrap_or_else(|| "default".into()),
        path: query.path.unwrap_or_else(|| "/".into()),
    };
    let state = app.access.lock().map_err(|_| {
        ApiError::unavailable("access_store_busy", "access state lock is unavailable")
    })?;
    if query.op == "decorate" {
        if query.entries.len() > 4096 {
            return Err(ApiError::bad_request(
                "entries_limit_exceeded",
                "entries list exceeds maximum of 4096 items",
            ));
        }
        let mut entries = Vec::new();
        for mut entry in query.entries {
            let Some(child) = entry["name"].as_str().filter(|name| {
                !name.is_empty()
                    && !matches!(*name, "." | "..")
                    && !name.contains('/')
                    && !name.contains('\\')
                    && !name.chars().any(char::is_control)
            }) else {
                continue;
            };
            let target = if entry["path"] == resource.path {
                resource.clone()
            } else {
                Resource {
                    path: format!("{}/{}", resource.path.trim_end_matches('/'), child),
                    ..resource.clone()
                }
            };
            if (child.starts_with('_') && resource.path == "/")
                || !grant.allows(&target.device, &target.path, "inspect")
            {
                continue;
            }
            let decision = state
                .store
                .check(&owner, client, &target, Operation::Inspect);
            if !decision.allowed {
                continue;
            }
            if !decorate_mode(&mut entry, &decision, Some(grant), &target) {
                continue;
            }
            entry["can_manage"] = json!(false);
            if let Some(object) = entry.as_object_mut() {
                object.remove("access_url");
            }
            entries.push(entry);
        }
        return Ok(json!({"entries":entries}));
    }
    let permission_name = query
        .permission
        .as_deref()
        .ok_or_else(|| ApiError::bad_request("missing_permission", "permission is required"))?;
    let permission = operation(permission_name)
        .ok_or_else(|| ApiError::bad_request("invalid_permission", "unsupported permission"))?;
    let decision = state.store.check(&owner, client, &resource, permission);
    let allowed =
        decision.allowed && grant.allows(&resource.device, &resource.path, permission_name);
    let reason = if !grant.allows(&resource.device, &resource.path, permission_name) {
        "outside workload permissions"
    } else {
        decision.reason.as_str()
    };
    eprintln!(
        "{}",
        json!({"event":"wag.access","registration":grant.registration,
        "issuer":grant.issuer,"subject":grant.subject,"principal":grant.principal,
        "device":resource.device,"path":resource.path,"operation":permission_name,"allowed":allowed,"authorization_context":client})
    );
    Ok(
        json!({"allowed":allowed,"locked":decision.locked.is_some(),"reason":reason,
        "mode":format!("{:04o}",decision.mode),"permissions":decision.permissions,
        "exec_allowed":decision.exec_allowed && grant.allows(&resource.device, &resource.path, "exec"),
        "owner_key":receiver_key(&owner),"name":name,"is_owner":false}),
    )
}

fn unlock_target(decision: &store::Decision, permission: Operation) -> Option<Resource> {
    if permission != Operation::Inspect && decision.reason == "human unlock required" {
        decision.locked.clone()
    } else {
        None
    }
}

fn recipient_handle(directory: &crate::accounts::Directory, subject: &str) -> Option<String> {
    if !directory.allowed(subject) {
        return None;
    }
    directory
        .accounts()
        .get(subject)?
        .public_handle()
        .map(str::to_owned)
}

fn revocation_recipient(
    directory: &crate::accounts::Directory,
    grants: &[Grant],
    name: &str,
) -> Option<String> {
    grants
        .iter()
        .find(|grant| grant.subject == name)
        .or_else(|| {
            grants.iter().find(|grant| {
                directory
                    .account(&grant.subject)
                    .name()
                    .eq_ignore_ascii_case(name)
                    || directory.matches_name(&grant.subject, name)
            })
        })
        .map(|grant| grant.subject.clone())
}

fn recipient_snapshot_valid(directory: &crate::accounts::Directory, action: &Action) -> bool {
    if action.spec.plan.is_some() {
        return collaboration::snapshot(directory, action);
    }
    if action.spec.kind != "revoke"
        && let Some(recipient) = &action.recipient
        && !action
            .spec
            .user
            .as_deref()
            .is_some_and(|name| directory.matches_name(recipient, name))
    {
        return false;
    }
    action
        .spec
        .group
        .as_deref()
        .unwrap_or_default()
        .iter()
        .zip(&action.resolved_group)
        .all(|(name, subject)| directory.matches_name(subject, name))
}

fn process(app: &App, actor: &str, query: AccessRequest) -> ApiResult<Value> {
    if query.op == "context" {
        if query.owner.is_some() || query.device.is_some() {
            return Err(ApiError::forbidden(
                "context_scope_forbidden",
                "context lookup cannot specify owner or device",
            ));
        }
        let path = query
            .path
            .as_deref()
            .ok_or_else(|| ApiError::bad_request("missing_path", "path is required"))?;
        return crate::context::lookup(app, actor, path).map_err(ApiError::from);
    }
    if matches!(
        query.op.as_str(),
        "workspace" | "collaboration" | "inbox" | "cancel"
    ) {
        return collaboration::process(app, actor, &query).map_err(ApiError::from);
    }
    if query.op == "status" {
        let state = app.access.lock().map_err(|_| {
            ApiError::unavailable("access_store_busy", "access state lock is unavailable")
        })?;
        let action = query
            .action_id
            .as_ref()
            .and_then(|id| state.actions.get(id))
            .filter(|action| action.requester == actor)
            .ok_or_else(|| ApiError::not_found("action_not_found", "pending action not found"))?;
        return Ok(sharing::result(app, action, status_reply(action)));
    }
    let (owner, name) = resolve_owner_api(app, actor, query.owner.as_deref())?;
    let mut state = app.access.lock().map_err(|_| {
        ApiError::unavailable("access_store_busy", "access state lock is unavailable")
    })?;
    if query.op == "users" {
        let directory = app.directory.lock().map_err(|_| {
            ApiError::unavailable("directory_busy", "account directory is unavailable")
        })?;
        let mut users = if app.hosted_admin() {
            directory.access_names()
        } else {
            directory.discoverable_names()
        };
        // Hosted/legacy portal compatibility. Standalone discovery lists
        // explicit current handles only, never generated subject-derived names.
        if app.hosted_admin() && !users.iter().any(|(id, _)| id == actor) {
            users.push((actor.to_owned(), directory.account(actor).name()));
        }
        let mut entries = users
            .into_iter()
            .filter(|(id, name)| {
                (id == actor || state.store.visible(id))
                    && !name.chars().any(|ch| ch == '/' || ch.is_control())
                    && name.is_ascii()
            })
            .map(|(_, name)| {
                json!({"name":name,"path":format!("/_users/{name}"),
                "kind":"directory","mode":"0555"})
            })
            .collect::<Vec<_>>();
        for name in demo::NAMES {
            entries.push(json!({"name":name,"path":format!("/_users/{name}"),"kind":"directory","mode":"0555","test":true}));
        }
        return Ok(json!({"path":"/_users","entries":entries}));
    }
    if query.op == "resolve" {
        return Ok(json!({"owner_key":receiver_key(&owner),"name":name,"is_owner":owner==actor}));
    }
    let resource = Resource {
        owner: owner.clone(),
        device: query.device.unwrap_or_else(|| "default".into()),
        path: query.path.unwrap_or_else(|| "/".into()),
    };
    let client = query
        .client
        .as_deref()
        .filter(|client| valid_client(client))
        .ok_or_else(|| ApiError::bad_request("invalid_client_id", "valid client id is required"))?;
    if query.op == "action" {
        let raw_action = query
            .action
            .ok_or_else(|| ApiError::bad_request("missing_action", "action payload is required"))?;
        let spec = serde_json::from_value::<ActionSpec>(raw_action)
            .map_err(|_| ApiError::bad_request("invalid_action", "malformed action payload"))?;
        return new_action(app, &mut state, actor, client, resource, name, spec)
            .map_err(map_action_error);
    }
    if query.op == "decorate" {
        if query.entries.len() > 4096 {
            return Err(ApiError::bad_request(
                "entries_limit_exceeded",
                "entries list exceeds maximum of 4096 items",
            ));
        }
        let mut entries = Vec::new();
        for mut entry in query.entries {
            let Some(child) = entry["name"].as_str().filter(|name| {
                !name.is_empty()
                    && !matches!(*name, "." | "..")
                    && !name.contains('/')
                    && !name.contains('\\')
                    && !name.chars().any(char::is_control)
            }) else {
                continue;
            };
            let target = if entry["path"] == resource.path {
                resource.clone()
            } else {
                Resource {
                    path: format!("{}/{child}", resource.path.trim_end_matches('/')),
                    ..resource.clone()
                }
            };
            let decision = state
                .store
                .check(actor, client, &target, Operation::Inspect);
            if !decision.allowed && owner != actor {
                continue;
            }
            if child.starts_with('_') && resource.path == "/" {
                continue;
            }
            if decision.reason == "name_only" && owner != actor {
                if matches!(entry["kind"].as_str(), Some("file" | "directory")) {
                    entries.push(json!({"name":entry["name"],"kind":entry["kind"],
                        "path":entry["path"],"mode":"0000","locked":decision.locked.is_some()}));
                }
                continue;
            }
            if !decorate_mode(&mut entry, &decision, None, &target) {
                continue;
            }
            entry["can_manage"] = json!(owner == actor);
            entry["access_url"] = json!(access_url(app, &name, &target));
            entries.push(entry);
        }
        return Ok(json!({"entries":entries}));
    }
    if query.op != "check" {
        return Err(ApiError::bad_request(
            "invalid_op",
            "unsupported access operation",
        ));
    }
    let permission = query
        .permission
        .as_deref()
        .and_then(operation)
        .ok_or_else(|| ApiError::bad_request("invalid_permission", "unsupported permission"))?;
    let decision = state.store.check(actor, client, &resource, permission);
    let mut result = json!({"allowed":decision.allowed,"locked":decision.locked.is_some(),"reason":decision.reason,
        "mode":format!("{:04o}",decision.mode),"permissions":decision.permissions,"exec_allowed":decision.exec_allowed,
        "owner_key":receiver_key(&owner),"name":name,"is_owner":owner==actor});
    if let Some(locked) = unlock_target(&decision, permission) {
        let action =
            pending_unlock(app, &mut state, actor, client, locked, name).map_err(|_| {
                ApiError::too_many_requests(
                    "too_many_pending_actions",
                    "too many pending unlock actions",
                )
            })?;
        for field in ["status", "action_id", "url", "expires_at", "summary"] {
            result[field] = action[field].clone();
        }
        result["action"] = action;
    }
    Ok(result)
}

fn status_reply(action: &Action) -> Value {
    match &action.status {
        Outcome::Pending if action.expires <= now() => json!({"status":"expired"}),
        Outcome::Pending => json!({"status":"pending","expires_at":action.expires}),
        Outcome::Cancelled => json!({"status":"cancelled"}),
        Outcome::Approved(Some(value)) if action.spec.plan.is_some() => {
            json!({"status":"completed","paths":serde_json::from_str::<Vec<String>>(value).unwrap_or_default()})
        }
        Outcome::Rejected => json!({"status":"rejected"}),
        Outcome::Approved(choice) => json!({"status":"completed","choice":choice}),
        Outcome::Expired => json!({"status":"expired"}),
    }
}

fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

async fn show_action(
    ExtractState(app): ExtractState<Arc<App>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<collaboration::PageQuery>,
) -> Response {
    if !valid_id(&id) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some(subject) = app.subject(&headers) else {
        return login(&app, &format!("{}/actions/{id}", prefix(&app)));
    };
    let action = app.access.lock().ok().and_then(|state| {
        state
            .actions
            .get(&id)
            .filter(|action| action.approver == subject)
            .cloned()
    });
    let Some(action) = action else {
        return failure(&app, StatusCode::NOT_FOUND, "链接不存在或不属于当前账号。");
    };
    let picker = if action.status == Outcome::Pending
        && action.expires > now()
        && action.spec.kind == "request"
        && action.spec.plan.as_ref().is_some_and(|p| p.select)
        && let Some(path) = query.path.as_deref()
    {
        let Ok(token) = browser_token(&app, subject, &headers) else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        crate::mounts::selection(
            &app,
            &token,
            path,
            &format!("{}/actions/{id}", account_browser_prefix(&app)),
        )
        .await
    } else {
        None
    };
    render_form(&app, &id, &action, None, picker.as_deref())
}

fn render_action(app: &App, id: &str, action: &Action, error: Option<&str>) -> Response {
    render_form(app, id, action, error, None)
}
fn render_form(
    app: &App,
    id: &str,
    action: &Action,
    error: Option<&str>,
    picker: Option<&str>,
) -> Response {
    let l = crate::site::Locale::current();
    if action.status == Outcome::Expired
        || (action.status == Outcome::Pending && action.expires <= now())
    {
        return failure(
            app,
            StatusCode::GONE,
            l.pick(
                "此请求已过期或资源权限已变化。请重新发起操作。",
                "The request expired or resource permissions changed. Start again.",
            ),
        );
    }
    if action.status != Outcome::Pending {
        let message = if action.status == Outcome::Cancelled {
            l.pick(
                "发起人已撤回此操作。",
                "The requester withdrew this operation.",
            )
        } else if action.status == Outcome::Rejected {
            l.pick("你已拒绝此请求。", "You denied this request.")
        } else {
            l.pick(
                "此操作已完成。可以返回 agent 继续。",
                "The operation is complete. Return to the agent to continue.",
            )
        };
        let shared =
            if action.spec.kind == "publish" && matches!(action.status, Outcome::Approved(_)) {
                sharing::confirmation(app, action)
            } else if let Some(paths) = status_reply(action)["paths"].as_array() {
                let mut links = String::new();
                for path in paths.iter().filter_map(Value::as_str) {
                    let _ = write!(links, "<p><code>{}</code></p>", escape(path));
                }
                links
            } else if action.spec.kind == "grant" && matches!(action.status, Outcome::Approved(_)) {
                crate::ui_format!(
                    l,
                    "<p>共享路径：<code>{}</code></p>",
                    "<p>Shared path: <code>{}</code></p>",
                    escape(&format!(
                        "/_users/{}/~{}{}",
                        action.owner_name, action.resource.device, action.resource.path
                    ))
                )
            } else {
                String::new()
            };
        return document(
            app,
            l.pick("操作结果", "Operation result"),
            &crate::ui_format!(
                l,
                "<h1>操作结果</h1><p>{message}</p>{shared}<p><a href=\"{}\">返回我的资源</a></p>",
                "<h1>Operation result</h1><p>{message}</p>{shared}<p><a href=\"{}\">Back to mounts</a></p>",
                browser_page(app)
            ),
        );
    }
    let mut body = crate::ui_format!(
        l,
        "<h1>请你确认</h1><p class=\"intro\">{}</p>",
        "<h1>Review and confirm</h1><p class=\"intro\">{}</p>",
        escape(&summary_localized(action, l))
    );
    if let Some(error) = error {
        let _ = write!(
            body,
            "<p class=\"status\" role=\"alert\">{}</p>",
            escape(browser_message(error, l))
        );
    }
    if !action
        .spec
        .plan
        .as_ref()
        .is_some_and(|p| p.select || p.is_team())
        && !matches!(
            action.spec.kind.as_str(),
            "visibility" | "confirm" | "choice"
        )
    {
        let _ = crate::ui_write!(
            l,
            body,
            "<dl class=\"access-details\"><dt>账户</dt><dd>{}</dd><dt>设备</dt><dd>{}</dd><dt>资源</dt><dd><code>{}</code></dd></dl>",
            "<dl class=\"access-details\"><dt>Account</dt><dd>{}</dd><dt>Device</dt><dd>{}</dd><dt>Resource</dt><dd><code>{}</code></dd></dl>",
            escape(&action.owner_name),
            escape(&action.resource.device),
            escape(&action.resource.path)
        );
    }
    body.push_str(&sharing::confirmation(app, action));
    if action.spec.kind == "permissions" {
        if let Some(mode) = &action.spec.mode {
            let _ = crate::ui_write!(
                l,
                body,
                "<p>访问模式：<code>{}</code>（所有者 / 组 / 其他人）</p>",
                "<p>Access mode: <code>{}</code> (owner / group / others)</p>",
                escape(mode)
            );
        }
        if let Some(group) = &action.spec.group {
            let _ = crate::ui_write!(
                l,
                body,
                "<p>组成员：{}</p>",
                "<p>Group members: {}</p>",
                escape(&group.join(", "))
            );
        }
    }
    if action.spec.kind == "grant" {
        let lifetime = action
            .spec
            .expires_in
            .filter(|value| *value > 0)
            .map_or_else(
                || l.pick("直到撤销", "Until revoked").into(),
                |seconds| {
                    crate::ui_format!(l, "批准后 {seconds} 秒", "{seconds} seconds after approval")
                },
            );
        let shared = format!(
            "/_users/{}/~{}{}",
            action.owner_name, action.resource.device, action.resource.path
        );
        let _ = crate::ui_write!(
            l,
            body,
            "<p>有效期：{}</p><p>共享路径：<code>{}</code></p><p>授权包含该资源的子项；发布端只读限制和口令锁继续生效。</p>",
            "<p>Validity: {}</p><p>Shared path: <code>{}</code></p><p>Authorization includes child resources. Publisher read-only restrictions and password locks still apply.</p>",
            escape(&lifetime),
            escape(&shared)
        );
    }
    let _ = write!(
        body,
        "<form method=\"post\" action=\"{}/actions/{}\" class=\"access-form\"><input type=\"hidden\" name=\"csrf\" value=\"{}\">",
        prefix(app),
        id,
        action.csrf
    );
    collaboration::fields(&mut body, action, picker);
    if action.spec.kind == "change_password" {
        body.push_str(l.pick("<label>当前口令<input type=\"password\" name=\"old_password\" autocomplete=\"current-password\" required maxlength=\"1024\"></label>", "<label>Current password<input type=\"password\" name=\"old_password\" autocomplete=\"current-password\" required maxlength=\"1024\"></label>"));
    }
    if matches!(
        action.spec.kind.as_str(),
        "set_password" | "change_password" | "reset_password" | "unlock"
    ) {
        let new = action.spec.kind != "unlock";
        let _ = write!(
            body,
            "<label>{}<input type=\"password\" name=\"password\" autocomplete=\"{}\" minlength=\"8\" maxlength=\"1024\" required></label>",
            if new {
                l.pick("新口令", "New password")
            } else {
                l.pick("口令", "Password")
            },
            if new {
                "new-password"
            } else {
                "current-password"
            }
        );
        if new {
            body.push_str(l.pick("<label>再次输入新口令<input type=\"password\" name=\"repeat_password\" autocomplete=\"new-password\" minlength=\"8\" maxlength=\"1024\" required></label>", "<label>Repeat new password<input type=\"password\" name=\"repeat_password\" autocomplete=\"new-password\" minlength=\"8\" maxlength=\"1024\" required></label>"));
        }
        body.push_str(l.pick("<p>口令直接提交给本站。agent 只会收到完成状态。</p>", "<p>Passwords are submitted directly to this site. The agent receives only completion status.</p>"));
    }
    if action.spec.kind == "choice" {
        body.push_str(l.pick(
            "<fieldset><legend>请选择</legend>",
            "<fieldset><legend>Choose an option</legend>",
        ));
        for (index, choice) in action.spec.choices.iter().enumerate() {
            let _ = write!(
                body,
                "<label><input type=\"radio\" name=\"choice\" value=\"{index}\" required>{}</label>",
                escape(choice)
            );
        }
        body.push_str("</fieldset>");
    }
    body.push_str(l.pick("<div class=\"access-actions\"><button name=\"decision\" value=\"approve\">确认</button><button name=\"decision\" value=\"reject\" formnovalidate>拒绝</button></div></form><p class=\"summary\">请求在生成后10分钟过期，仅可成功执行一次。</p>", "<div class=\"access-actions\"><button name=\"decision\" value=\"approve\">Confirm</button><button name=\"decision\" value=\"reject\" formnovalidate>Deny</button></div></form><p class=\"summary\">Requests expire after 10 minutes and can succeed only once.</p>"));
    document(app, l.pick("人工确认", "Human confirmation"), &body)
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Submission {
    csrf: String,
    decision: String,
    password: Option<String>,
    old_password: Option<String>,
    repeat_password: Option<String>,
    choice: Option<usize>,
    selected: Option<String>,
    #[serde(skip)]
    picks: Vec<usize>,
    #[serde(skip)]
    scopes: Vec<String>,
}

fn apply(state: &mut State, action: &Action, submission: &Submission) -> Result<Option<String>> {
    if action.spec.plan.is_some() {
        return collaboration::accept(state, action, submission);
    }
    if state.store.revision() != action.revision {
        return Err("resource permissions changed; create a new request".into());
    }
    let owner = action.requester.as_str();
    let resource = &action.resource;
    let expected = action.revision;
    match action.spec.kind.as_str() {
        "publish" | "revoke_link" => sharing::apply(state, action)?,
        "visibility" => {
            state.store.set_visibility(
                owner,
                owner,
                action.spec.visible.unwrap_or(false),
                expected,
            )?;
        }
        "permissions" => {
            state.store.update(
                owner,
                resource,
                PolicyChange {
                    mode: action.spec.mode.as_deref().map(mode).transpose()?,
                    group: action
                        .spec
                        .group
                        .as_ref()
                        .map(|_| action.resolved_group.clone()),
                },
                expected,
            )?;
        }
        "grant" => {
            state.store.grant(
                owner,
                resource,
                Grant {
                    subject: action.recipient.clone().ok_or("recipient missing")?,
                    permissions: permissions(
                        action
                            .spec
                            .permissions
                            .as_deref()
                            .ok_or("permissions missing")?,
                    )?,
                    expires_at: action
                        .spec
                        .expires_in
                        .filter(|value| *value > 0)
                        .map_or(0, |seconds| now() + seconds),
                    permission_version: store::PERMISSION_VERSION,
                },
                expected,
            )?;
        }
        "revoke" => {
            state.store.revoke(
                owner,
                resource,
                action.recipient.as_deref().ok_or("recipient missing")?,
                expected,
            )?;
        }
        "set_password" | "change_password" | "reset_password" => {
            let password = submission.password.as_deref().ok_or("password required")?;
            if submission.repeat_password.as_deref() != Some(password) {
                return Err("passwords do not match".into());
            }
            match action.spec.kind.as_str() {
                "set_password" => {
                    state
                        .store
                        .set_password(owner, resource, password, expected)?;
                }
                "change_password" => {
                    state.store.change_password(
                        owner,
                        resource,
                        submission
                            .old_password
                            .as_deref()
                            .ok_or("current password required")?,
                        password,
                        expected,
                    )?;
                }
                _ => {
                    state
                        .store
                        .reset_password(owner, resource, password, expected)?;
                }
            }
        }
        "remove_password" => {
            state.store.remove_password(owner, resource, expected)?;
        }
        "unlock" => {
            state.store.unlock(
                owner,
                &action.client,
                resource,
                submission.password.as_deref().ok_or("password required")?,
            )?;
        }
        "confirm" => {}
        "choice" => {
            return Ok(Some(
                action
                    .spec
                    .choices
                    .get(submission.choice.ok_or("choose an option")?)
                    .ok_or("invalid choice")?
                    .clone(),
            ));
        }
        _ => return Err("unknown human action".into()),
    }
    Ok(None)
}

fn complete(
    state: &mut State,
    id: &str,
    subject: &str,
    submission: &Submission,
) -> std::result::Result<Action, StatusCode> {
    let action = state
        .actions
        .get(id)
        .filter(|action| action.approver == subject)
        .cloned()
        .ok_or(StatusCode::NOT_FOUND)?;
    if action.csrf != submission.csrf {
        return Err(StatusCode::FORBIDDEN);
    }
    complete_authorized(state, id, &action, submission)
}

fn complete_authorized(
    state: &mut State,
    id: &str,
    action: &Action,
    submission: &Submission,
) -> std::result::Result<Action, StatusCode> {
    match &action.status {
        Outcome::Approved(_) | Outcome::Rejected | Outcome::Cancelled => {
            return Err(StatusCode::CONFLICT);
        }
        Outcome::Expired => return Err(StatusCode::GONE),
        Outcome::Pending => {}
    }
    if action.expires <= now() || collaboration::revision(state, action) != action.revision {
        state.actions.get_mut(id).expect("action exists").status = Outcome::Expired;
        return Err(StatusCode::GONE);
    }
    if submission.decision == "approve"
        && action.spec.kind == "invite"
        && action.approver == action.requester
    {
        let recipient = action
            .recipient
            .as_ref()
            .filter(|id| **id != action.requester)
            .ok_or(StatusCode::BAD_REQUEST)?;
        let csrf = crate::random().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let next = state.actions.get_mut(id).expect("action exists");
        next.approver = recipient.clone();
        next.csrf = csrf;
        return Ok(next.clone());
    }
    let status = match submission.decision.as_str() {
        "reject" => Outcome::Rejected,
        "approve" => Outcome::Approved(
            apply(state, action, submission).map_err(|_| StatusCode::BAD_REQUEST)?,
        ),
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    if action.spec.kind.starts_with("test_") && matches!(status, Outcome::Approved(_)) {
        // Test grants only invalidate stale proposals from this sandbox.
        for other in state.actions.values_mut() {
            if other.requester == action.requester
                && other.status == Outcome::Pending
                && other.spec.kind.starts_with("test_")
            {
                other.status = Outcome::Expired;
            }
        }
    }
    let action = state.actions.get_mut(id).expect("action exists");
    action.status = status;
    Ok(action.clone())
}

fn current_recipients(app: &App, action: &Action) -> bool {
    let Ok(directory) = app.directory.lock() else {
        return false;
    };
    recipient_snapshot_valid(&directory, action)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MobileDecision {
    id: String,
    decision: String,
    number: Option<String>,
}

// Show every material scope change before permitting a tap. Passwords and multi-choice
// requests stay in the browser even when rejecting them would require no extra input.
fn tap_allowed(action: &Action, subject: &str) -> bool {
    action.approver == subject
        && matches!(
            action.spec.kind.as_str(),
            "confirm" | "visibility" | "permissions" | "grant" | "revoke"
        )
}

fn mobile_row(id: &str, action: &Action) -> Value {
    let title = match action.spec.kind.as_str() {
        "permissions" => "修改资源权限",
        "grant" => "共享资源",
        "revoke" => "撤销共享",
        "visibility" => "修改连接名可见性",
        _ => "确认操作",
    };
    let mut detail = summary(action);
    match action.spec.kind.as_str() {
        "permissions" => {
            if let Some(mode) = &action.spec.mode {
                let _ = write!(detail, "\n访问模式 {mode}（所有者 / 组 / 其他人）");
            }
            if let Some(group) = &action.spec.group {
                let _ = write!(
                    detail,
                    "\n组成员 {}",
                    if group.is_empty() {
                        "清空".to_owned()
                    } else {
                        group.join(", ")
                    }
                );
            }
        }
        "grant" => {
            detail.push_str("\n包含子项，");
            match action.spec.expires_in {
                Some(seconds) if seconds > 0 => {
                    let _ = write!(detail, "批准后 {seconds} 秒到期");
                }
                _ => detail.push_str("有效至撤销"),
            }
        }
        "confirm" => {
            let _ = write!(
                detail,
                "\n{}/{}{}",
                action.owner_name, action.resource.device, action.resource.path
            );
        }
        _ => {}
    }
    json!({"id":id,"title":title,"detail":detail,"expires_at":action.expires,"mode":"tap"})
}

pub(super) async fn mobile_list(
    ExtractState(app): ExtractState<Arc<App>>,
    headers: HeaderMap,
    uri: axum::http::Uri,
) -> std::result::Result<Json<Value>, StatusCode> {
    let subject = crate::mcp_oauth::management_subject(&app, &headers, &uri)
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let (_, account) = owner(&app, subject, None)?;
    if uri.query() == Some("view=notifications") {
        if !crate::site::standalone(&app) {
            return Err(StatusCode::NOT_FOUND);
        }
        return inbox::mobile(&app, subject, account);
    }
    if uri.query() == Some("view=account") {
        let admin = crate::manage::web_admin(&app, &headers, subject);
        let current =
            crate::mcp_oauth::account_session(&app, &headers).ok_or(StatusCode::UNAUTHORIZED)?;
        let (sessions, total) = app.protocol.mobile_sessions(subject, current)?;
        let Json(mut view) =
            crate::manage::mobile_account::account(app, subject.to_owned(), account, None, admin)
                .await?;
        view["sessions"] = sessions;
        view["sessions_total"] = json!(total);
        return Ok(Json(view));
    }
    let Some((origin, prefix)) = crate::mcp_oauth::browser_definition(&app, &headers, &uri) else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    let state = app
        .access
        .lock()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let clock = now();
    let mut requests: Vec<_> = state
        .actions
        .iter()
        .filter(|(_, a)| {
            tap_allowed(a, subject)
                && a.status == Outcome::Pending
                && a.expires > clock
                && a.revision == collaboration::revision(&state, a)
                && current_recipients(&app, a)
        })
        .map(|(id, a)| mobile_row(id, a))
        .collect();
    drop(state);
    requests.extend(crate::mcp_oauth::device::mobile_rows(
        &app, subject, origin, prefix,
    ));
    requests.sort_by_key(|row| row["expires_at"].as_u64());
    Ok(Json(json!({"account":account,"requests":requests})))
}

fn mobile_decide(
    state: &mut State,
    subject: &str,
    input: &MobileDecision,
    recipients_valid: impl FnOnce(&Action) -> bool,
) -> std::result::Result<(), StatusCode> {
    if !valid_id(&input.id) || input.number.is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let action = state
        .actions
        .get(&input.id)
        .filter(|a| tap_allowed(a, subject))
        .cloned()
        .ok_or(StatusCode::NOT_FOUND)?;
    let decision = match input.decision.as_str() {
        "approve" if !recipients_valid(&action) => return Err(StatusCode::GONE),
        "approve" => "approve",
        "deny" => "reject",
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    let submission = Submission {
        decision: decision.into(),
        ..Default::default()
    };
    complete_authorized(state, &input.id, &action, &submission).map(|_| ())
}

pub(super) async fn mobile_submit(
    ExtractState(app): ExtractState<Arc<App>>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    Json(input): Json<Value>,
) -> std::result::Result<Json<Value>, StatusCode> {
    let subject = crate::mcp_oauth::management_subject(&app, &headers, &uri)
        .ok_or(StatusCode::UNAUTHORIZED)?
        .to_owned();
    if uri.query() == Some("view=notifications") {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    if uri.query() == Some("view=account") {
        let (_, account) = owner(&app, &subject, None)?;
        let admin = crate::manage::web_admin(&app, &headers, &subject);
        if input["action"] == "revoke" {
            if input.as_object().is_none_or(|o| o.len() != 2) {
                return Err(StatusCode::BAD_REQUEST);
            }
            let id = input["id"]
                .as_str()
                .ok_or(StatusCode::BAD_REQUEST)?
                .to_owned();
            let current = crate::mcp_oauth::account_session(&app, &headers)
                .ok_or(StatusCode::UNAUTHORIZED)?
                .to_owned();
            tokio::task::spawn_blocking(move || {
                app.protocol.revoke_mobile_session(&subject, &current, &id)
            })
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
            return Ok(Json(json!({"ok": true})));
        }
        return crate::manage::mobile_account::account(app, subject, account, Some(input), admin)
            .await;
    }
    let input: MobileDecision =
        serde_json::from_value(input).map_err(|_| StatusCode::BAD_REQUEST)?;
    let Some((origin, prefix)) = crate::mcp_oauth::browser_definition(&app, &headers, &uri) else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    let origin = origin.to_owned();
    let prefix = prefix.to_owned();
    tokio::task::spawn_blocking(move || {
        if input.id.len() != 32 {
            return crate::mcp_oauth::device::mobile_decide(
                &app,
                &subject,
                &input.id,
                &input.decision,
                &origin,
                &prefix,
            );
        }
        let mut state = app
            .access
            .lock()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        mobile_decide(&mut state, &subject, &input, |action| {
            current_recipients(&app, action)
        })
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(Json(json!({"ok":true})))
}

async fn submit_action(
    ExtractState(app): ExtractState<Arc<App>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    axum::extract::RawForm(raw): axum::extract::RawForm,
) -> Response {
    if !valid_id(&id) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some(subject) = app.subject(&headers).map(str::to_owned) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    // Only these owner-only actions use the verified same-origin browser
    // navigation compatibility path. The existing confirmation still checks
    // the one-time action nonce, exact owner, expiry and policy revision.
    let own_review = app.access.lock().is_ok_and(|state| {
        state.actions.get(&id).is_some_and(|action| {
            matches!(action.spec.kind.as_str(), "visibility" | "revoke")
                && action.approver == subject
                && action.requester == subject
                && action.resource.owner == subject
        })
    });
    let accepted_origin = if own_review {
        visibility_form_origin(&app, &headers)
    } else {
        app.check_origin(&headers)
    };
    if !accepted_origin {
        return failure(
            &app,
            StatusCode::FORBIDDEN,
            "确认来源校验未通过。请通过本站重新打开请求。",
        );
    }
    let task_app = app.clone();
    let submission = {
        // Repeated HTML checkbox keys are parsed separately from the strict form.
        let mut picks = Vec::new();
        let mut scopes = Vec::new();
        let mut fields = form_urlencoded::Serializer::new(String::new());
        for (key, value) in form_urlencoded::parse(&raw) {
            if key == "scope" {
                if scopes.len() >= 12 {
                    return StatusCode::BAD_REQUEST.into_response();
                }
                scopes.push(value.into_owned());
            } else if key == "pick" {
                let Ok(index) = value.parse::<usize>() else {
                    return StatusCode::BAD_REQUEST.into_response();
                };
                if picks.len() >= 12 || index >= 12 {
                    return StatusCode::BAD_REQUEST.into_response();
                }
                picks.push(index);
            } else {
                fields.append_pair(&key, &value);
            }
        }
        let Ok(mut submission) = serde_urlencoded::from_str::<Submission>(&fields.finish()) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        submission.picks = picks;
        submission.scopes = scopes;
        submission
    };
    let upload = match snapshot::stage(&app, &id, &subject, &submission).await {
        Ok(upload) => upload,
        Err(status) => {
            snapshot::notify();
            return failure(
                &app,
                status,
                "未发布快照。请检查设备是否在线、文件是否超过 32 MiB、权限、流量余额和私有存储配置。",
            );
        }
    };
    let task_id = id.clone();
    let result = tokio::task::spawn_blocking(move || {
        let mut state = task_app
            .access
            .lock()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if submission.decision == "approve"
            && let Some(action) = state
                .actions
                .get(&task_id)
                .filter(|action| action.approver == subject)
            && !current_recipients(&task_app, action)
        {
            return Err(StatusCode::GONE);
        }
        if let Some(upload) = &upload {
            state
                .actions
                .get_mut(&task_id)
                .ok_or(StatusCode::GONE)?
                .spec
                .object = Some(upload.object.clone());
        }
        let completed = complete(&mut state, &task_id, &subject, &submission);
        drop(upload);
        completed
    })
    .await;
    match result {
        Ok(Ok(action)) if action.status == Outcome::Pending => document(
            &app,
            "邀请已发出",
            &format!(
                r#"<h1>等待对方接受</h1><p>对方接受前无法使用资源。你可以在协作页撤回邀请。</p><a href="{}/collaboration">查看协作</a>"#,
                service_browser_prefix(&app)
            ),
        ),
        Ok(Ok(action)) => render_action(&app, &id, &action, None),
        Ok(Err(StatusCode::BAD_REQUEST)) => {
            let action = app
                .access
                .lock()
                .ok()
                .and_then(|state| state.actions.get(&id).cloned());
            match action {
                Some(action) => {
                    let mut response = render_action(
                        &app,
                        &id,
                        &action,
                        Some(
                            "提交未通过。请检查口令、两次输入是否一致或选择项；连续失败请稍后再试。",
                        ),
                    );
                    *response.status_mut() = StatusCode::BAD_REQUEST;
                    response
                }
                None => StatusCode::NOT_FOUND.into_response(),
            }
        }
        Ok(Err(status)) => failure(
            &app,
            status,
            "此请求不可执行。它可能已完成、已过期或资源权限已变化。",
        ),
        Err(_) => failure(
            &app,
            StatusCode::SERVICE_UNAVAILABLE,
            "暂时无法保存，请稍后重试。",
        ),
    }
}

#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResourceQuery {
    owner: Option<String>,
    device: Option<String>,
    path: Option<String>,
}

fn resource_from_query(
    app: &App,
    actor: &str,
    query: &ResourceQuery,
) -> std::result::Result<(Resource, String), StatusCode> {
    let (subject, name) = owner(app, actor, query.owner.as_deref())?;
    Ok((
        Resource {
            owner: subject,
            device: query.device.clone().unwrap_or_else(|| "default".into()),
            path: query.path.clone().unwrap_or_else(|| "/".into()),
        },
        name,
    ))
}

async fn resource_page(
    ExtractState(app): ExtractState<Arc<App>>,
    headers: HeaderMap,
    Query(query): Query<ResourceQuery>,
) -> Response {
    let l = crate::site::Locale::current();
    let Some(actor) = app.subject(&headers) else {
        let encoded = form_urlencoded::Serializer::new(String::new())
            .append_pair("owner", query.owner.as_deref().unwrap_or(""))
            .append_pair("device", query.device.as_deref().unwrap_or("default"))
            .append_pair("path", query.path.as_deref().unwrap_or("/"))
            .finish();
        return login(&app, &format!("{}/resource?{encoded}", prefix(&app)));
    };
    let (resource, name) = match resource_from_query(&app, actor, &query) {
        Ok(value) => value,
        Err(status) => return status.into_response(),
    };
    let token = match browser_token(&app, actor, &headers) {
        Ok(value) => value,
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let client = client_key(&token);
    let (view, decision) = match app.access.lock() {
        Ok(state) => (
            state.store.view(&resource),
            state
                .store
                .check(actor, &client, &resource, Operation::Inspect),
        ),
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    if actor != resource.owner && !decision.allowed {
        return failure(
            &app,
            StatusCode::NOT_FOUND,
            l.pick(
                "资源不存在或未授权。",
                "Resource does not exist or is not authorized.",
            ),
        );
    }
    if actor != resource.owner && decision.reason == "name_only" {
        return failure(
            &app,
            StatusCode::FORBIDDEN,
            l.pick("你可以看见此资源的名称。进入或查看访问设置需要所有者授权。", "You can see the resource name. Opening it or viewing its access settings requires owner authorization."),
        );
    }
    let csrf = match form_csrf(&app, &headers) {
        Ok(value) => value,
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let fields = format!(
        "<input type=\"hidden\" name=\"csrf\" value=\"{}\"><input type=\"hidden\" name=\"owner\" value=\"{}\"><input type=\"hidden\" name=\"device\" value=\"{}\"><input type=\"hidden\" name=\"path\" value=\"{}\">",
        escape(&csrf),
        escape(&name),
        escape(&resource.device),
        escape(&resource.path)
    );
    let endpoint = format!("{}/resource", prefix(&app));
    let display_path = if resource.path == "/" {
        format!("/{}", resource.device)
    } else {
        format!("/{}{}", resource.device, resource.path)
    };
    let parent_display = match display_path.rsplit_once('/') {
        Some(("", _)) | None => "/".to_owned(),
        Some((parent, _)) => parent.to_owned(),
    };
    let back_href = if parent_display == "/" {
        browser_page(&app).to_owned()
    } else {
        let query = form_urlencoded::Serializer::new(String::new())
            .append_pair("path", &parent_display)
            .finish();
        format!("{}?{query}", browser_page(&app))
    };
    let mode_detail = format_mode_breakdown(decision.mode, l);
    let rule_note = if decision.read_only {
        l.pick(
            "旧只读规则仍限制写入；重新保存下方八进制权限后启用新权限位。",
            "Legacy read-only rules still restrict writes; saving new octal permissions below applies the updated bits.",
        )
    } else {
        l.pick(
            "最终生效权限 = 设备本地挂载上限 ∩ 中继分享/基础权限（冲突时取最严）。本地挂载为只读或不可执行时，网页分享永远不会提权突破该上限。",
            "Effective access = device mount ceiling ∩ relay share/mode permissions (strictest wins). Web sharing can never escalate past a read-only or non-executable local mount.",
        )
    };
    let mut inner = crate::ui_format!(
        l,
        r#"<div class="toolbar"><h2 class="panel-title">分享与权限 · <code>{}</code></h2><div class="actions"><a href="{}">返回所在目录</a></div></div><div class="panel-stack"><section class="panel-card perm-banner"><h2>当前权限与冲突规则</h2><div class="perm-meta"><span>资源路径 <code>{}</code></span><span>所有者 <code>{}</code></span><span>当前模式 <code>{:04o}</code>（{mode_detail}）</span></div><p class="perm-rule">{rule_note}</p></section>"#,
        r#"<div class="toolbar"><h2 class="panel-title">Share & access · <code>{}</code></h2><div class="actions"><a href="{}">Back to folder</a></div></div><div class="panel-stack"><section class="panel-card perm-banner"><h2>Effective permissions & precedence</h2><div class="perm-meta"><span>Path <code>{}</code></span><span>Owner <code>{}</code></span><span>Mode <code>{:04o}</code> ({mode_detail})</span></div><p class="perm-rule">{rule_note}</p></section>"#,
        escape(&display_path),
        escape(&back_href),
        escape(&display_path),
        escape(&name),
        decision.mode,
    );
    let form_start =
        format!("<form method=\"post\" action=\"{endpoint}\" class=\"access-form\">{fields}");
    if let Some(locked) = decision.locked {
        let _ = crate::ui_write!(
            l,
            inner,
            r#"<section class="panel-card"><h2>口令锁</h2><p>受 <code>{}</code> 的口令锁保护。未解锁前，分享与访问均被拦截。</p>{form_start}<button name="kind" value="unlock">为当前浏览器解锁</button></form></section>"#,
            r#"<section class="panel-card"><h2>Password lock</h2><p>Protected by the password lock on <code>{}</code>. Access and shares stay blocked until unlocked.</p>{form_start}<button name="kind" value="unlock">Unlock for this browser</button></form></section>"#,
            escape(&locked.path)
        );
    }
    if actor == resource.owner {
        inner.push_str(r#"<div class="panel-grid">"#);
        let _ = crate::ui_write!(
            l,
            inner,
            r#"<section class="panel-card"><h2>分享给指定用户</h2><p>在设备挂载上限内，为指定用户放行权限（如目录需列表浏览，至少选 <code>5 (r-x)</code>）。</p>{form_start}<input type="hidden" name="kind" value="grant"><label>接收人（本站连接名或 用户@中继域名）<input name="user" placeholder="@alice 或 alice@relay.example" required maxlength="320"></label><label>权限（数字 + 符号）<select name="permissions"><option value="r--">4 (r--) — 只读文件</option><option value="r-x">5 (r-x) — 读取、列目录与执行（跨站仅浏览目录）</option><option value="rw-">6 (rw-) — 读写文件（不可列目录/执行）</option><option value="rwx">7 (rwx) — 完全权限（读写、列目录与执行）</option></select></label><label>有效期<select name="expires_in"><option value="86400">1 天</option><option value="604800">7 天</option><option value="2592000">30 天</option><option value="0">直到撤销</option></select></label><button>查看授权确认</button></form>"#,
            r#"<section class="panel-card"><h2>Share with a user</h2><p>Grant access within your local mount ceiling (directories require at least <code>5 (r-x)</code> to list).</p>{form_start}<input type="hidden" name="kind" value="grant"><label>Recipient (local handle or user@relay domain)<input name="user" placeholder="@alice or alice@relay.example" required maxlength="320"></label><label>Permissions (octal + symbolic)<select name="permissions"><option value="r--">4 (r--) — Read files only</option><option value="r-x">5 (r-x) — Read, list & execute (cross-site browse only)</option><option value="rw-">6 (rw-) — Read & write files (no list/exec)</option><option value="rwx">7 (rwx) — Full access (read, write, list & execute)</option></select></label><label>Validity<select name="expires_in"><option value="86400">1 day</option><option value="604800">7 days</option><option value="2592000">30 days</option><option value="0">Until revoked</option></select></label><button>Review authorization</button></form>"#
        );
        if !view.grants.is_empty() {
            inner.push_str(l.pick(
                r#"<div class="perm-subhead"><h3>已有用户授权</h3><p>撤销仅停止后续访问，已下载的文件无法收回。</p></div>"#,
                r#"<div class="perm-subhead"><h3>Active user grants</h3><p>Revoking stops future access; previously downloaded files cannot be recalled.</p></div>"#,
            ));
            for grant in &view.grants {
                let recipient = app
                    .directory
                    .lock()
                    .ok()
                    .and_then(|directory| recipient_handle(&directory, &grant.subject))
                    .unwrap_or_else(|| l.pick("接收人不可用", "Recipient unavailable").to_owned());
                let perm_str = format_perm_bits(grant.permissions);
                let _ = crate::ui_write!(
                    l,
                    inner,
                    r#"<div class="panel-item"><p><strong>{}</strong> · 权限 <code>{perm_str}</code></p>{form_start}<input type="hidden" name="user" value="{}"><button name="kind" value="revoke">撤销授权</button></form></div>"#,
                    r#"<div class="panel-item"><p><strong>{}</strong> · Permissions <code>{perm_str}</code></p>{form_start}<input type="hidden" name="user" value="{}"><button name="kind" value="revoke">Revoke</button></form></div>"#,
                    escape(&recipient),
                    escape(&grant.subject)
                );
            }
        }
        inner.push_str("</section>");
        sharing::controls(&app, &resource, &form_start, &mut inner);
        inner.push_str(r#"</div><div class="panel-grid"><section class="panel-card"><h2>基础权限位（八进制）</h2>"#);
        if view.permission_version < store::PERMISSION_VERSION {
            inner.push_str(l.pick(
                "<p>旧权限保留读取和目录访问。确认新的权限位后，x 才授权文件执行。</p>",
                "<p>Legacy permissions retain read and directory access; x permits file execution only after confirming the new permission bits.</p>",
            ));
        }
        let group = app
            .directory
            .lock()
            .map(|directory| {
                view.group
                    .iter()
                    .map(|id| directory.account(id).name())
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        let _ = crate::ui_write!(
            l,
            inner,
            r#"{form_start}<input type="hidden" name="kind" value="permissions"><label>八进制模式（所有者 / 组 / 其他人）<input name="mode" value="{:04o}" pattern="0[0-7]{{3}}" maxlength="4" required></label><label>组成员（连接名，逗号分隔）<input name="group" value="{}" maxlength="4096"></label><p>数字含义：<code>4 = r (读)</code> · <code>2 = w (写)</code> · <code>1 = x (列目录/执行)</code>。常用：<code>0700</code> 仅自己 · <code>0750</code> 组只读浏览 · <code>0755</code> 公开只读浏览 · <code>0644</code> 文件公开只读。</p><button>确认权限</button></form></section>"#,
            r#"{form_start}<input type="hidden" name="kind" value="permissions"><label>Octal mode (owner / group / others)<input name="mode" value="{:04o}" pattern="0[0-7]{{3}}" maxlength="4" required></label><label>Group members (connection names, comma-separated)<input name="group" value="{}" maxlength="4096"></label><p>Bits: <code>4 = r (read)</code> · <code>2 = w (write)</code> · <code>1 = x (list/exec)</code>. Common: <code>0700</code> owner only · <code>0750</code> group read/list · <code>0755</code> public read/list · <code>0644</code> public read file.</p><button>Review permissions</button></form></section>"#,
            view.mode,
            escape(&group)
        );
        inner.push_str(l.pick(
            r#"<section class="panel-card"><h2>口令锁保护</h2><p>给敏感目录或文件加一道独立口令锁；锁定后，所有分享链接和他人访问都会被阻断，直到本浏览器解锁或移除口令锁。</p>"#,
            r#"<section class="panel-card"><h2>Password lock</h2><p>Protect sensitive paths with an extra password lock; while locked, share links and external access stay blocked.</p>"#,
        ));
        inner.push_str(&form_start);
        if view.locked {
            inner.push_str(l.pick(
                r#"<div class="access-actions"><button name="kind" value="change_password">修改口令</button><button name="kind" value="reset_password">重置口令</button><button name="kind" value="remove_password">移除口令锁</button></div>"#,
                r#"<div class="access-actions"><button name="kind" value="change_password">Change password</button><button name="kind" value="reset_password">Reset password</button><button name="kind" value="remove_password">Remove password lock</button></div>"#,
            ));
        } else {
            inner.push_str(l.pick(
                r#"<button name="kind" value="set_password">设置口令锁</button>"#,
                r#"<button name="kind" value="set_password">Set password lock</button>"#,
            ));
        }
        inner.push_str("</form></section></div>");
    }
    inner.push_str("</div>");
    let wrapped = crate::mounts::shell(browser_page(&app), crate::mounts::Tab::Resources, &inner);
    document(&app, l.pick("分享与权限", "Share & access"), &wrapped)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResourceForm {
    snapshot: Option<bool>,
    sha256: Option<String>,
    visibility: Option<String>,
    share_id: Option<String>,
    directory: Option<bool>,
    csrf: String,
    owner: Option<String>,
    device: Option<String>,
    path: Option<String>,
    kind: String,
    mode: Option<String>,
    group: Option<String>,
    user: Option<String>,
    permissions: Option<String>,
    expires_in: Option<u64>,
}

async fn resource_action(
    ExtractState(app): ExtractState<Arc<App>>,
    headers: HeaderMap,
    Form(form): Form<ResourceForm>,
) -> Response {
    let Some(actor) = app.subject(&headers).map(str::to_owned) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let revoke = form.kind == "revoke";
    let form_valid = if revoke {
        visibility_form_origin(&app, &headers) && verify_form_csrf(&app, &headers, &form.csrf)
    } else {
        verify_form(&app, &headers, &form.csrf)
    };
    if !form_valid {
        return StatusCode::FORBIDDEN.into_response();
    }
    let (mut resource, name) = match resource_from_query(
        &app,
        &actor,
        &ResourceQuery {
            owner: form.owner,
            device: form.device,
            path: form.path,
        },
    ) {
        Ok(value) => value,
        Err(status) => return status.into_response(),
    };
    if revoke && resource.owner != actor {
        return StatusCode::FORBIDDEN.into_response();
    }
    let token = match browser_token(&app, &actor, &headers) {
        Ok(value) => value,
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let client = client_key(&token);
    if form.kind == "remote_active"
        && (!form.user.as_deref().is_some_and(|user| user.contains('@'))
            || !matches!(form.permissions.as_deref(), Some("rw-" | "--x")))
    {
        return failure(
            &app,
            StatusCode::BAD_REQUEST,
            "请填写接收人的跨站账号并选择单个文件的权限。",
        );
    }
    let spec = ActionSpec {
        kind: if form.kind == "remote_active" {
            "grant".into()
        } else {
            form.kind.clone()
        },
        sha256: form.sha256.filter(|s| !s.is_empty()),
        visibility: form.visibility,
        snapshot: form.snapshot,
        share_id: form.share_id,
        directory: form.directory.or_else(|| {
            form.user
                .as_deref()
                .filter(|name| name.contains('@'))
                .map(|_| form.permissions.as_deref() == Some("r-x"))
        }),
        mode: form.mode,
        group: form.group.map(|value| {
            value
                .split(',')
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
                .collect()
        }),
        user: form.user,
        permissions: form.permissions,
        expires_in: form.expires_in,
        ..Default::default()
    };
    if spec.kind == "publish" {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let spec = if sharing::external(&spec) {
        if resource.owner != actor {
            return StatusCode::FORBIDDEN.into_response();
        }
        match sharing::prepare(&app, &actor, spec).await {
            Ok(spec) => spec,
            Err(_) => {
                return failure(
                    &app,
                    StatusCode::BAD_REQUEST,
                    if form.snapshot == Some(true) {
                        "快照仅支持单个只读文件。请检查中继的私有对象存储和接收人设置。"
                    } else {
                        "请检查中继信任、接收账号的可见性和权限。执行授权还需填写程序的 SHA-256。"
                    },
                );
            }
        }
    } else {
        spec
    };
    let task_app = app.clone();
    let result = tokio::task::spawn_blocking(move || {
        let mut state = task_app
            .access
            .lock()
            .map_err(|_| "access state unavailable")?;
        if spec.kind == "unlock"
            && let Some(locked) = state
                .store
                .check(&actor, &client, &resource, Operation::Inspect)
                .locked
        {
            resource = locked;
        }
        new_action(&task_app, &mut state, &actor, &client, resource, name, spec)
    })
    .await;
    match result {
        Ok(Ok(value)) => {
            Redirect::to(value["url"].as_str().unwrap_or(browser_page(&app))).into_response()
        }
        _ => failure(
            &app,
            StatusCode::BAD_REQUEST,
            "无法创建请求。请检查资源、接收人和权限。",
        ),
    }
}

async fn profile_page(ExtractState(app): ExtractState<Arc<App>>, headers: HeaderMap) -> Response {
    let Some(actor) = app.subject(&headers) else {
        return login(&app, &format!("{}/profile", prefix(&app)));
    };
    let visible = app
        .access
        .lock()
        .is_ok_and(|state| state.store.visible(actor));
    let onboarding = !app.hosted_admin()
        && app
            .directory
            .lock()
            .is_ok_and(|directory| directory.account(actor).discovery_setup_pending);
    let has_handle = app
        .directory
        .lock()
        .is_ok_and(|directory| directory.account(actor).public_handle().is_some());
    let csrf = match form_csrf(&app, &headers) {
        Ok(value) => value,
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let l = crate::site::Locale::current();
    let title = l.pick("用户可见性", "Profile visibility");
    let intro = if onboarding {
        l.pick("新账户建议公开自行选择的连接名，默认勾选；必须经你确认才会公开。取消勾选可保持私密。其他已登录用户只能发现连接名，邮箱、设备、资源和权限不会因此公开。", "New accounts are offered discovery of their chosen connection name, preselected by default. It remains private until you explicitly confirm. Uncheck to opt out. Other signed-in users can discover the name only; email, devices, resources, and permissions are not published.")
    } else {
        l.pick("公开连接名后，其他人可在 <code>/_users/</code> 看见你的名字。访问资源仍需独立授权。", "When your connection name is public, others can see it in <code>/_users/</code>. Access to resources still requires separate authorization.")
    };
    let handle_note = if onboarding && !has_handle {
        l.pick(
            "请先设置有效连接名，再选择公开；目前不会展示任何标识。",
            "Choose a valid connection name first; no identifier is displayed now.",
        )
    } else {
        ""
    };
    let label = l.pick("公开显示我的连接名", "Show my connection name publicly");
    let confirm = l.pick("查看确认", "Review confirmation");
    let handle_block = if handle_note.is_empty() {
        String::new()
    } else {
        format!("<p>{handle_note}</p>")
    };
    let hide_special = crate::mounts::hide_special_from_headers(&headers);
    let prefs_action = crate::mounts::preferences_path(app.hosted_admin());
    let profile_return = format!("{}/profile", prefix(&app));
    let browsing_card = crate::ui_format!(
        l,
        r#"<section class="panel-card"><h2>浏览设置</h2><p>控制资源列表中是否隐藏以下划线 <code>_</code> 开头的保留目录。</p><form method="post" action="{prefs_action}" class="access-form"><input type="hidden" name="return_to" value="{profile_return}"><label><input type="checkbox" name="hide_special" value="yes" {}>隐藏特殊文件夹</label><button>保存浏览设置</button></form></section>"#,
        r#"<section class="panel-card"><h2>Browsing settings</h2><p>Choose whether reserved directories starting with <code>_</code> are hidden in resource listings.</p><form method="post" action="{prefs_action}" class="access-form"><input type="hidden" name="return_to" value="{profile_return}"><label><input type="checkbox" name="hide_special" value="yes" {}>Hide special folders</label><button>Save browsing settings</button></form></section>"#,
        if hide_special { "checked" } else { "" }
    );
    let inner = format!(
        r#"<div class="toolbar"><h2 class="panel-title">{title}</h2></div><div class="panel-stack"><section class="panel-card"><p>{intro}</p>{handle_block}<form method="post" action="{}/profile" class="access-form"><input type="hidden" name="csrf" value="{}"><label><input type="checkbox" name="visible" value="yes" {}>{label}</label><button>{confirm}</button></form></section>{browsing_card}</div>"#,
        prefix(&app),
        escape(&csrf),
        if visible || (onboarding && has_handle) {
            "checked"
        } else {
            ""
        },
    );
    let body = crate::mounts::shell(browser_page(&app), crate::mounts::Tab::Profile, &inner);
    document(&app, title, &body)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VisibilityForm {
    csrf: String,
    visible: Option<String>,
}

async fn profile_action(
    ExtractState(app): ExtractState<Arc<App>>,
    headers: HeaderMap,
    Form(form): Form<VisibilityForm>,
) -> Response {
    let Some(actor) = app.subject(&headers).map(str::to_owned) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if !visibility_form_origin(&app, &headers) || !verify_form_csrf(&app, &headers, &form.csrf) {
        return failure(
            &app,
            StatusCode::FORBIDDEN,
            "表单来源或会话校验未通过。请返回我的资源，重新打开可见性设置。",
        );
    }
    let visible = match form.visible.as_deref() {
        Some("yes") => true,
        None => false,
        Some(_) => {
            return failure(
                &app,
                StatusCode::BAD_REQUEST,
                "可见性选项无效。请重新打开设置。",
            );
        }
    };
    let token = match browser_token(&app, &actor, &headers) {
        Ok(value) => value,
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let client = client_key(&token);
    let (_, name) = match owner(&app, &actor, None) {
        Ok(value) => value,
        Err(status) => return status.into_response(),
    };
    let task_app = app.clone();
    let result = tokio::task::spawn_blocking(move || {
        let mut state = task_app
            .access
            .lock()
            .map_err(|_| "access state unavailable")?;
        if !task_app.hosted_admin() {
            let mut directory = task_app
                .directory
                .lock()
                .map_err(|_| "account directory unavailable")?;
            if directory.account(&actor).discovery_setup_pending {
                if visible && directory.account(&actor).public_handle().is_none() {
                    return Err("choose a connection name first".into());
                }
                // The owner has submitted an explicit choice. This consumes the
                // suggestion, not the visibility decision, which remains private
                // until the existing human action is approved.
                directory.clear_discovery_pending(&actor)?;
            }
        }
        new_action(
            &task_app,
            &mut state,
            &actor,
            &client,
            Resource {
                owner: actor.clone(),
                device: "default".into(),
                path: "/".into(),
            },
            name,
            ActionSpec {
                kind: "visibility".into(),
                visible: Some(visible),
                ..Default::default()
            },
        )
    })
    .await;
    match result {
        Ok(Ok(value)) => {
            Redirect::to(value["url"].as_str().unwrap_or(browser_page(&app))).into_response()
        }
        _ => failure(&app, StatusCode::BAD_REQUEST, "无法创建请求，请稍后重试。"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn state() -> (State, std::path::PathBuf) {
        let path =
            std::env::temp_dir().join(format!("meter-access-http-{}", crate::random().unwrap()));
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        (State::open(&File::open(&path).unwrap()).unwrap(), path)
    }

    #[test]
    fn decoration_intersects_modes_and_keeps_legacy_search_separate_from_exec() {
        let resource = Resource {
            owner: "owner".into(),
            device: "light".into(),
            path: "/tool".into(),
        };
        let mut decision = store::Decision {
            allowed: true,
            locked: None,
            reason: "allowed".into(),
            mode: 0o700,
            read_only: false,
            permissions: 5,
            exec_allowed: false,
        };
        let mut file = json!({"kind":"file","mode":"0755","readOnly":true,"resourceType":"mcp"});
        assert!(decorate_mode(&mut file, &decision, None, &resource));
        assert_eq!(file["mode"], "0444");
        assert!(file.get("resourceType").is_none());
        assert!(file.get("readOnly").is_none());
        let mut directory = json!({"kind":"directory","mode":"0750"});
        assert!(decorate_mode(&mut directory, &decision, None, &resource));
        assert_eq!(directory["mode"], "0550");
        decision.exec_allowed = true;
        let mut executable = json!({"kind":"file","mode":"0500"});
        assert!(decorate_mode(&mut executable, &decision, None, &resource));
        assert_eq!(executable["mode"], "0500");
        let mut invalid = json!({"kind":"file","mode":"rwx"});
        assert!(decorate_mode(&mut invalid, &decision, None, &resource));
        assert_eq!(invalid["mode"], "0000");
        assert!(!decorate_mode(
            &mut json!({"kind":"mcp","mode":"0755"}),
            &decision,
            None,
            &resource
        ));
    }

    fn action(revision: u64) -> Action {
        Action {
            requester: "42".into(),
            approver: "42".into(),
            client: "a".repeat(64),
            resource: Resource {
                owner: "42".into(),
                device: "light".into(),
                path: "/docs".into(),
            },
            owner_name: "alice".into(),
            spec: ActionSpec {
                kind: "confirm".into(),
                question: Some("Continue?".into()),
                ..Default::default()
            },
            resolved_group: vec![],
            recipient: None,
            revision,
            expires: now() + 600,
            csrf: "csrf".into(),
            status: Outcome::Pending,
        }
    }

    #[test]
    fn mobile_taps_require_current_simple_actions_for_the_approver() {
        let (mut state, path) = state();
        let mut request = action(0);
        for kind in [
            "unlock",
            "set_password",
            "change_password",
            "reset_password",
            "remove_password",
            "choice",
            "unknown",
        ] {
            request.spec.kind = kind.into();
            assert!(!tap_allowed(&request, "42"));
        }
        request.spec.kind = "confirm".into();
        let id = state.insert(request.clone()).unwrap();
        let row = mobile_row(&id, &request);
        assert_eq!(row["mode"], "tap");
        assert!(!row.to_string().contains("csrf"));
        assert!(!row.to_string().contains(&request.client));
        let mut input = MobileDecision {
            id,
            decision: "approve".into(),
            number: None,
        };
        assert_eq!(
            mobile_decide(&mut state, "7", &input, |_| true),
            Err(StatusCode::NOT_FOUND)
        );
        assert_eq!(
            mobile_decide(&mut state, "42", &input, |_| false),
            Err(StatusCode::GONE)
        );
        mobile_decide(&mut state, "42", &input, |_| true).unwrap();
        assert_eq!(
            mobile_decide(&mut state, "42", &input, |_| true),
            Err(StatusCode::CONFLICT)
        );
        input.id = state.insert(request.clone()).unwrap();
        input.decision = "deny".into();
        mobile_decide(&mut state, "42", &input, |_| true).unwrap();
        assert!(state.actions[&input.id].status == Outcome::Rejected);
        request.expires = now();
        input.id = state.insert(request).unwrap();
        assert_eq!(
            mobile_decide(&mut state, "42", &input, |_| true),
            Err(StatusCode::GONE)
        );
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn action_actor_csrf_expiry_and_replay_are_enforced() {
        let (mut state, path) = state();
        let id = state.insert(action(0)).unwrap();
        let input = Submission {
            csrf: "csrf".into(),
            decision: "approve".into(),
            ..Default::default()
        };
        assert_eq!(
            complete(&mut state, &id, "7", &input).err(),
            Some(StatusCode::NOT_FOUND)
        );
        assert_eq!(
            complete(
                &mut state,
                &id,
                "42",
                &Submission {
                    csrf: "wrong".into(),
                    decision: "approve".into(),
                    ..Default::default()
                }
            )
            .err(),
            Some(StatusCode::FORBIDDEN)
        );
        assert!(complete(&mut state, &id, "42", &input).is_ok());
        assert_eq!(
            complete(&mut state, &id, "42", &input).err(),
            Some(StatusCode::CONFLICT)
        );
        let mut old = action(0);
        old.expires = now() - 1;
        let old = state.insert(old).unwrap();
        assert_eq!(
            complete(&mut state, &old, "42", &input).err(),
            Some(StatusCode::GONE)
        );
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn completed_mutations_keep_their_result_after_replay_and_timeout() {
        for expired in [false, true] {
            let (mut state, path) = state();
            let mut pending = action(0);
            pending.spec.kind = "visibility".into();
            pending.spec.visible = Some(true);
            let id = state.insert(pending).unwrap();
            let input = Submission {
                csrf: "csrf".into(),
                decision: "approve".into(),
                ..Default::default()
            };
            let completed = complete(&mut state, &id, "42", &input).unwrap();
            let original_result = status_reply(&completed);
            let revision = state.store.revision();
            assert_eq!(original_result["status"], "completed");
            assert_eq!(revision, 1);
            assert!(state.store.visible("42"));
            if expired {
                state.actions.get_mut(&id).unwrap().expires = now() - 1;
            }
            for decision in ["approve", "reject"] {
                let replay = Submission {
                    csrf: "csrf".into(),
                    decision: decision.into(),
                    ..Default::default()
                };
                assert_eq!(
                    complete(&mut state, &id, "42", &replay).err(),
                    Some(StatusCode::CONFLICT)
                );
                assert_eq!(state.store.revision(), revision);
                assert!(state.store.visible("42"));
                assert_eq!(
                    status_reply(state.actions.get(&id).unwrap()),
                    original_result
                );
            }
            drop(state);
            std::fs::remove_dir_all(path).unwrap();
        }
    }

    #[test]
    fn stale_actions_do_not_change_new_policy_and_status_contains_no_secrets() {
        let (mut state, path) = state();
        let mut pending = action(0);
        pending.spec.kind = "set_password".into();
        let resource = pending.resource.clone();
        let id = state.insert(pending).unwrap();
        state.store.set_visibility("42", "42", true, 0).unwrap();
        let revision = state.store.revision();
        let input = Submission {
            csrf: "csrf".into(),
            decision: "approve".into(),
            password: Some("never-return-this".into()),
            repeat_password: Some("never-return-this".into()),
            ..Default::default()
        };
        assert_eq!(
            complete(&mut state, &id, "42", &input).err(),
            Some(StatusCode::GONE)
        );
        assert_eq!(state.store.revision(), revision);
        assert!(!state.store.view(&resource).locked);
        assert_eq!(
            status_reply(state.actions.get(&id).unwrap())["status"],
            "expired"
        );
        let status = status_reply(state.actions.get(&id).unwrap()).to_string();
        assert!(!status.contains("never-return-this"));
        assert!(!status.contains("csrf"));
        assert!(!status.contains("password"));
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn permissions_and_choice_values_are_exact() {
        assert_eq!(mode("750").unwrap(), 0o750);
        assert!(mode("1750").is_err());
        assert!(mode("78").is_err());
        assert_eq!(permissions("r-x").unwrap(), 5);
        assert_eq!(permissions("7").unwrap(), 7);
        assert!(permissions("--r").is_err());
        assert!(permissions("0").is_err());
        let (mut state, path) = state();
        let mut request = action(0);
        request.spec.kind = "choice".into();
        request.spec.choices = vec!["A".into(), "B".into()];
        let id = state.insert(request).unwrap();
        let selected = complete(
            &mut state,
            &id,
            "42",
            &Submission {
                csrf: "csrf".into(),
                decision: "approve".into(),
                choice: Some(1),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(status_reply(&selected)["choice"], "B");
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn mode_denial_does_not_offer_an_unlock_for_forbidden_operations() {
        let (mut state, path) = state();
        let resource = action(0).resource;
        state
            .store
            .update(
                "42",
                &resource,
                PolicyChange {
                    mode: Some(0o400),
                    ..Default::default()
                },
                0,
            )
            .unwrap();
        state
            .store
            .set_password("42", &resource, "test-password", state.store.revision())
            .unwrap();
        let client = "a".repeat(64);
        for operation in [Operation::Write, Operation::Create, Operation::Exec] {
            let decision = state.store.check("42", &client, &resource, operation);
            assert!(!decision.allowed);
            assert_eq!(decision.reason, "permission denied");
            assert!(unlock_target(&decision, operation).is_none());
        }
        let read = state.store.check("42", &client, &resource, Operation::Read);
        assert_eq!(
            unlock_target(&read, Operation::Read),
            Some(resource.clone())
        );
        let inspect = state
            .store
            .check("42", &client, &resource, Operation::Inspect);
        assert!(unlock_target(&inspect, Operation::Inspect).is_none());
        assert!(state.actions.is_empty());
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn new_discovery_suggestion_is_not_a_visibility_grant_and_old_records_stay_private() {
        let (mut state, path) = state();
        let root = File::open(&path).unwrap();
        let mut directory = crate::accounts::Directory::open(&root, false).unwrap();
        directory.register("7").unwrap();
        directory.register_connection("7", "legacy-alice").unwrap();
        state.store.set_visibility("7", "7", true, 0).unwrap();
        state
            .store
            .set_visibility("7", "7", false, state.store.revision())
            .unwrap();
        directory.register_with_discovery("7", true).unwrap();
        assert!(!directory.account("7").discovery_setup_pending);
        directory
            .register_connection_with_discovery("8", "new-bob", true)
            .unwrap();
        directory
            .register_connection_with_discovery("8", "new-alias", true)
            .unwrap();
        directory
            .register_connection_with_discovery("9", "public", true)
            .unwrap();
        directory.register_with_discovery("10", true).unwrap();
        assert!(directory.account("8").discovery_setup_pending);
        let current = directory.discoverable_names();
        assert_eq!(
            current,
            vec![
                ("7".into(), "legacy-alice".into()),
                ("8".into(), "new-bob".into())
            ]
        );
        assert!(!state.store.visible("7") && !state.store.visible("8"));
        directory.clear_discovery_pending("8").unwrap();
        directory.register_with_discovery("8", true).unwrap();
        assert!(!directory.account("8").discovery_setup_pending);
        state
            .store
            .set_visibility("8", "8", true, state.store.revision())
            .unwrap();
        let resource = Resource {
            owner: "8".into(),
            device: "fixture".into(),
            path: "/private".into(),
        };
        assert!(
            !state
                .store
                .check("7", &"a".repeat(64), &resource, Operation::Read)
                .allowed
        );
        state
            .store
            .set_visibility("8", "8", false, state.store.revision())
            .unwrap();
        drop(directory);
        let directory = crate::accounts::Directory::open(&root, true).unwrap();
        assert!(!directory.account("7").discovery_setup_pending);
        assert!(!directory.account("8").discovery_setup_pending);
        assert!(!state.store.visible("8"));
        drop(directory);
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn existing_grants_can_be_revoked_after_recipient_ban_or_deletion() {
        for deleted in [false, true] {
            let (mut state, path) = state();
            let root = File::open(&path).unwrap();
            let mut directory = crate::accounts::Directory::open(&root, false).unwrap();
            directory.register("7").unwrap();
            directory.register_connection("7", "alice").unwrap();
            let resource = action(0).resource;
            state
                .store
                .grant(
                    "42",
                    &resource,
                    Grant {
                        subject: "7".into(),
                        permissions: 5,
                        expires_at: 0,
                        permission_version: store::PERMISSION_VERSION,
                    },
                    0,
                )
                .unwrap();
            let mut request = action(state.store.revision());
            request.spec.kind = "revoke".into();
            request.spec.user = Some("alice".into());
            request.recipient = Some("7".into());
            let id = state.insert(request.clone()).unwrap();
            if deleted {
                directory.delete("7").unwrap();
            } else {
                directory.ban("7", true).unwrap();
            }
            assert!(directory.resolve_name("alice").is_none());
            let grants = state.store.view(&resource).grants;
            assert_eq!(
                revocation_recipient(&directory, &grants, "7"),
                Some("7".into())
            );
            let name = directory.account("7").name();
            assert_eq!(
                revocation_recipient(&directory, &grants, &name),
                Some("7".into())
            );
            assert!(revocation_recipient(&directory, &grants, "unrelated").is_none());
            assert!(recipient_snapshot_valid(&directory, &request));
            request.spec.kind = "grant".into();
            assert!(!recipient_snapshot_valid(&directory, &request));
            assert_eq!(
                complete(
                    &mut state,
                    &id,
                    "7",
                    &Submission {
                        csrf: "csrf".into(),
                        decision: "approve".into(),
                        ..Default::default()
                    }
                )
                .err(),
                Some(StatusCode::NOT_FOUND)
            );
            assert_eq!(
                complete(
                    &mut state,
                    &id,
                    "42",
                    &Submission {
                        csrf: "wrong".into(),
                        decision: "approve".into(),
                        ..Default::default()
                    }
                )
                .err(),
                Some(StatusCode::FORBIDDEN)
            );
            complete(
                &mut state,
                &id,
                "42",
                &Submission {
                    csrf: "csrf".into(),
                    decision: "approve".into(),
                    ..Default::default()
                },
            )
            .unwrap();
            assert!(state.store.view(&resource).grants.is_empty());
            assert!(
                complete(
                    &mut state,
                    &id,
                    "42",
                    &Submission {
                        csrf: "csrf".into(),
                        decision: "approve".into(),
                        ..Default::default()
                    }
                )
                .is_err()
            );
            drop(state);
            drop(directory);
            drop(root);
            std::fs::remove_dir_all(path).unwrap();
        }
    }
}
