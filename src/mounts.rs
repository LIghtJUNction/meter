//! The signed-in Google Drive-style personal root view of the account's SSMCP resources.
//! Each user gets one personal root `/` populated directly from their configured publisher
//! prefixes (`/<prefix>/<relative-mount>`). Underscore-prefixed top-level paths (`/_...`)
//! remain server-reserved namespaces (`/_users`, `/_shared`, `/_teams`).

use std::{fmt::Write as _, sync::Arc, time::Duration};

use axum::{
    Form, Router,
    extract::{RawQuery, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use reqwest::RequestBuilder;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{App, Result, manage::escape};

const PAGE: &str = "/account/mounts";
pub(super) const HOSTED_PAGE: &str = "/ssmcp/mounts";
const HOSTED_LOGIN: &str = "/ssmcp/mounts/login";
pub(super) const IDENTITY_FLOW: &str = "mount-browser";
const DEVICES: &str = "/_hosts";
const PROTOCOL: &str = "2025-11-25";
const SESSION: &str = "mcp-session-id";
const MAX_REPLY: usize = 8 * 1024 * 1024;

pub(super) fn client() -> Result<reqwest::Client> {
    Ok(crate::http_client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(4))
        .timeout(Duration::from_secs(10))
        .build()?)
}

const SPECIAL_COOKIE: &str = "ssmcp_hide_special";

pub(super) fn preferences_path(hosted: bool) -> &'static str {
    if hosted {
        "/ssmcp/mounts/preferences"
    } else {
        "/account/mounts/preferences"
    }
}

pub(super) fn hide_special_from_headers(headers: &HeaderMap) -> bool {
    for cookie in headers.get_all(header::COOKIE) {
        if let Ok(raw) = cookie.to_str() {
            for field in raw.split(';') {
                if let Some(value) = field.trim().strip_prefix("ssmcp_hide_special=") {
                    return value != "0";
                }
            }
        }
    }
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PreferencesForm {
    hide_special: Option<String>,
    return_to: Option<String>,
}

async fn save_preferences(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Form(form): Form<PreferencesForm>,
) -> Response {
    let hosted = app.hosted_admin();
    if app.subject(&headers).is_none() {
        let login = if hosted {
            HOSTED_LOGIN
        } else {
            crate::email_auth::login_path(&app)
        };
        return Redirect::to(login).into_response();
    }
    let hide = form.hide_special.as_deref() == Some("yes");
    let value = if hide { "1" } else { "0" };
    let target = match form.return_to.as_deref() {
        Some(path)
            if path.starts_with('/') && !path.starts_with("//") && !path.contains(['\r', '\n']) =>
        {
            path
        }
        _ => {
            if hosted {
                "/ssmcp/account/profile"
            } else {
                "/account/settings"
            }
        }
    };
    let secure = if app.settings.public_url.starts_with("https://") {
        "; Secure"
    } else {
        ""
    };
    let mut response = Redirect::to(target).into_response();
    let cookie = format!(
        "{SPECIAL_COOKIE}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=31536000{secure}"
    );
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        response.headers_mut().append(header::SET_COOKIE, val);
    }
    response
}

pub(super) fn routes(hosted: bool) -> Router<Arc<App>> {
    let (page, css) = if hosted {
        (HOSTED_PAGE, "/ssmcp/mounts.css")
    } else {
        (PAGE, "/account/mounts.css")
    };
    let router = Router::new()
        .route(page, get(browse))
        .route(preferences_path(hosted), post(save_preferences))
        .route(
            css,
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
                    include_str!("mounts.css"),
                )
            }),
        );
    if hosted {
        router.route(HOSTED_LOGIN, get(crate::mcp_oauth::mounts_login))
    } else {
        router
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    #[allow(dead_code)]
    layout: Option<String>,
    path: Option<String>,
    preview: Option<bool>,
    special: Option<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Tab {
    Resources,
    Shared,
    Users,
    Teams,
    Collaboration,
    Shares,
    Profile,
}

#[derive(Deserialize)]
struct Listing {
    path: String,
    entries: Vec<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    name: String,
    kind: Kind,
    mode: String,
    #[serde(rename = "modifiedAt")]
    modified_at: Option<i64>,
    size: Option<u64>,
    #[serde(default)]
    locked: bool,
    #[serde(default)]
    can_manage: bool,
    access_url: Option<String>,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Directory,
    File,
}

impl Entry {
    fn label(&self, l: crate::site::Locale) -> &'static str {
        match self.kind {
            Kind::Directory => l.pick("文件夹", "Folder"),
            Kind::File => l.pick("文件", "File"),
        }
    }
}

fn valid_mode(mode: &str) -> bool {
    mode.len() == 4
        && mode.starts_with('0')
        && mode.bytes().all(|digit| (b'0'..=b'7').contains(&digit))
}

enum Contents {
    Listing(Listing),
    Text(String),
}

#[derive(Clone, Copy)]
enum View {
    Directory,
    File,
}

enum BrowseError {
    Unavailable,
    Quota,
    DirectoryMissing,
    TextUnavailable,
    InvalidReply,
    HumanAction(String),
    Denied,
}

impl From<reqwest::Error> for BrowseError {
    fn from(_: reqwest::Error) -> Self {
        Self::Unavailable
    }
}

fn valid_segment(value: &str) -> bool {
    !matches!(value, "" | "." | "..")
        && !value
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\' | ':'))
}

fn shared_peer(name: &str) -> bool {
    name.len() <= 260
        && name
            .parse::<axum::http::uri::Authority>()
            .is_ok_and(|peer| {
                peer.as_str() == name && !name.contains('@') && !peer.host().is_empty()
            })
}

fn valid_path(path: &str) -> bool {
    if let Some(rest) = path.strip_prefix("/_shared/") {
        let mut parts = rest.split('/');
        return path.len() <= 4096
            && parts.next().is_some_and(shared_peer)
            && parts.all(valid_segment);
    }
    path.len() <= 4096
        && (path == "/"
            || path
                .strip_prefix('/')
                .is_some_and(|tail| tail.split('/').all(valid_segment)))
}

fn child(parent: &str, name: &str) -> String {
    format!("{}/{name}", parent.trim_end_matches('/'))
}

/// Convert a user-facing personal-root path (e.g. `/`, `/light`, `/light/transfers`)
/// or a server-reserved path (`/_users/...`, `/_shared/...`, `/_teams/...`, `/_hosts/...`)
/// into the canonical relay MCP path.
fn to_canonical(raw: Option<&str>) -> String {
    let trimmed = raw
        .map(|s| s.trim_end_matches('/'))
        .filter(|s| !s.is_empty());
    let Some(path) = trimmed else {
        return DEVICES.to_owned();
    };
    if path == "/" {
        return DEVICES.to_owned();
    }
    if path.starts_with("/_") {
        return path.to_owned();
    }
    if path.starts_with('/') {
        return format!("{DEVICES}{path}");
    }
    path.to_owned()
}

/// Convert a canonical relay MCP path back to the user's personal-root display path.
/// `/_hosts` -> `/`, `/_hosts/light/docs` -> `/light/docs`, server-reserved `/_...` unchanged.
fn to_display(canonical: &str) -> String {
    if canonical == DEVICES || canonical == "/" {
        return "/".to_owned();
    }
    if let Some(rest) = canonical.strip_prefix(DEVICES)
        && rest.starts_with('/')
    {
        return rest.to_owned();
    }
    canonical.to_owned()
}

fn link(page: &str, canonical: &str) -> String {
    link_opts(page, canonical, true)
}

fn link_opts(page: &str, canonical: &str, hide_special: bool) -> String {
    let display = to_display(canonical);
    let mut ser = form_urlencoded::Serializer::new(String::new());
    if display != "/" {
        ser.append_pair("path", &display);
    }
    if !hide_special {
        ser.append_pair("special", "1");
    }
    let query = ser.finish();
    if query.is_empty() {
        page.to_owned()
    } else {
        format!("{page}?{query}")
    }
}

fn is_special_entry(entry: &Entry) -> bool {
    entry.name.starts_with('_')
}

fn raw_link(page: &str, canonical: &str) -> String {
    if matches!(canonical, DEVICES | "/") {
        return page.to_owned();
    }
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("path", canonical)
        .finish();
    format!("{page}?{query}")
}

/// Browser link for a server-reserved directory (`/_shared`, `/_teams`, `/_users`).
pub(super) fn system_directory_link(page: &str, canonical: &str) -> String {
    link(page, canonical)
}

fn publisher_target(path: &str) -> Option<(&str, &str)> {
    if path == DEVICES {
        return Some(("", DEVICES));
    }
    let tail = path.strip_prefix("/_hosts/")?;
    let (name, _) = tail.split_once('/').unwrap_or((tail, ""));
    if name.len() > 64
        || name.starts_with('_')
        || !name
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return None;
    }
    let (mount, relative) = path.split_at("/_hosts/".len() + name.len());
    Some((mount, if relative.is_empty() { "/" } else { relative }))
}

fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if value >= 100.0 {
        format!("{value:.0} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

async fn browse(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let hosted = app
        .publisher_frontend
        .as_ref()
        .is_some_and(|frontend| frontend.hosts_mcp(&app));
    if hosted && app.publisher_frontend(&headers).is_none() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let page = if hosted { HOSTED_PAGE } else { PAGE };
    let Some(subject) = app.subject(&headers) else {
        let login = if hosted {
            HOSTED_LOGIN
        } else {
            crate::email_auth::login_path(&app)
        };
        return Redirect::to(login).into_response();
    };
    let Ok(query) = serde_urlencoded::from_str::<Query>(raw.as_deref().unwrap_or("")) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let canonical = to_canonical(query.path.as_deref());
    if !valid_path(&canonical) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let origin = &app.settings.public_url;
    let endpoint = format!("{origin}/mcp");
    let Ok(token) = crate::access::browser_token(&app, subject, &headers) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let view = if query.preview == Some(true) {
        View::File
    } else {
        View::Directory
    };
    let hide_special = match query.special {
        Some(1) => false,
        Some(0) => true,
        _ => hide_special_from_headers(&headers),
    };
    let mut contents = load(&app.mounts_client, &endpoint, &token, &canonical, view).await;
    // When the user unchecks "Hide special folders" at personal root `/`, surface
    // server-reserved `/_...` directories (excluding retired `/_host` and `/_hosts`).
    if !hide_special
        && matches!(view, View::Directory)
        && canonical == DEVICES
        && let Ok(Contents::Listing(ref mut list)) = contents
    {
        if let Ok(Contents::Listing(root_list)) =
            load(&app.mounts_client, &endpoint, &token, "/", View::Directory).await
        {
            for entry in root_list.entries {
                if entry.name.starts_with('_')
                    && entry.name != "_host"
                    && entry.name != "_hosts"
                    && !list
                        .entries
                        .iter()
                        .any(|existing| existing.name == entry.name)
                {
                    list.entries.push(entry);
                }
            }
        }
        for reserved in ["_users", "_teams", "_shared"] {
            if !list
                .entries
                .iter()
                .any(|existing| existing.name == reserved)
            {
                list.entries.push(Entry {
                    name: reserved.to_owned(),
                    kind: Kind::Directory,
                    mode: "0555".to_owned(),
                    modified_at: None,
                    size: None,
                    locked: false,
                    can_manage: false,
                    access_url: None,
                });
            }
        }
    }
    render_with_options(origin, page, &canonical, view, hide_special, contents)
}

/// Only the signed-in owner sees this selection. Reuse the normal permission-filtered listing.
pub(super) async fn selection(app: &App, token: &str, path: &str, action: &str) -> Option<String> {
    let l = crate::site::Locale::current();
    if !valid_path(path) || (path != DEVICES && publisher_target(path).is_none()) {
        return None;
    }
    let endpoint = format!("{}/mcp", app.settings.public_url);
    let Contents::Listing(list) = load(&app.mounts_client, &endpoint, token, path, View::Directory)
        .await
        .ok()?
    else {
        return None;
    };
    let mut html = String::from(l.pick(
        "<fieldset><legend>勾选本次授权的资源</legend>",
        "<fieldset><legend>Select resources for this grant</legend>",
    ));
    if path != DEVICES {
        let parent = path.rsplit_once('/')?.0;
        let _ = crate::ui_write!(
            l,
            html,
            r#"<p><a href="{}">上一级</a> · <code>{}</code></p>"#,
            r#"<p><a href="{}">Up one level</a> · <code>{}</code></p>"#,
            raw_link(action, parent),
            escape(&to_display(path))
        );
    }
    for entry in list.entries.iter().take(256) {
        if entry.name.starts_with('_') {
            continue;
        }
        let full = child(path, &entry.name);
        let label = escape(&entry.name);
        if path != DEVICES {
            let _ = write!(
                html,
                r#"<label><input type="checkbox" name="scope" value="{}"> {label} · {}</label>"#,
                escape(&full),
                entry.label(l)
            );
        }
        if entry.kind == Kind::Directory {
            let _ = crate::ui_write!(
                l,
                html,
                r#"<a href="{}">进入 {label}</a>"#,
                r#"<a href="{}">Open {label}</a>"#,
                raw_link(action, &full)
            );
        }
    }
    html.push_str("</fieldset>");
    Some(html)
}

async fn load(
    client: &reqwest::Client,
    endpoint: &str,
    token: &str,
    path: &str,
    view: View,
) -> std::result::Result<Contents, BrowseError> {
    let post = |body: Value| {
        client
            .post(endpoint)
            .bearer_auth(token)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream")
            .body(body.to_string())
    };
    let initialized = post(json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {
            "protocolVersion": PROTOCOL, "capabilities": {},
            "clientInfo": {"name": "meter", "version": env!("CARGO_PKG_VERSION")}
        }
    }))
    .send()
    .await?;
    check_status(&initialized)?;
    let session = initialized
        .headers()
        .get(SESSION)
        .filter(|value| !value.is_empty() && value.as_bytes().iter().all(u8::is_ascii_graphic))
        .cloned()
        .ok_or(BrowseError::InvalidReply)?;

    let listing = async {
        let info = rpc_result(initialized, 1).await?;
        if info["serverInfo"]["name"] != "ssmcp-filesystem" {
            return Err(BrowseError::InvalidReply);
        }
        let version = info["protocolVersion"]
            .as_str()
            .filter(|v| matches!(*v, PROTOCOL | "2025-06-18" | "2025-03-26"))
            .ok_or(BrowseError::InvalidReply)?;
        let session_post = |body| -> RequestBuilder {
            post(body)
                .header(SESSION, &session)
                .header("mcp-protocol-version", version)
        };
        let ready = session_post(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
            .send()
            .await?;
        check_status(&ready)?;
        let arguments = json!({"path": path});
        let command = match view {
            View::Directory => format!("ls {arguments}"),
            View::File => format!("read {arguments}"),
        };
        let response = session_post(json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "shell", "arguments": {"command": command}}
        }))
        .send()
        .await?;
        let mut value = rpc_result(response, 2).await?;
        if value["isError"] == true {
            if value["structuredContent"]["status"] == "human_action_required"
                && let Some(url) = value["structuredContent"]["url"]
                    .as_str()
                    .filter(|url| human_action_url(endpoint, url))
            {
                return Err(BrowseError::HumanAction(url.to_owned()));
            }
            if matches!(
                value["structuredContent"]["status"].as_str(),
                Some("permission_denied" | "access_denied")
            ) || value["content"][0]["text"].as_str() == Some("Permission denied")
            {
                return Err(BrowseError::Denied);
            }
            return Err(match view {
                View::File => BrowseError::TextUnavailable,
                View::Directory
                    if matches!(
                        value["content"][0]["text"].as_str(),
                        Some("file not found" | "not a directory")
                    ) =>
                {
                    BrowseError::DirectoryMissing
                }
                View::Directory => BrowseError::InvalidReply,
            });
        }
        let mut structured = value["structuredContent"].take();
        if let View::File = view {
            if structured["path"] != path {
                return Err(BrowseError::InvalidReply);
            }
            return structured["text"]
                .take()
                .as_str()
                .map(|text| Contents::Text(text.to_owned()))
                .ok_or(BrowseError::InvalidReply);
        }
        let mut listing: Listing =
            serde_json::from_value(structured).map_err(|_| BrowseError::InvalidReply)?;
        if listing.path != path
            || !listing.entries.iter().all(|entry| {
                (valid_segment(&entry.name) || (path == "/_shared" && shared_peer(&entry.name)))
                    && valid_mode(&entry.mode)
            })
        {
            return Err(BrowseError::InvalidReply);
        }
        listing.entries.sort_by(|a, b| {
            (a.kind != Kind::Directory, &a.name).cmp(&(b.kind != Kind::Directory, &b.name))
        });
        Ok(Contents::Listing(listing))
    }
    .await;

    let _ = client
        .delete(endpoint)
        .bearer_auth(token)
        .header(SESSION, session)
        .header("mcp-protocol-version", PROTOCOL)
        .timeout(Duration::from_secs(2))
        .send()
        .await;
    listing
}

fn human_action_url(endpoint: &str, action: &str) -> bool {
    let (Ok(endpoint), Ok(action)) = (reqwest::Url::parse(endpoint), reqwest::Url::parse(action))
    else {
        return false;
    };
    endpoint.origin() == action.origin()
        && (action.path().starts_with("/_/actions/")
            || action.path().starts_with("/ssmcp/_/actions/"))
        && action.username().is_empty()
        && action.password().is_none()
}

fn check_status(response: &reqwest::Response) -> std::result::Result<(), BrowseError> {
    match response.status() {
        status if status.is_success() => Ok(()),
        StatusCode::PAYMENT_REQUIRED => Err(BrowseError::Quota),
        StatusCode::FORBIDDEN => Err(BrowseError::Denied),
        StatusCode::NOT_FOUND | StatusCode::SERVICE_UNAVAILABLE => Err(BrowseError::Unavailable),
        _ => Err(BrowseError::InvalidReply),
    }
}

async fn rpc_result(
    mut response: reqwest::Response,
    id: u64,
) -> std::result::Result<Value, BrowseError> {
    check_status(&response)?;
    let mut data = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if data.len() + chunk.len() > MAX_REPLY {
            return Err(BrowseError::InvalidReply);
        }
        data.extend_from_slice(&chunk);
    }
    let mut message: Value =
        serde_json::from_slice(&data).map_err(|_| BrowseError::InvalidReply)?;
    if message["jsonrpc"] != "2.0" || message["id"] != id || !message["result"].is_object() {
        return Err(BrowseError::InvalidReply);
    }
    Ok(message["result"].take())
}

fn preview_link(page: &str, canonical: &str, show_special: bool) -> String {
    let base = link_opts(page, canonical, show_special);
    if base.contains('?') {
        format!("{base}&amp;preview=true")
    } else {
        format!("{base}?preview=true")
    }
}

fn modified_time(seconds: Option<i64>) -> String {
    let Some(stamp) =
        seconds.and_then(|seconds| time::OffsetDateTime::from_unix_timestamp(seconds).ok())
    else {
        return "—".to_owned();
    };
    format!(
        "{} {:02}:{:02} UTC",
        stamp.date(),
        stamp.hour(),
        stamp.minute()
    )
}

fn user_device_label<'a>(parent: &str, segment: &'a str) -> Option<&'a str> {
    let user = parent.strip_prefix("/_users/")?;
    (!user.is_empty() && !user.contains('/'))
        .then(|| segment.strip_prefix('~'))
        .flatten()
        .filter(|name| !name.is_empty())
}

fn push_breadcrumbs(html: &mut String, canonical: &str, page: &str, hide_special: bool) {
    let display = to_display(canonical);
    if display == "/" {
        html.push_str(r#"<span aria-current="page">/</span>"#);
        return;
    }
    let _ = write!(
        html,
        r#"<a href="{}">/</a>"#,
        escape(&link_opts(page, DEVICES, hide_special))
    );
    let mut built_canonical = if canonical.starts_with("/_hosts/") {
        DEVICES.to_owned()
    } else {
        String::new()
    };
    let tail = display.trim_start_matches('/');
    let mut parts = tail.split('/').enumerate().peekable();
    while let Some((idx, part)) = parts.next() {
        let label = escape(part);
        built_canonical = child(&built_canonical, part);
        if idx > 0 {
            html.push_str(r#"<span aria-hidden="true">/</span>"#);
        }
        if parts.peek().is_none() {
            let _ = write!(html, r#"<span aria-current="page">{label}</span>"#);
        } else {
            let _ = write!(
                html,
                r#"<a href="{}">{label}</a>"#,
                escape(&link_opts(page, &built_canonical, hide_special))
            );
        }
    }
}

// Official Lucide Icons (MIT) monochrome 24x24 SVG paths, matching the host console aesthetic under strict CSP.
const ICON_DRIVE: &str = r#"<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/></svg>"#;
const ICON_SHARED: &str = r#"<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>"#;
const ICON_USERS: &str = r#"<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>"#;
const ICON_TEAMS: &str = r#"<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><rect width="7" height="7" x="3" y="3" rx="1"/><rect width="7" height="7" x="14" y="3" rx="1"/><rect width="7" height="7" x="14" y="14" rx="1"/><rect width="7" height="7" x="3" y="14" rx="1"/></svg>"#;
const ICON_INBOX: &str = r#"<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9"/><path d="M10.3 21a1.94 1.94 0 0 0 3.4 0"/></svg>"#;
const ICON_LINK: &str = r#"<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg>"#;
const ICON_GLOBE: &str = r#"<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/><path d="M2 12h20"/></svg>"#;
const ICON_HOST: &str = r#"<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><rect width="20" height="14" x="2" y="3" rx="2"/><line x1="8" x2="16" y1="21" y2="21"/><line x1="12" x2="12" y1="17" y2="21"/></svg>"#;
const ICON_FILE: &str = r#"<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/><path d="M10 9H8"/><path d="M16 13H8"/><path d="M16 17H8"/></svg>"#;
const ICON_LOCK: &str = r#"<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>"#;

pub(super) fn shell(page: &str, active_tab: Tab, inner: &str) -> String {
    let l = crate::site::Locale::current();
    let srv_prefix = if page == HOSTED_PAGE {
        "/ssmcp/srv"
    } else {
        "/srv"
    };
    let account_prefix = if page == HOSTED_PAGE {
        "/ssmcp/account"
    } else {
        "/account"
    };
    let active = |tab: Tab| {
        if tab == active_tab {
            r#" aria-current="page""#
        } else {
            ""
        }
    };
    let mut html = String::with_capacity(inner.len() + 2048);
    let _ = write!(
        html,
        r#"<h1>{}</h1><div class="drive-shell"><aside class="drive-sidebar" aria-label="{}">"#,
        l.pick("我的资源", "My Resources"),
        l.pick("资源导航", "Resource navigation")
    );
    let _ = write!(
        html,
        r#"<a class="drive-nav-item"{} href="{}">{ICON_DRIVE}<span>{}</span></a>"#,
        active(Tab::Resources),
        escape(page),
        l.pick("我的资源", "My Resources")
    );
    let _ = write!(
        html,
        r#"<a class="drive-nav-item"{} href="{}">{ICON_SHARED}<span>{}</span></a>"#,
        active(Tab::Shared),
        escape(&link(page, "/_shared")),
        l.pick("与我共享", "Shared with me")
    );
    let _ = write!(
        html,
        r#"<a class="drive-nav-item"{} href="{}">{ICON_USERS}<span>{}</span></a>"#,
        active(Tab::Users),
        escape(&link(page, "/_users")),
        l.pick("用户目录", "Users")
    );
    let _ = write!(
        html,
        r#"<a class="drive-nav-item"{} href="{}">{ICON_TEAMS}<span>{}</span></a>"#,
        active(Tab::Teams),
        escape(&link(page, "/_teams")),
        l.pick("团队空间", "Teams")
    );
    html.push_str(r#"<div class="drive-nav-sep" role="separator"></div>"#);
    let _ = write!(
        html,
        r#"<a class="drive-nav-item"{} href="{srv_prefix}/collaboration">{ICON_INBOX}<span>{}</span></a>"#,
        active(Tab::Collaboration),
        l.pick("协作审批", "Collaboration")
    );
    let _ = write!(
        html,
        r#"<a class="drive-nav-item"{} href="{srv_prefix}/shares">{ICON_LINK}<span>{}</span></a>"#,
        active(Tab::Shares),
        l.pick("我的分享", "My shares")
    );
    let _ = write!(
        html,
        r#"<a class="drive-nav-item"{} href="{account_prefix}/profile">{ICON_GLOBE}<span>{}</span></a>"#,
        active(Tab::Profile),
        l.pick("可见性设置", "Visibility")
    );
    html.push_str(r#"</aside>"#);
    let _ = write!(
        html,
        r#"<div class="browser" aria-label="{}" role="region">{inner}</div></div>"#,
        l.pick("资源工作区", "Resource workspace")
    );
    html
}

#[cfg(test)]
fn render(
    origin: &str,
    page: &str,
    path: &str,
    view: View,
    contents: std::result::Result<Contents, BrowseError>,
) -> Response {
    render_with_options(origin, page, path, view, true, contents)
}

fn render_with_options(
    origin: &str,
    page: &str,
    path: &str,
    view: View,
    hide_special: bool,
    contents: std::result::Result<Contents, BrowseError>,
) -> Response {
    let l = crate::site::Locale::current();
    let display = to_display(path);
    let current = if matches!(view, View::File) {
        preview_link(page, path, hide_special)
    } else {
        escape(&link_opts(page, path, hide_special))
    };
    let parent_canonical = if path == DEVICES || path == "/" {
        DEVICES.to_owned()
    } else if let Some(rest) = path.strip_prefix("/_hosts/") {
        match rest.rsplit_once('/') {
            Some((parent, _)) => format!("/_hosts/{parent}"),
            None => DEVICES.to_owned(),
        }
    } else {
        match path.rsplit_once('/') {
            Some(("", _)) | None => DEVICES.to_owned(),
            Some((parent, _)) => parent.to_owned(),
        }
    };

    let access_prefix = if page == HOSTED_PAGE {
        "/ssmcp/_"
    } else {
        "/_"
    };
    let srv_prefix = if page == HOSTED_PAGE {
        "/ssmcp/srv"
    } else {
        "/srv"
    };
    let account_prefix = if page == HOSTED_PAGE {
        "/ssmcp/account"
    } else {
        "/account"
    };

    let active_tab = if path == "/_shared" || path.starts_with("/_shared/") {
        Tab::Shared
    } else if path == "/_users" || path.starts_with("/_users/") {
        Tab::Users
    } else if path == "/_teams" || path.starts_with("/_teams/") {
        Tab::Teams
    } else {
        Tab::Resources
    };

    let mut html = String::with_capacity(4096);
    let _ = write!(
        html,
        r#"<div class="toolbar"><nav aria-label="{}">"#,
        l.pick("当前路径", "Current path")
    );
    push_breadcrumbs(&mut html, path, page, hide_special);
    html.push_str(r#"</nav><div class="actions">"#);
    if display != "/" {
        let _ = write!(
            html,
            r#"<a href="{}">{}</a>"#,
            escape(&link_opts(page, &parent_canonical, hide_special)),
            l.pick("上一级", "Up")
        );
    }
    let _ = write!(
        html,
        r#"<a href="{current}">{}</a>"#,
        l.pick("刷新", "Refresh")
    );
    html.push_str(r#"</div></div>"#);

    let (status, message) = match contents {
        Ok(Contents::Text(text)) => {
            let _ = write!(html, r#"<pre class="preview"><code>{}</code></pre>"#, escape(&text));
            (StatusCode::OK, "")
        }
        Ok(Contents::Listing(listing)) if listing.entries.is_empty() && path == DEVICES => (
            StatusCode::OK,
            l.pick(
                "暂无在线挂载前缀。在设备配置中设置 prefix = \"/<名称>\" 与 [mounts] 后即可在此浏览。",
                "No online prefixes yet. Configure prefix = \"/<name>\" and [mounts] on a device to see them here.",
            ),
        ),
        Ok(Contents::Listing(listing)) if listing.entries.is_empty() => (
            StatusCode::OK,
            l.pick("此文件夹为空。", "This folder is empty."),
        ),
        Ok(Contents::Listing(listing)) => {
            let total_entries = listing.entries.len();
            let visible_entries: Vec<Entry> = listing
                .entries
                .into_iter()
                .filter(|entry| entry.name != "_host" && entry.name != "_hosts")
                .filter(|entry| !hide_special || !is_special_entry(entry))
                .collect();
            let hidden_count = total_entries.saturating_sub(visible_entries.len());
            let count = visible_entries.len();
            let hidden_note = if hidden_count > 0 {
                format!(
                    " · {} {hidden_count} {}",
                    l.pick("已隐藏", "Hidden"),
                    l.pick("个下划线特殊项", "underscore items")
                )
            } else {
                String::new()
            };
            let summary = if path == DEVICES {
                format!(
                    "{count} {}{hidden_note}",
                    l.pick(
                        "个已挂载前缀 · 点击直接浏览挂载内容",
                        "mounted prefixes · Open a prefix to browse resources"
                    )
                )
            } else {
                format!("{count} {}{hidden_note}", l.pick("项", "items"))
            };
            let _ = write!(html, r#"<p class="summary">{summary}</p>"#);
            if visible_entries.is_empty() {
                let _ = write!(
                    html,
                    r#"<p class="status">{}</p>"#,
                    l.pick(
                        "当前目录仅包含下划线开头的特殊文件夹，取消勾选「隐藏特殊文件夹」即可查看。",
                        "Only underscore-prefixed special folders exist here. Uncheck “Hide special folders” to view them."
                    )
                );
                (StatusCode::OK, "")
            } else {
                html.push_str(l.pick(
                    r#"<table role="table"><thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">名称</th><th role="columnheader" scope="col">类型</th><th role="columnheader" scope="col">修改时间</th><th role="columnheader" scope="col">权限</th><th role="columnheader" scope="col">大小</th></tr></thead><tbody role="rowgroup">"#,
                    r#"<table role="table"><thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">Name</th><th role="columnheader" scope="col">Type</th><th role="columnheader" scope="col">Modified</th><th role="columnheader" scope="col">Permissions</th><th role="columnheader" scope="col">Size</th></tr></thead><tbody role="rowgroup">"#,
                ));
                for entry in visible_entries {
                    if entry.name == "_host" {
                        continue;
                    }
                    let is_root_special = path == DEVICES && entry.name.starts_with('_');
                    let target = if is_root_special {
                        format!("/{}", entry.name)
                    } else {
                        child(path, &entry.name)
                    };
                    let device_label = (entry.kind == Kind::Directory)
                        .then(|| user_device_label(path, &entry.name))
                        .flatten();
                    let display_name = if let Some(label) = device_label {
                        label
                    } else if path.starts_with("/_shared/") && path.matches('/').count() == 2 {
                        entry
                            .name
                            .rsplit_once('~')
                            .map_or(entry.name.as_str(), |(label, _)| label)
                    } else {
                        &entry.name
                    };
                    let escaped_name = if path == DEVICES {
                        format!("/{}", escape(display_name))
                    } else {
                        escape(display_name)
                    };
                    let label = if is_root_special {
                        l.pick("系统保留", "Reserved")
                    } else if path == DEVICES {
                        l.pick("前缀根", "Prefix")
                    } else if device_label.is_some() {
                        l.pick("前缀", "Prefix")
                    } else {
                        entry.label(l)
                    };
                    let modified = modified_time(entry.modified_at);
                    let permissions = escape(&entry.mode);
                    let detail = entry
                        .size
                        .map_or_else(|| "—".to_owned(), human_size);
                    let empty_modified = modified == "—";
                    let empty_detail = entry.size.is_none();
                    let icon = if is_root_special {
                        ICON_DRIVE
                    } else if path == DEVICES {
                        ICON_HOST
                    } else if entry.kind == Kind::Directory {
                        ICON_DRIVE
                    } else {
                        ICON_FILE
                    };
                    let name = match entry.kind {
                        Kind::Directory if valid_path(&target) => {
                            format!(
                                r#"<a class="entry-name" href="{}"><span class="mark" aria-hidden="true">{icon}</span><span>{escaped_name}</span></a>"#,
                                escape(&link_opts(page, &target, hide_special))
                            )
                        }
                        Kind::File if valid_path(&target) => {
                            format!(
                                r#"<a class="entry-name" href="{}"><span class="mark" aria-hidden="true">{icon}</span><span>{escaped_name}</span></a>"#,
                                preview_link(page, &target, hide_special)
                            )
                        }
                        _ => format!(
                            r#"<span class="entry-name"><span class="mark" aria-hidden="true">{icon}</span><span>{escaped_name}</span></span>"#
                        ),
                    };
                    let access = entry
                        .access_url
                        .as_deref()
                        .filter(|url| url.starts_with(&format!("{origin}{access_prefix}/resource?")))
                        .map(|url| {
                            let (title, mark) = if entry.locked {
                                (
                                    l.pick("资源已锁定，点击解锁或管理分享与权限", "Resource locked; unlock or manage share & access"),
                                    format!(r#"{ICON_LOCK}<span>{}</span>"#, l.pick("已锁定", "Locked")),
                                )
                            } else if entry.can_manage {
                                (
                                    l.pick("设置该文件或文件夹的分享与权限", "Share and manage permissions for this item"),
                                    format!(r#"<span>{}</span>"#, l.pick("分享与权限", "Share & access")),
                                )
                            } else {
                                (
                                    l.pick("查看访问权限", "View access permissions"),
                                    format!(r#"<span>{}</span>"#, l.pick("权限", "Permissions")),
                                )
                            };
                            let projected = url
                                .strip_prefix(&format!("{origin}{access_prefix}/resource?"))
                                .map(|query| format!("{origin}{account_prefix}/resource?{query}"))
                                .unwrap_or_else(|| url.to_owned());
                            format!(
                                r#"<a class="row-action" href="{}" aria-label="{title}" title="{title}">{mark}</a>"#,
                                escape(&projected)
                            )
                        })
                        .unwrap_or_else(|| {
                            if entry.locked {
                                format!(
                                    r#"<span class="lock-control" aria-label="{}">{ICON_LOCK}</span>"#,
                                    l.pick("已锁定", "Locked")
                                )
                            } else {
                                String::new()
                            }
                        });
                    let collaboration = if target.starts_with("/_users/") {
                        crate::ui_format!(
                            l,
                            r#"<a class="row-action" href="{}">申请</a>"#,
                            r#"<a class="row-action" href="{}">Request</a>"#,
                            escape(&raw_link(&format!("{srv_prefix}/collaboration"), &target))
                        )
                    } else if target.starts_with("/_hosts/") && access.is_empty() {
                        crate::ui_format!(
                            l,
                            r#"<a class="row-action" href="{}">共享</a>"#,
                            r#"<a class="row-action" href="{}">Share</a>"#,
                            escape(&raw_link(&format!("{srv_prefix}/collaboration"), &target))
                        )
                    } else {
                        String::new()
                    };
                    let _ = crate::ui_write!(
                        l,
                        html,
                        r#"<tr role="row"><td role="cell"><div class="entry-heading">{name}{access}{collaboration}</div></td><td role="cell">{label}</td><td role="cell" data-empty="{empty_modified}"><span class="cell-label" aria-hidden="true">修改时间</span>{modified}</td><td role="cell" data-empty="false"><span class="cell-label" aria-hidden="true">权限</span>{permissions}</td><td role="cell" data-empty="{empty_detail}"><code>{detail}</code></td></tr>"#,
                        r#"<tr role="row"><td role="cell"><div class="entry-heading">{name}{access}{collaboration}</div></td><td role="cell">{label}</td><td role="cell" data-empty="{empty_modified}"><span class="cell-label" aria-hidden="true">Modified</span>{modified}</td><td role="cell" data-empty="false"><span class="cell-label" aria-hidden="true">Permissions</span>{permissions}</td><td role="cell" data-empty="{empty_detail}"><code>{detail}</code></td></tr>"#
                    );
                }
                html.push_str("</tbody></table>");
                (StatusCode::OK, "")
            }
        }
        Err(BrowseError::HumanAction(url)) => {
            let projected = url
                .strip_prefix(&format!("{origin}{access_prefix}/actions/"))
                .map(|id| format!("{origin}{account_prefix}/actions/{id}"))
                .unwrap_or(url);
            let _ = crate::ui_write!(
                l,
                html,
                r#"<section class="status"><p>资源已锁定。请在本站输入口令，完成后返回并刷新。</p><p><a class="button" href="{}">打开解锁页面</a></p></section>"#,
                r#"<section class="status"><p>Resource locked. Enter the password on this site, then return and refresh.</p><p><a class="button" href="{}">Open unlock page</a></p></section>"#,
                escape(&projected)
            );
            (StatusCode::OK, "")
        }
        Err(BrowseError::Denied) => {
            if path.starts_with("/_users/") {
                let href = escape(&raw_link(&format!("{srv_prefix}/collaboration"), path));
                let _ = crate::ui_write!(
                    l,
                    html,
                    r#"<p class="status"><a href="{href}">申请访问权限</a></p>"#,
                    r#"<p class="status"><a href="{href}">Request access</a></p>"#
                );
            }
            (
                StatusCode::FORBIDDEN,
                l.pick(
                    "此资源未授权访问。",
                    "Access to this resource is not authorized.",
                ),
            )
        }
        Err(BrowseError::TextUnavailable) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            l.pick(
                "无法预览此文件。仅支持不超过 256 KiB 的 UTF-8 文本。",
                "Cannot preview this file. Only UTF-8 text up to 256 KiB is supported.",
            ),
        ),
        Err(BrowseError::Quota) => (
            StatusCode::PAYMENT_REQUIRED,
            l.pick("流量额度不足。", "Insufficient traffic quota."),
        ),
        Err(BrowseError::DirectoryMissing) => (
            StatusCode::NOT_FOUND,
            l.pick(
                "文件夹不存在或设备已离线。",
                "Folder not found or publisher is offline.",
            ),
        ),
        Err(BrowseError::Unavailable) => (
            StatusCode::SERVICE_UNAVAILABLE,
            l.pick(
                "暂时无法读取挂载目录。请稍后刷新。",
                "Cannot read mounts right now. Refresh later.",
            ),
        ),
        Err(BrowseError::InvalidReply) => (
            StatusCode::BAD_GATEWAY,
            l.pick(
                "接收端未返回可识别的挂载目录。",
                "The receiver returned an unrecognized directory listing.",
            ),
        ),
    };
    if !message.is_empty() {
        let _ = write!(html, r#"<p class="status">{message}</p>"#);
    }
    let page_html = shell(page, active_tab, &html);
    (
        status,
        crate::site::document(
            l.pick("我的资源", "My Resources"),
            if page == HOSTED_PAGE {
                crate::site::Layout::HostedMounts
            } else {
                crate::site::Layout::Mounts
            },
            &page_html,
        ),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::{
        BrowseError, Contents, DEVICES, PROTOCOL, SESSION, View, client, load, publisher_target,
        render, to_canonical, to_display,
    };
    use axum::{
        Json, Router,
        body::to_bytes,
        extract::State,
        http::{HeaderMap, StatusCode, header},
        response::{IntoResponse, Response},
        routing::post,
    };
    use serde_json::{Value, json};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::net::TcpListener;

    const ID: &str = "aabbccdd00112233aabbccdd00112233";
    const FILE: &str = "/文档/<draft>.txt";
    const TOOL: &str = "/codex/search";

    async fn receiver(
        State(session): State<&'static str>,
        headers: HeaderMap,
        Json(message): Json<Value>,
    ) -> Response {
        assert_eq!(headers[header::AUTHORIZATION], "Bearer browser-account");
        let result = match message["method"].as_str() {
            Some("initialize") => {
                assert!(!headers.contains_key(SESSION));
                return (
                    [(SESSION, session)],
                    Json(json!({"jsonrpc":"2.0","id":1,"result":{
                        "protocolVersion": PROTOCOL, "serverInfo": {"name": "ssmcp-filesystem"}
                    }})),
                )
                    .into_response();
            }
            Some(method) => {
                assert_eq!(headers[SESSION], session);
                assert_eq!(headers["mcp-protocol-version"], PROTOCOL);
                if method == "notifications/initialized" {
                    return StatusCode::ACCEPTED.into_response();
                }
                assert_eq!(method, "tools/call");
                assert_eq!(message["params"]["name"], "shell");
                let command = message["params"]["arguments"]["command"].as_str().unwrap();
                let (verb, arguments) = command.split_once(' ').unwrap();
                let arguments: Value = serde_json::from_str(arguments).unwrap();
                let path = arguments["path"].as_str().unwrap();
                assert_eq!(arguments, json!({"path":path}));
                match (verb, path) {
                    ("ls", DEVICES) => json!({"path":DEVICES,"entries":[
                        {"name":"light","kind":"directory","mode":"0555"}
                    ]}),
                    ("ls", "/") => json!({"path":"/","entries":[
                        {"name":"codex","kind":"directory","mode":"0555"},
                        {"name":"bin","kind":"directory","mode":"0755"},
                        {"name":"skills","kind":"directory","mode":"0555"}
                    ]}),
                    ("ls", "/skills") => json!({"path":"/skills","entries":[
                        {"name":"example-skill","kind":"directory","mode":"0555"}
                    ]}),
                    ("ls", "/文档") => json!({"path":"/文档","entries":[
                        {"name":"<draft>.txt","kind":"file","mode":"0600","modifiedAt":1700000000,"size":14},
                        {"name":"sub","kind":"directory","mode":"0755"}
                    ]}),
                    ("ls", "/invalid-mode") => json!({"path":path,"entries":[
                        {"name":"invalid","kind":"file","mode":"rwx"}
                    ]}),
                    ("ls", "/invalid-kind") => json!({"path":path,"entries":[
                        {"name":"invalid","kind":"mcp","mode":"0500"}
                    ]}),
                    ("ls", "/missing-mode") => json!({"path":path,"entries":[
                        {"name":"invalid","kind":"file"}
                    ]}),
                    ("ls", "/locked" | "/external-action" | "/denied") => {
                        let status = if path == "/denied" {
                            json!({"status":"permission_denied"})
                        } else {
                            let url = if path == "/locked" {
                                format!(
                                    "http://{}/_/actions/fixture",
                                    headers[header::HOST].to_str().unwrap()
                                )
                            } else {
                                "https://untrusted.example/_/actions/fixture".to_owned()
                            };
                            json!({"status":"human_action_required","url":url})
                        };
                        return Json(json!({"jsonrpc":"2.0","id":2,"result":{
                            "isError":true,"structuredContent":status
                        }}))
                        .into_response();
                    }
                    ("read", FILE) => json!({"path":FILE,"text":"<script>escaped</script>"}),
                    ("read", TOOL) => json!({"path":TOOL,"text":json!({
                        "name":"search","description":"Search files","inputSchema":{"type":"object"}
                    }).to_string()}),
                    _ => panic!("unexpected browser command: {command}"),
                }
            }
            None => panic!("missing RPC method"),
        };
        Json(json!({"jsonrpc":"2.0","id":2,"result":{"structuredContent":result}})).into_response()
    }

    async fn html(response: Response) -> String {
        assert_eq!(response.status(), StatusCode::OK);
        let data = to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("HTML body");
        String::from_utf8(data.to_vec()).expect("UTF-8 HTML")
    }

    #[test]
    fn personal_root_maps_prefixes_cleanly_and_preserves_underscore_reserved_paths() {
        assert_eq!(to_canonical(None), "/_hosts");
        assert_eq!(to_canonical(Some("/")), "/_hosts");
        assert_eq!(to_canonical(Some("/light")), "/_hosts/light");
        assert_eq!(
            to_canonical(Some("/light/transfers")),
            "/_hosts/light/transfers"
        );
        assert_eq!(
            to_canonical(Some("/_hosts/light/transfers")),
            "/_hosts/light/transfers"
        );
        assert_eq!(to_canonical(Some("/_users/alice")), "/_users/alice");
        assert_eq!(to_canonical(Some("/_shared")), "/_shared");
        assert_eq!(to_canonical(Some("/_teams/studio")), "/_teams/studio");

        assert_eq!(to_display("/_hosts"), "/");
        assert_eq!(to_display("/"), "/");
        assert_eq!(to_display("/_hosts/light"), "/light");
        assert_eq!(to_display("/_hosts/light/transfers"), "/light/transfers");
        assert_eq!(to_display("/_shared"), "/_shared");
        assert_eq!(to_display("/_users/alice"), "/_users/alice");

        assert_eq!(publisher_target(DEVICES), Some(("", DEVICES)));
        assert_eq!(
            publisher_target("/_hosts/light"),
            Some(("/_hosts/light", "/"))
        );
        assert_eq!(publisher_target("/_hosts/_reserved"), None);
    }

    #[tokio::test]
    async fn drive_root_renders_prefixes_without_fhs_or_legacy_layout() {
        for (origin, page) in [
            ("https://standalone.example", super::PAGE),
            ("https://api.example", super::HOSTED_PAGE),
        ] {
            let devices: super::Listing = serde_json::from_value(json!({
                "path": DEVICES,
                "entries": [
                    {"name":"light","kind":"directory","mode":"0555"},
                    {"name":"phk110","kind":"directory","mode":"0555"}
                ]
            }))
            .unwrap();
            let document = html(render(
                origin,
                page,
                DEVICES,
                View::Directory,
                Ok(Contents::Listing(devices)),
            ))
            .await;
            assert!(document.contains("2 个已挂载前缀"));
            assert!(document.contains(">/light</span>"));
            assert!(document.contains(&format!(r#"href="{page}?path=%2Flight""#)));
            assert!(document.contains(&format!(r#"href="{page}?path=%2Fphk110""#)));
            assert!(!document.contains("旧布局"));
            assert!(!document.contains("layout=fhs"));
            assert!(!document.contains("layout=legacy"));
            assert!(!document.contains("设备规则"));
            assert!(!document.contains("AGENTS.md"));
            if page == super::HOSTED_PAGE {
                assert!(!document.contains(r#"href="/account"#));
                assert!(document.contains(r#"href="/ssmcp/mounts.css""#));
            }
        }
    }

    #[tokio::test]
    async fn browses_files_and_directories_with_a_closed_rpc_session() {
        let deletes = Arc::new(AtomicUsize::new(0));
        let observed = deletes.clone();
        let router = Router::new()
            .route(
                "/mcp",
                post(receiver).delete(move |headers: HeaderMap| {
                    let observed = observed.clone();
                    async move {
                        assert_eq!(headers[SESSION], ID);
                        observed.fetch_add(1, Ordering::Relaxed);
                        StatusCode::NO_CONTENT
                    }
                }),
            )
            .with_state(ID);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/mcp", listener.local_addr().unwrap());
        let server = tokio::spawn(async { axum::serve(listener, router).await });
        let client = client().unwrap();

        let devices = load(
            &client,
            &endpoint,
            "browser-account",
            DEVICES,
            View::Directory,
        )
        .await;
        let devices = html(render(
            "https://test.example",
            super::PAGE,
            DEVICES,
            View::Directory,
            devices,
        ))
        .await;
        assert!(devices.contains(r#"href="/account/mounts?path=%2Flight""#));

        let list = load(
            &client,
            &endpoint,
            "browser-account",
            "/文档",
            View::Directory,
        )
        .await;
        let directory = html(render(
            "https://test.example",
            super::PAGE,
            "/_hosts/light/文档",
            View::Directory,
            list,
        ))
        .await;
        assert!(directory.find(">sub</span></a>") < directory.find("&lt;draft&gt;.txt</span></a>"));
        assert!(directory.contains("&amp;preview=true"));
        assert!(directory.contains("0600"));
        assert!(!directory.contains("<draft>"));

        let preview = load(&client, &endpoint, "browser-account", FILE, View::File).await;
        let file = html(render(
            "https://test.example",
            super::PAGE,
            FILE,
            View::File,
            preview,
        ))
        .await;
        assert!(file.contains("&lt;script&gt;escaped&lt;/script&gt;"));
        assert!(!file.contains("<script>"));

        let locked = load(
            &client,
            &endpoint,
            "browser-account",
            "/locked",
            View::Directory,
        )
        .await;
        assert!(matches!(&locked, Err(BrowseError::HumanAction(_))));

        let denied = load(
            &client,
            &endpoint,
            "browser-account",
            "/denied",
            View::Directory,
        )
        .await;
        assert!(matches!(&denied, Err(BrowseError::Denied)));

        for path in [
            "/invalid-mode",
            "/invalid-kind",
            "/missing-mode",
            "/external-action",
        ] {
            let invalid = load(&client, &endpoint, "browser-account", path, View::Directory).await;
            assert!(matches!(invalid, Err(BrowseError::InvalidReply)), "{path}");
        }
        assert_eq!(deletes.load(Ordering::Relaxed), 9);
        server.abort();
    }
}
