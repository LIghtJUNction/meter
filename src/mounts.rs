//! The signed-in view of the account's SSMCP resources and access controls.

use std::{fmt::Write as _, sync::Arc, time::Duration};

use axum::{
    Router,
    extract::{RawQuery, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
    routing::get,
};
use reqwest::RequestBuilder;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::mount_layout::{self, Destination, Layout as MountLayout, PathError};
use crate::{App, Result, manage::escape};

#[path = "mount_layout_ui.rs"]
mod layout_ui;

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

pub(super) fn routes(hosted: bool) -> Router<Arc<App>> {
    let (page, css) = if hosted {
        (HOSTED_PAGE, "/ssmcp/mounts.css")
    } else {
        (PAGE, "/account/mounts.css")
    };
    let router = Router::new().route(page, get(browse)).route(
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
    layout: Option<String>,
    path: Option<String>,
    preview: Option<bool>,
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
            Kind::Directory => l.pick("目录", "Directory"),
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

fn link(page: &str, path: &str) -> String {
    if matches!(path, DEVICES | "/") {
        return if matches!(page, PAGE | HOSTED_PAGE) {
            layout_ui::legacy_root(page)
        } else {
            page.to_owned()
        };
    }
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("path", path)
        .finish();
    format!("{page}?{query}")
}

/// Default browser link for a canonical virtual system directory. Keep all
/// authority-bearing requests on the canonical path; only navigation projects.
pub(super) fn system_directory_link(page: &str, canonical: &str) -> String {
    match mount_layout::display(canonical) {
        Some(path) => layout_ui::url(page, &path, false),
        None => link(page, canonical),
    }
}

fn publisher_target(path: &str) -> Option<(&str, &str)> {
    // The relay dispatches device catalog commands on the root MCP session.
    if path == DEVICES {
        return Some(("", DEVICES));
    }
    let tail = path.strip_prefix("/_hosts/")?;
    let (name, _) = tail.split_once('/').unwrap_or((tail, ""));
    if name.len() > 64
        || !name
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return None;
    }
    let (mount, relative) = path.split_at("/_hosts/".len() + name.len());
    Some((mount, if relative.is_empty() { "/" } else { relative }))
}

fn browse_path(path: Option<&str>) -> &str {
    match path {
        None | Some("/") => DEVICES,
        Some(path) => path,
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
    let Ok(layout) = MountLayout::select(query.layout.as_deref(), query.path.is_some()) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let mut canonical = String::new();
    let display_path = if layout == MountLayout::Fhs {
        let virtual_path = query.path.as_deref().unwrap_or("/");
        match mount_layout::resolve(virtual_path) {
            Ok(Destination::Root) => return layout_ui::root(page),
            Ok(Destination::ServiceCatalog) => return layout_ui::services(page),
            Ok(Destination::Public(node)) => {
                return layout_ui::public_pending(page, virtual_path, &node);
            }
            Ok(
                Destination::Canonical(path)
                | Destination::PersonalHome(path)
                | Destination::LegacyDeviceAlias(path),
            ) => canonical = path,
            Err(PathError::Invalid) => {
                return layout_ui::synthetic(
                    page,
                    "/",
                    &[],
                    StatusCode::BAD_REQUEST,
                    Some(
                        crate::site::Locale::current()
                            .pick("无效的虚拟目录路径。", "Invalid virtual directory path."),
                    ),
                );
            }
            Err(PathError::NotFound) => {
                return layout_ui::synthetic(
                    page,
                    "/",
                    &[],
                    StatusCode::NOT_FOUND,
                    Some(crate::site::Locale::current().pick(
                        "此虚拟目录不存在。",
                        "This virtual directory does not exist.",
                    )),
                );
            }
        }
        Some(virtual_path)
    } else {
        None
    };
    let path = if display_path.is_some() {
        canonical.as_str()
    } else {
        browse_path(query.path.as_deref())
    };
    if !valid_path(path) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let origin = &app.settings.public_url;
    let endpoint = format!("{origin}/mcp");
    let Ok(token) = crate::access::browser_token(&app, subject, &headers) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let personal_home = display_path
        .is_some_and(|p| matches!(mount_layout::resolve(p), Ok(Destination::PersonalHome(_))));
    let view = if query.preview == Some(true) && !personal_home {
        View::File
    } else {
        View::Directory
    };
    let contents = load(&app.mounts_client, &endpoint, &token, path, view).await;
    if page == PAGE {
        render_layout_account(
            origin,
            page,
            path,
            display_path,
            view,
            contents,
            Some((&app.sessions, subject)),
        )
    } else if let Some(display) = display_path {
        render_layout(origin, page, path, Some(display), view, contents)
    } else {
        render(origin, page, path, view, contents)
    }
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
            link(action, parent),
            escape(path)
        );
    }
    for entry in list.entries.iter().take(256) {
        if entry.name.starts_with('_') || matches!(entry.name.as_str(), "AGENTS.md" | "SKILLS.md") {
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
                link(action, &full)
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
            // Every file uses read, including an executable's descriptor.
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
        let structured = value["structuredContent"].take();
        if let View::File = view {
            if structured["path"] != path {
                return Err(BrowseError::InvalidReply);
            }
            let text = structured["text"]
                .as_str()
                .ok_or(BrowseError::InvalidReply)?;
            if text.len() > 256 * 1024 {
                return Err(BrowseError::TextUnavailable);
            }
            return Ok(Contents::Text(text.to_owned()));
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

fn preview_link(page: &str, path: &str) -> String {
    format!("{}&amp;preview=true", link(page, path))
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

// The relay presents a user's device catalog under /_users/<name>/~<device>.
// The leading tilde is a routing discriminator, not part of the device name.
// Only the device segment is a presentation alias; nested files and all
// canonical paths (including the action links) keep their original spelling.
fn user_device_label<'a>(parent: &str, segment: &'a str) -> Option<&'a str> {
    let user = parent.strip_prefix("/_users/")?;
    (!user.is_empty() && !user.contains('/'))
        .then(|| segment.strip_prefix('~'))
        .flatten()
        .filter(|name| !name.is_empty())
}

fn push_breadcrumbs(html: &mut String, prefix: &mut String, path: &str, page: &str) {
    let mut parts = path.split('/').peekable();
    while let Some(part) = parts.next() {
        let label = escape(user_device_label(prefix, part).unwrap_or(part));
        *prefix = child(prefix, part);
        if parts.peek().is_none() {
            let _ = write!(
                html,
                r#" <span aria-hidden="true">/</span> <span aria-current="page">{label}</span>"#
            );
        } else {
            let _ = write!(
                html,
                r#" <span aria-hidden="true">/</span> <a href="{}">{label}</a>"#,
                link(page, prefix)
            );
        }
    }
}

fn render(
    origin: &str,
    page: &str,
    path: &str,
    view: View,
    contents: std::result::Result<Contents, BrowseError>,
) -> Response {
    render_layout(origin, page, path, None, view, contents)
}

fn render_layout(
    origin: &str,
    page: &str,
    path: &str,
    displayed: Option<&str>,
    view: View,
    contents: std::result::Result<Contents, BrowseError>,
) -> Response {
    render_layout_account(origin, page, path, displayed, view, contents, None)
}

const LOCAL_BROWSER_SCRIPT: &str = include_str!("mount-browser-local.js");

fn render_layout_account(
    origin: &str,
    page: &str,
    path: &str,
    displayed: Option<&str>,
    view: View,
    contents: std::result::Result<Contents, BrowseError>,
    preferences: Option<(&crate::auth::Credentials, &str)>,
) -> Response {
    let l = crate::site::Locale::current();
    let mut local_script = preferences.is_some() && matches!(&contents, Ok(Contents::Text(_)));
    // Authority-bearing operations keep their canonical path. Only navigation
    // and breadcrumbs use the reversible virtual display projection.
    let navigate = |target: &str, preview: bool| {
        if displayed.is_some()
            && let Some(alias) = mount_layout::display(target)
        {
            return layout_ui::url(page, &alias, preview);
        }
        if preview {
            preview_link(page, target)
        } else {
            link(page, target)
        }
    };
    let current = navigate(path, matches!(view, View::File));
    let parent = path.rsplit_once('/').map_or(
        "/",
        |(parent, _)| if parent.is_empty() { "/" } else { parent },
    );
    let mut html = l.pick(r#"<h1>挂载资源</h1><div class="browser" aria-label="挂载目录" role="region"><div class="toolbar"><nav aria-label="当前路径">"#,r#"<h1>Mounts</h1><div class="browser" aria-label="Mount directory" role="region"><div class="toolbar"><nav aria-label="Current path">"#).to_owned();
    if let Some(displayed) = displayed {
        layout_ui::breadcrumbs(&mut html, page, displayed);
    } else if path == DEVICES || path == "/" {
        html.push_str(l.pick(
            r#"<span aria-current="page">设备</span>"#,
            r#"<span aria-current="page">Device</span>"#,
        ));
    } else {
        let mut prefix = String::new();
        let _ = crate::ui_write!(
            l,
            html,
            r#"<a href="{}">设备</a>"#,
            r#"<a href="{}">Device</a>"#,
            link(page, DEVICES)
        );
        if let Some(device_path) = path.strip_prefix("/_hosts/") {
            prefix.push_str(DEVICES);
            push_breadcrumbs(&mut html, &mut prefix, device_path, page);
        } else {
            push_breadcrumbs(&mut html, &mut prefix, &path[1..], page);
        }
    }
    html.push_str(r#"</nav><div class="actions">"#);
    if let Some(displayed) = displayed {
        let upper =
            displayed.rsplit_once('/').map_or(
                "/",
                |(parent, _)| if parent.is_empty() { "/" } else { parent },
            );
        let _ = crate::ui_write!(
            l,
            html,
            r#"<a href="{}">上一级</a><a href="{}">根目录</a><a href="{}">旧布局</a>"#,
            r#"<a href="{}">Up one level</a><a href="{}">Root</a><a href="{}">Legacy layout</a>"#,
            layout_ui::url(page, upper, false),
            layout_ui::url(page, "/", false),
            link(page, path)
        );
    } else if path != DEVICES && path != "/" {
        let _ = crate::ui_write!(
            l,
            html,
            r#"<a href="{}">上一级</a>"#,
            r#"<a href="{}">Up one level</a>"#,
            link(page, parent)
        );
        if parent != DEVICES {
            let _ = crate::ui_write!(
                l,
                html,
                r#"<a href="{}">所有设备</a>"#,
                r#"<a href="{}">All devices</a>"#,
                link(page, DEVICES)
            );
        }
    }
    if let Some((device, "/")) = publisher_target(path)
        && !device.is_empty()
    {
        let editor = if page == HOSTED_PAGE {
            "/ssmcp/oauth/context"
        } else {
            "/account/context"
        };
        let href = link(editor, &format!("{device}/AGENTS.md"));
        let _ = crate::ui_write!(
            l,
            html,
            r#"<a href="{href}">设备规则</a>"#,
            r#"<a href="{href}">Device rules</a>"#
        );
    }
    let access_prefix = if page == HOSTED_PAGE {
        "/ssmcp/_"
    } else {
        "/_"
    };
    let navigation_prefix = if displayed.is_some() {
        if page == HOSTED_PAGE {
            "/ssmcp/srv"
        } else {
            "/srv"
        }
    } else {
        access_prefix
    };
    let account_navigation_prefix = if displayed.is_some() {
        if page == HOSTED_PAGE {
            "/ssmcp/account"
        } else {
            "/account"
        }
    } else {
        access_prefix
    };
    let groups = if displayed.is_some() {
        l.pick("用户组", "Groups")
    } else {
        l.pick("团队", "Teams")
    };
    let _ = crate::ui_write!(
        l,
        html,
        r#"<a href="{}">用户</a><a href="{}">{groups}</a><a href="{navigation_prefix}/collaboration">协作</a><a href="{navigation_prefix}/shares">分享</a><a href="{account_navigation_prefix}/profile">可见性</a><a href="{current}">刷新</a></div></div>"#,
        r#"<a href="{}">Users</a><a href="{}">{groups}</a><a href="{navigation_prefix}/collaboration">Collaboration</a><a href="{navigation_prefix}/shares">Shares</a><a href="{account_navigation_prefix}/profile">Visibility</a><a href="{current}">Refresh</a></div></div>"#,
        navigate("/_users", false),
        navigate("/_teams", false)
    );

    let personal_home = displayed.is_some_and(|path| {
        matches!(
            mount_layout::resolve(path),
            Ok(Destination::PersonalHome(_))
        )
    });
    if displayed.is_some_and(|path| {
        matches!(
            mount_layout::resolve(path),
            Ok(Destination::LegacyDeviceAlias(_))
        )
    }) {
        html.push_str(l.pick("<p class=\"status\">旧设备路径兼容入口。设备列表位于 /mnt；原有访问权限保持不变。</p>", "<p class=\"status\">Compatibility device path. Device lists live under /mnt; existing access permissions still apply.</p>"));
    }
    if matches!(&contents, Ok(Contents::Listing(_)))
        && let Some((credentials, subject)) = preferences
    {
        local_script = true;
        let key = credentials.mount_preference_id(origin, subject, "");
        let _ = crate::ui_write!(
            l,
            html,
            r#"<div role="region" aria-label="目录筛选" class="local-browser" data-local-key="{key}" hidden><label for="mount-filter">搜索当前目录</label><input id="mount-filter" type="search" placeholder="按名称筛选" autocomplete="off"><div class="local-browser-actions" role="group" aria-label="目录视图"><button type="button" data-filter="all" aria-pressed="true">全部</button><button type="button" data-filter="favorite" aria-pressed="false">收藏</button><button type="button" data-filter="recent" aria-pressed="false">最近打开</button><button type="button" class="local-clear">清除本机记录</button></div><p class="status local-note" data-star="收藏" data-unstar="取消收藏" data-empty="当前目录没有匹配项" data-unavailable="本机存储不可用，仅本页有效">仅筛选当前已加载目录。每个账户在本机最多保留 64 项收藏、64 项最近打开记录，退出登录后仍保留，可随时清除。</p><p class="local-result" role="status"></p></div>"#,
            r#"<div role="region" aria-label="Folder filters" class="local-browser" data-local-key="{key}" hidden><label for="mount-filter">Search this folder</label><input id="mount-filter" type="search" placeholder="Filter by name" autocomplete="off"><div class="local-browser-actions" role="group" aria-label="Folder view"><button type="button" data-filter="all" aria-pressed="true">All</button><button type="button" data-filter="favorite" aria-pressed="false">Starred</button><button type="button" data-filter="recent" aria-pressed="false">Recently opened</button><button type="button" class="local-clear">Clear local history</button></div><p class="status local-note" data-star="Star" data-unstar="Unstar" data-empty="No matches in this folder" data-unavailable="Local storage unavailable; changes last on this page only">Only the loaded folder. Up to 64 stars and 64 recent opens per account remain in this browser after logout; clear them at any time.</p><p class="local-result" role="status"></p></div>"#
        );
    }
    let (status, message) = match contents {
        Ok(Contents::Listing(_)) if personal_home => {
            let devices = layout_ui::url(page, "/mnt", false);
            let _ = crate::ui_write!(
                l,
                html,
                r#"<p class="status">此账户暂未设置独立个人挂载。<a href="{devices}">浏览自己的设备</a>，或使用上方旧布局查阅已有授权资源。</p>"#,
                r#"<p class="status">No independent personal mounts are configured for this account. <a href="{devices}">Browse your own devices</a>, or use Legacy layout above for existing authorized resources.</p>"#
            );
            (StatusCode::OK, "")
        }
        Ok(Contents::Text(_)) if personal_home => (
            StatusCode::SERVICE_UNAVAILABLE,
            l.pick("个人目录暂不可用。", "Personal directory is unavailable."),
        ),
        Ok(Contents::Text(text)) => {
            let _ = write!(
                html,
                "<pre class=preview><code>{}</code></pre>",
                escape(&text)
            );
            (StatusCode::OK, "")
        }
        Ok(Contents::Listing(listing)) if listing.entries.is_empty() && path == DEVICES => (
            StatusCode::OK,
            l.pick(
                "这个账号目前没有在线的设备。请确认发布端已连接。",
                "No online devices for this account. Check the publisher connection.",
            ),
        ),
        Ok(Contents::Listing(listing)) if listing.entries.is_empty() && path == "/" => (
            StatusCode::OK,
            l.pick(
                "当前没有可浏览的挂载。发布端可能离线，也可能尚未挂载资源。",
                "No browsable mounts. The publisher may be offline or have no mounted resources.",
            ),
        ),
        Ok(Contents::Listing(listing)) if listing.entries.is_empty() => (
            StatusCode::OK,
            l.pick("此目录为空。", "This directory is empty."),
        ),
        Ok(Contents::Listing(mut listing)) => {
            if displayed.is_some() && path != "/_users/me" {
                // Only reversible display paths. Personal homes are handled
                // above; do not project device rows into the personal directory.
                listing
                    .entries
                    .retain(|entry| mount_layout::display(&child(path, &entry.name)).is_some());
            }
            let count = listing.entries.len();
            let summary = if path == DEVICES {
                format!(
                    "{count} {}",
                    l.pick(
                        "台在线设备 · 选择设备查看挂载",
                        "online devices · Select a device to browse mounts"
                    )
                )
            } else {
                format!("{count} {}", l.pick("项", "items"))
            };
            let _ = write!(html, r#"<p class="summary">{summary}</p>"#);
            html.push_str(l.pick(r#"<table role="table"><thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">名称</th><th role="columnheader" scope="col">类型</th><th role="columnheader" scope="col">修改时间</th><th role="columnheader" scope="col">权限</th><th role="columnheader" scope="col">大小</th></tr></thead><tbody role="rowgroup">"#,r#"<table role="table"><thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">Name</th><th role="columnheader" scope="col">Type</th><th role="columnheader" scope="col">Modified</th><th role="columnheader" scope="col">Permissions</th><th role="columnheader" scope="col">Size</th></tr></thead><tbody role="rowgroup">"#));
            for entry in listing.entries {
                let target = child(path, &entry.name);
                let device_label = (entry.kind == Kind::Directory)
                    .then(|| user_device_label(path, &entry.name))
                    .flatten();
                let name = escape(if let Some(label) = device_label {
                    label
                } else if path.starts_with("/_shared/") && path.matches('/').count() == 2 {
                    entry
                        .name
                        .rsplit_once('~')
                        .map_or(entry.name.as_str(), |(label, _)| label)
                } else {
                    &entry.name
                });
                let label = if displayed.is_some() && target == "/_users/me" {
                    l.pick("个人上下文", "Personal context")
                } else if path == DEVICES || device_label.is_some() {
                    l.pick("设备", "Device")
                } else {
                    entry.label(l)
                };
                let modified = modified_time(entry.modified_at);
                let permissions = escape(&entry.mode);
                let detail = entry
                    .size
                    .map_or_else(|| "—".to_owned(), |size| format!("{size} B"));
                let empty_modified = modified == "—";
                let empty_detail = entry.size.is_none();
                let mark = if entry.kind == Kind::Directory {
                    "mark folder"
                } else {
                    "mark"
                };
                let name = match entry.kind {
                    Kind::Directory if valid_path(&target) => {
                        format!(
                            r#"<a class="entry-name" href="{}"><span class="{mark}" aria-hidden="true"></span><span>{name}</span></a>"#,
                            navigate(&target, false)
                        )
                    }
                    Kind::File if valid_path(&target) => {
                        let preview = l.pick("预览", "Preview");
                        format!(
                            r#"<a class="entry-name" href="{}" title="{preview}" aria-label="{preview} {name}"><span class="{mark}" aria-hidden="true"></span><span>{name}</span></a>"#,
                            navigate(&target, true)
                        )
                    }
                    _ => format!(
                        r#"<span class="entry-name"><span class="{mark}" aria-hidden="true"></span><span>{name}</span></span>"#
                    ),
                };
                let local_star = if let Some((credentials, subject)) = preferences
                    && valid_path(&target)
                    && !entry.locked
                {
                    let id = credentials.mount_preference_id(origin, subject, &target);
                    format!(
                        r#"<button type="button" class="local-star" data-local-id="{id}" aria-pressed="false" hidden>☆</button>"#
                    )
                } else {
                    String::new()
                };
                let collaboration = if target.starts_with("/_users/")
                    && !target.starts_with("/_users/me/")
                    && target != "/_users/me"
                {
                    crate::ui_format!(
                        l,
                        r#"<a href="{}">申请</a>"#,
                        r#"<a href="{}">Request</a>"#,
                        link(&format!("{navigation_prefix}/collaboration"), &target)
                    )
                } else if target.starts_with("/_hosts/") {
                    crate::ui_format!(
                        l,
                        r#"<a href="{}">邀请</a>"#,
                        r#"<a href="{}">Invite</a>"#,
                        link(&format!("{navigation_prefix}/collaboration"), &target)
                    )
                } else {
                    String::new()
                };
                let access = entry.access_url.as_deref().filter(|url| {
                    url.starts_with(&format!("{origin}{access_prefix}/resource?"))
                }).map(|url| {
                    let label = if entry.locked { l.pick("资源已锁定，打开访问设置", "Resource locked; open access settings") } else if entry.can_manage { l.pick("管理访问权限", "Manage access permissions") } else { l.pick("查看访问权限", "View access permissions") };
                    let mark = if entry.locked { "🔒" } else { l.pick("权限", "Permissions") };
                    let projected = url.strip_prefix(&format!("{origin}{access_prefix}/resource?"))
                        .map(|query| format!("{origin}{account_navigation_prefix}/resource?{query}"))
                        .unwrap_or_else(|| url.to_owned());
                    format!(r#"<a class="lock-control" href="{}" aria-label="{label}" title="{label}">{mark}</a>"#, escape(&projected))
                }).unwrap_or_else(|| if entry.locked { l.pick("<span class=\"lock-control\" aria-label=\"已锁定\">🔒</span>", "<span class=\"lock-control\" aria-label=\"Locked\">🔒</span>").into() } else { String::new() });
                let _ = crate::ui_write!(
                    l,
                    html,
                    r#"<tr role="row"><td role="cell"><div class="entry-heading">{name}{local_star}{access}{collaboration}</div></td><td role="cell">{label}</td><td role="cell" data-empty="{empty_modified}"><span class="cell-label" aria-hidden="true">修改时间</span>{modified}</td><td role="cell" data-empty="false"><span class="cell-label" aria-hidden="true">权限</span>{permissions}</td><td role="cell" data-empty="{empty_detail}"><code>{detail}</code></td></tr>"#,
                    r#"<tr role="row"><td role="cell"><div class="entry-heading">{name}{local_star}{access}{collaboration}</div></td><td role="cell">{label}</td><td role="cell" data-empty="{empty_modified}"><span class="cell-label" aria-hidden="true">Modified</span>{modified}</td><td role="cell" data-empty="false"><span class="cell-label" aria-hidden="true">Permissions</span>{permissions}</td><td role="cell" data-empty="{empty_detail}"><code>{detail}</code></td></tr>"#
                );
            }
            html.push_str("</tbody></table>");
            (StatusCode::OK, "")
        }
        Err(BrowseError::HumanAction(url)) => {
            let projected = url
                .strip_prefix(&format!("{origin}{access_prefix}/actions/"))
                .map(|id| format!("{origin}{account_navigation_prefix}/actions/{id}"))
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
            if displayed.is_some()
                && let Some(owner) = path
                    .strip_prefix("/_users/")
                    .and_then(|rest| rest.split('/').next())
                && owner != "me"
            {
                let href = link(&format!("{navigation_prefix}/collaboration"), path);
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
                "目录已移除或发布端离线。",
                "The directory was removed or the publisher is offline.",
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
    html.push_str("</div>");
    if local_script {
        let _ = write!(html, "<script>{LOCAL_BROWSER_SCRIPT}</script>");
    }
    let mut response = (
        status,
        crate::site::document(
            l.pick("挂载资源", "Mounts"),
            if page == HOSTED_PAGE {
                crate::site::Layout::HostedMounts
            } else {
                crate::site::Layout::Mounts
            },
            &html,
        ),
    )
        .into_response();
    if local_script {
        let checksum = data_encoding::BASE64.encode(
            ring::digest::digest(&ring::digest::SHA256, LOCAL_BROWSER_SCRIPT.as_bytes()).as_ref(),
        );
        if let Ok(policy) = format!("default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'; script-src 'sha256-{checksum}'").parse() {
            response.headers_mut().insert(header::CONTENT_SECURITY_POLICY, policy);
        }
    }
    response
}

#[cfg(test)]
mod tests {
    use super::{
        BrowseError, Contents, DEVICES, PROTOCOL, SESSION, View, client, load, publisher_target,
        render,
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

    #[tokio::test]
    async fn fixture_mount_preferences_server() -> crate::Result<()> {
        let Some(path) = std::env::var_os("METER_MOUNT_PREFS_TEST_CONFIG") else {
            return Ok(());
        };
        let _ = rustls::crypto::ring::default_provider().install_default();
        let config: crate::Config = toml::from_str(&std::fs::read_to_string(path)?)?;
        assert_eq!(config.listen.ip().to_string(), "127.0.0.1");
        let origin = reqwest::Url::parse(&config.public_url)?;
        assert_eq!(origin.scheme(), "https");
        assert_eq!(origin.host_str(), Some("localhost"));
        let listen = config.listen;
        let mut app = crate::App::open(config)?;
        let ca = std::path::PathBuf::from(std::env::var("METER_MOUNT_PREFS_TEST_CA")?);
        app.mounts_client = crate::http_client::builder_with_ca(Some(&ca))?
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(std::time::Duration::from_secs(3))
            .build()?;
        let listener = TcpListener::bind(listen).await?;
        axum::serve(
            listener,
            crate::router(Arc::new(app))
                .into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await?;
        Ok(())
    }

    #[test]
    fn mount_preferences_authenticated_http() -> crate::Result<()> {
        let script =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/mount_preferences.py");
        let output = std::process::Command::new("python3")
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .arg(script)
            .arg("--test-executable")
            .arg(std::env::current_exe()?)
            .output()?;
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }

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
                    ("ls", "/_users/alice") => json!({"path":path,"entries":[
                        {"name":"~phone","kind":"directory","mode":"0555"}
                    ]}),
                    ("ls", "/_users/alice/~phone/home") => json!({"path":path,"entries":[
                        {"name":"allowed.txt","kind":"file","mode":"0400"}
                    ]}),
                    ("ls", "/_users/bob") => {
                        return Json(json!({"jsonrpc":"2.0","id":2,"result":{
                            "isError":true,"content":[{"type":"text","text":"Permission denied"}]
                        }}))
                        .into_response();
                    }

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
    fn device_catalog_uses_the_root_session_and_resources_keep_the_device_prefix() {
        assert_eq!(super::browse_path(None), DEVICES);
        assert_eq!(super::browse_path(Some("/")), DEVICES);
        assert_eq!(super::browse_path(Some("/_hosts/light")), "/_hosts/light");
        assert_eq!(publisher_target(DEVICES), Some(("", DEVICES)));
        assert_eq!(
            publisher_target("/_hosts/light"),
            Some(("/_hosts/light", "/"))
        );
        assert_eq!(
            publisher_target("/_hosts/light/skills"),
            Some(("/_hosts/light", "/skills"))
        );
        assert_eq!(publisher_target("/"), None);
    }

    #[tokio::test]
    async fn projected_device_labels_keep_canonical_routes_and_literal_names() {
        for (origin, page) in [
            ("https://standalone.example", super::PAGE),
            ("https://api.example", super::HOSTED_PAGE),
        ] {
            let listing: super::Listing = serde_json::from_value(json!({
                "path":"/_users/testuser", "entries":[
                    {"name":"~phone","kind":"directory","mode":"0555"},
                    {"name":"phone","kind":"directory","mode":"0555"},
                    {"name":"~literal.txt","kind":"file","mode":"0444"}
                ]
            }))
            .unwrap();
            let document = html(render(
                origin,
                page,
                "/_users/testuser",
                View::Directory,
                Ok(Contents::Listing(listing)),
            ))
            .await;
            let device_url = format!("{page}?path=%2F_users%2Ftestuser%2F%7Ephone");
            let bare_url = format!("{page}?path=%2F_users%2Ftestuser%2Fphone");
            let device_row = document
                .split("<tr role=\"row\">")
                .find(|row| row.contains(&device_url))
                .unwrap();
            let bare_row = document
                .split("<tr role=\"row\">")
                .find(|row| row.contains(&bare_url))
                .unwrap();
            assert!(device_row.contains("<span>phone</span>"));
            assert!(!device_row.contains("<span>~phone</span>"));
            assert!(device_row.contains(">设备</td>"));
            assert!(device_row.contains("%2F_users%2Ftestuser%2F%7Ephone"));
            assert!(bare_row.contains("<span>phone</span>") && bare_row.contains(">目录</td>"));
            assert!(document.contains("<span>~literal.txt</span>"));
            let nested: super::Listing = serde_json::from_value(json!({
                "path":"/_users/testuser/~phone", "entries":[
                    {"name":"~nested","kind":"directory","mode":"0555"}
                ]
            }))
            .unwrap();
            let nested = html(render(
                origin,
                page,
                "/_users/testuser/~phone",
                View::Directory,
                Ok(Contents::Listing(nested)),
            ))
            .await;
            assert!(nested.contains("aria-current=\"page\">phone</span>"));
            assert!(nested.contains("<span>~nested</span>"));
            assert!(nested.contains("%2F_users%2Ftestuser%2F%7Ephone%2F%7Enested"));
            let mut breadcrumbs = String::new();
            super::push_breadcrumbs(
                &mut breadcrumbs,
                &mut String::new(),
                "_users/testuser/~phone/~nested",
                page,
            );
            assert!(breadcrumbs.contains(&format!("href=\"{device_url}\">phone</a>")));
            assert!(breadcrumbs.contains("aria-current=\"page\">~nested</span>"));
        }
    }

    #[tokio::test]
    async fn fhs_renderer_keeps_projected_device_authority_and_denial() {
        let path = "/_users/alice";
        let display = "/home/alice";
        let listing: super::Listing = serde_json::from_value(json!({
            "path":path, "entries":[
                {"name":"~phone","kind":"directory","mode":"0555"},
                {"name":"phone","kind":"directory","mode":"0555"},
                {"name":"~literal.txt","kind":"file","mode":"0444"}
            ]
        }))
        .unwrap();
        let response = super::render_layout(
            "https://standalone.example",
            super::PAGE,
            path,
            Some(display),
            View::Directory,
            Ok(Contents::Listing(listing)),
        );
        let document = html(response).await;
        assert!(document.contains("此账户暂未设置独立个人挂载"));
        assert!(document.contains("layout=fhs&amp;path=%2Fmnt"));
        assert!(!document.contains("%2Fhome%2Falice%2Fphone"));
        assert!(!document.contains("%7Ephone") && !document.contains("~literal.txt"));
        let listing: super::Listing = serde_json::from_value(json!({
            "path":"/_users/alice/~phone", "entries":[{"name":"docs","kind":"directory","mode":"0555"}]
        })).unwrap();
        let bookmark = html(super::render_layout(
            "https://standalone.example",
            super::PAGE,
            "/_users/alice/~phone",
            Some("/home/alice/phone"),
            View::Directory,
            Ok(Contents::Listing(listing)),
        ))
        .await;
        assert!(bookmark.contains("旧设备路径兼容入口"));
        assert!(bookmark.contains("%2Fhome%2Falice%2Fphone%2Fdocs"));
        assert!(bookmark.contains("%2F_users%2Falice%2F%7Ephone"));

        let context_listing: super::Listing = serde_json::from_value(json!({
            "path":"/_users/me", "entries":[{"name":"AGENTS.md","kind":"file","mode":"0444"}]
        }))
        .unwrap();
        let context = html(super::render_layout(
            "https://standalone.example",
            super::PAGE,
            "/_users/me",
            Some("/home/me"),
            View::Directory,
            Ok(Contents::Listing(context_listing)),
        ))
        .await;
        assert!(context.contains("AGENTS.md"));
        assert!(context.contains("%2F_users%2Fme%2FAGENTS.md"));
        let denied = super::render_layout(
            "https://standalone.example",
            super::PAGE,
            path,
            Some(display),
            View::Directory,
            Err(BrowseError::Denied),
        );
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        let body = to_bytes(denied.into_body(), 1024 * 1024).await.unwrap();
        let text = String::from_utf8(body.to_vec()).unwrap();
        assert!(text.contains("申请访问权限"));
        assert!(text.contains("/srv/collaboration?path=%2F_users%2Falice"));
        assert!(!text.contains("%7Ephone"));
        assert!(text.contains("此资源未授权访问"));
    }

    #[tokio::test]
    async fn fhs_mapping_reuses_exact_existing_mcp_authority_and_acl_result() {
        let router = Router::new()
            .route(
                "/mcp",
                post(receiver).delete(|| async { StatusCode::NO_CONTENT }),
            )
            .with_state(ID);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/mcp", listener.local_addr().unwrap());
        let server = tokio::spawn(async { axum::serve(listener, router).await });
        let client = client().unwrap();
        for (alias, canonical, allowed) in [
            ("/home/alice/phone/home", "/_users/alice/~phone/home", true),
            ("/home/alice", "/_users/alice", true),
            ("/home/bob", "/_users/bob", false),
        ] {
            let (crate::mount_layout::Destination::Canonical(target)
            | crate::mount_layout::Destination::PersonalHome(target)
            | crate::mount_layout::Destination::LegacyDeviceAlias(target)) =
                crate::mount_layout::resolve(alias).unwrap()
            else {
                panic!("expected canonical route");
            };
            assert_eq!(target, canonical);
            // Same token and canonical request on the same authenticated
            // loader, whether entering via FHS or a legacy bookmark.
            for path in [target.as_str(), canonical] {
                let contents =
                    load(&client, &endpoint, "browser-account", path, View::Directory).await;
                if allowed {
                    let Ok(Contents::Listing(listing)) = contents else {
                        panic!("fixture expected allowed listing");
                    };
                    assert_eq!(
                        listing.entries[0].name,
                        if canonical == "/_users/alice" {
                            "~phone"
                        } else {
                            "allowed.txt"
                        }
                    );
                } else {
                    assert!(matches!(contents, Err(BrowseError::Denied)));
                }
            }
        }
        server.abort();
    }

    #[tokio::test]
    async fn shared_and_group_navigation_use_fhs_but_legacy_bookmarks_keep_identity() {
        for page in [super::PAGE, super::HOSTED_PAGE] {
            for (canonical, display, name) in [
                ("/_shared", "/srv/shared", "peer.test:8443"),
                ("/_teams", "/srv/groups", "studio"),
            ] {
                let listing = || {
                    serde_json::from_value::<super::Listing>(json!({
                        "path":canonical, "entries":[{"name":name,"kind":"directory","mode":"0555"}]
                    }))
                    .unwrap()
                };
                let projected = html(super::render_layout(
                    "https://fixture.example",
                    page,
                    canonical,
                    Some(display),
                    View::Directory,
                    Ok(Contents::Listing(listing())),
                ))
                .await;
                assert!(projected.contains(&super::system_directory_link(page, canonical)));
                assert!(projected.contains("path=%2Fsrv"));
                assert!(projected.contains(&super::link(page, canonical)));
                let target = format!("{canonical}/{name}");
                let display_target = crate::mount_layout::display(&target).unwrap();
                assert!(projected.contains(&super::layout_ui::url(page, &display_target, false)));
                let legacy = html(super::render(
                    "https://fixture.example",
                    page,
                    canonical,
                    View::Directory,
                    Ok(Contents::Listing(listing())),
                ))
                .await;
                assert!(legacy.contains(&super::link(page, &target)));
                let denied = super::render_layout(
                    "https://fixture.example",
                    page,
                    canonical,
                    Some(display),
                    View::Directory,
                    Err(BrowseError::Denied),
                );
                assert_eq!(denied.status(), StatusCode::FORBIDDEN);
            }
        }
    }

    #[tokio::test]
    async fn virtual_root_and_pending_public_directory_do_not_use_a_device_path() {
        let body = html(super::layout_ui::root(super::PAGE)).await;
        for folder in ["home", "mnt", "srv", "etc", "usr"] {
            assert!(body.contains(&format!("layout=fhs&amp;path=%2F{folder}")));
        }
        let public = super::layout_ui::public_pending(
            super::PAGE,
            "/etc/announcement",
            &crate::mount_layout::PublicNode::Announcement,
        );
        assert_eq!(public.status(), StatusCode::SERVICE_UNAVAILABLE);
        let data = to_bytes(public.into_body(), 1024 * 1024).await.unwrap();
        let text = String::from_utf8(data.to_vec()).unwrap();
        assert!(text.contains("公共资源尚未配置"));
        assert!(!text.contains("_hosts"));
    }

    #[tokio::test]
    async fn every_device_and_mount_is_rendered_with_local_navigation() {
        for (origin, page) in [
            ("https://standalone.example", super::PAGE),
            ("https://api.example", super::HOSTED_PAGE),
        ] {
            let devices: super::Listing = serde_json::from_value(json!({
                "path":DEVICES,
                "entries":(0..130).map(|i| json!({
                    "name":format!("device-{i:03}"), "kind":"directory", "mode":"0555"
                })).collect::<Vec<_>>()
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
            assert_eq!(document.matches(r#"<tr role="row">"#).count(), 131);
            assert!(document.contains("130 台在线设备"));
            assert!(document.contains("device-129"));
            assert!(!document.contains("默认挂载"));
            assert!(document.contains(&format!(r#"href="{page}?path=%2F_hosts%2Fdevice-129""#)));
            if page == super::HOSTED_PAGE {
                assert!(!document.contains(r#"href="/account"#));
                assert!(!document.contains("/account/mounts"));
                assert!(!document.contains("standalone.example"));
                assert!(document.contains(r#"href="/ssmcp/mounts.css""#));
            }
            let path = "/_hosts/light";
            let listing: super::Listing = serde_json::from_value(json!({
                "path":"/", "entries":[
                    {"name":"文档 与 项目","kind":"directory","mode":"0755"},
                    {"name":"SKILLS.md","kind":"file","mode":"0444","size":4767},
                    {"name":"skills","kind":"directory","mode":"0000","locked":true,"can_manage":true,
                     "access_url":format!("{origin}{}/resource?path=skills", if page == super::HOSTED_PAGE { "/ssmcp/_" } else { "/_" })},
                    {"name":"bash","kind":"file","mode":"0500","size":123},
                    {"name":"p2mcp","kind":"directory","mode":"0555"},
                    {"name":"很长的文件名-".repeat(10)+"说明.txt","kind":"file","mode":"0444","size":1234}
                ]
            })).unwrap();
            let document = html(render(
                origin,
                page,
                path,
                View::Directory,
                Ok(Contents::Listing(listing)),
            ))
            .await;
            assert!(document.contains("6 项"));
            assert!(document.contains("context?path=%2F_hosts%2Flight%2FAGENTS.md"));
            assert!(document.contains(&format!(r#"href="{page}?path=%2F_hosts%2Flight%2Fp2mcp""#)));
            assert!(!document.contains(&format!("{origin}/mcp/")));
            assert!(document.contains(&format!(
                r#"href="{page}?path=%2F_hosts%2Flight%2FSKILLS.md&amp;preview=true""#
            )));
            assert!(document.contains("0444"));
            assert!(document.contains("0500"));
            assert!(document.contains("0000"));
            assert!(document.contains("资源已锁定，打开访问设置"));
            assert!(document.contains(&format!(
                r#"href="{page}?path=%2F_hosts%2Flight%2Fbash&amp;preview=true""#
            )));
            assert!(!document.contains("read-only"));
            assert!(!document.contains("Meta MCP"));
            assert!(!document.contains("CLI2MCP"));
            assert!(document.contains("1234 B"));
            assert!(!document.contains("默认挂载"));
            if let Ok(directory) = std::env::var("METER_BROWSER_HTML_DIR") {
                let root = std::path::Path::new(&directory);
                std::fs::create_dir_all(root).unwrap();
                let name = if page == super::HOSTED_PAGE {
                    "hosted"
                } else {
                    "standalone"
                };
                std::fs::write(root.join(format!("{name}.html")), document).unwrap();
            }
        }
    }

    #[tokio::test]
    async fn browses_files_and_directories_with_a_closed_rpc_session() {
        browse_native_mounts(ID).await;
    }

    #[tokio::test]
    async fn browses_with_relay_session_ids() {
        browse_native_mounts("ssmcp-aabbccdd00112233aabbccdd00112233").await;
    }

    #[tokio::test]
    async fn browses_with_opaque_session_ids() {
        browse_native_mounts("opaque:AZaz09._~-+/=!?").await;
    }

    #[tokio::test]
    async fn rejects_invalid_session_ids_before_sending_commands() {
        for session in ["", "embedded space", "embedded\ttab", "non-ascii-\u{80}"] {
            let calls = Arc::new(AtomicUsize::new(0));
            let observed = calls.clone();
            let id = axum::http::HeaderValue::from_bytes(session.as_bytes())
                .expect("representable HTTP header");
            let router = Router::new().route(
                "/mcp",
                post(move |Json(message): Json<Value>| {
                    let observed = observed.clone();
                    let id = id.clone();
                    async move {
                        observed.fetch_add(1, Ordering::Relaxed);
                        assert_eq!(message["method"], "initialize");
                        (
                            [(SESSION, id)],
                            Json(json!({"jsonrpc":"2.0","id":1,"result":{
                                "protocolVersion": PROTOCOL,
                                "serverInfo": {"name": "ssmcp-filesystem"}
                            }})),
                        )
                    }
                }),
            );
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind mock receiver");
            let endpoint = format!("http://{}/mcp", listener.local_addr().expect("address"));
            let server = tokio::spawn(async { axum::serve(listener, router).await });
            let result = load(
                &client().expect("HTTP client"),
                &endpoint,
                "browser-account",
                "/",
                View::Directory,
            )
            .await;
            assert!(matches!(result, Err(BrowseError::InvalidReply)));
            assert_eq!(calls.load(Ordering::Relaxed), 1);
            server.abort();
        }
    }

    async fn browse_native_mounts(session: &'static str) {
        let deletes = Arc::new(AtomicUsize::new(0));
        let observed = deletes.clone();
        let router = Router::new()
            .route(
                "/mcp",
                post(receiver).delete(move |headers: HeaderMap| {
                    let observed = observed.clone();
                    async move {
                        assert_eq!(headers[SESSION], session);
                        observed.fetch_add(1, Ordering::Relaxed);
                        StatusCode::NO_CONTENT
                    }
                }),
            )
            .with_state(session);
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock receiver");
        let endpoint = format!("http://{}/mcp", listener.local_addr().expect("address"));
        let server = tokio::spawn(async { axum::serve(listener, router).await });
        let client = client().expect("HTTP client");
        let root = load(&client, &endpoint, "browser-account", "/", View::Directory).await;
        let root = html(render(
            "https://test.example",
            super::PAGE,
            "/",
            View::Directory,
            root,
        ))
        .await;
        assert!(root.contains("codex"));
        assert!(root.contains(">bin</span></a>"));
        assert!(root.contains(r#"href="/account/mounts?path=%2Fskills""#));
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
        assert!(devices.contains(r#"href="/account/mounts?path=%2F_hosts%2Flight""#));
        let (device, path) = publisher_target("/_hosts/light/skills").expect("device skills");
        let skills = load(&client, &endpoint, "browser-account", path, View::Directory).await;
        let skills = html(render(
            "https://test.example",
            super::PAGE,
            &format!("{device}{path}"),
            View::Directory,
            skills,
        ))
        .await;
        assert!(skills.contains("example-skill"));
        assert!(
            skills.contains(
                r#"href="/account/mounts?path=%2F_hosts%2Flight%2Fskills%2Fexample-skill""#
            )
        );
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
            "/文档",
            View::Directory,
            list,
        ))
        .await;
        assert!(directory.find(">sub</span></a>") < directory.find("&lt;draft&gt;.txt</span></a>"));
        assert!(directory.contains("&amp;preview=true"));
        assert!(directory.contains("0600"));
        assert!(directory.contains("2023-11-14"));
        assert!(!directory.contains("<draft>"));

        let preview = load(&client, &endpoint, "browser-account", FILE, View::File).await;
        assert!(matches!(preview, Ok(Contents::Text(_))));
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
        let preview = load(&client, &endpoint, "browser-account", TOOL, View::File).await;
        let executable = html(render(
            "https://test.example",
            super::PAGE,
            TOOL,
            View::File,
            preview,
        ))
        .await;
        assert!(executable.contains("inputSchema"));
        assert!(executable.contains("Search files"));

        let locked = load(
            &client,
            &endpoint,
            "browser-account",
            "/locked",
            View::Directory,
        )
        .await;
        assert!(matches!(&locked, Err(BrowseError::HumanAction(_))));
        let locked = html(render(
            "https://test.example",
            super::PAGE,
            "/locked",
            View::Directory,
            locked,
        ))
        .await;
        assert!(locked.contains("打开解锁页面"));
        assert!(locked.contains("/_/actions/fixture"));

        let denied = load(
            &client,
            &endpoint,
            "browser-account",
            "/denied",
            View::Directory,
        )
        .await;
        assert!(matches!(&denied, Err(BrowseError::Denied)));
        assert_eq!(
            render(
                "https://test.example",
                super::PAGE,
                "/denied",
                View::Directory,
                denied,
            )
            .status(),
            StatusCode::FORBIDDEN
        );

        for path in [
            "/invalid-mode",
            "/invalid-kind",
            "/missing-mode",
            "/external-action",
        ] {
            let invalid = load(&client, &endpoint, "browser-account", path, View::Directory).await;
            assert!(matches!(invalid, Err(BrowseError::InvalidReply)), "{path}");
        }
        assert_eq!(deletes.load(Ordering::Relaxed), 12);
        assert_eq!(
            render(
                "https://test.example",
                super::PAGE,
                "/",
                View::Directory,
                Err(BrowseError::Quota)
            )
            .status(),
            StatusCode::PAYMENT_REQUIRED
        );
        server.abort();
    }
}
