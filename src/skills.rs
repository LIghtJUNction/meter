use std::{
    fs::{self, File, OpenOptions, Permissions},
    io::{self, Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};

use axum::{
    Form, Router,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode, Uri, header},
    response::{IntoResponse, Redirect, Response},
    routing::get,
};
use serde::Deserialize;

use crate::{App, manage, site};

const FILE: &str = "SKILLS.md";
const EDIT: &str = "/account/admin/skills";
pub(super) const HOSTED_EDIT: &str = "/ssmcp/docs/_/skills";
pub(super) const HOSTED_RAW: &str = "/ssmcp/docs/_/skills/raw";
const HOSTED_LOGIN: &str = "/ssmcp/docs/_/skills/login";
pub(super) const IDENTITY_FLOW: &str = "skills-web";
const MAX: usize = 64 * 1024;

pub(super) fn enabled() -> bool {
    std::env::var_os("SSMCP_SKILLS_DEFAULT").is_some()
}

pub(super) fn routes() -> Router<Arc<App>> {
    if !enabled() {
        return Router::new();
    }
    Router::new()
        .route("/SKILLS.md", get(public))
        .route(EDIT, get(edit).post(save))
        .route(HOSTED_RAW, get(public))
        .route(HOSTED_EDIT, get(edit).post(save))
        .route(HOSTED_LOGIN, get(crate::mcp_oauth::skills_login))
        .layer(DefaultBodyLimit::max(3 * MAX + 1024))
}

fn valid(markdown: &str) -> bool {
    markdown.len() <= MAX && !markdown.trim().is_empty() && !markdown.contains('\0')
}

fn read(path: &Path) -> io::Result<String> {
    let mut markdown = String::new();
    File::open(path)?
        .take(MAX as u64 + 1)
        .read_to_string(&mut markdown)?;
    if !valid(&markdown) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SKILLS.md",
        ));
    }
    Ok(markdown)
}

fn path(app: &App) -> PathBuf {
    std::env::var_os("SSMCP_SKILLS_FILE")
        .map_or_else(|| app.settings.state_dir.join(FILE), PathBuf::from)
}

fn current(app: &App) -> io::Result<String> {
    let default = std::env::var_os("SSMCP_SKILLS_DEFAULT")
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "SSMCP_SKILLS_DEFAULT is unset"))?;
    match read(&path(app)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => read(Path::new(&default)),
        other => other,
    }
}

fn revision(markdown: &str) -> String {
    data_encoding::HEXLOWER
        .encode(ring::digest::digest(&ring::digest::SHA256, markdown.as_bytes()).as_ref())
}

async fn public(State(app): State<Arc<App>>, headers: HeaderMap, uri: Uri) -> Response {
    if hosted(&uri)
        != app
            .publisher_frontend(&headers)
            .is_some_and(|frontend| frontend.hosts_mcp(&app))
    {
        return StatusCode::NOT_FOUND.into_response();
    }
    match current(&app) {
        Ok(markdown) => (
            [
                (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            markdown,
        )
            .into_response(),
        Err(error) => unavailable(error),
    }
}

fn hosted(uri: &Uri) -> bool {
    uri.path().starts_with("/ssmcp/")
}

fn authorize(app: &App, headers: &HeaderMap, hosted: bool) -> Result<(), StatusCode> {
    let frontend = app
        .publisher_frontend(headers)
        .filter(|frontend| frontend.hosts_mcp(app));
    if hosted != frontend.is_some() {
        return Err(StatusCode::NOT_FOUND);
    }
    let subject = app.subject(headers).ok_or(StatusCode::UNAUTHORIZED)?;
    let admin = if let Some(frontend) = frontend {
        std::env::var("SSMCP_SKILLS_OIDC_ADMINS").is_ok_and(|admins| {
            admins.split_ascii_whitespace().any(|id| {
                crate::oidc::account_key(frontend.identity.issuer(), id)
                    .is_ok_and(|key| key == subject)
            })
        })
    } else {
        app.is_admin(subject)
    };
    admin.then_some(()).ok_or(StatusCode::FORBIDDEN)
}

fn denied(app: &App, status: StatusCode, hosted: bool) -> Response {
    if status == StatusCode::NOT_FOUND {
        return status.into_response();
    }
    if !hosted {
        return manage::denied(app, status);
    }
    let body = if status == StatusCode::UNAUTHORIZED {
        format!(r#"<h1>登录后编辑 SKILLS.md</h1><p><a href="{HOSTED_LOGIN}">登录 LMM API</a></p>"#)
    } else {
        "<h1>编辑 SKILLS.md 需要管理员权限</h1>".to_owned()
    };
    (
        status,
        site::document(FILE, site::Layout::HostedOAuth, &body),
    )
        .into_response()
}

fn editor(markdown: &str, revision: &str, message: &str, hosted: bool) -> Response {
    let markdown = manage::escape(markdown);
    let (layout, edit, raw, back) = if hosted {
        (
            site::Layout::HostedOAuth,
            HOSTED_EDIT,
            HOSTED_RAW,
            crate::docs::HOSTED_PAGE,
        )
    } else {
        (site::Layout::Account, EDIT, "/SKILLS.md", "/account/admin")
    };
    site::document(FILE, layout, &format!(
        r#"<h1>编辑 SKILLS.md</h1><p><a href="{back}">返回</a> · <a href="{raw}">查看当前版本</a></p>{message}
<form method="post" action="{edit}"><input type="hidden" name="revision" value="{revision}">
<label for="skills-markdown">Markdown</label><br><textarea id="skills-markdown" name="markdown" rows="30" cols="90" required>
{markdown}</textarea><br><button>保存并发布</button></form>"#
    )).into_response()
}

async fn edit(State(app): State<Arc<App>>, headers: HeaderMap, uri: Uri) -> Response {
    let hosted = hosted(&uri);
    if let Err(status) = authorize(&app, &headers, hosted) {
        return denied(&app, status, hosted);
    }
    match current(&app) {
        Ok(markdown) => editor(&markdown, &revision(&markdown), "", hosted),
        Err(error) => unavailable(error),
    }
}

#[derive(Deserialize)]
struct Edit {
    markdown: String,
    revision: String,
}

async fn save(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    Form(form): Form<Edit>,
) -> Response {
    let hosted = hosted(&uri);
    if let Err(status) = authorize(&app, &headers, hosted) {
        return denied(&app, status, hosted);
    }
    if !app.check_origin(&headers) {
        return denied(&app, StatusCode::FORBIDDEN, hosted);
    }
    let current = match current(&app) {
        Ok(markdown) => markdown,
        Err(error) => return unavailable(error),
    };
    let current_revision = revision(&current);
    if form.revision != current_revision {
        return (
            StatusCode::CONFLICT,
            editor(
                &form.markdown,
                "",
                "<p>当前版本已更新。请保留此草稿，重新打开编辑页后合并修改。</p>",
                hosted,
            ),
        )
            .into_response();
    }
    let markdown = form.markdown.replace("\r\n", "\n");
    if !valid(&markdown) {
        return (
            StatusCode::BAD_REQUEST,
            editor(
                &markdown,
                &current_revision,
                "<p>内容必须为非空文本，且最多 64 KiB。</p>",
                hosted,
            ),
        )
            .into_response();
    }
    let path = path(&app);
    let shared = path.parent() != Some(app.settings.state_dir.as_path());
    match persist(&path, &markdown, shared) {
        Ok(()) => Redirect::to(if hosted { HOSTED_RAW } else { "/SKILLS.md" }).into_response(),
        Err(error) => unavailable(error),
    }
}

fn persist(path: &Path, markdown: &str, shared: bool) -> io::Result<()> {
    let directory = path.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "SKILLS.md path has no parent")
    })?;
    let nonce = crate::random().map_err(io::Error::other)?;
    let temporary = directory.join(format!(".skills-{nonce}.tmp"));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    let result = (|| {
        file.write_all(markdown.as_bytes())?;
        if shared {
            file.set_permissions(Permissions::from_mode(0o640))?;
        }
        file.sync_all()?;
        fs::rename(&temporary, path)?;
        File::open(directory)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}

fn unavailable(error: io::Error) -> Response {
    eprintln!("SKILLS.md: {error}");
    (
        StatusCode::SERVICE_UNAVAILABLE,
        "SKILLS.md 暂时无法读取或保存。",
    )
        .into_response()
}
