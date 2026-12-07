use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
    sync::Arc,
};

use axum::{
    Form, Router,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
    routing::get,
};
use serde::Deserialize;

use crate::{App, manage, page};

const FILE: &str = "SKILLS.md";
const EDIT: &str = "/account/admin/skills";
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

fn current(app: &App) -> io::Result<String> {
    let default = std::env::var_os("SSMCP_SKILLS_DEFAULT")
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "SSMCP_SKILLS_DEFAULT is unset"))?;
    match read(&app.settings.state_dir.join(FILE)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => read(Path::new(&default)),
        other => other,
    }
}

fn revision(markdown: &str) -> String {
    data_encoding::HEXLOWER
        .encode(ring::digest::digest(&ring::digest::SHA256, markdown.as_bytes()).as_ref())
}

async fn public(State(app): State<Arc<App>>) -> Response {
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

fn authorize(app: &App, headers: &HeaderMap) -> Result<(), StatusCode> {
    let subject = app.subject(headers).ok_or(StatusCode::UNAUTHORIZED)?;
    if !app.is_admin(subject) {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(())
}

fn editor(markdown: &str, revision: &str, message: &str) -> Response {
    let markdown = manage::escape(markdown);
    page(FILE, &format!(
        r#"<h1>编辑 SKILLS.md</h1><p><a href="/account/admin">返回管理页</a> · <a href="/SKILLS.md">查看当前版本</a></p>{message}
<form method="post" action="{EDIT}"><input type="hidden" name="revision" value="{revision}">
<label for="skills-markdown">Markdown</label><br><textarea id="skills-markdown" name="markdown" rows="30" cols="90" required>
{markdown}</textarea><br><button>保存并发布</button></form>"#
    )).into_response()
}

async fn edit(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    if let Err(status) = authorize(&app, &headers) {
        return manage::denied(&app, status);
    }
    match current(&app) {
        Ok(markdown) => editor(&markdown, &revision(&markdown), ""),
        Err(error) => unavailable(error),
    }
}

#[derive(Deserialize)]
struct Edit {
    markdown: String,
    revision: String,
}

async fn save(State(app): State<Arc<App>>, headers: HeaderMap, Form(form): Form<Edit>) -> Response {
    if let Err(status) = authorize(&app, &headers) {
        return manage::denied(&app, status);
    }
    if !app.check_origin(&headers) {
        return manage::denied(&app, StatusCode::FORBIDDEN);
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
            ),
        )
            .into_response();
    }
    match persist(&app.settings.state_dir, &markdown) {
        Ok(()) => Redirect::to("/SKILLS.md").into_response(),
        Err(error) => unavailable(error),
    }
}

fn persist(directory: &Path, markdown: &str) -> io::Result<()> {
    let nonce = crate::random().map_err(io::Error::other)?;
    let temporary = directory.join(format!(".skills-{nonce}.tmp"));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    let result = (|| {
        file.write_all(markdown.as_bytes())?;
        file.sync_all()?;
        fs::rename(&temporary, directory.join(FILE))?;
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
