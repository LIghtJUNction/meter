//! Cloud instructions and opt-in skills. Only the web editor can change them.
use std::{
    fs::{self, DirBuilder},
    io,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    sync::Arc,
};

use axum::{
    Form, Router,
    extract::{DefaultBodyLimit, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
    routing::get,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{App, manage::escape, site, skills};

type Result<T> = std::result::Result<T, StatusCode>;
const BAD: StatusCode = StatusCode::BAD_REQUEST;
const DOWN: StatusCode = StatusCode::SERVICE_UNAVAILABLE;
const USER: &str = "/_users/me";
const GUIDE: &str = "AGENTS.md";
const MAX_ITEMS: usize = 64;

fn component(name: &str) -> bool {
    name.as_bytes()
        .first()
        .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

#[derive(Debug, PartialEq)]
enum Item<'a> {
    Home,
    Guide,
    Catalog,
    SkillDir(&'a str),
    Skill(&'a str),
}

struct Document<'a> {
    base: &'a str,
    item: Item<'a>,
}

impl<'a> Document<'a> {
    fn parse(path: &'a str) -> Result<Self> {
        let parts: Vec<_> = path.strip_prefix('/').ok_or(BAD)?.split('/').collect();
        let (base, rest) = match parts.as_slice() {
            ["_users", "me", rest @ ..] => (USER, rest),
            ["_hosts", name, rest @ ..] if component(name) => (&path[..8 + name.len()], rest),
            rest => ("", rest),
        };
        let item = match rest {
            [] if base == USER => Item::Home,
            ["AGENTS.md"] => Item::Guide,
            ["_skills"] => Item::Catalog,
            ["_skills", name] if component(name) => Item::SkillDir(name),
            ["_skills", name, "SKILL.md"] if component(name) => Item::Skill(name),
            _ => return Err(BAD),
        };
        Ok(Self { base, item })
    }

    fn root(&self, app: &App, subject: &str) -> PathBuf {
        let root = app.settings.state_dir.join("contexts");
        if self.base.is_empty() {
            return root.join("server");
        }
        let user = root.join("users").join(subject);
        match self.base.strip_prefix("/_hosts/") {
            Some(device) => user.join("hosts").join(device),
            None => user,
        }
    }

    fn file(&self, app: &App, subject: &str) -> Result<PathBuf> {
        match self.item {
            Item::Guide if self.base.is_empty() => Ok(skills::path(app)),
            Item::Guide => Ok(self.root(app, subject).join(GUIDE)),
            Item::Skill(name) => Ok(self
                .root(app, subject)
                .join("skills")
                .join(name)
                .join("SKILL.md")),
            _ => Err(BAD),
        }
    }

    fn read(&self, app: &App, subject: &str) -> Result<Option<String>> {
        if self.base.is_empty() && self.item == Item::Guide {
            return skills::current(app).map(Some).map_err(|_| DOWN);
        }
        let path = self.file(app, subject)?;
        private_path(&app.settings.state_dir, &path, false)?;
        match skills::read(&path) {
            Ok(text) => Ok(Some(text)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(DOWN),
        }
    }
}

// Private files live below the service-owned state directory. Reject symlinks
// and non-directories. Bound both skills per scope and device scopes per user.
fn private_path(root: &Path, file: &Path, create: bool) -> Result<()> {
    let mut dir = root.to_owned();
    for part in file
        .parent()
        .ok_or(BAD)?
        .strip_prefix(root)
        .map_err(|_| BAD)?
    {
        let next = dir.join(part);
        match next.symlink_metadata() {
            Ok(meta) if meta.is_dir() => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if !create {
                    return Ok(());
                }
                if matches!(
                    dir.file_name().and_then(|n| n.to_str()),
                    Some("skills" | "hosts")
                ) && fs::read_dir(&dir)
                    .map_err(|_| DOWN)?
                    .take(MAX_ITEMS)
                    .count()
                    >= MAX_ITEMS
                {
                    return Err(StatusCode::INSUFFICIENT_STORAGE);
                }
                DirBuilder::new()
                    .mode(0o700)
                    .create(&next)
                    .map_err(|_| DOWN)?;
            }
            _ => return Err(DOWN),
        }
        dir = next;
    }
    match file.symlink_metadata() {
        Ok(meta) if meta.is_file() => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err(DOWN),
    }
}

fn names(root: &Path, dir: &Path) -> Result<Vec<String>> {
    private_path(root, &dir.join(".index"), false)?;
    let files = match fs::read_dir(dir) {
        Ok(files) => files,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(DOWN),
    };
    let mut result = Vec::new();
    for entry in files.take(MAX_ITEMS + 1) {
        let entry = entry.map_err(|_| DOWN)?;
        let Some(name) = entry
            .file_name()
            .into_string()
            .ok()
            .filter(|s| component(s))
        else {
            continue;
        };
        if entry.file_type().map_err(|_| DOWN)?.is_dir() {
            result.push(name);
        }
    }
    if result.len() > MAX_ITEMS {
        return Err(DOWN);
    }
    result.sort();
    Ok(result)
}

pub(super) fn lookup(app: &App, actor: &str, path: &str) -> Result<Value> {
    let doc = Document::parse(path)?;
    let dir = doc.root(app, actor);
    let directory = |entries: Vec<Value>| json!({"kind":"directory","entries":entries});
    let folder = |name: &str| json!({"kind":"directory","name":name});
    let file = |name: &str, size: usize| json!({"kind":"file","name":name,"size":size});
    match doc.item {
        Item::Home => {
            let guide = Document {
                base: USER,
                item: Item::Guide,
            }
            .read(app, actor)?
            .unwrap_or_default();
            Ok(directory(vec![file(GUIDE, guide.len()), folder("_skills")]))
        }
        Item::Catalog => {
            let mut entries = Vec::new();
            for name in names(&app.settings.state_dir, &dir.join("skills"))? {
                let path = dir.join("skills").join(&name).join("SKILL.md");
                if path.symlink_metadata().is_ok_and(|m| m.is_file()) {
                    entries.push(folder(&name));
                }
            }
            Ok(directory(entries))
        }
        Item::SkillDir(name) => {
            let doc = Document {
                base: doc.base,
                item: Item::Skill(name),
            };
            let body = doc.read(app, actor)?.ok_or(StatusCode::NOT_FOUND)?;
            Ok(directory(vec![file("SKILL.md", body.len())]))
        }
        Item::Guide | Item::Skill(_) => {
            let body = match doc.read(app, actor)? {
                Some(text) => text,
                None if doc.item == Item::Guide => String::new(),
                None => return Err(StatusCode::NOT_FOUND),
            };
            Ok(json!({"kind":"file","text":body}))
        }
    }
}

pub(super) fn endpoint(app: &App) -> &'static str {
    if app.hosted_admin() {
        "/ssmcp/oauth/context"
    } else {
        "/account/context"
    }
}

pub(super) fn routes(app: &App) -> Router<Arc<App>> {
    Router::new()
        .route(endpoint(app), get(edit).post(save))
        .layer(DefaultBodyLimit::max(3 * 65536 + 2048))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    path: Option<String>,
    base: Option<String>,
    skill: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    path: String,
    revision: String,
    markdown: String,
    action: String,
}

fn allowed<'a>(app: &App, headers: &'a HeaderMap, doc: &Document) -> Result<&'a str> {
    if app.hosted_admin() != app.publisher_frontend(headers).is_some() {
        return Err(StatusCode::NOT_FOUND);
    }
    let actor = app.subject(headers).ok_or(StatusCode::UNAUTHORIZED)?;
    if doc.base.is_empty() && !app.is_admin(actor) {
        skills::authorize(app, headers, app.hosted_admin())?;
    }
    Ok(actor)
}

fn index(app: &App, actor: &str, base: &str, out: &mut String) -> Result<()> {
    let route = endpoint(app);
    let link = |path: &str| format!(r#"<a href="{route}?path={path}">{path}</a>"#);
    out.push_str(&link(&format!("{base}/AGENTS.md")));
    let entries = lookup(app, actor, &format!("{base}/_skills"))?;
    for entry in entries["entries"].as_array().ok_or(DOWN)? {
        let name = entry["name"].as_str().ok_or(DOWN)?;
        out.push_str(&link(&format!("{base}/_skills/{name}/SKILL.md")));
    }
    Ok(())
}

fn page(app: &App, actor: &str, path: &str, draft: Option<&str>) -> Result<Response> {
    let l = crate::site::Locale::current();
    let doc = Document::parse(path)?;
    let current = doc.read(app, actor)?;
    let revision = skills::revision(current.as_deref().unwrap_or(""));
    let markdown = escape(draft.or(current.as_deref()).unwrap_or(""));
    let route = endpoint(app);
    let base = doc.base;
    let devices = if app.hosted_admin() {
        "/ssmcp/mounts"
    } else {
        "/account/mounts"
    };
    let admin = if app.is_admin(actor) {
        crate::ui_format!(
            l,
            r#"<a href="{}">用户管理</a>"#,
            r#"<a href="{}">User administration</a>"#,
            app.admin_path()
        )
    } else {
        String::new()
    };
    let scope = match base {
        "" => l.pick(
            "服务器 · 对本站用户生效",
            "Server · applies to users of this site",
        ),
        USER => l.pick("个人 · 仅当前账号", "Personal · this account only"),
        _ => l.pick(
            "设备 · 仅当前账号的这台设备",
            "Device · this device of the current account only",
        ),
    };
    let mut links = String::new();
    if app.is_admin(actor) || doc.base.is_empty() {
        index(app, actor, "", &mut links)?;
    }
    index(app, actor, USER, &mut links)?;
    let hosts = Document::parse(USER)?.root(app, actor).join("hosts");
    for device in names(&app.settings.state_dir, &hosts)? {
        index(app, actor, &format!("/_hosts/{device}"), &mut links)?;
    }
    let remove = if current.is_some() && path != "/AGENTS.md" {
        l.pick(r#"<details><summary>移除文件</summary><button name="action" value="remove">确认移除</button></details>"#, r#"<details><summary>Remove file</summary><button name="action" value="remove">Confirm removal</button></details>"#)
    } else {
        ""
    };
    let message = if draft.is_some() {
        l.pick("<p role=alert>文件已变更。下方保留了你的草稿，请在新标签中打开当前版本，合并后再保存。</p>", "<p role=alert>The file changed. Your draft remains below; open the current version in a new tab, merge and save.</p>")
    } else {
        ""
    };
    let layout = if app.hosted_admin() {
        site::Layout::HostedOAuth
    } else {
        site::Layout::Account
    };
    let body = crate::ui_format!(
        l,
        r#"<h1>云端上下文</h1>
<p>先读服务器规则，再读个人和设备规则。技能按需读取，文件内容不会授予权限。</p>
<nav class="account-nav" aria-label="上下文入口"><a href="{devices}">选择在线设备</a>{admin}</nav>
<nav class="account-nav context-files" aria-label="规则和技能">{links}</nav>
<h2 class="context-title">{path}</h2><p>{scope}</p>{message}<form method="post" action="{route}">
<input type="hidden" name="path" value="{path}"><input type="hidden" name="revision" value="{revision}">
<label for="body">Markdown · 最多 64 KiB</label><br><textarea id="body" name="markdown" rows="18" cols="80">
{markdown}</textarea><button name="action" value="save">保存</button>{remove}</form>
<details><summary>在这一层添加技能</summary>
<form method="get" action="{route}"><input type="hidden" name="base" value="{base}">
<label>技能名 <input name="skill" placeholder="demo" required maxlength="64" pattern="[A-Za-z0-9_][A-Za-z0-9_.\\-]*"></label>
<button>打开 SKILL.md</button></form></details>
<details><summary>按路径打开或新建</summary>
<form method="get" action="{route}"><label>规则或技能的完整路径 <input name="path" size="48" required value="{path}"></label><button>打开</button></form>
<p>离线设备也可以预先配置，例如 <code>/_hosts/light/AGENTS.md</code>。</p></details>"#,
        r#"<h1>Cloud context</h1>
<p>Read server rules first, followed by personal and device rules. Skills are read on demand; file contents do not grant permissions.</p>
<nav class="account-nav" aria-label="Context navigation"><a href="{devices}">Select online device</a>{admin}</nav>
<nav class="account-nav context-files" aria-label="Rules and skills">{links}</nav>
<h2 class="context-title">{path}</h2><p>{scope}</p>{message}<form method="post" action="{route}">
<input type="hidden" name="path" value="{path}"><input type="hidden" name="revision" value="{revision}">
<label for="body">Markdown · Up to 64 KiB</label><br><textarea id="body" name="markdown" rows="18" cols="80">
{markdown}</textarea><button name="action" value="save">Save</button>{remove}</form>
<details><summary>Add skill at this level</summary>
<form method="get" action="{route}"><input type="hidden" name="base" value="{base}">
<label>Skill name <input name="skill" placeholder="demo" required maxlength="64" pattern="[A-Za-z0-9_][A-Za-z0-9_.\\-]*"></label>
<button>Open SKILL.md</button></form></details>
<details><summary>Open or create by path</summary>
<form method="get" action="{route}"><label>Full path to rule or skill <input name="path" size="48" required value="{path}"></label><button>Open</button></form>
<p>Offline devices can be configured in advance, for example <code>/_hosts/light/AGENTS.md</code>。</p></details>"#
    );
    let status = if draft.is_some() {
        StatusCode::CONFLICT
    } else {
        StatusCode::OK
    };
    Ok((
        status,
        site::document(l.pick("云端上下文", "Cloud context"), layout, &body),
    )
        .into_response())
}

async fn edit(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Query(selection): Query<Selection>,
) -> Result<Response> {
    let appearance = site::capture_preferences();
    tokio::task::spawn_blocking(move || {
        site::with_preferences(appearance, || {
            let path = match (selection.path, selection.base, selection.skill) {
                (Some(path), None, None) => path,
                (None, None, None) => "/_users/me/AGENTS.md".to_owned(),
                (None, Some(base), Some(skill)) if component(&skill) => {
                    format!("{base}/_skills/{skill}/SKILL.md")
                }
                _ => return Err(BAD),
            };
            let path = path.as_str();
            let doc = Document::parse(path)?;
            let actor = allowed(&app, &headers, &doc)?;
            page(&app, actor, path, None)
        })
    })
    .await
    .map_err(|_| DOWN)?
}

async fn save(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Form(form): Form<Change>,
) -> Result<Response> {
    if !app.check_origin(&headers) {
        return Err(StatusCode::FORBIDDEN);
    }
    let appearance = site::capture_preferences();
    tokio::task::spawn_blocking(move || {
        site::with_preferences(appearance, || {
            let doc = Document::parse(&form.path)?;
            let actor = allowed(&app, &headers, &doc)?;
            let _guard = skills::WRITE.lock().map_err(|_| DOWN)?;
            let current = doc.read(&app, actor)?;
            if skills::revision(current.as_deref().unwrap_or("")) != form.revision {
                return page(&app, actor, &form.path, Some(&form.markdown));
            }
            let file = doc.file(&app, actor)?;
            let server_guide = form.path == "/AGENTS.md";
            let mut target = form.path.as_str();
            match form.action.as_str() {
                "save" => {
                    let body = form.markdown.replace("\r\n", "\n");
                    if !skills::valid(&body) {
                        return Err(BAD);
                    }
                    if !server_guide {
                        private_path(&app.settings.state_dir, &file, true)?;
                    }
                    let shared =
                        server_guide && file.parent() != Some(app.settings.state_dir.as_path());
                    skills::persist(&file, &body, shared).map_err(|_| DOWN)?;
                }
                "remove" if !server_guide && current.is_some() => {
                    fs::remove_file(&file).map_err(|_| DOWN)?;
                    let dir = file.parent().ok_or(DOWN)?;
                    fs::File::open(dir)
                        .and_then(|f| f.sync_all())
                        .map_err(|_| DOWN)?;
                    if matches!(doc.item, Item::Skill(_)) {
                        let _ = fs::remove_dir(dir);
                        if let Some(skills) = dir.parent() {
                            let _ = fs::remove_dir(skills);
                        }
                    }
                    if doc.base.starts_with("/_hosts/") {
                        let _ = fs::remove_dir(doc.root(&app, actor));
                    }
                    target = "/_users/me/AGENTS.md";
                }
                _ => return Err(BAD),
            }
            Ok(Redirect::to(&format!("{}?path={target}", endpoint(&app))).into_response())
        })
    })
    .await
    .map_err(|_| DOWN)?
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parse_only_document_paths() {
        for valid in [
            "/AGENTS.md",
            "/_users/me",
            "/_users/me/AGENTS.md",
            "/_hosts/light/AGENTS.md",
            "/_skills/one/SKILL.md",
            "/_hosts/phone/_skills/os/SKILL.md",
        ] {
            assert!(Document::parse(valid).is_ok(), "{valid}");
        }
        for invalid in [
            "/_users/alice/AGENTS.md",
            "/_hosts/../AGENTS.md",
            "/_hosts//AGENTS.md",
            "/_skills/../SKILL.md",
            "/_skills/%2e/SKILL.md",
            "/AGENTS.md/child",
            "/_users/me/AGENTS.md/",
        ] {
            assert!(Document::parse(invalid).is_err(), "{invalid}");
        }
    }
}
