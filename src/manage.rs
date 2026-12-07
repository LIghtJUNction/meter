use std::{fmt::Write, sync::Arc};

use axum::{
    Form, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use serde::Deserialize;

use crate::{App, Problem, accounts::Directory, commerce, page};

pub(super) fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/account/settings", get(profile))
        .route("/account/settings/name", post(rename))
        .route("/account/settings/welcome", post(welcome))
        .route("/account/admin", get(admin))
        .route("/account/admin/announcement", post(announcement))
        .route("/account/admin/users/{subject}/ban", post(ban))
        .route(
            "/account/admin/users/{subject}/delete",
            post(delete_account),
        )
        .route("/account/admin/users/{subject}/quota", post(quota))
}

pub(super) fn escape(value: &str) -> String {
    let mut escaped = String::new();
    for ch in value.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

pub(super) fn message(title: &str, text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    let text = escape(text).replace('\n', "<br>");
    format!("<section><h2>{title}</h2><p>{text}</p></section>")
}

pub(super) fn denied(app: &App, status: StatusCode) -> Response {
    let message = if status == StatusCode::UNAUTHORIZED {
        format!(
            r#"请先<a href="{}">用 GitHub 登录</a>。"#,
            app.github.login_path()
        )
    } else {
        "该操作需要相应的账号权限。".to_owned()
    };
    (
        status,
        page("无法访问", &format!("<h1>无法访问</h1><p>{message}</p>")),
    )
        .into_response()
}

fn edit_permission(app: &App, headers: &HeaderMap, admin: bool) -> Result<String, StatusCode> {
    let subject = app.subject(headers).ok_or(StatusCode::UNAUTHORIZED)?;
    if !app.check_origin(headers) || (admin && !app.is_admin(subject)) {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(subject.into())
}

fn result(result: Result<(), Problem>, location: &str) -> Response {
    let (status, text) = match result {
        Ok(()) => return Redirect::to(location).into_response(),
        Err(Problem::NameTaken) => (StatusCode::CONFLICT, "这个用户名已被其他账号占用。"),
        Err(Problem::RenameLimit) => (StatusCode::CONFLICT, "本月已改过名，下个月可再修改。"),
        Err(Problem::Invalid) => (StatusCode::BAD_REQUEST, "请检查输入的用户名、公告或额度。"),
        Err(_) => (StatusCode::SERVICE_UNAVAILABLE, "保存失败，请稍后重试。"),
    };
    (
        status,
        page(
            "未保存",
            &format!("<h1>未保存</h1><p>{text}</p><p><a href={location}>返回</a></p>"),
        ),
    )
        .into_response()
}

async fn mutate(
    app: Arc<App>,
    subject: String,
    edit: impl FnOnce(&mut Directory) -> Result<(), Problem> + Send + 'static,
) -> Result<(), Problem> {
    tokio::task::spawn_blocking(move || {
        let mut directory = app.directory.lock().map_err(|_| Problem::Storage)?;
        if !directory.allowed(&subject) {
            return Err(Problem::Invalid);
        }
        edit(&mut directory)
    })
    .await
    .map_err(|_| Problem::Storage)?
}

async fn profile(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    let Some(subject) = app.subject(&headers) else {
        return denied(&app, StatusCode::UNAUTHORIZED);
    };
    let Ok(directory) = app.directory.lock() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let account = directory.account(subject);
    let name = escape(&account.name());
    let welcome = escape(&account.announcement);
    page("个人设置", &format!(r#"<h1>个人设置</h1>
        <h2>用户名</h2><p>当前连接名 <code>{name}</code>。初次设置后每个自然月可改一次，旧名仍归当前账号。</p>
        <form method="post" action="/account/settings/name"><label>新用户名 <input name="name" minlength="3" maxlength="32" required></label><button>保存用户名</button></form>
        <h2>个人欢迎词</h2><p>仅在自己的账号页显示。</p>
        <form method="post" action="/account/settings/welcome"><label>欢迎词<br><textarea name="text" rows="5" cols="45" maxlength="2048">{welcome}</textarea></label><br><button>保存欢迎词</button></form>"#)).into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NameForm {
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TextForm {
    text: String,
}

async fn rename(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Form(form): Form<NameForm>,
) -> Response {
    let subject = match edit_permission(&app, &headers, false) {
        Ok(subject) => subject,
        Err(status) => return denied(&app, status),
    };
    let Ok((period, _)) = commerce::month(commerce::now(), 0) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let owner = subject.clone();
    result(
        mutate(app, subject, move |db| {
            db.rename(&owner, &form.name, &period)
        })
        .await,
        "/account/settings",
    )
}

async fn welcome(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Form(form): Form<TextForm>,
) -> Response {
    let subject = match edit_permission(&app, &headers, false) {
        Ok(subject) => subject,
        Err(status) => return denied(&app, status),
    };
    let owner = subject.clone();
    result(
        mutate(app, subject, move |db| db.welcome(&owner, &form.text)).await,
        "/account/settings",
    )
}

async fn admin(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    let Some(subject) = app.subject(&headers) else {
        return denied(&app, StatusCode::UNAUTHORIZED);
    };
    if !app.is_admin(subject) {
        return denied(&app, StatusCode::FORBIDDEN);
    }
    let Ok(directory) = app.directory.lock() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Ok((period, _)) = app.period() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Ok(traffic) = app.traffic.lock() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let announcement = escape(directory.announcement());
    let skills = if crate::skills::enabled() {
        r#"<p><a href="/account/admin/skills">编辑 SKILLS.md</a></p>"#
    } else {
        ""
    };
    let mut html = format!(
        r#"<h1>用户管理</h1>
        {skills}
        <h2>服务器公告</h2><form method="post" action="/account/admin/announcement"><label>公告<br><textarea name="text" rows="5" cols="45" maxlength="2048">{announcement}</textarea></label><br><button>发布公告</button></form>
        <h2>账号</h2><div class="table-scroll"><table><thead><tr><th>用户名</th><th>GitHub ID</th><th>状态</th><th>本月剩余额度</th><th>操作</th></tr></thead><tbody>"#
    );
    for (id, account) in directory.accounts() {
        let Ok(quota) = traffic.snapshot(
            id,
            &period,
            app.settings.commerce.utc_offset_minutes,
            app.budget(id),
        ) else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let blocked = account.banned
            || id
                .parse()
                .is_ok_and(|n| app.settings.banned_github_ids.contains(&n));
        let status = if blocked {
            "已封禁"
        } else if app.is_admin(id) {
            "管理员"
        } else {
            "正常"
        };
        let remaining = quota
            .remaining_bytes
            .map_or_else(|| "不限".into(), |n| format!("{n} 字节"));
        let _ = write!(
            html,
            "<tr><td>{}</td><td>{id}</td><td>{status}</td><td>{remaining}</td><td>",
            escape(&account.name())
        );
        if !app.is_admin(id) {
            let (value, label) = if account.banned {
                ("no", "解封")
            } else {
                ("yes", "封禁")
            };
            let _ = write!(
                html,
                r#"<form method="post" action="/account/admin/users/{id}/ban"><button name="banned" value="{value}">{label}</button></form>"#
            );
            let _ = write!(
                html,
                r#"<details><summary>删除账号</summary><form method="post" action="/account/admin/users/{id}/delete"><label><input type="checkbox" name="confirm" value="yes" required>确认删除账号资料并撤销访问权限。账单和流量记录将保留。</label><button>永久删除</button></form></details>"#
            );
        }
        if quota.remaining_bytes.is_some() {
            let _ = write!(
                html,
                r#"<form method="post" action="/account/admin/users/{id}/quota"><label>剩余字节 <input name="bytes" type="number" min="0" required></label><button>更新</button></form>"#
            );
        }
        html.push_str("</td></tr>");
    }
    html.push_str("</tbody></table></div>");
    page("用户管理", &html).into_response()
}

async fn announcement(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Form(form): Form<TextForm>,
) -> Response {
    let subject = match edit_permission(&app, &headers, true) {
        Ok(subject) => subject,
        Err(status) => return denied(&app, status),
    };
    result(
        mutate(app, subject, move |db| db.server_notice(&form.text)).await,
        "/account/admin",
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BanForm {
    banned: String,
}

async fn ban(
    State(app): State<Arc<App>>,
    Path(target): Path<String>,
    headers: HeaderMap,
    Form(form): Form<BanForm>,
) -> Response {
    let subject = match edit_permission(&app, &headers, true) {
        Ok(subject) => subject,
        Err(status) => return denied(&app, status),
    };
    if app.is_admin(&target) || !matches!(form.banned.as_str(), "yes" | "no") {
        return denied(&app, StatusCode::FORBIDDEN);
    }
    result(
        mutate(app, subject, move |db| {
            db.ban(&target, form.banned == "yes")
        })
        .await,
        "/account/admin",
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeleteForm {
    confirm: String,
}

async fn delete_account(
    State(app): State<Arc<App>>,
    Path(target): Path<String>,
    headers: HeaderMap,
    Form(form): Form<DeleteForm>,
) -> Response {
    let subject = match edit_permission(&app, &headers, true) {
        Ok(subject) => subject,
        Err(status) => return denied(&app, status),
    };
    if app.is_admin(&target) || form.confirm != "yes" {
        return denied(&app, StatusCode::FORBIDDEN);
    }
    result(
        mutate(app, subject, move |db| db.delete(&target)).await,
        "/account/admin",
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QuotaForm {
    bytes: u64,
}

async fn quota(
    State(app): State<Arc<App>>,
    Path(target): Path<String>,
    headers: HeaderMap,
    Form(form): Form<QuotaForm>,
) -> Response {
    if let Err(status) = edit_permission(&app, &headers, true) {
        return denied(&app, status);
    }
    let adjustment = tokio::task::spawn_blocking(move || {
        let directory = app.directory.lock().map_err(|_| Problem::Storage)?;
        let budget = app.budget(&target);
        if !directory.accounts().contains_key(&target) || budget.unlimited {
            return Err(Problem::Invalid);
        }
        let (period, _) = app.period().map_err(|_| Problem::Storage)?;
        app.traffic
            .lock()
            .map_err(|_| Problem::Storage)?
            .set_remaining(
                &app.state_dir,
                &target,
                &period,
                app.settings.commerce.utc_offset_minutes,
                form.bytes,
                budget.free_bytes,
            )
    })
    .await
    .map_err(|_| Problem::Storage)
    .and_then(|result| result);
    result(adjustment, "/account/admin")
}
