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

#[path = "mobile_account.rs"]
pub(crate) mod mobile_account;

pub(super) fn routes(app: &App) -> Router<Arc<App>> {
    let base = app.admin_path();
    Router::new()
        .route("/account/settings", get(profile))
        .route("/account/settings/name", post(rename))
        .route(base, get(admin))
        .route(&format!("{base}/announcement"), post(announcement))
        .route(&format!("{base}/users/{{subject}}/ban"), post(ban))
        .route(
            &format!("{base}/users/{{subject}}/delete"),
            post(delete_account),
        )
        .route(&format!("{base}/users/{{subject}}/quota"), post(quota))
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
    let l = crate::site::Locale::current();
    let message = if status == StatusCode::UNAUTHORIZED {
        crate::ui_format!(
            l,
            r#"请先<a href="{}">用 GitHub 登录</a>。"#,
            r#"Please <a href="{}">sign in with GitHub</a> first."#,
            app.github.login_path()
        )
    } else {
        l.pick(
            "该操作需要相应的账号权限。",
            "This operation requires the corresponding account permissions.",
        )
        .to_owned()
    };
    (
        status,
        page(
            l.pick("无法访问", "Access unavailable"),
            &crate::ui_format!(
                l,
                "<h1>无法访问</h1><p>{message}</p>",
                "<h1>Access unavailable</h1><p>{message}</p>"
            ),
        ),
    )
        .into_response()
}

pub(crate) fn web_admin(app: &App, headers: &HeaderMap, subject: &str) -> bool {
    if app.hosted_admin() {
        app.publisher_frontend(headers).is_some() && app.policy.oidc_admins.contains(subject)
    } else {
        app.publisher_frontend(headers).is_none() && app.is_admin(subject)
    }
}

fn edit_permission(app: &App, headers: &HeaderMap, admin: bool) -> Result<String, StatusCode> {
    let subject = app.subject(headers).ok_or(StatusCode::UNAUTHORIZED)?;
    if !app.check_origin(headers) || (admin && !web_admin(app, headers, subject)) {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(subject.into())
}

fn result(result: Result<(), Problem>, location: &str) -> Response {
    let l = crate::site::Locale::current();
    let (status, text) = match result {
        Ok(()) => return Redirect::to(location).into_response(),
        Err(Problem::NameTaken) => (
            StatusCode::CONFLICT,
            l.pick(
                "这个用户名已被其他账号占用。",
                "This username is taken by another account.",
            ),
        ),
        Err(Problem::RenameLimit) => (
            StatusCode::CONFLICT,
            l.pick(
                "本月已改过名，下个月可再修改。",
                "Your username was changed this month. You can change it again next month.",
            ),
        ),
        Err(Problem::Invalid) => (
            StatusCode::BAD_REQUEST,
            l.pick(
                "请检查输入的用户名、公告或额度。",
                "Check the username, announcement or quota you entered.",
            ),
        ),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            l.pick("保存失败，请稍后重试。", "Could not save. Try again later."),
        ),
    };
    (
        status,
        page(
            l.pick("未保存", "Not saved"),
            &crate::ui_format!(
                l,
                "<h1>未保存</h1><p>{text}</p><p><a href={location}>返回</a></p>",
                "<h1>Not saved</h1><p>{text}</p><p><a href={location}>Back</a></p>"
            ),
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

pub(super) fn default_name_reminder(
    app: &App,
    subject: Option<&str>,
    include_link: bool,
) -> String {
    let Some(subject) = subject else {
        return String::new();
    };
    if !app.settings.mobile_username_policy.enabled()
        || app.hosted_admin()
        || subject.starts_with("oidc-")
    {
        return String::new();
    }
    let Ok(directory) = app.directory.lock() else {
        return String::new();
    };
    let account = directory.account(subject);
    if !account.uses_default_name() {
        return String::new();
    }
    let l = crate::site::Locale::current();
    let name = escape(&account.name());
    let reminder = if account.uses_default_name()
        && app.settings.mobile_username_policy.enabled()
        && !app.hosted_admin()
        && !subject.starts_with("oidc-")
    {
        crate::ui_format!(
            l,
            r#"<p class="rename-notice" role="status">当前仍在使用默认用户名 <code>{name}</code>，建议立即在下方修改为你自己的用户名。</p>"#,
            r#"<p class="rename-notice" role="status">You are still using the default username <code>{name}</code>. Consider choosing your own username below.</p>"#
        )
    } else {
        String::new()
    };
    if include_link {
        crate::ui_format!(
            l,
            r#"<p class="rename-notice" role="status">当前仍在使用默认用户名 <code>{name}</code>，建议前往 <a href="/account/settings">个人设置</a> 修改为自定义用户名。</p>"#,
            r#"<p class="rename-notice" role="status">You are still using the default username <code>{name}</code>. Consider choosing a custom username in <a href="/account/settings">Profile settings</a>.</p>"#
        )
    } else {
        crate::ui_format!(
            l,
            r#"<p class="rename-notice" role="status">当前仍在使用默认用户名 <code>{name}</code>，建议立即在下方修改为你自己的用户名。</p>"#,
            r#"<p class="rename-notice" role="status">You are still using the default username <code>{name}</code>. Consider choosing your own username below.</p>"#
        )
    }
}

async fn profile(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    let l = crate::site::Locale::current();
    let Some(subject) = app.subject(&headers) else {
        return denied(&app, StatusCode::UNAUTHORIZED);
    };
    let Ok(directory) = app.directory.lock() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let account = directory.account(subject);
    let name = escape(&account.name());
    let policy = app.settings.mobile_username_policy;
    let form = if policy.enabled() && !app.hosted_admin() && !subject.starts_with("oidc-") {
        crate::ui_format!(
            l,
            r#"<p>初次设置后每个自然月可以修改一次，旧名仍归当前账号。</p>
        <form method="post" action="/account/settings/name"><label>新用户名 <input name="name" minlength="{}" maxlength="{}" required></label><button>保存用户名</button></form>"#,
            r#"<p>After initial setup you can change the name once per calendar month; the old name remains associated with this account.</p>
        <form method="post" action="/account/settings/name"><label>New username <input name="name" minlength="{}" maxlength="{}" required></label><button>Save username</button></form>"#,
            policy.min,
            policy.max
        )
    } else {
        l.pick("<p>此账号的用户名由身份提供方或中继管理员管理。</p>", "<p>This account’s username is managed by the identity provider or relay administrator.</p>").to_owned()
    };
    let hide_special = crate::mounts::hide_special_from_headers(&headers);
    let checked = if hide_special { "checked" } else { "" };
    let prefs_action = crate::mounts::preferences_path(app.hosted_admin());
    let browsing = crate::ui_format!(
        l,
        r#"<section><h2>浏览设置</h2><form method="post" action="{prefs_action}" class="access-form"><input type="hidden" name="return_to" value="/account/settings"><label><input type="checkbox" name="hide_special" value="yes" {checked}>隐藏特殊文件夹（以下划线 <code>_</code> 开头的目录）</label><button>保存浏览设置</button></form></section>"#,
        r#"<section><h2>Browsing settings</h2><form method="post" action="{prefs_action}" class="access-form"><input type="hidden" name="return_to" value="/account/settings"><label><input type="checkbox" name="hide_special" value="yes" {checked}>Hide special folders (directories starting with <code>_</code>)</label><button>Save browsing settings</button></form></section>"#
    );
    page(
        l.pick("个人设置", "Profile settings"),
        &crate::ui_format!(l, r#"<h1>个人设置</h1>{reminder}<h2>用户名</h2><p>当前连接名 <code>{name}</code></p>{form}{browsing}"#, r#"<h1>Profile settings</h1>{reminder}<h2>Username</h2><p>Current connection name <code>{name}</code></p>{form}{browsing}"#),
    )
    .into_response()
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
    if app.hosted_admin()
        || subject.starts_with("oidc-")
        || !app
            .settings
            .mobile_username_policy
            .accepts(form.name.trim())
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Ok((period, _)) = commerce::month(commerce::now(), 0) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let owner = subject.clone();
    result(
        mutate(app.clone(), subject, move |db| {
            db.rename(&owner, &form.name, &period)
        })
        .await,
        "/account/settings",
    )
}

async fn admin(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    let l = crate::site::Locale::current();
    let Some(subject) = app.subject(&headers) else {
        return denied(&app, StatusCode::UNAUTHORIZED);
    };
    if !web_admin(&app, &headers, subject) {
        return denied(&app, StatusCode::FORBIDDEN);
    }
    let Ok(directory) = app.directory.lock() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let quota_info = if app.policy.billing.local_quota() {
        let Ok((period, _)) = app.period() else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let Ok(traffic) = app.traffic.lock() else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        Some((period, traffic))
    } else {
        None
    };
    let announcement = escape(directory.announcement());
    let base = app.admin_path();
    let mode = app.policy.billing.label();
    let skills = if crate::skills::enabled() && !app.hosted_admin() {
        l.pick(
            r#"<p><a href="/account/admin/skills">编辑 AGENTS.md</a></p>"#,
            r#"<p><a href="/account/admin/skills">Edit AGENTS.md</a></p>"#,
        )
    } else {
        ""
    };
    let notification_link = if crate::site::standalone(&app) {
        l.pick(
            r#"<p><a href="/account/admin/notifications">通知渠道</a></p>"#,
            r#"<p><a href="/account/admin/notifications">Notification channels</a></p>"#,
        )
    } else {
        ""
    };
    let mut html = crate::ui_format!(
        l,
        r#"<h1>用户管理</h1><p>当前模式 · {mode}</p>
        {skills}{notification_link}
        <h2>服务器公告</h2><form method="post" action="{base}/announcement"><label>公告<br><textarea name="text" rows="5" cols="45" maxlength="2048">{announcement}</textarea></label><br><button>发布公告</button></form>
        <h2>账号</h2><div class="table-scroll"><table><thead><tr><th>用户名</th><th>账号标识</th><th>状态</th><th>本月剩余额度</th><th>操作</th></tr></thead><tbody>"#,
        r#"<h1>User administration</h1><p>Current mode · {mode}</p>
        {skills}{notification_link}
        <h2>Server notice</h2><form method="post" action="{base}/announcement"><label>Notice<br><textarea name="text" rows="5" cols="45" maxlength="2048">{announcement}</textarea></label><br><button>Publish notice</button></form>
        <h2>Account</h2><div class="table-scroll"><table><thead><tr><th>Username</th><th>Account identifier</th><th>Status</th><th>Remaining quota this month</th><th>Actions</th></tr></thead><tbody>"#
    );
    for (id, account) in directory.accounts() {
        let remaining_bytes = if let Some((period, traffic)) = &quota_info {
            let Ok(quota) = traffic.snapshot(
                id,
                period,
                app.settings.commerce.utc_offset_minutes,
                app.budget(id),
            ) else {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            };
            quota.remaining_bytes
        } else {
            None
        };
        let blocked = account.banned
            || id
                .parse()
                .is_ok_and(|n| app.settings.banned_github_ids.contains(&n));
        let status = if blocked {
            l.pick("已封禁", "Blocked")
        } else if app.is_admin(id) {
            l.pick("管理员", "Administrator")
        } else {
            l.pick("正常", "Active")
        };
        let remaining = match remaining_bytes {
            Some(n) => crate::ui_format!(l, "{n} 字节", "{n} bytes"),
            None if app.lmm_wallet.is_some() => l.pick("钱包", "Wallet").into(),
            None => l.pick("不限", "Unlimited").into(),
        };
        let _ = write!(
            html,
            "<tr><td>{}</td><td>{id}</td><td>{status}</td><td>{remaining}</td><td>",
            escape(&account.name())
        );
        if app.tool_calls.is_some() {
            let label = l.pick("工具调用数", "Tool call count");
            let _ = write!(
                html,
                r#"<p><a href="/account/admin/tool-calls?subject={id}">{label}</a></p>"#
            );
        }
        if !app.is_admin(id) {
            let (value, label) = if account.banned {
                ("no", l.pick("解封", "Unblock"))
            } else {
                ("yes", l.pick("封禁", "Block"))
            };
            let _ = write!(
                html,
                r#"<form method="post" action="{base}/users/{id}/ban"><button name="banned" value="{value}">{label}</button></form>"#
            );
            let _ = crate::ui_write!(
                l,
                html,
                r#"<details><summary>删除账号</summary><form method="post" action="{base}/users/{id}/delete"><label><input type="checkbox" name="confirm" value="yes" required>确认删除账号资料并撤销访问权限。账单和流量记录将保留。</label><button>永久删除</button></form></details>"#,
                r#"<details><summary>Delete account</summary><form method="post" action="{base}/users/{id}/delete"><label><input type="checkbox" name="confirm" value="yes" required>Confirm deletion of account profile and revocation of access. Billing and traffic records are retained.</label><button>Permanently delete</button></form></details>"#
            );
        }
        if remaining_bytes.is_some() {
            let _ = crate::ui_write!(
                l,
                html,
                r#"<form method="post" action="{base}/users/{id}/quota"><label>剩余字节 <input name="bytes" type="number" min="0" required></label><button>更新</button></form>"#,
                r#"<form method="post" action="{base}/users/{id}/quota"><label>Remaining bytes <input name="bytes" type="number" min="0" required></label><button>Update</button></form>"#
            );
        }
        html.push_str("</td></tr>");
    }
    html.push_str("</tbody></table></div>");
    let layout = if app.hosted_admin() {
        crate::site::Layout::HostedOAuth
    } else {
        crate::site::Layout::Account
    };
    crate::site::document(l.pick("用户管理", "User administration"), layout, &html).into_response()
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
        mutate(app.clone(), subject, move |db| db.server_notice(&form.text)).await,
        app.admin_path(),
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
        mutate(app.clone(), subject, move |db| {
            db.ban(&target, form.banned == "yes")
        })
        .await,
        app.admin_path(),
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
        mutate(app.clone(), subject, move |db| db.delete(&target)).await,
        app.admin_path(),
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
    if !app.policy.billing.local_quota() {
        return StatusCode::FORBIDDEN.into_response();
    }
    let base = app.admin_path();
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
    result(adjustment, base)
}
