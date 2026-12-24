//! Standalone notification-channel preferences. This stage deliberately has no
//! mail dispatcher or arbitrary recipient/address input. Existing approvals remain separate.
use super::*;
use crate::accounts::NotificationChannels;

pub(super) fn routes() -> Router<Arc<App>> {
    Router::new()
        .route(
            "/account/notification-settings",
            get(user_page).post(user_save),
        )
        .route(
            "/account/admin/notifications",
            get(admin_page).post(admin_save),
        )
}

pub(super) fn channels(app: &App) -> std::result::Result<NotificationChannels, StatusCode> {
    app.directory
        .try_lock()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
        .notification_channels()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
}

fn admin_subject<'a>(
    app: &App,
    headers: &'a HeaderMap,
) -> std::result::Result<&'a str, StatusCode> {
    let subject = app.subject(headers).ok_or(StatusCode::UNAUTHORIZED)?;
    // Administrators are explicitly excluded from email authentication/linking,
    // so require their existing primary GitHub web session (not email or
    // management bearer). Do not change the email module's eligibility rules.
    let primary = crate::portal::cookie(headers, crate::portal::COOKIE)
        .and_then(|cookie| app.sessions.github_session(cookie))
        .and_then(|account| account.name().strip_prefix("github-"));
    if !crate::manage::web_admin(app, headers, subject) || primary != Some(subject) {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(subject)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminForm {
    csrf: String,
    in_app: Option<String>,
    email: Option<String>,
    confirm: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UserForm {
    csrf: String,
    review: String,
    email: Option<String>,
    confirm: String,
}

fn flag(value: Option<&str>) -> std::result::Result<bool, StatusCode> {
    match value {
        None => Ok(false),
        Some("yes") => Ok(true),
        _ => Err(StatusCode::BAD_REQUEST),
    }
}

async fn admin_page(ExtractState(app): ExtractState<Arc<App>>, headers: HeaderMap) -> Response {
    if let Err(status) = admin_subject(&app, &headers) {
        return status.into_response();
    }
    let Ok(flags) = channels(&app) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Ok(csrf) = form_csrf(&app, &headers) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let l = crate::site::Locale::current();
    let title = l.pick("通知渠道", "Notification channels");
    let inapp = if flags.in_app { "checked" } else { "" };
    let email = if flags.email { "checked" } else { "" };
    document(
        &app,
        title,
        &format!(
            "<h1>{title}</h1><p>{}</p><form class=\"access-form notification-preferences\" method=\"post\" action=\"/account/admin/notifications\"><input type=\"hidden\" name=\"csrf\" value=\"{}\"><label><input type=\"checkbox\" name=\"in_app\" value=\"yes\" {inapp}>{}</label><label><input type=\"checkbox\" name=\"email\" value=\"yes\" {email}>{}</label><label><input type=\"checkbox\" name=\"confirm\" value=\"yes\" required>{}</label><button>{}</button></form>",
            if app
                .notification_mail_ready
                .load(std::sync::atomic::Ordering::Acquire)
            {
                l.pick("独立设置通知渠道，不会修改任何授权。邮件仅在用户另行同意且绑定有效时尝试投递。","Set channels independently; no approval permissions change. Email attempts require the user's separate consent and current verified binding.")
            } else {
                l.pick("独立设置通知渠道，不会修改任何授权。邮件开关仅保存配置，投递服务尚未启用。","Set channels independently; no approval permissions change. The email switch stores a preference only; delivery is not yet available.")
            },
            escape(&csrf),
            l.pick("站内通知", "In-app notifications"),
            if app
                .notification_mail_ready
                .load(std::sync::atomic::Ordering::Acquire)
            {
                l.pick("允许邮件通知", "Permit email notifications")
            } else {
                l.pick(
                    "允许邮件通知（待投递功能）",
                    "Permit email notifications (delivery pending)",
                )
            },
            l.pick("确认更新渠道设置", "Confirm channel settings"),
            l.pick("保存", "Save")
        ),
    )
}

async fn admin_save(
    ExtractState(app): ExtractState<Arc<App>>,
    headers: HeaderMap,
    Form(form): Form<AdminForm>,
) -> Response {
    let subject = match admin_subject(&app, &headers) {
        Ok(s) => s.to_owned(),
        Err(status) => return status.into_response(),
    };
    if !verify_form(&app, &headers, &form.csrf) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if form.confirm != "yes" {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let (Ok(in_app), Ok(email)) = (flag(form.in_app.as_deref()), flag(form.email.as_deref()))
    else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let outcome = tokio::task::spawn_blocking(move || {
        let mut db = app
            .directory
            .lock()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if !db.allowed(&subject) || !app.is_admin(&subject) {
            return Err(StatusCode::FORBIDDEN);
        }
        db.set_notification_channels(NotificationChannels { in_app, email })
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    })
    .await;
    match outcome {
        Ok(Ok(())) => Redirect::to("/account/admin/notifications").into_response(),
        Ok(Err(status)) => status.into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn user_page(ExtractState(app): ExtractState<Arc<App>>, headers: HeaderMap) -> Response {
    let Some(subject) = app.subject(&headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let db = match app.directory.try_lock() {
        Ok(d) => d,
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    if !db.allowed(subject) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(review) = db.notification_review(subject) else {
        return StatusCode::FORBIDDEN.into_response();
    };
    let mailbox = db.notification_mailbox_summary(subject);
    let verified = mailbox.is_some();
    let opted_in = db.notification_email_opted_in(subject);
    let channels = match db.notification_channels() {
        Ok(flags) => flags,
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let eligible = db
        .notification_binding(subject, crate::commerce::now().saturating_add(1))
        .is_some();
    drop(db);
    let Ok(csrf) = form_csrf(&app, &headers) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let l = crate::site::Locale::current();
    let title = l.pick("通知设置", "Notification preferences");
    let checked = if opted_in { "checked" } else { "" };
    let dis = if verified { "" } else { "disabled" };
    document(
        &app,
        title,
        &format!(
            "<h1>{title}</h1><p>{}</p><p>{}</p><p>{}</p><form class=\"access-form notification-preferences\" method=\"post\" action=\"/account/notification-settings\"><input type=\"hidden\" name=\"csrf\" value=\"{}\"><input type=\"hidden\" name=\"review\" value=\"{}\"><label><input type=\"checkbox\" name=\"email\" value=\"yes\" {checked} {dis}>{}</label><label><input type=\"checkbox\" name=\"confirm\" value=\"yes\" required>{}</label><button>{}</button></form>",
            if app
                .notification_mail_ready
                .load(std::sync::atomic::Ordering::Acquire)
            {
                l.pick("邮件仅向本人已验证的绑定邮箱尝试投递。可随时取消，重新绑定邮箱后须重新同意。已经发出的邮件无法收回。","Email attempts use your own verified linked address. Opt out any time; relinking requires fresh consent. Previously sent mail cannot be recalled.")
            } else {
                l.pick("邮件仅向本人已验证的绑定邮箱发送。可随时取消，重新绑定邮箱后须重新同意。当前投递功能尚未启用。","Email is limited to your own verified linked address. Opt out any time; relinking requires fresh consent. Delivery is not yet available.")
            },
            mailbox
                .map(|m| format!(
                    "{} · {}",
                    l.pick("已验证邮箱", "Verified email linked"),
                    escape(&m)
                ))
                .unwrap_or_else(|| l
                    .pick("请先绑定并验证邮箱。", "Link and verify an email first.")
                    .to_owned()),
            if !app
                .notification_mail_ready
                .load(std::sync::atomic::Ordering::Acquire)
            {
                l.pick(
                    "邮件投递服务尚未启用。",
                    "Email delivery service is not enabled.",
                )
            } else if !channels.email {
                l.pick(
                    "管理员已关闭邮件通知。",
                    "Email notifications are disabled by the administrator.",
                )
            } else if eligible {
                l.pick(
                    "已同意，可接收后续符合条件的邮件通知。",
                    "Consented and eligible for future email attempts.",
                )
            } else if opted_in {
                l.pick(
                    "请重新确认邮件同意，旧同意不会自动激活。",
                    "Reconfirm your email consent; old consent is not automatically activated.",
                )
            } else {
                l.pick(
                    "尚未同意邮件通知。",
                    "Email notifications are not opted in.",
                )
            },
            escape(&csrf),
            escape(&review),
            l.pick(
                "同意接收授权请求相关邮件",
                "Opt in to approval-related email"
            ),
            l.pick("确认保存我的选择", "Confirm my choice"),
            l.pick("保存", "Save")
        ),
    )
}

async fn user_save(
    ExtractState(app): ExtractState<Arc<App>>,
    headers: HeaderMap,
    Form(form): Form<UserForm>,
) -> Response {
    let Some(subject) = app.subject(&headers).map(str::to_owned) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if !verify_form(&app, &headers, &form.csrf) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if form.confirm != "yes" {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Ok(email) = flag(form.email.as_deref()) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let outcome = tokio::task::spawn_blocking(move || {
        let mut db = app
            .directory
            .lock()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if !db.allowed(&subject) || (email && db.email_generation(&subject).is_none()) {
            return Err(StatusCode::FORBIDDEN);
        }
        if db.notification_review(&subject).as_deref() != Some(form.review.as_str()) {
            return Err(StatusCode::CONFLICT);
        }
        db.set_notification_email_opt_in(&subject, email, &form.review)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    })
    .await;
    match outcome {
        Ok(Ok(())) => Redirect::to("/account/notification-settings").into_response(),
        Ok(Err(status)) => status.into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}
