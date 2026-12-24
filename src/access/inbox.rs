//! Read-only recipient-scoped views of current human actions and explicit grants.
//! No new approval, revocation or identity mechanism.
use super::*;
use axum::http::header::{CACHE_CONTROL, REFERRER_POLICY};

const PAGE: usize = 100;
pub(super) fn short_utc(timestamp: u64) -> String {
    crate::commerce::expiry_label(timestamp, 0)
        .ok()
        .and_then(|s| s.get(..16).map(|prefix| format!("{prefix} UTC")))
        .unwrap_or_else(|| timestamp.to_string())
}
pub(super) fn grant_mask(bits: u8) -> String {
    [(4, 'r'), (2, 'w'), (1, 'x')]
        .into_iter()
        .map(|(mask, ch)| if bits & mask != 0 { ch } else { '-' })
        .collect()
}

pub(super) fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/account/notifications", get(web))
        .route("/account/grants", get(grants))
}

fn private(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    response
}

fn action_kind(action: &Action) -> (&'static str, &'static str, &'static str) {
    match action.spec.kind.as_str() {
        "request" => (
            "resource_request",
            "资源访问请求",
            "Resource access request",
        ),
        "revoke" | "revoke_link" => ("revocation", "撤销授权请求", "Access revocation request"),
        _ => (
            "authorization",
            "授权或确认请求",
            "Authorization or confirmation request",
        ),
    }
}

fn rows(app: &App, subject: &str) -> std::result::Result<(Vec<Value>, usize, bool), StatusCode> {
    let l = crate::site::Locale::current();
    let clock = now();
    let state = app
        .access
        .try_lock()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let directory = app
        .directory
        .try_lock()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let mut rows: Vec<_> = state.actions.iter()
        .filter(|(_, action)| action.approver == subject && action.expires.saturating_add(ACTION_SECONDS) > clock)
        .map(|(id, action)| {
            let (kind, zh, en) = action_kind(action);
            let status = match action.status {
                Outcome::Pending if action.expires > clock && action.revision == collaboration::revision(&state, action) && recipient_snapshot_valid(&directory, action) => "pending",
                Outcome::Pending | Outcome::Expired => "expired",
                _ => "handled",
            };
            json!({"kind":kind,"status":status,"title":l.pick(zh,en),"expires_at":action.expires,"review_url":format!("{}/account/actions/{id}", app.settings.public_url)})
        }).collect();
    drop(directory);
    drop(state);
    // The existing device inbox already binds requests to owner, issuer and
    // origin. Do not expose even its opaque decision handle or its short code.
    rows.extend(crate::mcp_oauth::device::notification_expiries(app,subject,&app.settings.public_url,"/oauth")?.into_iter().map(|expiry| json!({
        "kind":"device_signin","status":"pending","title":l.pick("设备登录请求","Device sign-in request"),"expires_at":expiry,"review_url":null
    })));
    rows.sort_by_key(|row| {
        (
            row["status"] != "pending",
            std::cmp::Reverse(row["expires_at"].as_u64().unwrap_or_default()),
            row["review_url"].as_str().unwrap_or_default().to_owned(),
        )
    });
    let pending = rows.iter().filter(|r| r["status"] == "pending").count();
    let more = rows.len() > PAGE;
    rows.truncate(PAGE);
    Ok((rows, pending, more))
}

pub(super) fn mobile(
    app: &App,
    subject: &str,
    account: String,
) -> std::result::Result<Json<Value>, StatusCode> {
    let enabled = notification_preferences::channels(app)?.in_app;
    let (items, pending, more) = if enabled {
        rows(app, subject)?
    } else {
        (Vec::new(), 0, false)
    };
    Ok(Json(
        json!({"account":account,"notifications":items,"pending_count":pending,"has_more":more,"in_app_enabled":enabled}),
    ))
}

async fn web(ExtractState(app): ExtractState<Arc<App>>, headers: HeaderMap) -> Response {
    let Some(subject) = app.subject(&headers) else {
        return crate::manage::denied(&app, StatusCode::UNAUTHORIZED);
    };
    if let Err(status) = owner(&app, subject, None) {
        return status.into_response();
    }
    match notification_preferences::channels(&app) {
        Ok(channels) if !channels.in_app => {
            let l = crate::site::Locale::current();
            return private(document(&app,l.pick("通知","Notifications"),l.pick("<h1>通知</h1><p>管理员已关闭站内通知展示。原审批与访问权限不受影响。</p><p><a href=\"/account/notification-settings\">通知设置</a> · <a href=\"/srv/collaboration\">申请或邀请</a></p>","<h1>Notifications</h1><p>In-app notifications are disabled by the administrator. Existing approval and access flows remain available.</p><p><a href=\"/account/notification-settings\">Notification preferences</a> · <a href=\"/srv/collaboration\">Request or invite</a></p>")));
        }
        Ok(_) => {}
        Err(status) => return status.into_response(),
    }
    let (items, pending, more) = match rows(&app, subject) {
        Ok(value) => value,
        Err(status) => return status.into_response(),
    };
    let l = crate::site::Locale::current();
    let title = l.pick("通知", "Notifications");
    let hint=l.pick("当前待处理与近期已处理请求，仅在原请求有效期及短暂过期保留期内显示，服务重启后可能清除。这里只展示通知，审批仍需你确认。","Current pending and recent handled requests, retained only for the original action lifetime and brief expiry window. They may clear on restart. Approvals still require your review.");
    let mut body = format!(
        "<h1>{title}</h1><p class=\"notification-count\">{} {pending}</p><p>{hint}</p><ul class=\"notification-list\">",
        l.pick("待处理", "Pending")
    );
    if items.is_empty() {
        body.push_str(l.pick("<li>当前没有请求。</li>", "<li>No current requests.</li>"));
    }
    for row in items {
        let state = match row["status"].as_str() {
            Some("pending") => l.pick("待处理", "Pending"),
            Some("handled") => l.pick("已处理", "Handled"),
            _ => l.pick("已失效", "No longer valid"),
        };
        let title = escape(row["title"].as_str().unwrap_or_default());
        let expiry = row["expires_at"]
            .as_u64()
            .map(short_utc)
            .unwrap_or_default();
        let _ = write!(
            body,
            "<li><div class=\"notification-main\"><strong>{title}</strong><small>{state} · {} {}</small></div>",
            l.pick("到期", "Expires"),
            escape(&expiry)
        );
        if let Some(url) = row["review_url"].as_str() {
            let _ = write!(
                body,
                "<a class=\"notification-review\" href=\"{}\">{}</a>",
                escape(url),
                l.pick("查看请求", "Review request")
            );
        } else {
            let _ = write!(
                body,
                " · {}",
                l.pick(
                    "请在已授权手机 App 核对设备登录请求",
                    "Review in the authorized mobile app"
                )
            );
        }
        body.push_str("</li>");
    }
    body.push_str("</ul>");

    if more {
        body.push_str(l.pick(
            "<p>还有较早请求。此视图仅展示最近100条。</p>",
            "<p>Older requests omitted; this view shows up to 100 recent items.</p>",
        ));
    }
    body.push_str(l.pick("<p><a href=\"/account/notification-settings\">通知设置</a> · <a href=\"/srv/collaboration\">申请或邀请</a> · <a href=\"/account/grants\">已授予权限</a> · <a href=\"/account\">返回账户</a></p>","<p><a href=\"/account/notification-settings\">Notification settings</a> · <a href=\"/srv/collaboration\">Request or invite</a> · <a href=\"/account/grants\">Granted access</a> · <a href=\"/account\">Back to account</a></p>"));
    private(document(&app, title, &body))
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Page {
    #[serde(default)]
    page: usize,
}

async fn grants(
    ExtractState(app): ExtractState<Arc<App>>,
    headers: HeaderMap,
    Query(query): Query<Page>,
) -> Response {
    let Some(subject) = app.subject(&headers) else {
        return crate::manage::denied(&app, StatusCode::UNAUTHORIZED);
    };
    let (_, name) = match owner(&app, subject, None) {
        Ok(v) => v,
        Err(status) => return status.into_response(),
    };
    let Some(offset) = query.page.checked_mul(PAGE).filter(|n| *n <= 1_280_000) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let state = match app.access.try_lock() {
        Ok(s) => s,
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let Ok((items, more)) = state.store.owner_grants(subject, offset, PAGE, now()) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    drop(state);
    let directory = match app.directory.try_lock() {
        Ok(d) => d,
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let l = crate::site::Locale::current();
    let title = l.pick("已授予权限", "Granted access");
    let mut body=format!("<h1>{title}</h1><p>{}</p><ul class=\"notification-list\">",l.pick("在这里查看本人明确授予且尚未到期的本地资源权限（不含继承权限）。撤销请进入资源页，核对并确认。其它独立权限与已经下载的文件不受此操作影响。","Review your own unexpired explicit local resource grants (excluding inherited permissions). Open the resource page and confirm revocation. Other independent permissions and existing downloads are unaffected."));
    if items.is_empty() {
        body.push_str(l.pick(
            "<li>当前没有明确授予的有效权限。</li>",
            "<li>No active explicit grants.</li>",
        ));
    }
    for (resource, grant) in items {
        let recipient = recipient_handle(&directory, &grant.subject)
            .unwrap_or_else(|| l.pick("接收人不可用", "Recipient unavailable").to_owned());
        let expiry = if grant.expires_at == 0 {
            l.pick("直到撤销", "Until revoked").to_owned()
        } else {
            short_utc(grant.expires_at)
        };
        let _ = write!(
            body,
            "<li><div class=\"notification-main\"><strong><code>{}{}</code></strong><small>{} · {} · {}</small></div><a class=\"notification-review\" href=\"{}\">{}</a></li>",
            escape(&resource.device),
            escape(&resource.path),
            escape(&recipient),
            grant_mask(grant.permissions),
            escape(&expiry),
            escape(&browser_access_url(&app, &name, &resource)),
            l.pick("查看或撤销", "Review or revoke")
        );
    }
    drop(directory);
    body.push_str("</ul>");
    if query.page > 0 {
        let _ = write!(
            body,
            "<a href=\"?page={}\">{}</a> ",
            query.page - 1,
            l.pick("上一页", "Previous")
        );
    }
    if more {
        let _ = write!(
            body,
            "<a href=\"?page={}\">{}</a>",
            query.page + 1,
            l.pick("下一页", "Next")
        );
    }
    body.push_str(l.pick(
        "<p><a href=\"/account\">返回账户</a></p>",
        "<p><a href=\"/account\">Back to account</a></p>",
    ));
    private(document(&app, title, &body))
}
