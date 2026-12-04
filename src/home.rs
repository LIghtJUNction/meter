//! Public SSMCP home page, with account navigation based on the browser session.

use std::sync::Arc;

use axum::{
    Router,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Response},
    routing::get,
};

use crate::{App, manage};

pub(super) fn routes() -> Router<Arc<App>> {
    Router::new().route("/", get(index)).route(
        "/home.css",
        get(|| async {
            (
                [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
                include_str!("home.css"),
            )
        }),
    )
}

async fn index(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    let announcement = {
        let Ok(directory) = app.directory.lock() else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        manage::message("服务器公告", directory.announcement())
    };
    let account_link = if app.subject(&headers).is_some() {
        r#"<a href="/account">账户</a>"#
    } else {
        r#"<a href="/oauth/github">登录</a>"#
    };
    (
        [(
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; style-src 'self'; base-uri 'none'; frame-ancestors 'none'",
        )],
        Html(format!(
            include_str!("home.html"),
            account_link = account_link,
            announcement = announcement,
        )),
    )
        .into_response()
}
