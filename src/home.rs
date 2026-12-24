//! Public SSMCP home page, with account navigation based on the browser session.

use std::sync::Arc;

use axum::{
    Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::get,
};

use crate::{App, manage, site::Locale};

pub(super) fn routes() -> Router<Arc<App>> {
    Router::new().route("/", get(index))
}

async fn index(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    let locale = Locale::current();
    let announcement = {
        let Ok(directory) = app.directory.lock() else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        manage::message(
            locale.pick("服务器公告", "Server notice"),
            directory.announcement(),
        )
    };
    let account_link = if app.subject(&headers).is_some() {
        format!(
            r#"<a href="/account">{}</a>"#,
            locale.pick("账户", "Account")
        )
    } else {
        format!(
            r#"<a href="{}">{}</a>"#,
            crate::email_auth::login_path(&app),
            locale.pick("登录", "Sign in")
        )
    };
    Html(format!(
        include_str!("home.html"),
        account_link = account_link,
        announcement = announcement,
        tool_calls = crate::tool_calls::display(&app, None),
        lang = locale.language(),
        theme = crate::site::theme(),
        surface = crate::site::surface_attribute(),
        appearance = crate::site::appearance_link(locale),
        title = locale.pick("SSMCP", "SSMCP | Self-hosted MCP gateway"),
        description = locale.pick("通过一个 MCP 地址访问发布端挂载的本地服务、命令、技能和文件。", "Access authorized files, commands, skills and local MCP services from one endpoint."),
        navigation = locale.pick("网站导航", "Site navigation"),
        docs = locale.pick("文档", "Docs"),
        guide_lang = locale.pick("zh", "en"),
        guide = locale.pick("使用指南", "Guide"),
        heading = locale.pick("把本机资源<br>挂到同一个入口", "Your devices.<br>One MCP gateway."),
        intro = locale.pick("用 SSMCP 发布本地 MCP 服务、命令行工具、技能和文件。在 MCP 客户端连接 <code>/mcp</code>，也可以在网页上浏览挂载目录。", "Publish selected files, commands, skills and local MCP services. Connect your MCP client at <code>/mcp</code> or browse the authorized mounts."),
        browse = locale.pick("浏览挂载资源", "Browse mounts"),
        quickstart = locale.pick("快速入门", "Quickstart"),
    ))
    .into_response()
}
