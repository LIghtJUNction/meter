//! Shared layout for the rendered account and mount pages.

use axum::{http::header, response::Html};

pub(super) async fn stylesheet() -> ([(header::HeaderName, &'static str); 1], &'static str) {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        include_str!("site.css"),
    )
}

#[derive(Clone, Copy)]
pub(super) enum Layout {
    Account,
    Mounts,
    HostedMounts,
    HostedOAuth,
}

pub(super) fn page(title: &str, body: &str) -> Html<String> {
    document(title, Layout::Account, body)
}

pub(super) fn document(title: &str, layout: Layout, body: &str) -> Html<String> {
    let title = crate::manage::escape(title);
    let (layout, css, extra_css) = match layout {
        Layout::Account => ("account", "/site.css", ""),
        Layout::Mounts => (
            "mounts",
            "/site.css",
            r#"<link rel="stylesheet" href="/account/mounts.css">"#,
        ),
        Layout::HostedMounts => (
            "mounts",
            "/ssmcp/oauth/style.css",
            r#"<link rel="stylesheet" href="/ssmcp/mounts.css">"#,
        ),
        Layout::HostedOAuth => ("account", "/ssmcp/oauth/style.css", ""),
    };
    let header = if layout == "mounts" && css == "/ssmcp/oauth/style.css" {
        r#"<a class="wordmark" href="/ssmcp">LMM API · SSMCP</a><nav aria-label="网站导航"><a href="/ssmcp/docs">文档</a><a href="/ssmcp/oauth/context">云端上下文</a><a href="/ssmcp">返回 SSMCP</a></nav>"#
    } else if css == "/ssmcp/oauth/style.css" {
        r#"<a class="wordmark" href="/ssmcp">SSMCP</a><nav aria-label="网站导航"><a href="/ssmcp/docs">文档</a></nav>"#
    } else {
        r#"<a class="wordmark" href="/">SSMCP</a><nav aria-label="网站导航"><a href="/docs">文档</a><a href="/guide/zh">使用指南</a><a href="https://github.com/LIghtJUNction/ssmcp">GitHub</a><a href="/account">账户</a></nav>"#
    };
    Html(format!(
        r#"<!doctype html>
<html lang="zh-CN">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} · SSMCP</title><link rel="stylesheet" href="{css}">{extra_css}</head>
<body class="{layout}"><header class="masthead">{header}
</header><main>{body}</main></body>
</html>"#
    ))
}
