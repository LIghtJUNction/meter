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
}

pub(super) fn page(title: &str, body: &str) -> Html<String> {
    document(title, Layout::Account, body)
}

pub(super) fn document(title: &str, layout: Layout, body: &str) -> Html<String> {
    let title = crate::manage::escape(title);
    let (layout, extra_css) = match layout {
        Layout::Account => ("account", ""),
        Layout::Mounts => (
            "mounts",
            r#"<link rel="stylesheet" href="/account/mounts.css">"#,
        ),
    };
    Html(format!(
        r#"<!doctype html>
<html lang="zh-CN">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} · SSMCP</title><link rel="stylesheet" href="/site.css">{extra_css}</head>
<body class="{layout}"><header class="masthead"><a class="wordmark" href="/">SSMCP</a>
<nav aria-label="网站导航"><a href="/guide/zh">使用指南</a><a href="https://github.com/LIghtJUNction/ssmcp">GitHub</a><a href="/account">账户</a></nav>
</header><main>{body}</main></body>
</html>"#
    ))
}
