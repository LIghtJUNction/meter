//! Shared mount browser's synthetic directory pages and FHS navigation links.
//! Physical file listings still use mounts::load and the existing renderer.
use super::{HOSTED_PAGE, PAGE};
use crate::{manage::escape, mount_layout::PublicNode};
use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
};
use std::fmt::Write;

pub(super) fn url(page: &str, path: &str, preview: bool) -> String {
    let mut serializer = form_urlencoded::Serializer::new(String::new());
    serializer
        .append_pair("layout", "fhs")
        .append_pair("path", path);
    if preview {
        serializer.append_pair("preview", "true");
    }
    // Every caller embeds this in an HTML attribute, never directly as a URL
    // in a redirect or into the native MCP command.
    escape(&format!("{page}?{}", serializer.finish()))
}

pub(super) fn legacy_root(page: &str) -> String {
    debug_assert!(matches!(page, PAGE | HOSTED_PAGE));
    format!("{page}?layout=legacy")
}

pub(super) fn breadcrumbs(html: &mut String, page: &str, path: &str) {
    if path == "/" {
        html.push_str(r#"<span aria-current="page">/</span>"#);
        return;
    }
    let _ = write!(html, r#"<a href="{}">/</a>"#, url(page, "/", false));
    let mut prefix = String::new();
    let mut parts = path.trim_start_matches('/').split('/').peekable();
    while let Some(part) = parts.next() {
        prefix.push('/');
        prefix.push_str(part);
        let label = escape(part);
        if parts.peek().is_none() {
            let _ = write!(
                html,
                r#" <span aria-hidden="true">/</span> <span aria-current="page">{label}</span>"#
            );
        } else {
            let _ = write!(
                html,
                r#" <span aria-hidden="true">/</span> <a href="{}">{label}</a>"#,
                url(page, &prefix, false)
            );
        }
    }
}

const ROOT: &[(&str, &str)] = &[
    ("home", "/home"),
    ("mnt", "/mnt"),
    ("srv", "/srv"),
    ("etc", "/etc"),
    ("usr", "/usr"),
];
const SERVICES: &[(&str, &str)] = &[("groups", "/srv/groups"), ("shared", "/srv/shared")];
const USR: &[(&str, &str)] = &[("bin", "/usr/bin")];

pub(super) fn synthetic(
    page: &str,
    path: &str,
    entries: &[(&str, &str)],
    status: StatusCode,
    note: Option<&str>,
) -> Response {
    let mut html = r#"<h1>挂载资源</h1><div class="browser" aria-label="挂载目录" role="region"><div class="toolbar"><nav aria-label="当前路径">"#.to_owned();
    breadcrumbs(&mut html, page, path);
    let _ = write!(
        html,
        r#"</nav><div class="actions"><a href="{}">根目录</a><a href="{}">旧布局</a></div></div>"#,
        url(page, "/", false),
        legacy_root(page)
    );
    if let Some(note) = note {
        let _ = write!(html, r#"<p class="status">{}</p>"#, escape(note));
    }
    if !entries.is_empty() {
        let _ = write!(html, r#"<p class="summary">{} 项</p>"#, entries.len());
        html.push_str(r#"<table role="table"><thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">名称</th><th role="columnheader" scope="col">类型</th><th role="columnheader" scope="col">修改时间</th><th role="columnheader" scope="col">权限</th><th role="columnheader" scope="col">大小</th></tr></thead><tbody role="rowgroup">"#);
        for (name, target) in entries {
            let _ = write!(
                html,
                r#"<tr role="row"><td role="cell"><div class="entry-heading"><a class="entry-name" href="{}"><span class="mark folder" aria-hidden="true"></span><span>{}</span></a></div></td><td role="cell">目录</td><td role="cell" data-empty="true">—</td><td role="cell">—</td><td role="cell" data-empty="true">—</td></tr>"#,
                url(page, target, false),
                escape(name)
            );
        }
        html.push_str("</tbody></table>");
    }
    html.push_str("</div>");
    let layout = if page == HOSTED_PAGE {
        crate::site::Layout::HostedMounts
    } else {
        crate::site::Layout::Mounts
    };
    (status, crate::site::document("挂载资源", layout, &html)).into_response()
}

pub(super) fn root(page: &str) -> Response {
    synthetic(page, "/", ROOT, StatusCode::OK, None)
}

pub(super) fn services(page: &str) -> Response {
    synthetic(page, "/srv", SERVICES, StatusCode::OK, None)
}

pub(super) fn public_pending(page: &str, path: &str, node: &PublicNode) -> Response {
    // Until the actual restricted public dispatcher is integrated and enabled,
    // no alias may be routed to the user's primary publisher. /usr is merely a
    // synthetic container, never a host directory.
    if *node == PublicNode::Usr {
        return synthetic(page, path, USR, StatusCode::OK, None);
    }
    synthetic(
        page,
        path,
        &[],
        StatusCode::SERVICE_UNAVAILABLE,
        Some("公共资源尚未配置。"),
    )
}
