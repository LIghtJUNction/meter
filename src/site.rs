//! Shared layout for the rendered account and mount pages.

use axum::{http::header, response::Html};

pub(super) async fn stylesheet() -> ([(header::HeaderName, &'static str); 1], &'static str) {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        include_str!("site.css"),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Locale {
    Zh,
    En,
}

impl Locale {
    pub(super) fn from_headers(headers: &axum::http::HeaderMap) -> Self {
        let Some(value) = headers
            .get(header::ACCEPT_LANGUAGE)
            .and_then(|v| v.to_str().ok())
        else {
            return Self::Zh;
        };
        let mut best = None;
        for preference in value.split(',').take(24) {
            let mut fields = preference.trim().split(';');
            let tag = fields.next().unwrap_or("").trim();
            let Some(locale) = tag.split('-').next().and_then(|lang| {
                if lang.eq_ignore_ascii_case("zh") {
                    Some(Self::Zh)
                } else if lang.eq_ignore_ascii_case("en") {
                    Some(Self::En)
                } else {
                    None
                }
            }) else {
                continue;
            };
            let weight = fields
                .find_map(|f| f.trim().strip_prefix("q="))
                .map_or(1.0, |q| q.parse::<f32>().unwrap_or(0.0));
            if weight > 0.0 && weight <= 1.0 && best.is_none_or(|(q, _)| weight > q) {
                best = Some((weight, locale));
            }
        }
        best.map_or(Self::En, |(_, locale)| locale)
    }

    pub(super) fn from_tag(tag: &str) -> Self {
        if tag.starts_with("zh") {
            Self::Zh
        } else {
            Self::En
        }
    }

    pub(super) fn language(self) -> &'static str {
        self.pick("zh-CN", "en")
    }

    pub(super) fn pick<'a>(self, zh: &'a str, en: &'a str) -> &'a str {
        match self {
            Self::Zh => zh,
            Self::En => en,
        }
    }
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

pub(super) fn localized_page(locale: Locale, title: &str, body: &str) -> Html<String> {
    localized_document(locale, title, Layout::Account, body)
}

pub(super) fn document(title: &str, layout: Layout, body: &str) -> Html<String> {
    localized_document(Locale::Zh, title, layout, body)
}

pub(super) fn localized_document(
    locale: Locale,
    title: &str,
    layout: Layout,
    body: &str,
) -> Html<String> {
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
        locale.pick(
            r#"<a class="wordmark" href="/">SSMCP</a><nav aria-label="网站导航"><a href="/docs">文档</a><a href="/guide/zh">使用指南</a><a href="https://github.com/LIghtJUNction/ssmcp">GitHub</a><a href="/account">账户</a></nav>"#,
            r#"<a class="wordmark" href="/">SSMCP</a><nav aria-label="Site navigation"><a href="/docs">Docs</a><a href="/guide/en">Guide</a><a href="https://github.com/LIghtJUNction/ssmcp">GitHub</a><a href="/account">Account</a></nav>"#,
        )
    };
    let standalone = css == "/site.css";
    let lang = if standalone {
        locale.language()
    } else {
        "zh-CN"
    };
    let scope = if standalone { " standalone" } else { "" };
    Html(format!(
        r#"<!doctype html>
<html lang="{lang}">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} · SSMCP</title><link rel="stylesheet" href="{css}">{extra_css}</head>
<body class="{layout}{scope}"><header class="masthead">{header}
</header><main>{body}</main></body>
</html>"#
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderMap;

    #[test]
    fn browser_language_prefers_supported_weighted_locale() {
        let mut headers = HeaderMap::new();
        assert_eq!(Locale::from_headers(&headers), Locale::Zh);
        for (header, expected) in [
            ("en-US,en;q=0.9,zh-CN;q=0.7", Locale::En),
            ("en;q=0.6,zh-Hans;q=0.9", Locale::Zh),
            ("zh;q=0,en;q=0.4", Locale::En),
            ("fr-FR", Locale::En),
        ] {
            headers.insert(header::ACCEPT_LANGUAGE, header.parse().unwrap());
            assert_eq!(Locale::from_headers(&headers), expected);
        }
    }

    #[test]
    fn standalone_scope_does_not_leak_to_hosted_layout() {
        let standalone = localized_page(Locale::En, "Account", "<h1>Example</h1>").0;
        assert!(
            standalone.contains("lang=\"en\"")
                && standalone.contains("class=\"account standalone\"")
                && standalone.contains("/guide/en")
        );
        let hosted = localized_document(
            Locale::En,
            "Account",
            Layout::HostedOAuth,
            "<h1>Example</h1>",
        )
        .0;
        assert!(
            hosted.contains("lang=\"zh-CN\"")
                && !hosted.contains("class=\"account standalone\"")
                && hosted.contains("/ssmcp/oauth/style.css")
        );
    }
}
