//! Shared layout for the rendered account and mount pages.

use axum::{
    extract::{Query, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::Next,
    response::{Html, IntoResponse, Redirect, Response},
};
use serde::Deserialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Theme {
    System,
    Light,
    Dark,
}
impl Theme {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "system" => Some(Self::System),
            "light" => Some(Self::Light),
            "dark" => Some(Self::Dark),
            _ => None,
        }
    }
    fn tag(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }
}
#[derive(Clone, Copy)]
pub(super) struct Preferences {
    locale: Locale,
    choice: &'static str,
    theme: Theme,
}
tokio::task_local! { static PREFERENCES: Preferences; }

fn preferences(headers: &HeaderMap) -> Preferences {
    let auto = || Locale::from_headers(headers);
    let mut value = None;
    for cookie in headers.get_all(header::COOKIE) {
        if let Ok(cookie) = cookie.to_str() {
            for field in cookie.split(';') {
                if let Some(v) = field.trim().strip_prefix("ssmcp_appearance=") {
                    if value.is_some() {
                        return Preferences {
                            locale: auto(),
                            choice: "system",
                            theme: Theme::System,
                        };
                    }
                    value = Some(v);
                }
            }
        }
    }
    let Some((language, theme)) = value.and_then(|v| v.split_once('.')) else {
        return Preferences {
            locale: auto(),
            choice: "system",
            theme: Theme::System,
        };
    };
    let choice = match language {
        "zh" => "zh",
        "en" => "en",
        _ => "system",
    };
    Preferences {
        locale: match choice {
            "zh" => Locale::Zh,
            "en" => Locale::En,
            _ => auto(),
        },
        choice,
        theme: Theme::parse(theme).unwrap_or(Theme::System),
    }
}

pub(super) fn standalone(app: &crate::App) -> bool {
    app.publisher_frontend.is_none() && app.settings.oauth_issuer_path.is_empty()
}
pub(super) async fn appearance_scope(
    State(app): State<std::sync::Arc<crate::App>>,
    req: Request,
    next: Next,
) -> Response {
    if !standalone(&app) {
        return next.run(req).await;
    }
    let pref = preferences(req.headers());
    PREFERENCES.scope(pref, next.run(req)).await
}

/// Rendering in a blocking worker must receive the request's presentation
/// preference explicitly. It contains no authorization or session material.
pub(super) fn capture_preferences() -> Option<Preferences> {
    PREFERENCES.try_with(|p| *p).ok()
}

pub(super) fn with_preferences<T>(
    preference: Option<Preferences>,
    render: impl FnOnce() -> T,
) -> T {
    match preference {
        Some(preference) => PREFERENCES.sync_scope(preference, render),
        None => render(),
    }
}

pub(super) fn explicit_language() -> bool {
    PREFERENCES
        .try_with(|p| p.choice != "system")
        .unwrap_or(false)
}

pub(super) fn theme() -> &'static str {
    PREFERENCES.try_with(|p| p.theme.tag()).unwrap_or("system")
}
/// Only the actual standalone request scope may opt into the quieter visual
/// treatment. Hosted LMM pages can share stylesheet bytes but never this flag.
pub(super) fn surface_attribute() -> &'static str {
    if capture_preferences().is_some() {
        r#" data-surface="standalone""#
    } else {
        ""
    }
}

pub(super) fn appearance_link(locale: Locale) -> String {
    if PREFERENCES.try_with(|_| ()).is_err() {
        return String::new();
    }
    format!(
        r#"<a href="/appearance">{}</a>"#,
        locale.pick("外观与语言", "Appearance")
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Appearance {
    language: Option<String>,
    theme: Option<String>,
}

pub(super) async fn appearance(Query(query): Query<Appearance>) -> Response {
    if query.language.is_some() || query.theme.is_some() {
        let (Some(language), Some(theme)) = (query.language.as_deref(), query.theme.as_deref())
        else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        if !matches!(language, "en" | "zh" | "system") || Theme::parse(theme).is_none() {
            return StatusCode::BAD_REQUEST.into_response();
        }
        let mut response = Redirect::to("/appearance").into_response();
        let cookie = format!(
            "ssmcp_appearance={language}.{theme}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=31536000"
        );
        response.headers_mut().append(
            header::SET_COOKIE,
            HeaderValue::from_str(&cookie).expect("validated preference"),
        );
        return response;
    }
    let pref = PREFERENCES.try_with(|p| *p).unwrap_or(Preferences {
        locale: Locale::Zh,
        choice: "system",
        theme: Theme::System,
    });
    let l = pref.locale;
    let options = |items: &[(&str, &str)], selected: &str| {
        items
            .iter()
            .map(|(value, label)| {
                format!(
                    r#"<option value="{value}"{}>{label}</option>"#,
                    if *value == selected { " selected" } else { "" }
                )
            })
            .collect::<String>()
    };
    let langs = options(
        &[
            ("system", l.pick("跟随系统", "System")),
            ("zh", "简体中文"),
            ("en", "English"),
        ],
        pref.choice,
    );
    let themes = options(
        &[
            ("system", l.pick("跟随系统", "System")),
            ("light", l.pick("浅色", "Light")),
            ("dark", l.pick("深色", "Dark")),
        ],
        pref.theme.tag(),
    );
    let title = l.pick("外观与语言", "Appearance and language");
    page(title, &format!(r#"<h1>{title}</h1><form class="appearance-form" method="get" action="/appearance"><label for="appearance-language">{}</label><select id="appearance-language" name="language">{langs}</select><label for="appearance-theme">{}</label><select id="appearance-theme" name="theme">{themes}</select><button type="submit">{}</button></form>"#, l.pick("语言", "Language"), l.pick("主题", "Theme"), l.pick("保存", "Save"))).into_response()
}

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
    pub(super) fn current() -> Self {
        PREFERENCES.try_with(|p| p.locale).unwrap_or(Self::Zh)
    }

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
    localized_document(Locale::current(), title, layout, body)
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
        r#"<a class="wordmark" href="/ssmcp">LMM API · SSMCP</a><nav aria-label="网站导航"><a class="nav-device" href="/ssmcp/oauth/device">设备码授权</a><a href="/ssmcp/docs">文档</a><a href="/ssmcp/oauth/context">云端上下文</a><a href="/ssmcp">返回 SSMCP</a></nav>"#
    } else if css == "/ssmcp/oauth/style.css" {
        r#"<a class="wordmark" href="/ssmcp">SSMCP</a><nav aria-label="网站导航"><a class="nav-device" href="/ssmcp/oauth/device">设备码授权</a><a href="/ssmcp/docs">文档</a></nav>"#
    } else {
        locale.pick(
            r#"<a class="wordmark" href="/">SSMCP</a><nav aria-label="网站导航"><a class="nav-device" href="/oauth/device">设备码授权</a><a href="/docs">文档</a><a href="/guide/zh">使用指南</a><a href="https://github.com/LIghtJUNction/ssmcp">GitHub</a><a href="/account">账户</a></nav>"#,
            r#"<a class="wordmark" href="/">SSMCP</a><nav aria-label="Site navigation"><a class="nav-device" href="/oauth/device">Device Code</a><a href="/docs">Docs</a><a href="/guide/en">Guide</a><a href="https://github.com/LIghtJUNction/ssmcp">GitHub</a><a href="/account">Account</a></nav>"#,
        )
    };
    let standalone = css == "/site.css";
    let lang = if standalone {
        locale.language()
    } else {
        "zh-CN"
    };
    let scope = if standalone { " standalone" } else { "" };
    let theme = if standalone { theme() } else { "system" };
    let surface = if standalone { surface_attribute() } else { "" };
    let appearance = if standalone {
        appearance_link(locale)
    } else {
        String::new()
    };
    Html(format!(
        r#"<!doctype html>
<html lang="{lang}" data-theme="{theme}">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} · SSMCP</title><link rel="stylesheet" href="{css}">{extra_css}</head>
<body class="{layout}{scope}"{surface}><header class="masthead">{header}{appearance}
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
    fn appearance_cookie_only_selects_presentation_and_duplicate_is_ignored() {
        let mut headers = HeaderMap::new();
        headers.insert(header::ACCEPT_LANGUAGE, "zh-CN, en;q=0.6".parse().unwrap());
        headers.insert(
            header::COOKIE,
            "session=unrelated; ssmcp_appearance=en.dark"
                .parse()
                .unwrap(),
        );
        let preference = preferences(&headers);
        assert_eq!(preference.locale, Locale::En);
        assert_eq!(preference.theme, Theme::Dark);
        headers.append(header::COOKIE, "ssmcp_appearance=zh.light".parse().unwrap());
        let preference = preferences(&headers);
        assert_eq!(preference.locale, Locale::Zh);
        assert_eq!(preference.theme, Theme::System);
    }

    #[test]
    fn quieter_surface_is_only_present_on_actual_standalone_scope() {
        let plain = localized_page(Locale::Zh, "Account", "<h1>Example</h1>").0;
        assert!(!plain.contains(r#"data-surface="standalone""#));
        let pref = Preferences {
            locale: Locale::En,
            choice: "en",
            theme: Theme::Dark,
        };
        with_preferences(Some(pref), || {
            let standalone = localized_page(Locale::En, "Account", "<h1>Example</h1>").0;
            assert!(standalone.contains(r#"data-surface="standalone""#));
            let hosted = localized_document(
                Locale::En,
                "Account",
                Layout::HostedOAuth,
                "<h1>Example</h1>",
            )
            .0;
            assert!(!hosted.contains(r#"data-surface="standalone""#));
        });
        assert!(surface_attribute().is_empty());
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

/// Select source-owned templates before formatting their unchanged dynamic values.
#[macro_export]
macro_rules! ui_format {
    ($l:expr, $zh:literal, $en:literal $($arg:tt)*) => {{
        if $l == $crate::site::Locale::En { format!($en $($arg)*) }
        else { format!($zh $($arg)*) }
    }};
}
#[macro_export]
macro_rules! ui_write {
    ($l:expr, $out:expr, $zh:literal, $en:literal $($arg:tt)*) => {{
        if $l == $crate::site::Locale::En { write!($out, $en $($arg)*) }
        else { write!($out, $zh $($arg)*) }
    }};
}
