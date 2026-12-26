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
    let hosting = hosting_note(
        locale,
        crate::site::standalone(&app),
        &app.settings.public_url,
        app.commerce.is_some() && app.policy.billing.local_quota(),
    );
    Html(format!(
        include_str!("home.html"),
        account_link = account_link,
        announcement = announcement,
        hosting = hosting,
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
        browse = locale.pick("我的资源", "My Resources"),
        quickstart = locale.pick("快速入门", "Quickstart"),
        rescue_section = format!(
            r#"<section aria-labelledby="rescue-title"><h2 id="rescue-title">{}</h2><p>{}</p><pre><code>ssmcp rescue {}</code></pre></section>"#,
            locale.pick("一行救援模式 · 零配置启动", "One-line rescue mode · zero config"),
            locale.pick(
                "无需配置文件与用户名，前台自动挂载当前系统的可用 Shell，并同时展示授权链接、授权码与终端二维码（支持 SSMCP 安卓版扫码授权）。追加 <code>--init</code> 可初始化本地配置。",
                "No config file or username required. Runs in the foreground, auto-mounts available shells, and shows the verification link, code, and terminal QR code (scannable with SSMCP Android). Add <code>--init</code> to save config.toml."
            ),
            app.settings.public_url.trim_start_matches("https://").trim_start_matches("http://").trim_end_matches('/'),
        ),
    ))
    .into_response()
}

// This offer and the static legal documents belong to this hosted instance,
// not a generic standalone installation or a hosted account frontend.
fn hosting_note(locale: Locale, standalone: bool, origin: &str, paid_traffic: bool) -> String {
    if standalone && origin == "https://ssmcp.lmm.best" && paid_traffic {
        format!(
            r#"<section aria-labelledby="hosting-title"><h2 id="hosting-title">{}</h2><p>{}</p><p><a href="/account/traffic">{}</a> · <a href="/legal/privacy">{}</a> · <a href="/legal/terms">{}</a></p></section>"#,
            locale.pick("免费自建，按需托管", "Free self-hosting, optional managed hosting"),
            locale.pick("SSMCP 原生核心使用 MIT 许可证，软件免费自建，服务器与网络费用由你承担。本托管中继提供免费流量额度，额外流量按页面说明自愿购买。你可以选择自建，或信任运营者，通过付费托管支持项目。", "Self-host the native MIT-licensed SSMCP core without a software license fee; your own infrastructure and network costs still apply. This hosted relay includes a free traffic allowance, with optional purchases of additional traffic as shown on the account page. Self-host, or choose to trust the operator and support the project through paid hosting."),
            locale.pick("用量与购买", "Usage and purchases"),
            locale.pick("隐私政策", "Privacy"),
            locale.pick("服务条款", "Terms"),
        )
    } else {
        String::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosted_business_note_is_bilingual_and_instance_scoped() {
        for locale in [Locale::Zh, Locale::En] {
            let html = hosting_note(locale, true, "https://ssmcp.lmm.best", true);
            for link in ["/account/traffic", "/legal/privacy", "/legal/terms"] {
                assert!(html.contains(link));
            }
            assert!(html.contains("MIT"));
            assert!(hosting_note(locale, false, "https://ssmcp.lmm.best", true).is_empty());
            assert!(hosting_note(locale, true, "https://other.example", true).is_empty());
            assert!(hosting_note(locale, true, "https://ssmcp.lmm.best", false).is_empty());
        }
        assert!(
            hosting_note(Locale::Zh, true, "https://ssmcp.lmm.best", true).contains("免费流量额度")
        );
        assert!(
            hosting_note(Locale::En, true, "https://ssmcp.lmm.best", true)
                .contains("free traffic allowance")
        );
    }

    #[test]
    fn policy_source_keeps_scope_licenses_and_controls_distinct() {
        let policy = include_str!("../deploy/legal/privacy.html");
        for text in [
            "persistent call history",
            "Explicit storage and temporary files",
            "uploaded and downloaded bytes",
            "Authorization headers and source IP addresses; identifiers in URL paths may be recorded",
            "an abrupt interruption or cleanup failure may require later cleanup",
            "https://github.com/LIghtJUNction/ssmcp/blob/main/LICENSE",
            "https://github.com/LIghtJUNction/meter/blob/main/LICENSE",
            "/account/traffic",
            "ssmcp@lmm.best",
            "It remains private until the account owner explicitly confirms",
            "Existing account visibility settings remain unchanged",
            "When tool-call statistics are enabled",
            "random event identifiers and timestamps",
            "size-triggered journal compaction",
            "已写入磁盘的事件记录可能保留至日志按大小压缩",
            "累计范围限统计启用期间",
            "totals for deleted accounts remain included",
            "Optional authorization-activity email",
            "mailbox binding and consent versions",
            "messages already sent or in flight cannot be recalled",
        ] {
            assert!(policy.contains(text), "missing {text}");
        }
        assert_eq!(policy.matches("<p lang=\"en\">").count(), 9);
        assert!(!policy.contains("<script"));
    }
}
