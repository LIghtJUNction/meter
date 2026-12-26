//! Public SSMCP home page, with account navigation based on the browser session.

use std::sync::Arc;

use axum::{
    Router,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Response},
    routing::get,
};

use crate::{App, manage, site::Locale};

const INSTALL_UNIX_CMD: &str = "curl -q --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL https://github.com/LIghtJUNction/ssmcp/releases/latest/download/install.sh | sh";
const INSTALL_WIN_CMD: &str = r#"$f = "$env:TEMP\ssmcp-$([guid]::NewGuid()).ps1"; try { irm 'https://github.com/LIghtJUNction/ssmcp/releases/latest/download/install.ps1' -OutFile $f -ErrorAction Stop; & $f } finally { Remove-Item -LiteralPath $f -ErrorAction SilentlyContinue }"#;

pub(super) fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/", get(index))
        .route("/install-copy.js", get(install_copy_script))
}

async fn install_copy_script() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        include_str!("install-copy.js"),
    )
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
    let subject = app.subject(&headers);
    let account_link = if subject.is_some() {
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
    let relay_host = app
        .settings
        .public_url
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/');
    let install_section = install_bar(locale);
    let rescue_section = format!(
        r#"<section aria-labelledby="rescue-title"><h2 id="rescue-title">{title}</h2><p>{desc}</p><div class="cmd-bar"><div class="cmd-bar-body"><span class="cmd-prompt" aria-hidden="true">$</span><pre><code id="rescue-cmd">ssmcp rescue {host}</code></pre><button type="button" class="cmd-copy" data-copy-target="rescue-cmd" data-copied-label="{copied}">{copy}</button></div></div></section>"#,
        title = locale.pick(
            "一行救援模式 · 零配置启动",
            "One-line rescue mode · zero config"
        ),
        copy = locale.pick("复制", "Copy"),
        copied = locale.pick("已复制 ✓", "Copied ✓"),
        desc = locale.pick(
            "无需配置文件与用户名，前台自动挂载当前系统的可用 Shell，并同时展示授权链接、授权码与终端二维码（支持 SSMCP 安卓版扫码授权）。追加 <code>--init</code> 可初始化本地配置。",
            "No config file or username required. Runs in the foreground, auto-mounts available shells, and shows the verification link, code, and terminal QR code (scannable with SSMCP Android). Add <code>--init</code> to save config.toml."
        ),
        host = relay_host,
    );

    let mut response = Html(format!(
        include_str!("home.html"),
        account_link = account_link,
        announcement = announcement,
        hosting = hosting,
        tool_calls = crate::tool_calls::display_home(&app, subject.as_deref()),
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
        rename_notice = manage::default_name_reminder(&app, subject.as_deref(), true),
        install_section = install_section,
        rescue_section = rescue_section,
    ))
    .into_response();
    response.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; script-src 'self'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        ),
    );
    response
}

fn install_bar(locale: Locale) -> String {
    format!(
        r#"<div class="cmd-bar cmd-bar-install" aria-label="{aria}">
  <div class="cmd-bar-head">
    <div class="cmd-tabs" role="tablist" aria-label="{os_label}">
      <button type="button" role="tab" class="cmd-tab active" aria-selected="true" data-install-tab="unix">Linux / macOS</button>
      <button type="button" role="tab" class="cmd-tab" aria-selected="false" data-install-tab="windows">Windows</button>
    </div>
    <button type="button" class="cmd-copy" data-install-copy data-copy-target="install-cmd-unix" data-copied-label="{copied}">{copy}</button>
  </div>
  <div class="cmd-bar-body" data-install-panel="unix">
    <span class="cmd-prompt" aria-hidden="true">$</span>
    <pre><code id="install-cmd-unix">{unix_cmd}</code></pre>
  </div>
  <div class="cmd-bar-body" data-install-panel="windows" hidden>
    <span class="cmd-prompt" aria-hidden="true">&gt;</span>
    <pre><code id="install-cmd-windows">{win_cmd}</code></pre>
  </div>
  <p class="cmd-note">{note}</p>
</div>"#,
        aria = locale.pick("一键安装 SSMCP", "Install SSMCP"),
        os_label = locale.pick("选择操作系统", "Select operating system"),
        copy = locale.pick("复制命令", "Copy"),
        copied = locale.pick("已复制 ✓", "Copied ✓"),
        unix_cmd = INSTALL_UNIX_CMD,
        win_cmd = INSTALL_WIN_CMD,
        note = locale.pick(
            "交互式首次配置：中继地址 · 自动发现并发布本机 Shell · Linux mcpfs 挂载 · 系统专属用法指南（CI 自动跳过）",
            "Interactive first-time setup: relay address · auto-discovered local shells · Linux mcpfs · OS usage guide (auto-skips in CI)"
        ),
    )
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
    fn install_bar_contains_one_click_copy_for_unix_and_windows() {
        for locale in [Locale::Zh, Locale::En] {
            let html = install_bar(locale);
            assert!(html.contains("install-cmd-unix"));
            assert!(html.contains("install-cmd-windows"));
            assert!(html.contains("releases/latest/download/install.sh | sh"));
            assert!(html.contains("releases/latest/download/install.ps1"));
            assert!(html.contains(r#"data-copy-target="install-cmd-unix""#));
        }
    }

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
