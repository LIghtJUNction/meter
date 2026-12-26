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

const INSTALL_UNIX_CMD: &str =
    "curl -fsSL https://github.com/LIghtJUNction/ssmcp/releases/latest/download/install.sh | sh";
const INSTALL_WIN_CMD: &str = "$f = Join-Path ([IO.Path]::GetTempPath()) 'ssmcp-install.ps1'; Invoke-WebRequest -UseBasicParsing -Uri 'https://github.com/LIghtJUNction/ssmcp/releases/latest/download/install.ps1' -OutFile $f; & $f";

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
    let relay_host = app
        .settings
        .public_url
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/');
    let install_section = install_card(locale);
    let rescue_section = format!(
        r#"<section class="rescue-card" aria-labelledby="rescue-title"><div class="cmd-card-head"><h2 id="rescue-title">{title}</h2><button type="button" class="copy-btn" data-copy-target="rescue-cmd" data-copied-label="{copied}">{copy}</button></div><p>{desc}</p><pre class="cmd-box"><code id="rescue-cmd">ssmcp rescue {host}</code></pre></section>"#,
        title = locale.pick(
            "一行救援模式 · 零配置启动",
            "One-line rescue mode · zero config"
        ),
        copy = locale.pick("复制命令", "Copy"),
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

fn install_card(locale: Locale) -> String {
    format!(
        r#"<section class="install-card" aria-labelledby="install-title">
  <div class="install-card-head">
    <div>
      <p class="install-badge">{badge}</p>
      <h2 id="install-title">{title}</h2>
    </div>
    <div class="install-tabs" role="tablist" aria-label="{os_label}">
      <button type="button" role="tab" class="install-tab active" aria-selected="true" data-install-tab="unix">Linux / macOS</button>
      <button type="button" role="tab" class="install-tab" aria-selected="false" data-install-tab="windows">Windows</button>
    </div>
  </div>
  <p class="install-desc">{desc}</p>
  <div class="install-panel" data-install-panel="unix">
    <div class="install-cmd-row">
      <pre class="cmd-box"><code id="install-cmd-unix">{unix_cmd}</code></pre>
      <button type="button" class="copy-btn primary" data-copy-target="install-cmd-unix" data-copied-label="{copied}">{copy}</button>
    </div>
    <p class="install-meta">{unix_meta}</p>
  </div>
  <div class="install-panel" data-install-panel="windows" hidden>
    <div class="install-cmd-row">
      <pre class="cmd-box"><code id="install-cmd-windows">{win_cmd}</code></pre>
      <button type="button" class="copy-btn primary" data-copy-target="install-cmd-windows" data-copied-label="{copied}">{copy}</button>
    </div>
    <p class="install-meta">{win_meta}</p>
  </div>
</section>"#,
        badge = locale.pick(
            "一键安装 · 交互式向导",
            "ONE-LINE INSTALL · INTERACTIVE SETUP"
        ),
        title = locale.pick("安装 SSMCP 客户端", "Install SSMCP"),
        os_label = locale.pick("选择操作系统", "Select operating system"),
        desc = locale.pick(
            "首次安装自动引导配置中继服务器地址、自动发现并发布本机 Shell、按需开启 Linux mcpfs 挂载，并在完成后输出系统专属用法说明。",
            "Interactive first-time setup configures your relay address, auto-discovers and optionally publishes local shells, enables Linux mcpfs if desired, and prints OS-specific usage instructions."
        ),
        unix_cmd = INSTALL_UNIX_CMD,
        win_cmd = INSTALL_WIN_CMD,
        copy = locale.pick("一键复制", "Copy"),
        copied = locale.pick("已复制 ✓", "Copied ✓"),
        unix_meta = locale.pick(
            "支持 Linux / macOS（x86_64 & ARM64）· SHA256 校验 · 无交互环境自动跳过向导（--no-init）",
            "Linux & macOS (x86_64 & ARM64) · SHA256 verified · auto-skips prompts in CI (--no-init)"
        ),
        win_meta = locale.pick(
            "在 PowerShell 中运行 · 自动加入用户 PATH · 支持自动发现 pwsh / powershell / cmd / Git Bash",
            "Run in PowerShell · adds user PATH automatically · auto-discovers pwsh / powershell / cmd / Git Bash"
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
    fn install_card_contains_one_click_copy_for_unix_and_windows() {
        for locale in [Locale::Zh, Locale::En] {
            let html = install_card(locale);
            assert!(html.contains("install-cmd-unix"));
            assert!(html.contains("install-cmd-windows"));
            assert!(html.contains("releases/latest/download/install.sh | sh"));
            assert!(html.contains("releases/latest/download/install.ps1"));
            assert!(html.contains(r#"data-copy-target="install-cmd-unix""#));
            assert!(html.contains(r#"data-copy-target="install-cmd-windows""#));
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
