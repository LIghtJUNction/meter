mod access;
mod accounts;
mod auth;
mod commerce;
mod context;
mod core_wallet;
mod docs;
mod email_auth;
mod home;
mod http_client;
mod manage;
mod mcp_oauth;
mod mounts;
mod oauth;
mod oidc;
mod passkeys;
mod portal;
mod relay;
mod site;
mod skills;
mod traffic;
mod user_policy;
mod username;
mod wag;

use std::{
    collections::BTreeSet,
    env,
    error::Error as StdError,
    fs::{self, File, OpenOptions},
    net::SocketAddr,
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use auth::Credentials;
use axum::{
    Form, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use commerce::{
    Commerce, CommerceConfig, Error,
    store::{Order, OrderState, Settlement},
};
use serde::Deserialize;
use site::page;
use traffic::TrafficLedger;
use user_policy::{MonthlyTrafficAllowances, TrafficBudget, TrafficFrame};

type Result<T> = std::result::Result<T, Box<dyn StdError + Send + Sync>>;
const IO_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Problem {
    Storage,
    Invalid,
    Limit,
    TrafficQuotaExceeded,
    TrafficGrantConflict,
    TrafficPeriodMismatch,
    NameTaken,
    RenameLimit,
}

impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl StdError for Problem {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    listen: SocketAddr,
    public_url: String,
    state_dir: PathBuf,
    session_key_env: String,
    receiver_key_env: String,
    metering_key_env: String,
    #[serde(default)]
    existing_ledger: bool,
    #[serde(default)]
    banned_github_ids: BTreeSet<u64>,
    #[serde(default)]
    admin_github_ids: BTreeSet<u64>,
    #[serde(default)]
    admin_oidc: Vec<relay::OidcAdmin>,
    billing_mode: Option<relay::Billing>,
    #[serde(default)]
    unlimited_github_ids: BTreeSet<u64>,
    oauth: oauth::OAuthConfig,
    email_auth: Option<email_auth::Config>,
    publisher_frontend: Option<PublisherFrontendConfig>,
    #[serde(default)]
    oauth_issuer_path: String,
    #[serde(default)]
    owner_terminal_consent: mcp_oauth::TerminalConsentClients,
    legacy_mcp_clients_file: Option<PathBuf>,
    wag_file: Option<PathBuf>,
    #[serde(default)]
    commerce: CommerceConfig,
    lmm_wallet: Option<core_wallet::Config>,
    docs: Option<docs::Config>,
    #[serde(default)]
    mobile_username_policy: manage::mobile_account::UsernamePolicy,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublisherFrontendConfig {
    origin: String,
    oidc: oidc::Config,
}

struct PublisherFrontend {
    origin: String,
    authority: String,
    identity: oidc::Provider,
}

impl PublisherFrontend {
    fn hosts_mcp(&self, app: &App) -> bool {
        self.identity.profile_handles() && self.origin == app.settings.public_url
    }
}

struct App {
    settings: Config,
    policy: relay::Policy,
    github: oauth::Github,
    email: Option<Arc<email_auth::Service>>,
    publisher_frontend: Option<PublisherFrontend>,
    protocol: mcp_oauth::Flow,
    wag: wag::Service,
    mounts_client: reqwest::Client,
    sessions: Credentials,
    passkeys: Option<passkeys::Service>,
    receiver: Credentials,
    meter_key: ring::hmac::Key,
    meter_proof: ring::hmac::Tag,
    commerce: Option<Commerce>,
    lmm_wallet: Option<core_wallet::Wallet>,
    docs: Option<docs::Repository>,
    state_dir: File,
    _lease: File,
    traffic: Mutex<TrafficLedger>,
    directory: Mutex<accounts::Directory>,
    access: Mutex<access::State>,
}

fn token(setting: &str) -> Result<String> {
    let secret = env::var(setting)?;
    if secret.len() < 32 || !secret.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!("{setting} must be a printable secret of at least 32 bytes").into());
    }
    Ok(secret)
}

fn random() -> Result<String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|_| "could not generate randomness")?;
    Ok(data_encoding::HEXLOWER.encode(&bytes))
}

fn private_file(file: &File) -> Result<()> {
    let m = file.metadata()?;
    // The kernel reports ownership of the open file, independent of its path.
    if !m.is_file()
        || m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o777 != 0o600
        || m.nlink() != 1
    {
        return Err(
            "private files must be regular, single-link, service-owned and mode 0600".into(),
        );
    }
    Ok(())
}

impl App {
    fn open(settings: Config) -> Result<Self> {
        let policy = relay::Policy::resolve(&settings)?;
        if !settings.listen.ip().is_loopback() {
            return Err(
                "meter must listen on loopback; terminate HTTPS at the reverse proxy".into(),
            );
        }
        let url = commerce::https_origin(&settings.public_url)?;
        if settings.public_url != url.origin().ascii_serialization() {
            return Err("public_url must be an HTTPS origin without a trailing slash".into());
        }
        let issuer_path = settings.oauth_issuer_path.as_str();
        if !issuer_path.is_empty()
            && (issuer_path.len() > 128
                || !issuer_path.strip_prefix('/').is_some_and(|path| {
                    !path.is_empty()
                        && path
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                }))
        {
            return Err("oauth_issuer_path must be one literal path segment".into());
        }
        if !settings.state_dir.is_absolute()
            || settings
                .state_dir
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            || settings
                .state_dir
                .ancestors()
                .any(|p| fs::symlink_metadata(p).is_ok_and(|m| m.is_symlink()))
        {
            return Err("state_dir must be an absolute path without symlinks or '..'".into());
        }
        if !settings.state_dir.exists() && !settings.existing_ledger {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&settings.state_dir)?;
        }
        let state_dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&settings.state_dir)?;
        let metadata = state_dir.metadata()?;
        // The directory and lease are verified before any ledger is opened for writing.
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o777 != 0o700 {
            return Err("state_dir must be service-owned and mode 0700".into());
        }
        let path =
            PathBuf::from(format!("/proc/self/fd/{}", state_dir.as_raw_fd())).join("accounts.lock");
        let lease = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)?;
        private_file(&lease)?;
        // The old portal also locks accounts.lock. Opening it prevents split writers during migration.
        if unsafe { libc::flock(lease.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err("account state already has a writer".into());
        }

        let directory = accounts::Directory::open(&state_dir, settings.existing_ledger)?;
        let access = access::State::open(&state_dir)?;
        let docs = docs::Repository::open(settings.docs.as_ref())?;
        let github = oauth::Github::new(settings.oauth.clone(), &settings.public_url)?;
        let mut settings = settings;
        let publisher_frontend = settings
            .publisher_frontend
            .take()
            .map(|config| {
                let url = commerce::https_origin(&config.origin)?;
                if url.origin().ascii_serialization() != config.origin
                    || (config.origin != settings.public_url
                        && settings.oauth_issuer_path == "/ssmcp")
                {
                    return Err(
                        "publisher frontend configuration conflicts with the relay issuer".into(),
                    );
                }
                let identity = oidc::Provider::open(config.oidc, &config.origin)?;
                if settings.lmm_wallet.is_some()
                    && (!identity.profile_handles() || identity.issuer() != settings.public_url)
                {
                    return Err("LMM wallet requires handles from the relay's own issuer".into());
                }
                Ok::<_, Box<dyn StdError + Send + Sync>>(PublisherFrontend {
                    authority: config.origin.trim_start_matches("https://").to_owned(),
                    origin: config.origin,
                    identity,
                })
            })
            .transpose()?;
        if !policy.oidc_admins.is_empty()
            && !publisher_frontend
                .as_ref()
                .is_some_and(|site| site.identity.profile_handles())
        {
            return Err("admin_oidc requires hosted profile handles".into());
        }
        let protocol = mcp_oauth::Flow::open(
            &state_dir,
            settings.legacy_mcp_clients_file.as_deref(),
            &settings.public_url,
        )?;
        let wag = wag::Service::open(
            settings.wag_file.as_deref(),
            &state_dir,
            &settings.public_url,
            &format!("{}{}", settings.public_url, settings.oauth_issuer_path),
        )?;
        let sessions = Credentials::load(&settings.session_key_env)?;
        let passkeys = if settings.oauth_issuer_path.is_empty()
            && publisher_frontend
                .as_ref()
                .is_none_or(|p| p.origin != settings.public_url)
        {
            passkeys::Service::new(&settings.public_url)
        } else {
            None
        };
        let email = settings
            .email_auth
            .as_ref()
            .map(|config| email_auth::Service::open(config, &settings.public_url, &state_dir))
            .transpose()?
            .map(Arc::new);
        if email.is_some()
            && (publisher_frontend.is_some() || !settings.oauth_issuer_path.is_empty())
        {
            return Err("email sign-in is supported only on the standalone relay".into());
        }
        let receiver = Credentials::load(&settings.receiver_key_env)?;
        let key = token(&settings.metering_key_env)?;
        let usage_key = ring::hmac::Key::new(
            ring::hmac::HMAC_SHA256,
            b"meter internal credential verification",
        );
        let meter_proof = ring::hmac::sign(&usage_key, key.as_bytes());
        let lmm_wallet = if let Some(wallet) = &settings.lmm_wallet {
            let credential = token(&wallet.token_env)?;
            if credential == key
                || credential == token(&settings.session_key_env)?
                || credential == token(&settings.receiver_key_env)?
            {
                return Err("LMM relay billing requires an independent credential".into());
            }
            Some(core_wallet::Wallet::open(wallet, credential)?)
        } else {
            None
        };
        let commerce = Commerce::open(settings.commerce.clone(), &settings.state_dir)?;
        let traffic = TrafficLedger::open_for_store(&state_dir, settings.existing_ledger)?;
        Ok(Self {
            settings,
            policy,
            github,
            email,
            publisher_frontend,
            protocol,
            wag,
            mounts_client: mounts::client()?,
            sessions,
            passkeys,
            receiver,
            meter_key: usage_key,
            meter_proof,
            commerce,
            lmm_wallet,
            docs,
            state_dir,
            _lease: lease,
            traffic: Mutex::new(traffic),
            directory: Mutex::new(directory),
            access: Mutex::new(access),
        })
    }

    fn subject<'a>(&self, headers: &'a HeaderMap) -> Option<&'a str> {
        let session = portal::cookie(headers, portal::COOKIE)?;
        let subject = if let Some(frontend) = self.publisher_frontend(headers) {
            self.sessions
                .oidc_session(session, frontend.identity.issuer())?
        } else {
            self.sessions
                .github_session(session)
                .and_then(|account| account.name().strip_prefix("github-"))
                .or_else(|| passkeys::subject(self, session))
                .or_else(|| email_auth::subject(self, session))?
        };
        self.allowed(subject).then_some(subject)
    }

    fn workload(&self, headers: &HeaderMap) -> Option<wag::Authorization> {
        let token = mcp_oauth::bearer_value(headers)?;
        self.wag.authorize(token, &self.receiver)
    }

    fn allowed(&self, subject: &str) -> bool {
        commerce::valid_subject(subject)
            && subject
                .parse()
                .ok()
                .is_none_or(|id| !self.settings.banned_github_ids.contains(&id))
            && self
                .directory
                .lock()
                .is_ok_and(|directory| directory.allowed(subject))
    }

    fn is_admin(&self, subject: &str) -> bool {
        self.policy.oidc_admins.contains(subject)
            || subject
                .parse()
                .is_ok_and(|id| self.settings.admin_github_ids.contains(&id))
    }

    fn verify_meter(&self, headers: &HeaderMap) -> bool {
        let mut values = headers.get_all("x-meter-key").iter();
        values.next().is_some_and(|value| {
            values.next().is_none()
                && ring::hmac::verify(&self.meter_key, value.as_bytes(), self.meter_proof.as_ref())
                    .is_ok()
        })
    }

    fn publisher_frontend(&self, headers: &HeaderMap) -> Option<&PublisherFrontend> {
        let frontend = self.publisher_frontend.as_ref()?;
        let mut hosts = headers.get_all(header::HOST).iter();
        let host = hosts.next()?.to_str().ok()?;
        (hosts.next().is_none() && host.eq_ignore_ascii_case(&frontend.authority))
            .then_some(frontend)
    }

    fn check_origin(&self, headers: &HeaderMap) -> bool {
        let mut values = headers.get_all(header::ORIGIN).iter();
        values
            .next()
            .is_some_and(|v| v.as_bytes() == self.settings.public_url.as_bytes())
            && values.next().is_none()
    }

    fn budget(&self, subject: &str) -> TrafficBudget {
        let unlimited = self.policy.billing == relay::Billing::Free
            || subject
                .parse()
                .is_ok_and(|id| self.settings.unlimited_github_ids.contains(&id));
        MonthlyTrafficAllowances::default().budget(false, unlimited)
    }

    fn can_purchase_traffic(&self, subject: &str) -> bool {
        self.policy.billing.local_quota()
            && (self.is_admin(subject) || !self.budget(subject).unlimited)
    }

    fn period(&self) -> std::result::Result<(String, u64), Error> {
        commerce::month(commerce::now(), self.settings.commerce.utc_offset_minutes)
    }

    async fn grant(
        self: &Arc<Self>,
        commerce: &Commerce,
        order: Order,
    ) -> std::result::Result<(), Error> {
        let key = order.id.clone();
        let app = self.clone();
        let outcome = tokio::task::spawn_blocking(move || {
            let period = app.period().map_err(|_| Problem::Storage)?.0;
            app.traffic.lock().map_err(|_| Problem::Storage)?.grant(
                &app.state_dir,
                &order.subject,
                &order.period,
                &period,
                &order.id,
                order.bytes,
            )
        })
        .await
        .map_err(|_| Error::Storage)?;
        match outcome {
            Ok(_) => {
                commerce
                    .storage(move |store| store.mark_granted(&key))
                    .await
            }
            Err(Problem::TrafficPeriodMismatch) => {
                commerce
                    .storage(move |store| store.mark_expired(&key))
                    .await
            }
            Err(_) => Err(Error::Storage),
        }
    }
}

async fn account(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    let locale = site::Locale::from_headers(&headers);
    let passkey_login = app.passkeys.is_some().then(|| format!(
        r#"<li><a class="method-link" href="/account/passkeys?login=1"><span><strong>{}</strong><small>{}</small></span><span aria-hidden="true">→</span></a></li>"#,
        locale.pick("通行密钥", "Passkey"), locale.pick("使用已设置的通行密钥登录。", "Sign in with a passkey you have already set up.")
    )).unwrap_or_default();
    let email_login = app.email.is_some().then(|| format!(
        r#"<li><a class="method-link" href="/account/email"><span><strong>{}</strong><small>{}</small></span><span aria-hidden="true">→</span></a></li>"#,
        locale.pick("邮箱登录", "Email"), locale.pick("使用已经绑定并验证的邮箱。", "Use an email already verified and linked to your account.")
    )).unwrap_or_default();
    let email_nav = email_auth::can_manage(&app, &headers)
        .then(|| {
            format!(
                r#"<a href="/account/email">{}</a>"#,
                locale.pick("绑定或移除邮箱", "Link or remove email")
            )
        })
        .unwrap_or_default();
    let passkey_nav = app
        .passkeys
        .is_some()
        .then(|| {
            format!(
                r#"<a href="/account/passkeys">{}</a>"#,
                locale.pick("通行密钥", "Passkeys")
            )
        })
        .unwrap_or_default();
    let announcement = {
        let Ok(directory) = app.directory.lock() else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        manage::message(
            locale.pick("服务器公告", "Server notice"),
            directory.announcement(),
        )
    };
    let Some(subject) = app.subject(&headers) else {
        return site::localized_page(locale, locale.pick("账户", "Account"), &format!(
            r#"<p class="eyebrow">SSMCP / ACCOUNT</p><h1>{title}</h1><p class="intro">{description}</p>
            <section class="login-methods" aria-labelledby="login-methods-title"><h2 id="login-methods-title">{browser_title}</h2>
            <ul class="method-list"><li><a class="method-link" href="{github}"><span><strong>{github_text}</strong><small>{github_hint}</small></span><span aria-hidden="true">→</span></a></li>{passkey_login}{email_login}</ul></section>
            <section class="login-methods" aria-labelledby="device-methods-title"><h2 id="device-methods-title">{device_title}</h2>
            <ul class="method-list"><li><a class="method-link" href="/oauth/device"><span><strong>{device_text}</strong><small>{device_hint}</small></span><span aria-hidden="true">→</span></a></li>
            <li class="method-description"><strong>{mobile_title}</strong><p>{mobile_hint}</p></li></ul></section>{announcement}"#,
            title = locale.pick("登录 SSMCP", "Sign in to SSMCP"),
            description = locale.pick("查看挂载资源、连接名和流量用量。", "Manage your mounts, connection names and traffic usage."),
            browser_title = locale.pick("浏览器 OAuth 登录", "Browser sign-in"),
            github = manage::escape(app.github.login_path()),
            github_text = locale.pick("用 GitHub 登录", "GitHub OAuth"),
            github_hint = locale.pick("登录本站账户并管理自己的资源。", "Sign in to your account and manage your resources."),
            device_title = locale.pick("为其他设备授权", "Authorize another device"),
            device_text = locale.pick("设备码审批", "Device code"),
            device_hint = locale.pick("核对并批准另一台设备显示的短码。不是本站账户的登录凭证。", "Review the short code shown by another device. It is not a website sign-in credential."),
            mobile_title = locale.pick("手机 App 审批", "Mobile app approval"),
            mobile_hint = locale.pick("在已登录且获授权的 SSMCP Android App 中确认待审批请求。通知取决于系统权限和轮询；需要已有账户和连接名，不能用于首次登录本站。", "Review requests in the authorized SSMCP Android app. Notifications depend on system permissions and polling; an existing account and connection name are required, not a first-time website sign-in."),
        )).into_response();
    };
    let lookup = {
        let app = app.clone();
        let subject = subject.to_owned();
        tokio::task::spawn_blocking(move || {
            let mut directory = app.directory.lock().map_err(|_| Problem::Storage)?;
            directory.register(&subject).map_err(|_| Problem::Storage)?;
            Ok::<_, Problem>(directory.account(&subject))
        })
        .await
    };
    let Ok(Ok(account)) = lookup else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let account_name = manage::escape(&account.name());
    let admin = if app.is_admin(subject) {
        format!(
            r#"<a href="{}">{}</a>"#,
            app.admin_path(),
            locale.pick("用户管理", "Administration")
        )
    } else {
        String::new()
    };
    let plugin_link =
        if app.publisher_frontend.is_none() && app.settings.oauth_issuer_path.is_empty() {
            format!(
                r#"<a class="text-link" href="/guide/{}#plugins">{}</a>"#,
                locale.pick("zh", "en"),
                locale.pick("插件目录（本地管理）", "Plugin catalog (local management)")
            )
        } else {
            String::new()
        };
    let mut html = format!(
        r#"<p class="eyebrow">SSMCP / ACCOUNT</p><h1>{account_name}</h1><nav class="account-nav account-primary" aria-label="{navigation}"><a class="button primary" href="/account/mounts">{mounts}</a><a class="text-link" href="/account/context">{context} →</a>{plugin_link}</nav>
<p class="intro">{instructions}</p>{announcement}"#,
        navigation = locale.pick("账户导航", "Account navigation"),
        mounts = locale.pick("挂载资源", "Browse mounts"),
        context = locale.pick("云端上下文", "Cloud context"),
        instructions = locale.pick("发布端运行 <code>ssmcp login</code> 加连接名与主机；在 MCP 客户端添加挂载地址后授权。", "On the publishing device, run <code>ssmcp login</code> with the connection name and host. Then authorize the mount in your MCP client."),
    );
    let account_footer = format!(
        r#"<footer class="account-footer"><details><summary>{}</summary><nav class="account-nav" aria-label="{}"><a href="/account/settings">{}</a>{passkey_nav}{email_nav}{admin}</nav></details>
<form method="post" action="/account/logout"><button>{}</button></form></footer>"#,
        locale.pick("账户设置", "Account settings"),
        locale.pick("账户设置", "Account settings"),
        locale.pick("个人设置", "Profile settings"),
        locale.pick("退出登录", "Sign out"),
    );
    if app.policy.billing == relay::Billing::Free {
        html.push_str(locale.pick(
            "<section><h2>完全免费</h2><p>中继流量不限量，不扣费。</p></section>",
            "<section><h2>Free relay</h2><p>Unlimited relay traffic without charges.</p></section>",
        ));
        html.push_str(&account_footer);
        return site::localized_page(locale, locale.pick("账户", "Account"), &html).into_response();
    }
    if app.lmm_wallet.is_some() {
        html.push_str(locale.pick("<section><h2>MCP 中继流量</h2><p>流量按用量从绑定的 LMM API 个人钱包扣费。</p></section>", "<section><h2>MCP relay traffic</h2><p>Usage is charged to the linked LMM API personal wallet.</p></section>"));
        html.push_str(&account_footer);
        return site::localized_page(locale, locale.pick("账户", "Account"), &html).into_response();
    }
    let Ok((period, end)) = app.period() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let offset = app.settings.commerce.utc_offset_minutes;
    let quota = app.traffic.lock().ok().and_then(|db| {
        db.snapshot(subject, &period, offset, app.budget(subject))
            .ok()
    });
    let Some(quota) = quota else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let usage_value = quota.remaining_bytes.map_or_else(
        || locale.pick("不限", "Unlimited").to_owned(),
        |n| {
            if n >= commerce::GB {
                format!("{:.2} GB", n as f64 / commerce::GB as f64)
            } else if n >= 1_000_000 {
                format!("{:.1} MB", n as f64 / 1_000_000.0)
            } else {
                format!("{n} B")
            }
        },
    );
    let remaining = quota.remaining_bytes.map_or_else(
        || locale.pick("不限", "Unlimited").to_owned(),
        |n| {
            if locale == site::Locale::Zh {
                format!("剩余 {n} 字节")
            } else {
                format!("{n} bytes remaining")
            }
        },
    );
    use std::fmt::Write as _;
    let _ = write!(
        html,
        "<section class=\"account-usage\"><h2>{}</h2><p class=\"usage-value\">{usage_value}</p><p class=\"muted\">{remaining} · <code>{period}</code></p></section>",
        locale.pick("流量用量", "Traffic usage")
    );
    if let Some(billing) = &app.commerce {
        let can_purchase = app.can_purchase_traffic(subject);
        let subject = subject.to_owned();
        let capacity = billing.config.monthly_sellable_gb;
        let copy = period.clone();
        let Ok((stock, orders)) = billing
            .storage(move |db| Ok((db.available_gb(&copy, capacity)?, db.list(&subject)?)))
            .await
        else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let timestamp = commerce::now();
        if let Some(pending) = orders
            .iter()
            .find(|order| order.period == period && order.state == OrderState::Reserved)
        {
            if timestamp < pending.checkout_deadline {
                html.push_str(&format!(
                    "<h2>待付款订单</h2><p>你已预留 {} GB。<a href=\"/account/traffic/orders/{}\">查看订单</a></p>",
                    pending.quantity_gb, pending.id
                ));
            } else {
                html.push_str(&format!(
                    "<h2>待核对订单</h2><p>这笔 {} GB 订单已超过付款窗口，付款结果仍待核对。<a href=\"/account/traffic/orders/{}\">查看订单</a></p>",
                    pending.quantity_gb, pending.id
                ));
            }
        } else if let Some((min, max)) = billing.config.quantity_range(stock)
            && can_purchase
            && end.saturating_sub(timestamp) >= commerce::CHECKOUT_SECONDS + 60
        {
            let Ok(nonce) = random() else {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            };
            let price = commerce::amount(
                billing.config.price_per_gb_minor.unwrap_or_default(),
                billing.config.currency_decimals,
            );
            let currency = &billing.config.currency;
            let expiry = commerce::expiry_label(end, offset).unwrap_or_else(|_| period.clone());
            html.push_str(&format!("<h2>购买流量</h2><p>每 GB {price} {currency}（税前），到期时间 {expiry}。</p><form method=post action=/account/traffic/orders><input type=hidden name=nonce value={nonce}><input type=hidden name=period value={period}><label>GB <input name=quantity type=number value={min} min={min} max={max} required></label><label><input type=checkbox name=confirmed value=yes required>我确认流量在本月末到期。</label><button>创建订单</button></form>"));
        }
        html.push_str("<h2>订单记录</h2><ul>");
        for order in orders {
            use std::fmt::Write;
            let _ = write!(
                html,
                "<li><a href=/account/traffic/orders/{}>{}</a> · {}</li>",
                order.id,
                order.period,
                order_state(&order, timestamp)
            );
        }
        html.push_str("</ul>");
    }
    html.push_str(&account_footer);
    site::localized_page(locale, locale.pick("账户", "Account"), &html).into_response()
}

async fn oauth(State(app): State<Arc<App>>, req: axum::extract::Request) -> Response {
    let callback = req.uri().path() == app.github.callback_path();
    let resume = callback && app.protocol.pending_browser(req.headers());
    let device_resume = callback
        && app
            .protocol
            .pending_device(req.headers(), &app.settings.public_url);
    let login_headers = req.headers().clone();
    let mut response = app.github.route(&app.sessions, req).await;
    if device_resume && response.status() == StatusCode::SEE_OTHER {
        response.headers_mut().insert(
            header::LOCATION,
            axum::http::HeaderValue::from_static("/oauth/device"),
        );
    } else if resume && response.status() == StatusCode::SEE_OTHER {
        response.headers_mut().insert(
            header::LOCATION,
            axum::http::HeaderValue::from_static("/oauth/consent"),
        );
    } else if callback {
        access::resume_login(&app, &login_headers, &mut response);
    }
    response
}

async fn logout(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    if !app.check_origin(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    portal::session("/", "", "; Max-Age=0")
}

fn failure(error: Error) -> Response {
    let status = match error {
        Error::NotFound => StatusCode::NOT_FOUND,
        Error::Storage | Error::Configuration | Error::Disabled | Error::TooManyOrders => {
            StatusCode::SERVICE_UNAVAILABLE
        }
        Error::Gateway => StatusCode::BAD_GATEWAY,
        Error::Signature | Error::PaymentMismatch | Error::Invalid | Error::PriceOutOfRange => {
            StatusCode::BAD_REQUEST
        }
        _ => StatusCode::CONFLICT,
    };
    status.into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Purchase {
    nonce: String,
    period: String,
    quantity: u64,
    confirmed: String,
}

async fn purchase(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Form(order): Form<Purchase>,
) -> Response {
    let Some(subject) = app.subject(&headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if !app.check_origin(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(billing) = &app.commerce else {
        return failure(Error::Disabled);
    };
    if order.confirmed != "yes"
        || !app.can_purchase_traffic(subject)
        || !app.period().is_ok_and(|period| period.0 == order.period)
    {
        return failure(Error::Invalid);
    }
    match billing
        .reserve(subject.to_owned(), order.nonce, order.quantity)
        .await
    {
        Ok(order) => Redirect::to(&format!("/account/traffic/orders/{}", order.id)).into_response(),
        Err(e) => failure(e),
    }
}

async fn order_action(
    app: Arc<App>,
    headers: HeaderMap,
    id: String,
    action: Option<bool>,
) -> Response {
    let Some(subject) = app.subject(&headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Some(billing) = &app.commerce else {
        return failure(Error::Disabled);
    };
    if action.is_some() && !app.check_origin(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let subject = subject.to_owned();
    let order = match billing.storage(move |db| db.owned(&subject, &id)).await {
        Ok(order) => order,
        Err(e) => return failure(e),
    };
    let detail = format!("/account/traffic/orders/{}", order.id);
    match action {
        Some(false) => match billing.checkout(order, &app.settings.public_url).await {
            Ok(url) => checkout_link(&url, &detail),
            Err(e) => order_failure(e, &detail),
        },
        Some(true) => match billing.reconcile_cancelled(order).await {
            Ok(()) => Redirect::to(&detail).into_response(),
            Err(e) => order_failure(e, &detail),
        },
        None => order_page(&order, &detail),
    }
}

fn checkout_link(url: &str, detail: &str) -> Response {
    let url = manage::escape(url);
    page("付款", &format!(
        r#"<h1>付款</h1><p><a href="{url}" rel="noreferrer">前往 Waffo 收银台</a></p><p><a href="{detail}">返回订单</a></p>"#
    )).into_response()
}

fn order_failure(error: Error, detail: &str) -> Response {
    let message = match error {
        Error::Expired => "付款链接已过期。若已经付款，请等待到账；若已取消，可在订单页核对。",
        Error::CancellationUnconfirmed => {
            "支付平台还没有确认订单已取消。请在收银台取消后，再回到订单页核对。"
        }
        Error::Conflict => "订单状态已变化，请返回订单页查看。",
        _ => "暂时无法打开收银台，订单仍可在订单页查看。",
    };
    let mut reply = page(
        "订单暂未完成",
        &format!(r#"<h1>订单暂未完成</h1><p>{message}</p><p><a href="{detail}">返回订单</a></p>"#),
    )
    .into_response();
    *reply.status_mut() = failure(error).status();
    reply
}

fn order_state(order: &Order, timestamp: u64) -> &'static str {
    match order.state {
        OrderState::Reserved if timestamp >= order.checkout_deadline => "付款窗口已结束，待核对",
        OrderState::Reserved => "待付款",
        OrderState::Paid => "已付款",
        OrderState::Granted => "已到账",
        OrderState::PaidExpired => "已付款，流量已过期",
        OrderState::Cancelled => "已取消",
    }
}

fn order_page(order: &Order, detail: &str) -> Response {
    let timestamp = commerce::now();
    let base = commerce::amount(order.base_minor, order.currency_decimals);
    let mut html = format!(
        "<h1>订单</h1><p>{} GB，{} {}（税前），{}</p>",
        order.quantity_gb,
        base,
        order.currency,
        order_state(order, timestamp)
    );
    if order.state == OrderState::Reserved {
        if let Ok(deadline) =
            commerce::expiry_label(order.checkout_deadline, order.utc_offset_minutes)
        {
            html.push_str(&format!("<p>付款入口截止：{deadline}</p>"));
        }
        if timestamp < order.checkout_deadline {
            html.push_str(&format!(
                r#"<form method="post" action="{detail}/checkout"><button>打开收银台</button></form>"#
            ));
        } else {
            html.push_str("<p>本订单已超过付款窗口，付款结果仍待支付平台确认。若已付款但迟迟未到账，请联系管理员并提供本订单链接与支付凭证。</p>");
            if order.session_id.is_none() || order.session_expires_at.is_none() {
                html.push_str("<p>此订单暂时无法自动核对，请联系管理员并提供订单链接。</p>");
            } else if order
                .session_expires_at
                .is_some_and(|expiry| timestamp >= expiry.saturating_add(60))
            {
                html.push_str(&format!(
                    r#"<form method="post" action="{detail}/reconcile"><button>核对已取消订单</button></form>"#
                ));
            }
        }
    }
    html.push_str(r#"<p><a href="/account/traffic">返回流量与订单</a></p>"#);
    page("订单", &html).into_response()
}

async fn order(
    State(app): State<Arc<App>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    order_action(app, headers, id, None).await
}
async fn checkout(
    State(app): State<Arc<App>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    order_action(app, headers, id, Some(false)).await
}
async fn reconcile(
    State(app): State<Arc<App>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    order_action(app, headers, id, Some(true)).await
}

async fn webhook(State(app): State<Arc<App>>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(billing) = &app.commerce else {
        return failure(Error::Disabled);
    };
    let mut signatures = headers.get_all("x-waffo-signature").iter();
    let Some(signature) = signatures.next().and_then(|v| v.to_str().ok()) else {
        return failure(Error::Signature);
    };
    if signatures.next().is_some() {
        return failure(Error::Signature);
    }
    match billing.accept_webhook(&body, signature).await {
        Ok(Settlement::Grant(order)) => match app.grant(billing, *order).await {
            Ok(()) => StatusCode::NO_CONTENT.into_response(),
            Err(e) => failure(e),
        },
        Ok(Settlement::Ignored | Settlement::AlreadyGranted | Settlement::Review) => {
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => failure(e),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Usage {
    uploaded: bool,
    bytes: u64,
    #[serde(default)]
    username: Option<String>,
}

async fn reserve(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    axum::Json(usage): axum::Json<Usage>,
) -> Response {
    if !app.verify_meter(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let workload = app.workload(&headers);
    let subject = workload
        .as_ref()
        .map(|grant| grant.owner.as_str())
        .or_else(|| mcp_oauth::meter_subject(&app.receiver, &headers));
    let Some(subject) = subject.filter(|subject| app.allowed(subject)) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if workload.is_some() && usage.username.is_some() {
        return StatusCode::FORBIDDEN.into_response();
    }
    if let Some(username) = &usage.username {
        if usage.bytes != 0 {
            return StatusCode::BAD_REQUEST.into_response();
        }
        let matches = {
            let Ok(directory) = app.directory.lock() else {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            };
            directory.matches_name(subject, username)
        };
        if !matches {
            return StatusCode::FORBIDDEN.into_response();
        }
        let multiple = app.is_admin(subject)
            || app.period().ok().is_some_and(|(period, _)| {
                app.traffic
                    .lock()
                    .ok()
                    .and_then(|traffic| {
                        traffic
                            .snapshot(
                                subject,
                                &period,
                                app.settings.commerce.utc_offset_minutes,
                                app.budget(subject),
                            )
                            .ok()
                    })
                    .is_some_and(|quota| quota.paid_bytes > 0)
            });
        return (
            StatusCode::NO_CONTENT,
            [(
                "x-ssmcp-publisher-policy",
                if multiple { "multiple" } else { "single" },
            )],
        )
            .into_response();
    }
    if usage.bytes == 0 {
        return match workload {
            Some(grant) => (
                StatusCode::NO_CONTENT,
                [("x-ssmcp-workload-client", grant.session)],
            )
                .into_response(),
            None => StatusCode::NO_CONTENT.into_response(),
        };
    }
    reserve_account(app.clone(), subject, usage).await
}

async fn reserve_account(app: Arc<App>, subject: &str, usage: Usage) -> Response {
    if usage.bytes > 4 * 1024 * 1024 {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if app.policy.billing == relay::Billing::Free {
        return StatusCode::NO_CONTENT.into_response();
    }
    if let Some(wallet) = &app.lmm_wallet {
        let wallet_subject = if subject.starts_with("oidc-") {
            let Ok(directory) = app.directory.lock() else {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            };
            let Some(user) = directory.account(subject).lmm_user else {
                return StatusCode::FORBIDDEN.into_response();
            };
            format!("lmm-{user}")
        } else {
            subject.to_owned()
        };
        return wallet
            .reserve(&wallet_subject, usage.uploaded, usage.bytes)
            .await
            .into_response();
    }
    let subject = subject.to_owned();
    let outcome = tokio::task::spawn_blocking(move || {
        let period = app.period().map_err(|_| Problem::Storage)?.0;
        app.traffic
            .lock()
            .map_err(|_| Problem::Storage)?
            .reserve_frame(
                &app.state_dir,
                &subject,
                &period,
                app.settings.commerce.utc_offset_minutes,
                TrafficFrame {
                    uploaded: usage.uploaded,
                    bytes: usage.bytes,
                },
                app.budget(&subject),
            )
    })
    .await;
    match outcome {
        Ok(Ok(())) => StatusCode::NO_CONTENT,
        Ok(Err(Problem::TrafficQuotaExceeded)) => StatusCode::PAYMENT_REQUIRED,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
    .into_response()
}

async fn response_headers(req: axum::extract::Request, next: Next) -> Response {
    let path = req.uri().path();
    let path = path.strip_prefix("/ssmcp").unwrap_or(path);
    let consent_form = req.method() == axum::http::Method::GET && path == "/oauth/consent";
    let policy = match path {
        path if path.starts_with("/_/") || (path.starts_with("/oauth/") && !consent_form) => {
            "no-referrer"
        }
        _ => "same-origin",
    };
    let mut response = next.run(req).await;
    let headers = response.headers_mut();
    headers.insert(
        header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    headers
        .entry(header::CONTENT_SECURITY_POLICY)
        .or_insert_with(|| {
            axum::http::HeaderValue::from_static(
                "default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
            )
        });
    headers.insert(
        header::REFERRER_POLICY,
        axum::http::HeaderValue::from_static(policy),
    );
    response
}

fn router(app: Arc<App>) -> Router {
    let frontend = app
        .publisher_frontend
        .as_ref()
        .map(|_| mcp_oauth::publisher_routes(app.clone()));
    let router = Router::new()
        .merge(home::routes())
        .merge(docs::routes())
        .merge(skills::routes())
        .merge(context::routes(&app))
        .merge(access::routes(&app))
        .route("/site.css", get(site::stylesheet))
        .route("/account", get(account))
        .route("/account/traffic", get(account))
        .route("/account/logout", post(logout))
        .merge(passkeys::routes())
        .merge(email_auth::routes())
        .merge(manage::routes(&app))
        .merge(relay::routes(&app))
        .merge(mcp_oauth::routes(
            &app.settings.oauth_issuer_path,
            app.publisher_frontend.is_some(),
        ))
        .merge(mounts::routes(
            app.publisher_frontend
                .as_ref()
                .is_some_and(|frontend| frontend.hosts_mcp(&app)),
        ))
        .route(app.github.login_path(), get(oauth))
        .route(app.github.callback_path(), get(oauth))
        .route(
            "/account/traffic/orders",
            get(|| async { Redirect::to("/account/traffic") }).post(purchase),
        )
        .route("/account/traffic/orders/{id}", get(order))
        .route("/account/traffic/orders/{id}/checkout", post(checkout))
        .route("/account/traffic/orders/{id}/reconcile", post(reconcile))
        .route("/payments/waffo/webhook", post(webhook))
        .route("/internal/reserve", post(reserve))
        .route(
            "/internal/owner-terminal/consent",
            post(mcp_oauth::owner_terminal_consent_gate).layer(DefaultBodyLimit::max(2048)),
        )
        .route(
            "/internal/owner-terminal/publication",
            post(mcp_oauth::owner_terminal_publication_gate).layer(DefaultBodyLimit::max(1024)),
        )
        .route("/healthz", get(|| async { "ok\n" }))
        .layer(DefaultBodyLimit::max(commerce::pancake::MAX_WEBHOOK));
    let router = if let Some(frontend) = frontend {
        router.merge(frontend)
    } else {
        router
    };
    router
        .layer(middleware::from_fn_with_state(
            app.clone(),
            passkeys::prefer,
        ))
        .layer(middleware::from_fn(response_headers))
        .with_state(app)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let path = args.next().ok_or("usage: meter CONFIG.toml")?;
    if args.next().is_some() {
        return Err("usage: meter CONFIG.toml".into());
    }
    let settings = toml::from_str(&fs::read_to_string(path)?)?;
    let app = Arc::new(App::open(settings)?);
    if let Some(billing) = &app.commerce {
        let granted = billing.storage(|s| s.granted()).await?;
        {
            let traffic = app.traffic.lock().map_err(|_| Problem::Storage)?;
            for order in &granted {
                traffic.verify_grant(order)?;
            }
        }
        for order in billing.storage(|s| s.pending_grants()).await? {
            app.grant(billing, order).await?;
        }
    }
    let listener = tokio::net::TcpListener::bind(app.settings.listen).await?;
    eprintln!("meter listening on {}", listener.local_addr()?);
    access::start_snapshots(app.clone());
    axum::serve(
        listener,
        router(app).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}
