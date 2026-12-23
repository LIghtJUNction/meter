use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    Form, Router,
    extract::{ConnectInfo, DefaultBodyLimit, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use ring::hmac;
use serde::{Deserialize, Serialize};

mod budget;
use serde_json::json;

use crate::{App, Result, access, http_client, passkeys, portal, random, site, token};

const SEND_URL: &str = "https://api.sequenzy.com/api/v1/transactional/send";
const TTL: Duration = Duration::from_secs(300);
const WINDOW: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(3600);
const DAY: Duration = Duration::from_secs(86400);
const ACCOUNT: &str = "/account/email";
const KIND: &str = "email-web1";
const CODE_LEN: usize = 12;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Config {
    api_key_env: String,
    from_email: String,
    trusted_proxy: Option<IpAddr>,
    #[serde(default)]
    allow_registration: bool,
    #[serde(default = "registration_daily_limit")]
    registration_daily_limit: usize,
}

fn registration_daily_limit() -> usize {
    10
}

impl Config {
    pub(super) fn registration_enabled(&self) -> bool {
        self.allow_registration
    }
}

pub(super) struct Service {
    client: reqwest::Client,
    api_key: String,
    from: String,
    public_url: String,
    trusted_proxy: Option<IpAddr>,
    allow_registration: bool,
    key: hmac::Key,
    gate: Mutex<Gate>,
    budget: Option<budget::Budget>,
    #[cfg(test)]
    mock_url: Option<String>,
}

#[derive(Default)]
struct Gate {
    public_requests: VecDeque<Instant>,
    bind_requests: VecDeque<Instant>,
    register_requests: VecDeque<Instant>,
    by_source: HashMap<(Purpose, IpAddr), VecDeque<Instant>>,
    by_subject: HashMap<String, VecDeque<Instant>>,
    by_mailbox: HashMap<(Purpose, String), VecDeque<Instant>>,
    pending: HashMap<(Purpose, String), Challenge>,
}

#[derive(Clone, Copy, Deserialize, Serialize, Eq, Hash, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Purpose {
    Bind,
    Login,
    Register,
}

#[derive(Clone)]
struct Target {
    subject: String,
    generation: String,
}

struct Challenge {
    target: Target,
    tag: hmac::Tag,
    expires: Instant,
    attempts: u8,
    sent: bool,
    source: IpAddr,
}

impl Gate {
    fn request(
        &mut self,
        present: bool,
        index: &(Purpose, String),
        source: IpAddr,
        target: &Target,
        now: Instant,
    ) -> bool {
        // Unknown/non-eligible addresses do not consume legitimate delivery capacity.
        if !present {
            return false;
        }
        self.pending.retain(|_, c| c.expires > now);
        // Do not replace or reset a live challenge, even if its requester
        // changes source or it has already exhausted its error attempts.
        if self.pending.contains_key(index) {
            return false;
        }
        self.by_mailbox.retain(|_, times| {
            times.retain(|t| now.saturating_duration_since(*t) < DAY);
            !times.is_empty()
        });
        self.by_source.retain(|_, times| {
            times.retain(|t| now.saturating_duration_since(*t) < WINDOW);
            !times.is_empty()
        });
        self.by_subject.retain(|_, times| {
            times.retain(|t| now.saturating_duration_since(*t) < WINDOW);
            !times.is_empty()
        });
        let binding = index.0 == Purpose::Bind;
        let (queue, burst, source_limit) = match index.0 {
            Purpose::Bind => (&mut self.bind_requests, 6, 8),
            Purpose::Login => (&mut self.public_requests, 12, 4),
            Purpose::Register => (&mut self.register_requests, 3, 2),
        };
        queue.retain(|t| now.saturating_duration_since(*t) < DAY);
        if queue.len() >= budget::daily_site(index.0) || recent(queue, now, WINDOW) >= burst {
            return false;
        }
        let mailbox = self.by_mailbox.get(index);
        if mailbox.is_some_and(|times| {
            times.len() >= budget::daily_mailbox(index.0)
                || recent(times, now, HOUR) >= budget::hourly_mailbox(index.0)
                || recent(times, now, WINDOW) > 0
        }) {
            return false;
        }
        let source_queue = self.by_source.entry((index.0, source)).or_default();
        if source_queue.len() >= source_limit {
            return false;
        }
        if binding {
            let account = self.by_subject.entry(target.subject.clone()).or_default();
            if account.len() >= 3 {
                return false;
            }
            account.push_back(now);
        }
        source_queue.push_back(now);
        queue.push_back(now);
        self.by_mailbox
            .entry(index.clone())
            .or_default()
            .push_back(now);
        true
    }

    fn consume(
        &mut self,
        index: &(Purpose, String),
        code: &str,
        key: &hmac::Key,
        now: Instant,
        source: IpAddr,
        primary: Option<&str>,
    ) -> Option<Target> {
        let c = self.pending.get_mut(index)?;
        if c.expires <= now {
            self.pending.remove(index);
            return None;
        }
        if c.attempts == 0
            || !c.sent
            || c.source != source
            || (index.0 == Purpose::Bind && Some(c.target.subject.as_str()) != primary)
        {
            return None;
        }
        c.attempts -= 1;
        if hmac::verify(key, code.as_bytes(), c.tag.as_ref()).is_ok() {
            return self.pending.remove(index).map(|c| c.target);
        }
        None
    }
}

fn recent(times: &VecDeque<Instant>, now: Instant, window: Duration) -> usize {
    times
        .iter()
        .rev()
        .take_while(|t| now.saturating_duration_since(**t) < window)
        .count()
}

pub(super) fn normalize(input: &str) -> Option<String> {
    let input = input.trim();
    if input.len() > 254 || !input.is_ascii() {
        return None;
    }
    let (local, domain) = input.split_once('@')?;
    if local.is_empty()
        || local.len() > 64
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || !local
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".+_-".contains(&c))
        || !domain.contains('.')
        || !domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
    {
        return None;
    }
    // Domain names are case-insensitive. Do not alias potentially distinct
    // mailbox local parts or strip dots, plus tags, or provider-specific syntax.
    Some(format!("{local}@{}", domain.to_ascii_lowercase()))
}

pub(super) fn valid_generation(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Service {
    pub(super) fn open(
        config: &Config,
        public_url: &str,
        directory: &std::fs::File,
    ) -> Result<Self> {
        let from = normalize(&config.from_email).ok_or("invalid email authentication sender")?;
        let api_key = token(&config.api_key_env)?;
        if !(1..=budget::daily_site(Purpose::Register)).contains(&config.registration_daily_limit) {
            return Err("registration_daily_limit must be between 1 and 10".into());
        }
        if config.trusted_proxy.is_some_and(|ip| !ip.is_loopback()) {
            return Err("email authentication proxy must be an exact loopback address".into());
        }
        let mut bytes = [0; 32];
        getrandom::fill(&mut bytes).map_err(|_| "could not seed email challenges")?;
        Ok(Self {
            client: http_client::builder()
                .https_only(true)
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(6))
                .build()?,
            api_key,
            from,
            public_url: public_url.into(),
            trusted_proxy: config.trusted_proxy,
            allow_registration: config.allow_registration,
            key: hmac::Key::new(hmac::HMAC_SHA256, &bytes),
            gate: Mutex::default(),
            budget: Some(budget::Budget::open(
                directory,
                config.registration_daily_limit,
            )?),
            #[cfg(test)]
            mock_url: None,
        })
    }

    fn complete_binding(
        &self,
        directory: &Mutex<crate::accounts::Directory>,
        index: &(Purpose, String),
        code: &str,
        source: IpAddr,
        primary: &str,
    ) -> Result<()> {
        if index.0 != Purpose::Bind {
            return Err("wrong email challenge purpose".into());
        }
        // All bind/remove operations hold gate -> directory through the durable
        // write. Unlink clears pending bindings before releasing this lock.
        let mut gate = self
            .gate
            .lock()
            .map_err(|_| "email challenge unavailable")?;
        let target = gate
            .consume(
                index,
                code,
                &self.key,
                Instant::now(),
                source,
                Some(primary),
            )
            .ok_or("email challenge unavailable")?;
        directory
            .lock()
            .map_err(|_| "account state unavailable")?
            .set_login_email(&target.subject, Some(index.1.clone()))
    }

    fn remove_binding(
        &self,
        directory: &Mutex<crate::accounts::Directory>,
        subject: &str,
    ) -> Result<()> {
        let mut gate = self
            .gate
            .lock()
            .map_err(|_| "email challenge unavailable")?;
        gate.pending.retain(|_, c| c.target.subject != subject);
        directory
            .lock()
            .map_err(|_| "account state unavailable")?
            .set_login_email(subject, None)
    }

    fn deliver(self: &Arc<Self>, index: (Purpose, String), code: String, issued: hmac::Tag) {
        let service = self.clone();
        tokio::spawn(async move {
            #[cfg(test)]
            let endpoint = service.mock_url.as_deref().unwrap_or(SEND_URL);
            #[cfg(not(test))]
            let endpoint = SEND_URL;
            service
                .finish_delivery(&index, &code, &issued, endpoint)
                .await;
        });
    }

    async fn finish_delivery(
        &self,
        index: &(Purpose, String),
        code: &str,
        issued: &hmac::Tag,
        url: &str,
    ) {
        let response = self
            .client
            .post(url)
            .bearer_auth(&self.api_key)
            .header(header::CONTENT_TYPE, "application/json")
            .body(send_body(&self.from, &index.1, code, &self.public_url, index.0).to_string())
            .send()
            .await;
        let sent = match response {
            Ok(reply) => accepted(reply).await,
            Err(_) => false,
        };
        if let Ok(mut gate) = self.gate.lock()
            && gate
                .pending
                .get(index)
                .is_some_and(|c| c.tag.as_ref() == issued.as_ref())
        {
            if sent {
                if let Some(c) = gate.pending.get_mut(index) {
                    c.sent = true;
                }
            } else {
                gate.pending.remove(index);
            }
        }
    }
}

fn send_body(
    from: &str,
    address: &str,
    code: &str,
    site: &str,
    purpose: Purpose,
) -> serde_json::Value {
    let explanation = match purpose {
        Purpose::Bind => {
            "This code binds this email address to the SSMCP account currently signed in. Never give it to anyone else."
        }
        Purpose::Login => {
            "This code signs you in to your existing SSMCP account. Never give it to anyone else."
        }
        Purpose::Register => {
            "This code creates a new SSMCP account for this email. Never give it to anyone else."
        }
    };
    json!({
        "to": [address], "from": from, "strictFrom": true,
        "subject": "SSMCP verification code",
        "body": format!("SSMCP verification code: {code}\n{explanation}\nRelay: {}\nExpires in five minutes. If you did not request this, ignore this email.", site.trim_start_matches("https://")),
        "emailType": "transactional",
        "trackingSettings": {"clickTracking": false, "openTracking": false, "replyTracking": false}
    })
}

async fn accepted(mut reply: reqwest::Response) -> bool {
    if !reply.status().is_success() {
        return false;
    }
    let mut body = Vec::new();
    loop {
        match reply.chunk().await {
            Ok(Some(chunk)) if body.len().saturating_add(chunk.len()) <= 8192 => {
                body.extend_from_slice(&chunk)
            }
            Ok(None) => {
                return serde_json::from_slice::<serde_json::Value>(&body).is_ok_and(|v| {
                    v.get("success").and_then(serde_json::Value::as_bool) == Some(true)
                });
            }
            _ => return false,
        }
    }
}

fn source_ip(peer: IpAddr, trusted_proxy: Option<IpAddr>, headers: &HeaderMap) -> Option<IpAddr> {
    let ip = if let Some(proxy) = trusted_proxy {
        if peer != proxy {
            return None;
        }
        let mut values = headers.get_all("x-meter-client-ip").iter();
        let ip = values.next()?.to_str().ok()?.parse::<IpAddr>().ok()?;
        if values.next().is_some() {
            return None;
        }
        ip
    } else {
        peer
    };
    Some(match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & (u128::MAX << 64))),
        },
        v4 => v4,
    })
}

pub(super) fn login_path(app: &App) -> &str {
    if app.email.is_some() {
        ACCOUNT
    } else {
        app.github.login_path()
    }
}

pub(super) fn can_manage(app: &App, headers: &HeaderMap) -> bool {
    app.email.is_some() && primary(app, headers).is_some()
}

fn permitted(app: &App, id: &str) -> bool {
    ((crate::commerce::email_subject(id)
        && app.github.unrestricted_registration()
        && app.lmm_wallet.is_none())
        || id
            .parse::<u64>()
            .is_ok_and(|n| n > 0 && n.to_string() == id && app.github.allows_passkey_subject(n)))
        && !app.is_admin(id)
        && app.allowed(id)
}

pub(super) fn subject<'a>(app: &App, cookie: &'a str) -> Option<&'a str> {
    app.email.as_ref()?;
    let (KIND, value) = app.sessions.verify(cookie)? else {
        return None;
    };
    let (id, generation) = value.split_once('~')?;
    if !permitted(app, id) {
        return None;
    }
    let directory = app.directory.lock().ok()?;
    (directory.email_generation(id)? == generation).then_some(id)
}

fn primary<'a>(app: &App, headers: &'a HeaderMap) -> Option<&'a str> {
    let cookie = portal::cookie(headers, portal::COOKIE)?;
    let subject = app
        .sessions
        .github_session(cookie)
        .and_then(|a| a.name().strip_prefix("github-"))
        .or_else(|| passkeys::subject(app, cookie))?;
    (!crate::commerce::email_subject(subject) && permitted(app, subject)).then_some(subject)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    email: String,
    purpose: Purpose,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Confirm {
    email: String,
    purpose: Purpose,
    code: String,
}

#[derive(Clone, Copy)]
enum EmailStep {
    Request,
    Verify,
}

#[derive(Deserialize)]
struct EmailView {
    verify: Option<String>,
}

impl EmailView {
    fn step(&self) -> EmailStep {
        if self.verify.as_deref() == Some("1") {
            EmailStep::Verify
        } else {
            EmailStep::Request
        }
    }
}

fn forms(app: &App, purpose: Purpose, step: EmailStep, address: &str, notice: &str) -> Response {
    let (title, mode, hint, base_path) = match purpose {
        Purpose::Bind => (
            "验证并绑定邮箱",
            "bind",
            "验证邮箱后即可绑定当前账号，现有账户保持独立。",
            "/account/email",
        ),
        Purpose::Login => (
            "邮箱登录",
            "login",
            "使用已验证的邮箱登录。首次设置请通过 GitHub 或通行密钥登录并绑定邮箱；已有账号保持独立。",
            "/account/email",
        ),
        Purpose::Register => (
            "邮箱注册",
            "register",
            "验证邮箱后创建独立新账号。已有账号请使用原登录方式。注册受站点和邮箱额度限制。",
            "/account/email/register",
        ),
    };
    let register =
        if purpose == Purpose::Login && app.email.as_ref().is_some_and(|s| s.allow_registration) {
            r#"<a href="/account/email/register">邮箱注册</a>"#
        } else if purpose == Purpose::Register {
            r#"<a href="/account/email">邮箱登录</a>"#
        } else {
            ""
        };
    let github = crate::manage::escape(app.github.login_path());
    let passkey = if app.passkeys.is_some() {
        r#"<a href="/account/passkeys?login=1">通行密钥</a>"#
    } else {
        ""
    };
    // Only reflect a validated email as a quoted, escaped value. Codes are never reflected.
    let address = normalize(address)
        .map(|s| crate::manage::escape(&s))
        .unwrap_or_default();
    let address = format!(
        r#"<label for="signin-email">邮箱</label><input id="signin-email" required type=email name=email maxlength=254 autocomplete=email inputmode=email value="{address}">"#
    );
    let notice = if notice.is_empty() {
        String::new()
    } else {
        format!(
            r#"<p class="signin-notice" role="status">{}</p>"#,
            crate::manage::escape(notice)
        )
    };
    let content = match step {
        EmailStep::Request => format!(
            r#"<form class="signin-form" action="/account/email/request" method="post"><input type=hidden name=purpose value={mode}>
{address}<button class="signin-primary" type="submit">发送验证码 <span aria-hidden="true">→</span></button></form>
<p class="signin-switch"><a href="{base_path}?verify=1">已有验证码？</a></p>"#
        ),
        EmailStep::Verify => format!(
            r#"<form class="signin-form" action="/account/email/confirm" method="post"><input type=hidden name=purpose value={mode}>
{address}<label for="signin-code">验证码</label><input id="signin-code" required name=code minlength=12 maxlength=12 autocomplete=one-time-code autocapitalize=none spellcheck=false placeholder="12 位验证码">
<button class="signin-primary" type="submit">{title} <span aria-hidden="true">→</span></button></form>
<p class="signin-switch"><a href="{base_path}">修改邮箱或重新发送验证码</a></p>"#
        ),
    };
    let remove = if purpose == Purpose::Bind {
        r#"<section class="signin-devices"><h2>管理邮箱绑定</h2><form method=post action=/account/email/remove><button class="signin-method" type="submit">移除已绑定邮箱</button></form></section>"#
    } else {
        ""
    };
    site::page(
        title,
        &format!(
            r#"<div class="signin"><header class="signin-heading"><p class="signin-kicker"><a href="/account">← 返回账户</a></p><h1>{title}</h1><p>{hint}</p></header>
{notice}{content}
<nav class="signin-alternatives" aria-label="其他登录方式"><a href="{github}">用 GitHub 登录</a>{passkey}{register}</nav>
{remove}</div>"#
        ),
    )
    .into_response()
}

async fn view(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Query(query): Query<EmailView>,
) -> Response {
    if app.email.is_none() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let purpose = if primary(&app, &headers).is_some() {
        Purpose::Bind
    } else {
        Purpose::Login
    };
    forms(&app, purpose, query.step(), "", "")
}

async fn registration_view(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Query(query): Query<EmailView>,
) -> Response {
    if !app.email.as_ref().is_some_and(|s| s.allow_registration) {
        return StatusCode::NOT_FOUND.into_response();
    }
    if app.subject(&headers).is_some() {
        return StatusCode::FORBIDDEN.into_response();
    }
    forms(&app, Purpose::Register, query.step(), "", "")
}

async fn request(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<Request>,
) -> Response {
    let Some(service) = &app.email else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !app.check_origin(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let binding = form.purpose == Purpose::Bind;
    let registration = form.purpose == Purpose::Register;
    if registration && (!service.allow_registration || app.subject(&headers).is_some()) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let primary = primary(&app, &headers);
    if binding && primary.is_none() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let generic = || {
        forms(
            &app,
            form.purpose,
            EmailStep::Verify,
            &form.email,
            "如果邮箱符合条件，验证码将会发出。请检查收件箱。",
        )
    };
    let Some(email) = normalize(&form.email) else {
        return generic();
    };
    let Some(source) = source_ip(peer.ip(), service.trusted_proxy, &headers) else {
        return generic();
    };
    let candidate = app.directory.lock().ok().and_then(|d| {
        if binding {
            let id = primary?;
            if !d.accounts().contains_key(id)
                || d.email_owner(&email).is_some_and(|(owner, _)| owner != id)
            {
                return None;
            }
            return Some(Target {
                subject: id.into(),
                generation: String::new(),
            });
        }
        if registration {
            if d.email_owner(&email).is_some() {
                return None;
            }
            return Some(Target {
                subject: format!("email-{}", random().ok()?),
                generation: String::new(),
            });
        }
        d.email_owner(&email).map(|(id, generation)| Target {
            subject: id.into(),
            generation: generation.into(),
        })
    });
    let Some(target) = candidate.filter(|t| permitted(&app, &t.subject)) else {
        return generic();
    };
    let Ok(random) = random() else {
        return generic();
    };
    let code = random[..CODE_LEN].to_owned();
    let tag = hmac::sign(&service.key, code.as_bytes());
    let index = (form.purpose, email);
    let Ok(mut gate) = service.gate.lock() else {
        return generic();
    };
    let now = Instant::now();
    if !gate.request(true, &index, source, &target, now) {
        return generic();
    }
    let mailbox = app.sessions.email_budget_mailbox(&index.1);
    if !service
        .budget
        .as_ref()
        .is_some_and(|budget| budget.reserve(index.0, &mailbox).unwrap_or(false))
    {
        return generic();
    }
    gate.pending.insert(
        index.clone(),
        Challenge {
            target,
            tag,
            expires: now + TTL,
            attempts: 5,
            sent: false,
            source,
        },
    );
    drop(gate);
    service.deliver(index, code, tag);
    generic()
}

async fn confirm(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<Confirm>,
) -> Response {
    let Some(service) = &app.email else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !app.check_origin(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let binding = form.purpose == Purpose::Bind;
    let registration = form.purpose == Purpose::Register;
    if registration && (!service.allow_registration || app.subject(&headers).is_some()) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let generic = || {
        forms(
            &app,
            form.purpose,
            EmailStep::Verify,
            &form.email,
            "无法核验验证码。请检查邮箱与验证码，或重新获取。",
        )
    };
    let primary = primary(&app, &headers);
    if binding && primary.is_none() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Some(email) = normalize(&form.email) else {
        return generic();
    };
    let code = form.code.trim().to_ascii_lowercase();
    if code.len() != CODE_LEN || !code.bytes().all(|b| b.is_ascii_hexdigit()) {
        return generic();
    }
    let Some(source) = source_ip(peer.ip(), service.trusted_proxy, &headers) else {
        return generic();
    };
    let index = (form.purpose, email.clone());
    if binding {
        let Some(primary) = primary else {
            return generic();
        };
        if service
            .complete_binding(&app.directory, &index, &code, source, primary)
            .is_ok()
        {
            return forms(
                &app,
                Purpose::Bind,
                EmailStep::Request,
                "",
                "邮箱已验证并绑定当前账号。",
            );
        }
        return generic();
    }
    let candidate = service.gate.lock().ok().and_then(|mut gate| {
        gate.consume(&index, &code, &service.key, Instant::now(), source, None)
    });
    let Some(mut target) = candidate.filter(|t| permitted(&app, &t.subject)) else {
        return generic();
    };
    if registration {
        let Ok(mut directory) = app.directory.lock() else {
            return generic();
        };
        let Ok(generation) = directory.register_email(&target.subject, &email) else {
            return generic();
        };
        target.generation = generation;
    } else {
        let valid = app.directory.lock().is_ok_and(|d| {
            d.email_owner(&email) == Some((target.subject.as_str(), target.generation.as_str()))
        });
        if !valid {
            return generic();
        }
    }
    let Ok(cookie) = app.sessions.sign(
        KIND,
        &format!("{}~{}", target.subject, target.generation),
        Duration::from_secs(8 * 3600),
    ) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let destination = if app
        .protocol
        .pending_device(&headers, &app.settings.public_url)
    {
        "/oauth/device"
    } else if app.protocol.pending_browser(&headers) {
        "/oauth/consent"
    } else {
        "/account"
    };
    let mut response = portal::session(destination, &cookie, "");
    if destination == "/account" {
        access::resume_login(&app, &headers, &mut response);
    }
    response
}

async fn remove(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    if app.email.is_none() {
        return StatusCode::NOT_FOUND.into_response();
    }
    if !app.check_origin(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(subject) = primary(&app, &headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if app
        .email
        .as_ref()
        .is_some_and(|service| service.remove_binding(&app.directory, subject).is_ok())
    {
        return forms(
            &app,
            Purpose::Bind,
            EmailStep::Request,
            "",
            "已移除邮箱绑定，原邮箱浏览器会话已失效。已签发的 OAuth 和设备令牌需另行撤销。",
        );
    }
    StatusCode::SERVICE_UNAVAILABLE.into_response()
}

pub(super) fn routes() -> Router<Arc<App>> {
    Router::new()
        .route(ACCOUNT, get(view))
        .route("/account/email/register", get(registration_view))
        .route("/account/email/request", post(request))
        .route("/account/email/confirm", post(confirm))
        .route("/account/email/remove", post(remove))
        .layer(DefaultBodyLimit::max(1024))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::DirBuilderExt};

    #[tokio::test]
    async fn fixture_http_server() -> Result<()> {
        // A subprocess of the test executable only. Production never accepts a custom mail API.
        let Some(path) = std::env::var_os("METER_EMAIL_TEST_CONFIG") else {
            return Ok(());
        };
        let mock_url = std::env::var("METER_EMAIL_TEST_LOCAL_TRANSPORT")?;
        let parsed = reqwest::Url::parse(&mock_url)?;
        assert_eq!(parsed.scheme(), "http");
        assert_eq!(parsed.host_str(), Some("127.0.0.1"));
        assert_eq!(parsed.path(), "/send");
        let _ = rustls::crypto::ring::default_provider().install_default();
        let settings: crate::Config = toml::from_str(&fs::read_to_string(path)?)?;
        assert!(matches!(
            settings.public_url.as_str(),
            "https://relay.example.invalid" | "https://other.example.invalid"
        ));
        assert_eq!(settings.listen.ip().to_string(), "127.0.0.1");
        let listen = settings.listen;
        let mut app = App::open(settings)?;
        let email = Arc::get_mut(app.email.as_mut().unwrap()).unwrap();
        email.mock_url = Some(mock_url);
        email.client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(2))
            .build()?;
        let listener = tokio::net::TcpListener::bind(listen).await?;
        axum::serve(
            listener,
            crate::router(Arc::new(app)).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await?;
        Ok(())
    }

    #[test]
    fn mocked_http_end_to_end() -> Result<()> {
        let test = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/email_login.py");
        let output = std::process::Command::new("python3")
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .arg(test)
            .arg("--test-executable")
            .arg(std::env::current_exe()?)
            .output()?;
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }

    #[test]
    fn mailbox_and_site_rates_and_live_challenge_are_independent_and_bounded() {
        let mut gate = Gate::default();
        let start = Instant::now();
        let target = Target {
            subject: "42".into(),
            generation: "fixture".into(),
        };
        let index = (Purpose::Login, "A@example.net".to_owned());
        let bind = (Purpose::Bind, index.1.clone());
        let key = hmac::Key::new(hmac::HMAC_SHA256, b"fixture");
        assert!(gate.request(true, &index, source(), &target, start));
        let mut pending = challenge(&key, start, true);
        pending.attempts = 0;
        gate.pending.insert(index.clone(), pending);
        assert!(!gate.request(
            true,
            &index,
            "198.51.100.2".parse().unwrap(),
            &target,
            start + WINDOW
        ));
        assert!(gate.request(true, &index, source(), &target, start + TTL));
        assert!(gate.request(true, &index, source(), &target, start + 2 * TTL));
        assert!(!gate.request(true, &index, source(), &target, start + 3 * TTL));
        assert!(gate.request(true, &bind, source(), &target, start + 3 * TTL));
        for i in 0..3 {
            assert!(gate.request(true, &index, source(), &target, start + HOUR + i * TTL));
        }
        assert!(!gate.request(true, &index, source(), &target, start + 2 * HOUR));
        assert!(gate.request(true, &index, source(), &target, start + DAY));
        let mut gate = Gate::default();
        for i in 0..60 {
            let mailbox = (Purpose::Login, format!("{i}@example.net"));
            assert!(gate.request(
                true,
                &mailbox,
                source(),
                &target,
                start + (i as u32) * WINDOW
            ));
        }
        assert!(!gate.request(true, &index, source(), &target, start + 60 * WINDOW));
        assert!(gate.request(true, &bind, source(), &target, start + 60 * WINDOW));
        for i in 1..15 {
            let mailbox = (Purpose::Bind, format!("{i}@example.net"));
            assert!(gate.request(
                true,
                &mailbox,
                source(),
                &target,
                start + (60 + i as u32) * WINDOW
            ));
        }
        assert!(!gate.request(true, &bind, source(), &target, start + 75 * WINDOW));
    }

    fn source() -> IpAddr {
        "198.51.100.1".parse().unwrap()
    }

    fn challenge(key: &hmac::Key, now: Instant, sent: bool) -> Challenge {
        Challenge {
            target: Target {
                subject: "42".into(),
                generation: "bound-generation".into(),
            },
            tag: hmac::sign(key, b"012345abcdef"),
            expires: now + TTL,
            attempts: 5,
            sent,
            source: source(),
        }
    }

    fn fixture_service() -> Arc<Service> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        Arc::new(Service {
            client: reqwest::Client::builder().no_proxy().build().unwrap(),
            api_key: "synthetic-test-only".into(),
            from: "login@auth.example.net".into(),
            public_url: "https://relay.example.net".into(),
            trusted_proxy: None,
            allow_registration: false,
            key: hmac::Key::new(hmac::HMAC_SHA256, b"offline fixture only"),
            gate: Mutex::default(),
            budget: None,
            #[cfg(test)]
            mock_url: None,
        })
    }

    fn fixture_directory() -> Result<(
        std::path::PathBuf,
        fs::File,
        Mutex<crate::accounts::Directory>,
    )> {
        let path = std::env::temp_dir().join(format!("meter-email-test-{}", random()?));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        let dir_file = fs::File::open(&path)?;
        let mut dir = crate::accounts::Directory::open(&dir_file, false)?;
        dir.register("42")?;
        Ok((path, dir_file, Mutex::new(dir)))
    }

    #[test]
    fn registration_is_atomic_and_never_adopts_a_preexisting_identity() -> Result<()> {
        let (path, file, directory) = fixture_directory()?;
        let a = format!("email-{}", "a".repeat(32));
        let b = format!("email-{}", "b".repeat(32));
        let mut d = directory.lock().unwrap();
        d.set_login_email("42", Some("bound@example.net".into()))?;
        assert!(d.register_email(&a, "bound@example.net").is_err());
        assert!(!d.accounts().contains_key(&a));
        assert!(d.register_email("43", "new@example.net").is_err());
        let generation = d.register_email(&a, "new@example.net")?;
        assert_eq!(
            d.email_owner("new@example.net"),
            Some((a.as_str(), generation.as_str()))
        );
        assert!(d.register_email(&b, "new@example.net").is_err());
        assert!(!d.accounts().contains_key(&b));
        assert!(d.register_email(&a, "other@example.net").is_err());
        assert_eq!(d.email_owner("bound@example.net").unwrap().0, "42");
        assert_ne!(d.account(&a).name(), d.account("42").name());
        assert!(!d.matches_name(&a, "github-42"));
        drop(d);
        drop(directory);
        let d = crate::accounts::Directory::open(&file, true)?;
        assert_eq!(
            d.email_owner("new@example.net"),
            Some((a.as_str(), generation.as_str()))
        );
        fs::remove_dir_all(path)?;
        Ok(())
    }

    #[test]
    fn simultaneous_registration_and_linking_allow_only_one_email_owner() -> Result<()> {
        let (path, file, directory) = fixture_directory()?;
        directory.lock().unwrap().register("43")?;
        let email_a = format!("email-{}", "a".repeat(32));
        let email_b = format!("email-{}", "b".repeat(32));
        let barrier = std::sync::Barrier::new(4);
        let address = "race@example.net";
        let contenders = ["42", "43", email_a.as_str(), email_b.as_str()];
        let outcomes = std::thread::scope(|scope| {
            contenders
                .iter()
                .map(|&subject| {
                    let barrier = &barrier;
                    let directory = &directory;
                    scope.spawn(move || {
                        barrier.wait();
                        let mut d = directory.lock().unwrap();
                        let success = if crate::commerce::email_subject(subject) {
                            d.register_email(subject, address).is_ok()
                        } else {
                            d.set_login_email(subject, Some(address.into())).is_ok()
                        };
                        (subject, success)
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|t| t.join().unwrap())
                .collect::<Vec<_>>()
        });
        let winners: Vec<_> = outcomes.iter().filter(|(_, ok)| *ok).collect();
        assert_eq!(winners.len(), 1);
        let winner = winners[0].0;
        {
            let d = directory.lock().unwrap();
            assert_eq!(d.email_owner(address).unwrap().0, winner);
            assert_eq!(d.accounts().contains_key(&email_a), winner == email_a);
            assert_eq!(d.accounts().contains_key(&email_b), winner == email_b);
        }
        drop(directory);
        let d = crate::accounts::Directory::open(&file, true)?;
        assert_eq!(d.email_owner(address).unwrap().0, winner);
        fs::remove_dir_all(path)?;
        Ok(())
    }

    #[test]
    fn explicitly_trusted_loopback_requires_one_valid_client_address() {
        let proxy = "127.0.0.1".parse().unwrap();
        let mut headers = HeaderMap::new();
        assert!(source_ip(proxy, Some(proxy), &headers).is_none());
        headers.insert("x-meter-client-ip", "::ffff:198.51.100.1".parse().unwrap());
        assert_eq!(source_ip(proxy, Some(proxy), &headers), Some(source()));
        assert!(source_ip(source(), Some(proxy), &headers).is_none());
        assert_eq!(source_ip(proxy, None, &headers), Some(proxy));
        headers.append("x-meter-client-ip", "198.51.100.2".parse().unwrap());
        assert!(source_ip(proxy, Some(proxy), &headers).is_none());
        headers.insert("x-meter-client-ip", "2001:db8:1:2::feed".parse().unwrap());
        assert_eq!(
            source_ip(proxy, Some(proxy), &headers),
            "2001:db8:1:2::".parse().ok()
        );
        headers.insert("x-meter-client-ip", "bad, 198.51.100.1".parse().unwrap());
        assert!(source_ip(proxy, Some(proxy), &headers).is_none());
    }

    #[test]
    fn unlink_cannot_be_undone_by_a_concurrent_inflight_confirmation() -> Result<()> {
        let service = fixture_service();
        let (path, _keep_directory_fd_open, directory) = fixture_directory()?;
        let index = (Purpose::Bind, "A@example.net".into());
        service
            .gate
            .lock()
            .unwrap()
            .pending
            .insert(index.clone(), challenge(&service.key, Instant::now(), true));
        std::thread::scope(|scope| {
            let dir_lock = directory.lock().unwrap();
            let confirmed = scope.spawn(|| {
                service
                    .complete_binding(&directory, &index, "012345abcdef", source(), "42")
                    .unwrap()
            });
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                match service.gate.try_lock() {
                    Err(std::sync::TryLockError::WouldBlock) => break,
                    Err(err) => panic!("{err}"),
                    Ok(_) => assert!(
                        Instant::now() < deadline,
                        "confirm did not reach write barrier"
                    ),
                }
                std::thread::yield_now();
            }
            let removed = scope.spawn(|| service.remove_binding(&directory, "42").unwrap());
            drop(dir_lock);
            confirmed.join().unwrap();
            removed.join().unwrap();
        });
        assert!(directory.lock().unwrap().email_owner(&index.1).is_none());
        service
            .gate
            .lock()
            .unwrap()
            .pending
            .insert(index.clone(), challenge(&service.key, Instant::now(), true));
        service.remove_binding(&directory, "42")?;
        assert!(
            service
                .complete_binding(&directory, &index, "012345abcdef", source(), "42")
                .is_err()
        );
        fs::remove_dir_all(path)?;
        Ok(())
    }

    #[tokio::test]
    async fn mock_transactional_delivery_enables_bind_then_existing_account_login() -> Result<()> {
        let service = fixture_service();
        let (path, _keep_directory_fd_open, directory) = fixture_directory()?;
        let (tx, mut rx) = tokio::sync::mpsc::channel(5);
        let mock = axum::Router::new().route(
            "/send",
            axum::routing::post(move |headers: HeaderMap, body: axum::body::Bytes| {
                let tx = tx.clone();
                async move {
                    assert_eq!(
                        headers.get(header::AUTHORIZATION).unwrap(),
                        "Bearer synthetic-test-only"
                    );
                    let payload: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    let accept = payload["body"].as_str().unwrap().contains("012345abcdef");
                    tx.send(payload).await.unwrap();
                    axum::Json(json!({"success": accept}))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/send", listener.local_addr()?);
        let server = tokio::spawn(async move { axum::serve(listener, mock).await.unwrap() });
        let bind = (Purpose::Bind, "A@example.net".to_owned());
        let login = (Purpose::Login, bind.1.clone());
        let now = Instant::now();
        let issue = |index: &(Purpose, String), mut pending: Challenge, code: &str| {
            let issued = hmac::sign(&service.key, code.as_bytes());
            pending.tag = issued;
            service
                .gate
                .lock()
                .unwrap()
                .pending
                .insert(index.clone(), pending);
            issued
        };
        let binding = challenge(&service.key, now, false);
        let failed = issue(&bind, binding, "001122334455");
        service
            .finish_delivery(&bind, "001122334455", &failed, &url)
            .await;
        rx.recv().await.unwrap();
        assert!(
            service
                .complete_binding(&directory, &bind, "001122334455", source(), "42")
                .is_err()
        );
        let issued = issue(&bind, challenge(&service.key, now, false), "012345abcdef");
        assert!(
            service
                .complete_binding(&directory, &bind, "012345abcdef", source(), "42")
                .is_err()
        );
        service
            .finish_delivery(&bind, "012345abcdef", &issued, &url)
            .await;
        let code_from = |message: serde_json::Value, meaning: &str| {
            assert_eq!(message["to"], json!(["A@example.net"]));
            let body = message["body"].as_str().unwrap();
            assert!(body.contains(meaning));
            assert!(body.contains("relay.example.net"));
            body.lines()
                .next()
                .unwrap()
                .split_once(": ")
                .unwrap()
                .1
                .to_owned()
        };
        let bind_code = code_from(rx.recv().await.unwrap(), "binds this email");
        assert!(
            service
                .complete_binding(&directory, &bind, &bind_code, source(), "43")
                .is_err()
        );
        service.complete_binding(&directory, &bind, &bind_code, source(), "42")?;
        let generation = directory
            .lock()
            .unwrap()
            .email_generation("42")
            .unwrap()
            .to_owned();
        let mut pending = challenge(&service.key, now, false);
        pending.target.generation = generation.clone();
        let issued = issue(&login, pending, "012345abcdef");
        service
            .finish_delivery(&login, "012345abcdef", &issued, &url)
            .await;
        let login_code = code_from(rx.recv().await.unwrap(), "signs you in");
        let mut gate = service.gate.lock().unwrap();
        assert!(
            gate.consume(
                &login,
                &login_code,
                &service.key,
                now,
                "198.51.100.2".parse()?,
                None
            )
            .is_none()
        );
        let target = gate
            .consume(&login, &login_code, &service.key, now, source(), None)
            .unwrap();
        assert_eq!(target.subject, "42");
        assert_eq!(target.generation, generation);
        assert!(
            gate.consume(&login, &login_code, &service.key, now, source(), None)
                .is_none()
        );
        drop(gate);
        service.remove_binding(&directory, "42")?;
        assert!(directory.lock().unwrap().email_owner(&login.1).is_none());
        server.abort();
        fs::remove_dir_all(path)?;
        Ok(())
    }

    #[test]
    fn addresses_do_not_alias_distinct_mailboxes_and_controls_are_denied() {
        assert_eq!(
            normalize("Alice+ssmcp@EXAMPLE.COM").as_deref(),
            Some("Alice+ssmcp@example.com")
        );
        assert_ne!(
            normalize("Alice@example.com"),
            normalize("alice@example.com")
        );
        assert_ne!(
            normalize("a.lice@example.com"),
            normalize("alice@example.com")
        );
        assert_ne!(
            normalize("alice+tag@example.com"),
            normalize("alice@example.com")
        );
        for bad in [
            "a\r\nb@example.net",
            "a..b@example.net",
            "a@b",
            "a@-b.com",
            "a@b..com",
            "a@b@c.com",
        ] {
            assert!(normalize(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn login_requires_sent_code_bound_to_exact_address_and_purpose_once() {
        let key = hmac::Key::new(hmac::HMAC_SHA256, b"offline verifier fixture");
        let index = (Purpose::Login, "A@example.net".to_owned());
        let now = Instant::now();
        let mut gate = Gate::default();
        gate.pending
            .insert(index.clone(), challenge(&key, now, false));
        assert!(
            gate.consume(&index, "012345abcdef", &key, now, source(), None)
                .is_none()
        );
        gate.pending.get_mut(&index).unwrap().sent = true;
        assert!(
            gate.consume(
                &(Purpose::Bind, index.1.clone()),
                "012345abcdef",
                &key,
                now,
                source(),
                None
            )
            .is_none()
        );
        assert!(
            gate.consume(
                &(Purpose::Login, "a@example.net".into()),
                "012345abcdef",
                &key,
                now,
                source(),
                None
            )
            .is_none()
        );
        assert_eq!(
            gate.consume(&index, "012345abcdef", &key, now, source(), None)
                .unwrap()
                .subject,
            "42"
        );
        assert!(
            gate.consume(&index, "012345abcdef", &key, now, source(), None)
                .is_none()
        );
    }

    #[test]
    fn stale_codes_and_codes_after_five_wrong_attempts_are_rejected() {
        let key = hmac::Key::new(hmac::HMAC_SHA256, b"offline verifier fixture");
        let index = (Purpose::Login, "A@example.net".to_owned());
        let now = Instant::now();
        let mut gate = Gate::default();
        gate.pending
            .insert(index.clone(), challenge(&key, now, true));
        assert!(
            gate.consume(&index, "012345abcdef", &key, now + TTL, source(), None)
                .is_none()
        );
        gate.pending
            .insert(index.clone(), challenge(&key, now, true));
        for _ in 0..5 {
            assert!(
                gate.consume(&index, "000000000000", &key, now, source(), None)
                    .is_none()
            );
        }
        assert!(
            gate.consume(&index, "012345abcdef", &key, now, source(), None)
                .is_none()
        );
    }

    #[test]
    fn unknown_and_public_floods_do_not_spend_binding_quota() {
        let mut gate = Gate::default();
        let now = Instant::now();
        let target = Target {
            subject: "42".into(),
            generation: "fixture".into(),
        };
        for i in 0..1000 {
            assert!(!gate.request(
                false,
                &(Purpose::Login, format!("{i}@example.net")),
                source(),
                &target,
                now
            ));
        }
        for i in 0..4 {
            assert!(gate.request(
                true,
                &(Purpose::Login, format!("{i}@example.net")),
                source(),
                &target,
                now
            ));
        }
        let extra = (Purpose::Login, "more@example.net".into());
        assert!(!gate.request(true, &extra, source(), &target, now));
        assert!(gate.request(true, &extra, "198.51.100.2".parse().unwrap(), &target, now));
        for i in 0..3 {
            assert!(gate.request(
                true,
                &(Purpose::Bind, format!("{i}@example.net")),
                source(),
                &target,
                now
            ));
        }
        assert!(!gate.request(
            true,
            &(Purpose::Bind, "more@example.net".into()),
            source(),
            &target,
            now
        ));
        assert!(gate.request(true, &extra, source(), &target, now + WINDOW));
    }

    #[test]
    fn account_bindings_are_unique_durable_and_revocable() -> Result<()> {
        let path = std::env::temp_dir().join(format!("meter-email-test-{}", random()?));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        let result = (|| -> Result<()> {
            let file = fs::File::open(&path)?;
            let mut dir = crate::accounts::Directory::open(&file, false)?;
            assert!(
                dir.set_login_email("42", Some("A@example.net".into()))
                    .is_err()
            );
            dir.register("42")?;
            dir.register("43")?;
            dir.set_login_email("42", Some("A@example.net".into()))?;
            let generation = dir.email_generation("42").unwrap().to_owned();
            assert_eq!(
                dir.email_owner("A@example.net"),
                Some(("42", generation.as_str()))
            );
            assert!(
                dir.set_login_email("43", Some("A@example.net".into()))
                    .is_err()
            );
            let mut reopened = crate::accounts::Directory::open(&file, true)?;
            assert_eq!(reopened.email_generation("42"), Some(generation.as_str()));
            reopened.set_login_email("42", None)?;
            assert!(reopened.email_generation("42").is_none());
            assert!(reopened.email_owner("A@example.net").is_none());
            reopened.set_login_email("42", Some("A@example.net".into()))?;
            assert_ne!(reopened.email_generation("42"), Some(generation.as_str()));
            Ok(())
        })();
        fs::remove_dir_all(path)?;
        result
    }

    #[test]
    fn mail_has_one_recipient_exact_sender_no_tracking_and_no_external_link() {
        let body = send_body(
            "login@auth.example.net",
            "A@example.net",
            "012345abcdef",
            "https://relay.example.net",
            Purpose::Bind,
        );
        assert_eq!(body["to"], json!(["A@example.net"]));
        assert_eq!(body["from"], "login@auth.example.net");
        assert_eq!(body["strictFrom"], true);
        assert_eq!(body["emailType"], "transactional");
        assert_eq!(
            body["trackingSettings"],
            json!({"clickTracking": false, "openTracking": false, "replyTracking": false})
        );
        let content = body["body"].as_str().unwrap();
        assert!(content.contains("012345abcdef"));
        assert!(!content.contains("https://"));
        assert!(content.contains("binds this email"));
        assert!(content.contains("Relay: relay.example.net"));
    }
}
