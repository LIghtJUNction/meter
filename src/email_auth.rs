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
}

pub(super) struct Service {
    client: reqwest::Client,
    api_key: String,
    from: String,
    public_url: String,
    trusted_proxy: Option<IpAddr>,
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
        let queue = if binding {
            &mut self.bind_requests
        } else {
            &mut self.public_requests
        };
        queue.retain(|t| now.saturating_duration_since(*t) < DAY);
        if queue.len() >= budget::daily_site(index.0)
            || recent(queue, now, WINDOW) >= if binding { 6 } else { 12 }
        {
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
        if source_queue.len() >= if binding { 8 } else { 4 } {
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
            key: hmac::Key::new(hmac::HMAC_SHA256, &bytes),
            gate: Mutex::default(),
            budget: Some(budget::Budget::open(directory)?),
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
            Ok(reply) => {
                let status = reply.status();
                let ok = accepted(reply).await;
                if !ok {
                    eprintln!("email_auth delivery not accepted: status={status}");
                }
                ok
            }
            Err(err) => {
                eprintln!("email_auth delivery request failed: {err}");
                false
            }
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

/// A separate generic activity notification; no OTP, command, file path,
/// display name or bearer is included. Only the dispatcher receives the
/// currently verified recipient from the account directory.
#[derive(Clone, Copy)]
pub(super) enum NotificationDelivery {
    Accepted,
    DefiniteRefusal,
    Ambiguous,
}

fn notification_body(from: &str, address: &str, public_url: &str) -> serde_json::Value {
    json!({
        "to":[address],"from":from,"strictFrom":true,
        "subject":"SSMCP · Authorization activity / 授权动态",
        "body":format!("You have authorization activity on your SSMCP relay. Sign in to review current requests and grants.\n你的 SSMCP 中继有授权动态，请登录查看当前申请、邀请和授权。\n{public_url}/srv/collaboration\nManage notifications / 通知设置: {public_url}/account/notification-settings"),
        "emailType":"transactional",
        "trackingSettings":{"clickTracking":false,"openTracking":false,"replyTracking":false}
    })
}

impl Service {
    pub(super) async fn deliver_notification(&self, address: &str) -> NotificationDelivery {
        if normalize(address).as_deref() != Some(address) {
            return NotificationDelivery::DefiniteRefusal;
        }
        #[cfg(test)]
        let endpoint = self.mock_url.as_deref().unwrap_or(SEND_URL);
        #[cfg(not(test))]
        let endpoint = SEND_URL;
        let response = self
            .client
            .post(endpoint)
            .bearer_auth(&self.api_key)
            .header(header::CONTENT_TYPE, "application/json")
            .body(notification_body(&self.from, address, &self.public_url).to_string())
            .send()
            .await;
        match response {
            Ok(reply) if reply.status() == StatusCode::TOO_MANY_REQUESTS => {
                NotificationDelivery::DefiniteRefusal
            }
            Ok(reply) if reply.status().is_success() => {
                if accepted(reply).await {
                    NotificationDelivery::Accepted
                } else {
                    NotificationDelivery::Ambiguous
                }
            }
            // Other errors may have followed provider acceptance; never blindly resend.
            _ => NotificationDelivery::Ambiguous,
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
    let explanation = if purpose == Purpose::Bind {
        "This code binds this email address to the SSMCP account currently signed in. Never give it to anyone else."
    } else {
        "This code signs you in to your existing SSMCP account. Never give it to anyone else."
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
        "/account"
    } else {
        app.github.login_path()
    }
}

pub(super) fn can_manage(app: &App, headers: &HeaderMap) -> bool {
    app.email.is_some() && primary(app, headers).is_some()
}

fn permitted(app: &App, id: &str) -> bool {
    id.parse::<u64>()
        .is_ok_and(|n| n > 0 && n.to_string() == id && app.github.allows_passkey_subject(n))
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
    permitted(app, subject).then_some(subject)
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

fn forms(app: &App, binding: bool, step: EmailStep, email: &str, notice: &str) -> Response {
    let locale = site::Locale::current();
    let (title, mode, hint) = if binding {
        (locale.pick("验证并绑定邮箱", "Verify and link email"), "bind", locale.pick("验证邮箱后即可绑定当前账号，现有账户保持独立。", "Verification links this email to your current account. Existing accounts remain separate."))
    } else {
        (locale.pick("邮箱登录", "Email sign-in"), "login", locale.pick("使用已绑定的邮箱登录。首次设置请通过 GitHub 或通行密钥登录并绑定邮箱。", "Sign in with a linked, verified email. For first-time setup, sign in with GitHub or a passkey to link your email."))
    };
    // Only reflect a validated email in a quoted, escaped value. Never reflect a code.
    let email = normalize(email).map_or_else(String::new, |email| crate::manage::escape(&email));
    let email_input = format!(
        r#"<label for="signin-email">{}</label><input id="signin-email" required type="email" name=email maxlength="254" autocomplete="email" inputmode="email" value="{email}">"#,
        locale.pick("邮箱", "Email address")
    );
    let github = crate::manage::escape(app.github.login_path());
    let passkey = if app.passkeys.is_some() {
        format!(
            r#"<a href="/account/passkeys?login=1">{}</a>"#,
            locale.pick("通行密钥", "Passkey")
        )
    } else {
        String::new()
    };
    let notice = match notice {
        "如果邮箱符合条件，验证码将会发出。请检查收件箱。" => locale.pick(
            notice,
            "If the email is eligible, a code will be sent. Check your inbox.",
        ),
        "如果邮箱符合条件（已绑定到现有账户），验证码将会发出，请检查收件箱或垃圾邮件。未绑定邮箱的新用户不会收到验证码，请先用 GitHub 登录后在账户页绑定邮箱。" => locale.pick(
            notice,
            "If the email is eligible (already linked to an existing account), a code will be sent. Check your inbox or spam folder. Unlinked emails will not receive a code; sign in with GitHub first to link an email.",
        ),
        "无法核验验证码。请检查邮箱与验证码，或重新获取。" => locale.pick(
            notice,
            "The code could not be verified. Check your email and code or request a new one.",
        ),
        _ => notice,
    };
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
            r#"<form class="signin-form" action="/account/email/request" method="post"><input type="hidden" name="purpose" value="{mode}">
{email_input}<button class="signin-primary primary" type="submit">{send} <span aria-hidden="true">→</span></button></form>
<p class="signin-switch"><a href="/account/email?verify=1">{have_code}</a></p>"#,
            send = locale.pick("发送验证码", "Send code"),
            have_code = locale.pick("已有验证码？", "Already have a code?")
        ),
        EmailStep::Verify => format!(
            r#"<form class="signin-form" action="/account/email/confirm" method="post"><input type="hidden" name="purpose" value="{mode}">
{email_input}<label for="signin-code">{code}</label><input id="signin-code" required name=code minlength="12" maxlength="12" autocomplete="one-time-code" autocapitalize="none" spellcheck="false" placeholder="{placeholder}">
<button class="signin-primary primary" type="submit">{title} <span aria-hidden="true">→</span></button></form>
<p class="signin-switch"><a href="/account/email">{change}</a></p>"#,
            code = locale.pick("验证码", "Verification code"),
            placeholder = locale.pick("12 位验证码", "12-character code"),
            change = locale.pick("修改邮箱或重新发送验证码", "Change email or resend code")
        ),
    };
    let remove = if binding {
        format!(
            r#"<section class="signin-devices"><h2>{}</h2><form method="post" action="/account/email/remove"><button class="signin-method" type="submit">{}</button></form></section>"#,
            locale.pick("管理邮箱绑定", "Manage linked email"),
            locale.pick("移除已绑定邮箱", "Remove linked email")
        )
    } else {
        String::new()
    };
    site::localized_page(locale, title, &format!(
        r#"<div class="signin"><header class="signin-heading"><p class="signin-kicker"><a href="/account">← {back}</a></p><h1>{title}</h1><p>{hint}</p></header>
{notice}{content}<nav class="signin-alternatives" aria-label="{alternate}"><a href="{github}">{github_text}</a>{passkey}</nav>{remove}</div>"#,
        back=locale.pick("返回账户","Back to account"), alternate=locale.pick("其他登录方式与设备授权","Other sign-in and device approval"),
        github_text=locale.pick("用 GitHub 登录","GitHub"),
    )).into_response()
}

async fn view(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Query(query): Query<EmailView>,
) -> Response {
    if app.email.is_none() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let step = if query.verify.as_deref() == Some("1") {
        EmailStep::Verify
    } else {
        EmailStep::Request
    };
    forms(&app, primary(&app, &headers).is_some(), step, "", "")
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
    let primary = primary(&app, &headers);
    if binding && primary.is_none() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let generic = || {
        let notice = if binding {
            "如果邮箱符合条件，验证码将会发出。请检查收件箱。"
        } else {
            "如果邮箱符合条件（已绑定到现有账户），验证码将会发出，请检查收件箱或垃圾邮件。未绑定邮箱的新用户不会收到验证码，请先用 GitHub 登录后在账户页绑定邮箱。"
        };
        forms(&app, binding, EmailStep::Verify, &form.email, notice)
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
    let generic = || {
        forms(
            &app,
            binding,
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
                true,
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
    let Some(target) = candidate.filter(|t| permitted(&app, &t.subject)) else {
        return generic();
    };
    let valid = app.directory.lock().is_ok_and(|d| {
        d.email_owner(&email) == Some((target.subject.as_str(), target.generation.as_str()))
    });
    if !valid {
        return generic();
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
            true,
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
        assert_eq!(settings.public_url, "https://relay.example.invalid");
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
        let app = Arc::new(app);
        crate::access::start_notification_mail(app.clone())?;
        axum::serve(
            listener,
            crate::router(app).into_make_service_with_connect_info::<SocketAddr>(),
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
