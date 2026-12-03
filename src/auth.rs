use axum::http::{HeaderMap, header};
use data_encoding::BASE64URL_NOPAD;
use ring::hmac;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::Result;

const TOKEN_LIFETIME: Duration = Duration::from_secs(30 * 24 * 60 * 60);
const WEB_SESSION_LIFETIME: Duration = Duration::from_secs(8 * 60 * 60);

#[derive(Clone, Copy)]
pub(super) enum Account<'a> {
    Local(&'a str),
    Github(&'a str),
}

impl<'a> Account<'a> {
    pub(super) fn name(self) -> &'a str {
        match self {
            Self::Local(name) | Self::Github(name) => name,
        }
    }
}

pub(crate) struct Credentials(hmac::Key);

impl Credentials {
    pub(crate) fn load(env: &str) -> Result<Self> {
        Ok(Self::new(super::token(env)?.as_bytes()))
    }

    pub(super) fn new(secret: &[u8]) -> Self {
        Self(hmac::Key::new(hmac::HMAC_SHA256, secret))
    }

    pub(super) fn sign(&self, kind: &str, value: &str, lifetime: Duration) -> Result<String> {
        let expiry = (SystemTime::now().duration_since(UNIX_EPOCH)? + lifetime).as_secs();
        let payload = format!("{kind}.{value}.{expiry}");
        let tag = hmac::sign(&self.0, payload.as_bytes());
        Ok(format!(
            "{payload}.{}",
            BASE64URL_NOPAD.encode(tag.as_ref())
        ))
    }

    pub(super) fn verify<'a>(&self, token: &'a str) -> Option<(&'a str, &'a str)> {
        self.verify_bounded(token, 256)
    }

    pub(super) fn verify_bounded<'a>(
        &self,
        token: &'a str,
        limit: usize,
    ) -> Option<(&'a str, &'a str)> {
        if token.len() > limit {
            return None;
        }
        let (payload, signature) = token.rsplit_once('.')?;
        let (kind, data) = payload.split_once('.')?;
        let (value, expiry) = data.rsplit_once('.')?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
        if expiry.parse::<u64>().ok()? <= now {
            return None;
        }
        let signature = BASE64URL_NOPAD.decode(signature.as_bytes()).ok()?;
        hmac::verify(&self.0, payload.as_bytes(), &signature).ok()?;
        Some((kind, value))
    }

    pub(super) fn issue_github_session(&self, id: u64) -> Result<String> {
        self.sign("gh-web1", &format!("github-{id}"), WEB_SESSION_LIFETIME)
    }

    pub(super) fn github_session<'a>(&self, token: &'a str) -> Option<Account<'a>> {
        let ("gh-web1", name) = self.verify(token)? else {
            return None;
        };
        Some(Account::Github(name))
    }

    pub(super) fn issue_github_token(&self, subject: &str) -> Result<String> {
        if !crate::commerce::valid_subject(subject) {
            return Err("invalid GitHub subject".into());
        }
        self.sign("gh1", &format!("github-{subject}"), TOKEN_LIFETIME)
    }

    pub(super) fn api_token<'a>(&self, token: &'a str) -> Option<Account<'a>> {
        match self.verify(token)? {
            ("v1", name) => Some(Account::Local(name)),
            ("gh1", name) => Some(Account::Github(name)),
            _ => None,
        }
    }

    pub(super) fn bearer<'a>(&self, headers: &'a HeaderMap) -> Option<Account<'a>> {
        let mut values = headers.get_all(header::AUTHORIZATION).iter();
        let (scheme, token) = values.next()?.to_str().ok()?.split_once(' ')?;
        if values.next().is_some() || !scheme.eq_ignore_ascii_case("Bearer") {
            return None;
        }
        self.api_token(token)
    }
}
