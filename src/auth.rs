use data_encoding::BASE64URL_NOPAD;
use ring::hmac;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::Result;

const WEB_SESSION_LIFETIME: Duration = Duration::from_secs(8 * 60 * 60);

#[derive(Clone, Copy)]
pub(super) struct Account<'a>(&'a str);

impl<'a> Account<'a> {
    pub(super) fn name(self) -> &'a str {
        self.0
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

    /// Non-authorizing, account-bound opaque identifiers for local browser preferences.
    pub(super) fn mount_preference_id(&self, origin: &str, subject: &str, path: &str) -> String {
        let input = format!("meter/mount-preferences/v1\0{origin}\0{subject}\0{path}");
        data_encoding::HEXLOWER.encode(hmac::sign(&self.0, input.as_bytes()).as_ref())
    }

    pub(super) fn email_budget_mailbox(&self, address: &str) -> String {
        let input = format!("meter/email-delivery-budget/v1\0{address}");
        data_encoding::HEXLOWER.encode(hmac::sign(&self.0, input.as_bytes()).as_ref())
    }

    pub(super) fn issue_github_session(&self, id: u64) -> Result<String> {
        self.sign("gh-web1", &format!("github-{id}"), WEB_SESSION_LIFETIME)
    }

    pub(super) fn issue_oidc_session(&self, issuer: &str, subject: &str) -> Result<String> {
        let namespace = crate::oidc::account_key(issuer, "session")?;
        self.sign(
            "oidc-web1",
            &format!("{namespace}~{subject}"),
            WEB_SESSION_LIFETIME,
        )
    }

    pub(super) fn oidc_session<'a>(&self, token: &'a str, issuer: &str) -> Option<&'a str> {
        let ("oidc-web1", value) = self.verify(token)? else {
            return None;
        };
        let (namespace, subject) = value.split_once('~')?;
        (namespace == crate::oidc::account_key(issuer, "session").ok()?).then_some(subject)
    }

    pub(super) fn github_session<'a>(&self, token: &'a str) -> Option<Account<'a>> {
        let ("gh-web1", name) = self.verify(token)? else {
            return None;
        };
        Some(Account(name))
    }
}
