//! Browser identity from a configured OpenID Connect provider.
use std::{path::PathBuf, time::Duration};

use axum::http::HeaderMap;
use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use reqwest::{Client, Url};
use ring::{
    digest::{SHA256, digest},
    signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents},
};
use serde::{Deserialize, de::DeserializeOwned};

use crate::{Result, auth::Credentials, portal};

const COOKIE: &str = "__Host-meter-oidc";
const LIFETIME: Duration = Duration::from_secs(300);
const KIND: &str = "oidc-flow1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Config {
    pub issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    userinfo_endpoint: String,
    jwks_uri: String,
    resource: Option<String>,
    client_id: String,
    client_secret_env: Option<String>,
    ca_file: Option<PathBuf>,
    #[serde(default)]
    require_issuer: bool,
    #[serde(default)]
    profile_handles: bool,
}

pub(super) struct Provider {
    config: Config,
    authorization_endpoint: Url,
    token_endpoint: Url,
    userinfo_endpoint: Url,
    jwks_uri: Url,
    secret: Option<String>,
    client: Client,
    callback: String,
}

#[derive(Deserialize)]
pub(super) struct Callback {
    code: String,
    state: String,
    iss: Option<String>,
}

#[derive(Deserialize)]
struct Token {
    access_token: String,
    token_type: String,
    id_token: String,
}

#[derive(Deserialize)]
struct KeySet {
    keys: Vec<SigningKey>,
}

#[derive(Deserialize)]
struct SigningKey {
    kty: String,
    kid: Option<String>,
    #[serde(rename = "use")]
    usage: Option<String>,
    alg: Option<String>,
    n: Option<String>,
    e: Option<String>,
}

#[derive(Deserialize)]
struct TokenHeader {
    alg: String,
    kid: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    Single(String),
    Multiple(Vec<String>),
}

#[derive(Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    aud: Audience,
    azp: Option<String>,
    exp: u64,
    iat: u64,
    nonce: String,
}

#[derive(Deserialize)]
struct UserInfo {
    sub: String,
    preferred_username: Option<String>,
}

pub(super) fn is_flow(credentials: &Credentials, headers: &HeaderMap, flow: &str) -> bool {
    portal::cookie(headers, COOKIE)
        .and_then(|cookie| credentials.verify_bounded(cookie, 512))
        .is_some_and(|(kind, binding)| kind == KIND && binding.split('~').next() == Some(flow))
}

pub(super) struct Identity {
    pub subject: String,
    pub provider_subject: String,
    pub handle: Option<String>,
}

fn bounded(value: &str, limit: usize) -> bool {
    !value.is_empty() && value.len() <= limit && value.bytes().all(|b| b.is_ascii_graphic())
}

impl Provider {
    pub(super) fn open(config: Config, browser_origin: &str) -> Result<Self> {
        let issuer = Url::parse(&config.issuer)?;
        let authorization_endpoint = Url::parse(&config.authorization_endpoint)?;
        let token_endpoint = Url::parse(&config.token_endpoint)?;
        let userinfo_endpoint = Url::parse(&config.userinfo_endpoint)?;
        let jwks_uri = Url::parse(&config.jwks_uri)?;
        let resource = config.resource.as_deref().map(Url::parse).transpose()?;
        if issuer.scheme() != "https"
            || issuer.host_str().is_none()
            || issuer.query().is_some()
            || issuer.fragment().is_some()
            || !bounded(&config.client_id, 256)
            || [
                &issuer,
                &authorization_endpoint,
                &token_endpoint,
                &userinfo_endpoint,
                &jwks_uri,
            ]
            .into_iter()
            .chain(resource.as_ref())
            .any(|endpoint| {
                endpoint.origin() != issuer.origin()
                    || !endpoint.username().is_empty()
                    || endpoint.password().is_some()
                    || endpoint.fragment().is_some()
                    || endpoint.query().is_some()
            })
        {
            return Err("OIDC issuer and endpoints must share a trusted HTTPS origin".into());
        }
        let secret = config
            .client_secret_env
            .as_deref()
            .map(crate::token)
            .transpose()?;
        let client = crate::http_client::builder_with_ca(config.ca_file.as_deref())?
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(Duration::from_secs(8))
            .build()?;
        Ok(Self {
            config,
            authorization_endpoint,
            token_endpoint,
            userinfo_endpoint,
            jwks_uri,
            secret,
            client,
            callback: format!("{browser_origin}/ssmcp/oauth/identity/callback"),
        })
    }

    pub(super) fn profile_handles(&self) -> bool {
        self.config.profile_handles
    }

    pub(super) fn issuer(&self) -> &str {
        &self.config.issuer
    }

    pub(super) fn start(&self, credentials: &Credentials, flow: &str) -> Result<(Url, String)> {
        let state = crate::mcp_oauth::nonce()?;
        let verifier = crate::mcp_oauth::nonce()?;
        let nonce = crate::mcp_oauth::nonce()?;
        let challenge = BASE64URL_NOPAD.encode(digest(&SHA256, verifier.as_bytes()).as_ref());
        let cookie = credentials.sign(
            KIND,
            &format!("{flow}~{state}~{verifier}~{nonce}"),
            LIFETIME,
        )?;
        let mut url = self.authorization_endpoint.clone();
        url.query_pairs_mut().extend_pairs([
            ("client_id", self.config.client_id.as_str()),
            ("response_type", "code"),
            (
                "scope",
                if self.profile_handles() {
                    "openid profile"
                } else {
                    "openid"
                },
            ),
            ("redirect_uri", self.callback.as_str()),
            ("state", &state),
            ("nonce", &nonce),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ]);
        if let Some(resource) = &self.config.resource {
            url.query_pairs_mut().append_pair("resource", resource);
        }
        Ok((url, cookie))
    }

    pub(super) async fn finish(
        &self,
        credentials: &Credentials,
        headers: &HeaderMap,
        flow: &str,
        callback: Callback,
    ) -> Result<Identity> {
        let cookie = portal::cookie(headers, COOKIE).ok_or("missing OIDC browser state")?;
        let (KIND, binding) = credentials
            .verify_bounded(cookie, 512)
            .ok_or("invalid OIDC browser state")?
        else {
            return Err("invalid OIDC browser state".into());
        };
        let [bound_flow, state, verifier, nonce] = binding.split('~').collect::<Vec<_>>()[..]
        else {
            return Err("invalid OIDC flow binding".into());
        };
        if bound_flow != flow
            || state != callback.state
            || !bounded(&callback.code, 2048)
            || callback
                .iss
                .as_deref()
                .is_some_and(|issuer| issuer != self.issuer())
            || (self.config.require_issuer && callback.iss.is_none())
        {
            return Err("OIDC callback does not match this authorization".into());
        }
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("client_id", self.config.client_id.as_str()),
            ("code", callback.code.as_str()),
            ("redirect_uri", self.callback.as_str()),
            ("code_verifier", verifier),
        ];
        if let Some(resource) = &self.config.resource {
            form.push(("resource", resource));
        }
        let body = serde_urlencoded::to_string(form)?;
        let mut token = self
            .client
            .post(self.token_endpoint.clone())
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(body);
        if let Some(secret) = &self.secret {
            token = token.basic_auth(&self.config.client_id, Some(secret));
        }
        let token: Token = response(token).await?;
        if !token.token_type.eq_ignore_ascii_case("bearer") || !bounded(&token.access_token, 4096) {
            return Err("OIDC provider returned invalid access credentials".into());
        }
        let claims = self.verify_id_token(&token.id_token, nonce).await?;
        let user: UserInfo = response(
            self.client
                .get(self.userinfo_endpoint.clone())
                .bearer_auth(token.access_token),
        )
        .await?;
        if user.sub != claims.sub {
            return Err("OIDC userinfo subject does not match the ID token".into());
        }
        Ok(Identity {
            subject: account_key(self.issuer(), &claims.sub)?,
            provider_subject: claims.sub,
            handle: user.preferred_username,
        })
    }

    async fn verify_id_token(&self, token: &str, nonce: &str) -> Result<Claims> {
        if !bounded(token, 16 * 1024) {
            return Err("invalid OIDC ID token".into());
        }
        let (signed, signature) = token.rsplit_once('.').ok_or("invalid OIDC ID token")?;
        let (header, payload) = signed.split_once('.').ok_or("invalid OIDC ID token")?;
        let header: TokenHeader =
            serde_json::from_slice(&BASE64URL_NOPAD.decode(header.as_bytes())?)?;
        if header.alg != "RS256" {
            return Err("the OIDC provider must sign ID tokens with RS256".into());
        }
        let keys: KeySet = response(self.client.get(self.jwks_uri.clone())).await?;
        let mut matches = keys.keys.into_iter().filter(|key| {
            key.kty == "RSA"
                && header
                    .kid
                    .as_ref()
                    .is_none_or(|kid| key.kid.as_ref() == Some(kid))
                && key.usage.as_deref().is_none_or(|value| value == "sig")
                && key.alg.as_deref().is_none_or(|value| value == "RS256")
        });
        let key = matches.next().ok_or("missing OIDC signing key")?;
        if matches.next().is_some() {
            return Err("ambiguous OIDC signing key".into());
        }
        let n = BASE64URL_NOPAD.decode(key.n.ok_or("missing RSA modulus")?.as_bytes())?;
        let e = BASE64URL_NOPAD.decode(key.e.ok_or("missing RSA exponent")?.as_bytes())?;
        let signature = BASE64URL_NOPAD.decode(signature.as_bytes())?;
        RsaPublicKeyComponents { n: &n, e: &e }
            .verify(&RSA_PKCS1_2048_8192_SHA256, signed.as_bytes(), &signature)
            .map_err(|_| "invalid OIDC ID token signature")?;

        let claims: Claims = serde_json::from_slice(&BASE64URL_NOPAD.decode(payload.as_bytes())?)?;
        let client = &self.config.client_id;
        let trusted_audience = match &claims.aud {
            Audience::Single(audience) => audience == client,
            Audience::Multiple(audiences) => {
                audiences.iter().any(|audience| audience == client)
                    && (audiences.len() == 1 || claims.azp.as_ref() == Some(client))
            }
        };
        let now = crate::commerce::now();
        if claims.iss != self.issuer()
            || !trusted_audience
            || claims
                .azp
                .as_ref()
                .is_some_and(|authorized| authorized != client)
            || claims.exp <= now
            || claims.iat > now + 60
            || claims.iat.saturating_add(LIFETIME.as_secs()) < now
            || claims.nonce != nonce
        {
            return Err("OIDC ID token does not match this authorization".into());
        }
        Ok(claims)
    }
}

async fn response<T: DeserializeOwned>(request: reqwest::RequestBuilder) -> Result<T> {
    let mut response = request.send().await?.error_for_status()?;
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if bytes.len() + chunk.len() > 64 * 1024 {
            return Err("OIDC response exceeds its size limit".into());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(serde_json::from_slice(&bytes)?)
}

pub(super) fn account_key(issuer: &str, sub: &str) -> Result<String> {
    if !bounded(sub, 255) {
        return Err("OIDC provider returned an invalid subject".into());
    }
    let mut key = ring::digest::Context::new(&SHA256);
    key.update(issuer.as_bytes());
    key.update(b"\0");
    key.update(sub.as_bytes());
    Ok(format!("oidc-{}", HEXLOWER.encode(key.finish().as_ref())))
}

pub(super) fn cookie(value: &str) -> String {
    let age = if value.is_empty() {
        0
    } else {
        LIFETIME.as_secs()
    };
    format!("{COOKIE}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={age}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_flow_dispatch_requires_the_signed_oidc_cookie() {
        let credentials = Credentials::new(b"fixture-mount-browser-session-key");
        let token = credentials
            .sign(KIND, "mount-browser~state~verifier~nonce", LIFETIME)
            .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("cookie", format!("{COOKIE}={token}").parse().unwrap());
        assert!(is_flow(&credentials, &headers, "mount-browser"));
        assert!(!is_flow(&credentials, &headers, "other-flow"));
        let altered = token.replace("mount-browser", "other-flow");
        headers.insert("cookie", format!("{COOKIE}={altered}").parse().unwrap());
        assert!(!is_flow(&credentials, &headers, "other-flow"));
        let other = Credentials::new(b"another-service-session-key");
        headers.insert("cookie", format!("{COOKIE}={token}").parse().unwrap());
        assert!(!is_flow(&other, &headers, "mount-browser"));
        headers.append("cookie", format!("{COOKIE}={token}").parse().unwrap());
        assert!(!is_flow(&credentials, &headers, "mount-browser"));
    }

    #[test]
    fn external_identity_is_scoped_to_its_issuer() {
        let key = account_key("https://identity.example", "123").unwrap();
        assert!(crate::commerce::valid_subject(&key));
        assert_ne!(key, account_key("https://other.example", "123").unwrap());
        assert_ne!(key, account_key("https://identity.example", "124").unwrap());
        assert!(account_key("https://identity.example", "").is_err());
    }
}
