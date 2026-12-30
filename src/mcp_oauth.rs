//! Meter authorization server for SSMCP publishers and MCP clients.
pub(super) mod device;
mod terminal_gate;
use crate::{App, Result, auth, manage::escape, portal, private_file};
use axum::{
    Form, Json, Router,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, Uri, header},
    middleware::{self, Next},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use data_encoding::{BASE64, BASE64URL_NOPAD, HEXLOWER};
use reqwest::Url;
use ring::{digest, hmac};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path as FilePath, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
pub(super) use terminal_gate::{owner_terminal_consent_gate, owner_terminal_publication_gate};

const FLOW_COOKIE: &str = "__Host-meter-mcp-flow";
const MAX_PENDING: usize = 4096;
const MAX_REFRESH: usize = 16_384;
const MAX_BYTES: u64 = 16 * 1024 * 1024;
const ACCESS: Duration = Duration::from_secs(3600);
const REFRESH: u64 = 30 * 86400;
const MAX_CLIENT_ID: usize = 4096;
const MAX_OAUTH_STATE: usize = 4096;
const MAX_REDIRECTS: usize = 8;
const CLIENT_LIFETIME: Duration = Duration::from_secs(365 * 86400);

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(super) enum Scope {
    Mcp,
    Publish,
}

impl Scope {
    fn name(self) -> &'static str {
        match self {
            Self::Mcp => "mcp",
            Self::Publish => "publish",
        }
    }

    fn for_resource(origin: &str, resource: &str) -> Option<Self> {
        let path = resource.strip_prefix(origin)?;
        if path.len() > 480 || path.ends_with('/') || !path.starts_with('/') {
            return None;
        }
        let valid_segment = |segment: &str| {
            !matches!(segment, "" | "." | "..")
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._~-".contains(&b))
        };
        if !path[1..].split('/').all(valid_segment) {
            return None;
        }
        if path == "/mcp" || path.starts_with("/mcp/") {
            return Some(Self::Mcp);
        }
        if path == "/tunnel" {
            return Some(Self::Publish);
        }
        path.strip_prefix("/tunnel/")
            .filter(|name| !name.contains('/') && name.len() <= 64)
            .map(|_| Self::Publish)
    }
}

#[derive(Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum ClientAuth {
    #[default]
    None,
    ClientSecretBasic,
    ClientSecretPost,
}

#[derive(Deserialize, Serialize)]
struct Client {
    client_name: String,
    redirect_uris: Vec<String>,
    // Signed IDs issued before client authentication was added are public clients.
    #[serde(default)]
    token_endpoint_auth_method: ClientAuth,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    secret_hash: Option<String>,
    #[serde(default)]
    device_flow: bool,
}

impl Client {
    fn authenticates(&self, credentials: &ClientCredentials) -> bool {
        self.token_endpoint_auth_method == credentials.method
            && match self.token_endpoint_auth_method {
                ClientAuth::None => self.secret_hash.is_none() && credentials.secret.is_none(),
                _ => self.secret_hash.as_deref().is_some_and(|expected| {
                    credentials
                        .secret
                        .as_deref()
                        .is_some_and(|secret| matches_secret(&hash(secret), expected))
                }),
            }
    }
}

#[derive(Deserialize)]
struct LegacyRegistry {
    version: u32,
    issuer: String,
    clients: BTreeMap<String, LegacyClient>,
}

#[derive(Deserialize)]
struct LegacyClient {
    name: String,
    redirects: Vec<String>,
    method: String,
    expires_unix: u64,
    secret_hash: Option<Value>,
}

fn legacy_id(id: &str) -> bool {
    id.strip_prefix("client_").is_some_and(|suffix| {
        suffix.len() == 43
            && suffix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
    })
}

impl LegacyRegistry {
    fn read(path: &FilePath, issuer: &str) -> Result<BTreeMap<String, LegacyClient>> {
        use std::os::unix::fs::OpenOptionsExt;

        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        private_file(&file)?;
        let mut text = String::new();
        file.take(MAX_BYTES + 1).read_to_string(&mut text)?;
        if text.len() as u64 > MAX_BYTES {
            return Err("legacy OAuth registry is too large".into());
        }
        let mut registry: Self = toml::from_str(&text)?;
        if registry.version != 1 || registry.issuer != issuer {
            return Err("legacy OAuth registry does not belong to this issuer".into());
        }
        registry.clients.retain(|id, row| {
            legacy_id(id)
                && row.method == "none"
                && row.secret_hash.is_none()
                && bounded(&row.name, 1, 100)
                && !row.redirects.is_empty()
                && row.redirects.iter().all(|uri| redirect(uri))
        });
        Ok(registry.clients)
    }
}

#[derive(Deserialize)]
struct Registration {
    client_name: Option<String>,
    #[serde(default)]
    redirect_uris: Vec<String>,
    #[serde(default)]
    grant_types: Option<Vec<String>>,
    #[serde(default)]
    token_endpoint_auth_method: Option<String>,
}

#[derive(Deserialize)]
struct Authorize {
    owner_terminal: Option<String>,
    ssmcp_account: Option<String>,
    client_id: String,
    redirect_uri: String,
    response_type: String,
    state: String,
    code_challenge: String,
    code_challenge_method: String,
    resource: Option<String>,
    scope: Option<String>,
}

struct Pending {
    terminal_approval: Option<TerminalApprovalV1>,
    terminal_subject: Option<String>,
    terminal_viewed: bool,
    management: Option<String>,
    client: Client,
    request: Authorize,
    scope: Scope,
    resource: String,
    browser_origin: String,
    verified_handle: Option<VerifiedAccount>,
    // A linked MCP account needs no upstream login. Unlike a new OIDC result,
    // this snapshot must never update the account directory.
    linked_account: Option<VerifiedAccount>,
    expires: u64,
}

#[derive(PartialEq, Eq)]
struct VerifiedAccount {
    subject: String,
    handle: String,
    lmm_user: Option<i64>,
}

fn linked_account(app: &App, subject: &str) -> Option<VerifiedAccount> {
    let account = app.directory.lock().ok()?.account(subject);
    let handle = account.handle?;
    if crate::username::normalize(&handle).ok()? != handle
        || (app.lmm_wallet.is_some() && !account.lmm_user.is_some_and(|id| id > 0))
    {
        return None;
    }
    Some(VerifiedAccount {
        subject: subject.to_owned(),
        handle,
        lmm_user: account.lmm_user,
    })
}

impl Pending {
    fn account_matches(&self, app: &App, subject: &str) -> bool {
        if let Some(linked) = &self.linked_account {
            return self.scope == Scope::Mcp
                && self.verified_handle.is_none()
                && linked.subject == subject
                && linked_account(app, subject).as_ref() == Some(linked);
        }
        self.verified_handle
            .as_ref()
            .is_none_or(|id| id.subject == subject)
    }
}

// Pilot opt-in is per role and configured by the operator using the digest of
// an already-registered client ID. Neither a label nor a request turns it on.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TerminalConsentClients {
    #[serde(default)]
    pub(super) allow_authenticated_owner: bool,
    #[serde(default)]
    publisher_client_hashes: std::collections::BTreeSet<String>,
    #[serde(default)]
    consumer_client_hashes: std::collections::BTreeSet<String>,
}

fn terminal_approval(
    app: &App,
    scope: Scope,
    resource: &str,
    browser_origin: &str,
    prefix: &str,
    client_hash: &str,
) -> Option<TerminalApprovalV1> {
    let origin = &app.settings.public_url;
    let issuer_path = &app.settings.oauth_issuer_path;
    let clients = &app.settings.owner_terminal_consent;
    let permitted = match scope {
        Scope::Publish => clients.publisher_client_hashes.contains(client_hash),
        Scope::Mcp => {
            clients.consumer_client_hashes.contains(client_hash)
                && resource == format!("{origin}/mcp")
        }
    };
    let canonical_entry = match prefix {
        "/oauth" => issuer_path.is_empty(),
        "/ssmcp/oauth" => issuer_path == "/ssmcp",
        _ => false,
    };
    (permitted
        && canonical_entry
        && origin.starts_with("https://")
        && origin == browser_origin
        && Scope::for_resource(origin, resource) == Some(scope))
    .then(|| TerminalApprovalV1 {
        issuer: format!("{origin}{issuer_path}"),
        role: scope,
        access_hash: None,
    })
}

// Server-owned, per grant. Existing OAuth grants have no terminal consent.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TerminalApprovalV1 {
    issuer: String,
    role: Scope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    access_hash: Option<String>,
}

#[derive(Clone, Deserialize, Serialize)]
struct Grant {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    owner_terminal_v1: Option<TerminalApprovalV1>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    access_hashes: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    session_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    client_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    management: Option<String>,
    subject: String,
    client: String,
    scope: Scope,
    resource: String,
    expires: u64,
}

struct Code {
    grant: Grant,
    redirect_uri: String,
    challenge: String,
    expires: u64,
}

#[derive(Default, Deserialize)]
struct Exchange {
    grant_type: String,
    device_code: Option<String>,
    assertion: Option<String>,
    scope: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
    code: Option<String>,
    redirect_uri: Option<String>,
    code_verifier: Option<String>,
    refresh_token: Option<String>,
    resource: Option<String>,
}

struct ClientCredentials {
    client_id: String,
    secret: Option<String>,
    method: ClientAuth,
}

fn basic_component(value: &str) -> Option<String> {
    let encoded = format!("value={value}");
    let mut fields = form_urlencoded::parse(encoded.as_bytes());
    let (key, decoded) = fields.next()?;
    (key == "value" && fields.next().is_none()).then(|| decoded.into_owned())
}

fn client_credentials(
    headers: &HeaderMap,
    input: &Exchange,
) -> std::result::Result<ClientCredentials, &'static str> {
    // OAuth treats form parameters without a value as omitted.
    let body_id = input.client_id.as_deref().filter(|value| !value.is_empty());
    let body_secret = input
        .client_secret
        .as_deref()
        .filter(|value| !value.is_empty());
    let credentials = if let Some(header) = headers.get(header::AUTHORIZATION) {
        if headers.get_all(header::AUTHORIZATION).iter().count() != 1 || body_secret.is_some() {
            return Err("invalid_request");
        }
        let header = header
            .to_str()
            .ok()
            .filter(|value| value.len() <= 8192)
            .ok_or("invalid_client")?;
        let (scheme, encoded) = header.split_once(' ').ok_or("invalid_client")?;
        if !scheme.eq_ignore_ascii_case("basic") {
            return Err("invalid_client");
        }
        let decoded = BASE64
            .decode(encoded.trim_start_matches(' ').as_bytes())
            .map_err(|_| "invalid_client")?;
        let decoded = std::str::from_utf8(&decoded).map_err(|_| "invalid_client")?;
        let (id, secret) = decoded.split_once(':').ok_or("invalid_client")?;
        let client_id = basic_component(id).ok_or("invalid_client")?;
        let secret = basic_component(secret).ok_or("invalid_client")?;
        if body_id.is_some_and(|id| id != client_id) {
            return Err("invalid_request");
        }
        ClientCredentials {
            client_id,
            secret: Some(secret),
            method: ClientAuth::ClientSecretBasic,
        }
    } else {
        ClientCredentials {
            client_id: body_id.ok_or("invalid_client")?.to_owned(),
            secret: body_secret.map(str::to_owned),
            method: if body_secret.is_some() {
                ClientAuth::ClientSecretPost
            } else {
                ClientAuth::None
            },
        }
    };
    if !bounded(&credentials.client_id, 1, MAX_CLIENT_ID)
        || credentials
            .secret
            .as_deref()
            .is_some_and(|secret| !bounded(secret, 1, 128))
    {
        return Err("invalid_client");
    }
    Ok(credentials)
}

fn client_failure(headers: &HeaderMap) -> Response {
    let mut response = failure("invalid_client");
    if headers.contains_key(header::AUTHORIZATION) {
        *response.status_mut() = StatusCode::UNAUTHORIZED;
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"oauth/token\""),
        );
    }
    response
}

#[test]
fn existing_client_metadata_stays_public() {
    let client: Client = serde_json::from_value(json!({
        "client_name": "Existing client", "redirect_uris": ["https://client.example/callback"]
    }))
    .unwrap();
    let input: Exchange = serde_json::from_value(json!({
        "grant_type": "refresh_token", "client_id": "existing", "client_secret": ""
    }))
    .unwrap();
    let credentials = client_credentials(&HeaderMap::new(), &input).unwrap();
    assert!(client.authenticates(&credentials));
    assert!(client.secret_hash.is_none());
}

#[test]
fn basic_client_credentials_decode_form_components_and_reject_ambiguity() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!(
            "bAsIc  {}",
            BASE64.encode(b"client%2B+id:secret%3Avalue%26tail")
        ))
        .unwrap(),
    );
    let mut input: Exchange = serde_json::from_value(json!({
        "grant_type": "refresh_token", "client_id": "", "client_secret": ""
    }))
    .unwrap();
    let credentials = client_credentials(&headers, &input).unwrap();
    assert_eq!(credentials.client_id, "client+ id");
    assert_eq!(credentials.secret.as_deref(), Some("secret:value&tail"));
    assert!(credentials.method == ClientAuth::ClientSecretBasic);
    input.client_id = Some("different".into());
    assert!(matches!(
        client_credentials(&headers, &input),
        Err("invalid_request")
    ));
    input.client_id = None;
    input.client_secret = Some("second authentication".into());
    assert!(matches!(
        client_credentials(&headers, &input),
        Err("invalid_request")
    ));
    input.client_secret = None;
    headers.append(
        header::AUTHORIZATION,
        HeaderValue::from_static("Basic duplicate"),
    );
    assert!(matches!(
        client_credentials(&headers, &input),
        Err("invalid_request")
    ));
}

pub(super) struct Flow {
    devices: Mutex<device::Devices>,
    pending: Mutex<BTreeMap<String, Pending>>,
    codes: Mutex<BTreeMap<String, Code>>,
    refresh: Mutex<BTreeMap<String, Grant>>,
    root: PathBuf,
    legacy_clients: BTreeMap<String, LegacyClient>,
}

pub(super) fn nonce() -> Result<String> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| "OAuth randomness unavailable")?;
    Ok(BASE64URL_NOPAD.encode(&bytes))
}

fn hash(value: &str) -> String {
    BASE64URL_NOPAD.encode(digest::digest(&digest::SHA256, value.as_bytes()).as_ref())
}

pub(super) fn issue_access(
    app: &App,
    subject: &str,
    scope: Scope,
    resource: &str,
    lifetime: Duration,
) -> Result<String> {
    issue_access_token(&app.receiver, subject, scope, resource, lifetime)
}

fn issue_access_token(
    receiver: &auth::Credentials,
    subject: &str,
    scope: Scope,
    resource: &str,
    lifetime: Duration,
) -> Result<String> {
    let value = format!(
        "{subject}~{}~{}~{}",
        scope.name(),
        hash(resource),
        crate::random()?
    );
    receiver.sign("gh-oauth1", &value, lifetime)
}

#[test]
fn access_tokens_have_distinct_nonces_and_keep_their_verified_claims() {
    let receiver = auth::Credentials::new(b"nonce-regression-test-signing-key");
    let oidc_subject = format!("oidc-{}", "a".repeat(64));
    for subject in ["42", oidc_subject.as_str()] {
        for (scope, resource) in [
            (Scope::Mcp, "https://receiver.example/mcp"),
            (Scope::Publish, "https://receiver.example/tunnel/alice"),
        ] {
            let first = issue_access_token(&receiver, subject, scope, resource, ACCESS).unwrap();
            let second = issue_access_token(&receiver, subject, scope, resource, ACCESS).unwrap();
            assert_ne!(first, second);
            let mut nonces = Vec::new();
            for token in [&first, &second] {
                assert!(token.len() <= 256);
                let (kind, claims) = receiver.verify(token).expect("signed access token");
                assert_eq!(kind, "gh-oauth1");
                let fields: Vec<_> = claims.split('~').collect();
                assert_eq!(fields.len(), 4);
                assert_eq!(fields[0], subject);
                assert_eq!(fields[1], scope.name());
                assert_eq!(fields[2], hash(resource));
                assert_eq!(fields[3].len(), 32);
                assert!(
                    fields[3]
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                );
                nonces.push(fields[3].to_owned());
                let mut headers = HeaderMap::new();
                headers.insert(
                    header::AUTHORIZATION,
                    HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
                );
                assert_eq!(meter_subject(&receiver, &headers), Some(subject));
            }
            // Distinct expirations alone must not make this test pass.
            assert_ne!(nonces[0], nonces[1]);
        }
    }
}

fn failure(code: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({"error":code}))).into_response()
}

fn matches_secret(left: &str, right: &str) -> bool {
    let key = hmac::Key::new(hmac::HMAC_SHA256, b"meter PKCE verification");
    hmac::verify(
        &key,
        left.as_bytes(),
        hmac::sign(&key, right.as_bytes()).as_ref(),
    )
    .is_ok()
}

fn bounded(value: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&value.len()) && !value.chars().any(char::is_control)
}

fn verifier(value: &str) -> bool {
    (43..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
}

fn redirect(value: &str) -> bool {
    bounded(value, 1, 512)
        && Url::parse(value).is_ok_and(|url| {
            let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
            (url.scheme() == "https"
                || (url.scheme() == "http" && loopback && url.port().is_some()))
                && url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.fragment().is_none()
                && url.query().is_none()
        })
}

fn loopback_without_port(uri: &str) -> Option<(&str, &str)> {
    for host in ["http://127.0.0.1", "http://[::1]", "http://localhost"] {
        if let Some(tail) = uri
            .strip_prefix(host)
            .and_then(|tail| tail.strip_prefix(':'))
        {
            let (port, path) = tail.split_at(tail.find('/').unwrap_or(tail.len()));
            if port.bytes().all(|byte| byte.is_ascii_digit()) && port.parse::<u16>().is_ok() {
                return Some((host, path));
            }
        }
    }
    None
}

fn redirect_matches(registered: &str, requested: &str) -> bool {
    registered == requested
        || (redirect(requested)
            && loopback_without_port(registered)
                .is_some_and(|registered| Some(registered) == loopback_without_port(requested)))
}

#[test]
fn native_callback_can_change_only_its_port() {
    assert!(redirect_matches(
        "http://127.0.0.1:4000/cb",
        "http://127.0.0.1:5000/cb"
    ));
    assert!(redirect_matches(
        "http://[::1]:4000/cb",
        "http://[::1]:5000/cb"
    ));
    assert!(!redirect_matches(
        "http://127.0.0.1:4000/cb",
        "http://127.0.0.1:5000/other"
    ));
    assert!(!redirect_matches(
        "http://127.0.0.1:4000/cb",
        "http://localhost:5000/cb"
    ));
    assert!(!redirect_matches(
        "https://app.example.com:4000/cb",
        "https://app.example.com:5000/cb"
    ));
}

fn query_redirect(uri: &str, fields: &[(&str, &str)]) -> Option<String> {
    let mut url = Url::parse(uri).ok()?;
    url.query_pairs_mut().extend_pairs(fields.iter().copied());
    Some(url.into())
}

fn response_issuer(app: &App, headers: &HeaderMap) -> String {
    if let Some(frontend) = app.publisher_frontend(headers) {
        format!("{}/ssmcp", frontend.origin)
    } else {
        format!(
            "{}{}",
            app.settings.public_url, app.settings.oauth_issuer_path
        )
    }
}

fn origin_allowed(app: &App, headers: &HeaderMap) -> bool {
    headers.get(header::ORIGIN).is_none() || app.check_origin(headers)
}

impl Flow {
    pub(super) fn open(
        directory: &File,
        legacy_file: Option<&FilePath>,
        issuer: &str,
    ) -> Result<Self> {
        use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};

        let root = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
        let refresh: BTreeMap<String, Grant> = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(root.join("oauth-refresh.json"))
        {
            Ok(file) => {
                private_file(&file)?;
                let mut bytes = Vec::new();
                file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
                if bytes.len() as u64 > MAX_BYTES {
                    return Err("OAuth state exceeds its size limit".into());
                }
                serde_json::from_slice(&bytes)?
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(error) => return Err(error.into()),
        };
        Ok(Self {
            devices: Mutex::default(),
            pending: Mutex::default(),
            codes: Mutex::default(),
            refresh: Mutex::new(refresh),
            root,
            legacy_clients: legacy_file
                .map(|path| LegacyRegistry::read(path, issuer))
                .transpose()?
                .unwrap_or_default(),
        })
    }

    pub(super) fn pending_device(&self, headers: &HeaderMap, origin: &str) -> bool {
        device::browser_key(self, headers, origin, "/oauth").is_some()
    }

    pub(super) fn pending_browser(&self, headers: &HeaderMap) -> bool {
        portal::cookie(headers, FLOW_COOKIE).is_some_and(|cookie| {
            self.pending.lock().is_ok_and(|flows| {
                flows
                    .get(cookie)
                    .is_some_and(|flow| flow.expires > crate::commerce::now())
            })
        })
    }

    #[cfg(test)]
    fn rotate(
        &self,
        old: Option<&str>,
        client: &str,
        resource: Option<&str>,
        initial: Option<Grant>,
    ) -> Result<Option<(String, Grant)>> {
        self.rotate_with(old, client, resource, initial, |_, _| Ok(()))
            .map(|result| result.map(|(token, grant, ())| (token, grant)))
    }

    fn rotate_with<T>(
        &self,
        old: Option<&str>,
        client: &str,
        resource: Option<&str>,
        initial: Option<Grant>,
        prepare: impl FnOnce(&mut Grant, u64) -> Result<T>,
    ) -> Result<Option<(String, Grant, T)>> {
        let now = crate::commerce::now();
        let mut current = self
            .refresh
            .lock()
            .map_err(|_| "OAuth state is unavailable")?;
        let mut next = current.clone();
        next.retain(|_, grant| grant.expires > now);
        let mut grant = if let Some(old) = old {
            let Some(grant) = next.remove(&hash(old)) else {
                return Ok(None);
            };
            if grant.client != client || resource.is_some_and(|uri| uri != grant.resource) {
                return Ok(None);
            }
            grant
        } else {
            let mut grant = initial.ok_or("OAuth grant is missing")?;
            grant.expires = now + REFRESH;
            grant
        };
        if next.len() >= MAX_REFRESH {
            return Err("OAuth refresh state is full".into());
        }
        let token = nonce()?;
        if grant.session_id.is_empty() {
            grant.session_id = if let Some(previous) = old {
                // Keep the same public identifier across the first legacy rotation.
                public_session(&hash(previous), &grant)
            } else {
                nonce()?
            };
        }
        let prepared = prepare(&mut grant, now)?;
        next.insert(hash(&token), grant.clone());
        self.store_refresh(&mut current, next)?;
        Ok(Some((token, grant, prepared)))
    }

    fn store_refresh(
        &self,
        current: &mut BTreeMap<String, Grant>,
        next: BTreeMap<String, Grant>,
    ) -> Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        let data = serde_json::to_vec(&next)?;
        if data.len() as u64 > MAX_BYTES {
            return Err("OAuth state exceeds its size limit".into());
        }
        let stage = self.root.join(format!(".oauth-{}.tmp", nonce()?));
        let result = (|| -> std::io::Result<()> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&stage)?;
            file.write_all(&data)?;
            file.sync_all()?;
            fs::rename(&stage, self.root.join("oauth-refresh.json"))?;
            // Keep memory in step with the visible state even if the directory sync fails.
            *current = next;
            File::open(&self.root)?.sync_all()
        })();
        if let Err(error) = result {
            let _ = fs::remove_file(stage);
            return Err(error.into());
        }
        Ok(())
    }

    fn live_session(&self, subject: &str, id: &str) -> bool {
        let now = crate::commerce::now();
        self.refresh.lock().is_ok_and(|all| {
            all.values().any(|g| {
                g.subject == subject && g.expires > now && g.session_id == id && !id.is_empty()
            })
        })
    }

    pub(super) fn oauth_client_for_bearer(
        &self,
        subject: &str,
        headers: &HeaderMap,
    ) -> Option<String> {
        let token = bearer_value(headers)?;
        let token_hash = hash(token);
        let now = crate::commerce::now();
        let all = self.refresh.lock().ok()?;
        let grant = all.values().find(|g| {
            g.subject == subject
                && g.expires > now
                && !g.session_id.is_empty()
                && g.access_hashes.iter().any(|h| h == &token_hash)
        })?;
        let digest = digest::digest(
            &digest::SHA256,
            format!(
                "ssmcp-oauth-session-v1\0{}\0{}",
                grant.subject, grant.session_id
            )
            .as_bytes(),
        );
        Some(HEXLOWER.encode(digest.as_ref()))
    }

    pub(super) fn mobile_sessions(
        &self,
        subject: &str,
        current: &str,
    ) -> std::result::Result<(Value, usize), StatusCode> {
        let all = self
            .refresh
            .lock()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let now = crate::commerce::now();
        let mut active: Vec<_> = all
            .iter()
            .filter(|(_, g)| g.subject == subject && g.expires > now)
            .collect();
        active
            .sort_unstable_by_key(|(_, g)| (g.session_id != current, std::cmp::Reverse(g.expires)));
        let count = active.len();
        let sessions = active
            .into_iter()
            .take(512)
            .map(|(key, grant)| {
                let id = public_session(key, grant);
                let label = if !grant.client_label.is_empty() {
                    grant.client_label.clone()
                } else if grant.scope == Scope::Publish {
                    format!(
                        "SSMCP · {}",
                        grant.resource.rsplit('/').next().unwrap_or_default()
                    )
                } else {
                    "MCP".to_owned()
                };
                json!({
                    "id": id,
                    "name": format!("{} · {}", label, id.chars().take(6).collect::<String>()),
                    "current": id == current,
                    "can_revoke": id != current,
                    "expires_at": grant.expires,
                    "kind": "refresh",
                    "access_seconds": ACCESS.as_secs(),
                })
            })
            .collect();
        Ok((Value::Array(sessions), count))
    }

    pub(super) fn revoke_mobile_session(
        &self,
        subject: &str,
        current: &str,
        id: &str,
    ) -> std::result::Result<(), StatusCode> {
        if id == current {
            return Err(StatusCode::FORBIDDEN);
        }
        let mut all = self
            .refresh
            .lock()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let now = crate::commerce::now();
        if !all
            .values()
            .any(|g| g.subject == subject && g.session_id == current && g.expires > now)
        {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let key = all
            .iter()
            .find(|(key, g)| {
                g.subject == subject && g.expires > now && public_session(key, g) == id
            })
            .map(|(key, _)| key.clone())
            .ok_or(StatusCode::NOT_FOUND)?;
        let mut next = all.clone();
        next.remove(&key);
        self.store_refresh(&mut all, next)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    }
}

// Never return an OAuth credential or its stored verifier in the session list.
fn public_session(key: &str, grant: &Grant) -> String {
    if grant.session_id.is_empty() {
        hash(&format!("ssmcp/mobile/session/v1/{key}"))
    } else {
        grant.session_id.clone()
    }
}

fn legacy_client(app: &App, id: &str) -> Option<Client> {
    let row = app.protocol.legacy_clients.get(id)?;
    (row.expires_unix > crate::commerce::now()).then(|| Client {
        client_name: row.name.clone(),
        redirect_uris: row.redirects.clone(),
        token_endpoint_auth_method: ClientAuth::None,
        secret_hash: None,
        device_flow: false,
    })
}

fn client(app: &App, id: &str) -> Option<Client> {
    let ("mcp-client1", data) = app.sessions.verify_bounded(id, MAX_CLIENT_ID)? else {
        return None;
    };
    let bytes = BASE64URL_NOPAD.decode(data.as_bytes()).ok()?;
    serde_json::from_slice(&bytes).ok()
}

async fn registration(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    input: std::result::Result<Json<Registration>, axum::extract::rejection::JsonRejection>,
) -> Response {
    if !origin_allowed(&app, &headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(Json(input)) = input else {
        return failure("invalid_client_metadata");
    };
    let client_name = input.client_name.unwrap_or_else(|| "MCP client".into());
    let grants = input
        .grant_types
        .unwrap_or_else(|| vec!["authorization_code".into(), "refresh_token".into()]);
    let device_flow = grants.iter().any(|grant| grant == device::GRANT_TYPE);
    if !bounded(&client_name, 1, 100)
        || input.redirect_uris.len() > MAX_REDIRECTS
        || (input.redirect_uris.is_empty() && !device_flow)
        || grants.is_empty()
        || grants.iter().any(|grant| {
            !matches!(
                grant.as_str(),
                "authorization_code" | "refresh_token" | device::GRANT_TYPE
            )
        })
        || (input.redirect_uris.is_empty()
            && grants.iter().any(|grant| grant == "authorization_code"))
    {
        return failure("invalid_client_metadata");
    }
    if !input.redirect_uris.iter().all(|uri| redirect(uri)) {
        return failure("invalid_redirect_uri");
    }
    let method = match input
        .token_endpoint_auth_method
        .as_deref()
        .unwrap_or("client_secret_basic")
    {
        "none" => ClientAuth::None,
        "client_secret_basic" => ClientAuth::ClientSecretBasic,
        "client_secret_post" => ClientAuth::ClientSecretPost,
        _ => return failure("invalid_client_metadata"),
    };
    let secret = if method == ClientAuth::None {
        None
    } else {
        let Ok(secret) = nonce() else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        Some(secret)
    };
    let record = Client {
        client_name,
        redirect_uris: input.redirect_uris,
        token_endpoint_auth_method: method,
        secret_hash: secret.as_deref().map(hash),
        device_flow,
    };
    let issued_at = crate::commerce::now();
    let id = serde_json::to_vec(&record).ok().and_then(|bytes| {
        app.sessions
            .sign(
                "mcp-client1",
                &BASE64URL_NOPAD.encode(&bytes),
                CLIENT_LIFETIME,
            )
            .ok()
    });
    match id {
        Some(id) if id.len() > MAX_CLIENT_ID => failure("invalid_client_metadata"),
        Some(id) => {
            let mut response = json!({"client_id":id,"client_id_issued_at":issued_at,
                "client_name":record.client_name,"redirect_uris":record.redirect_uris,
                "token_endpoint_auth_method":method,
                "grant_types":grants,"response_types":if record.redirect_uris.is_empty() { vec![] } else { vec!["code"] }});
            if let Some(secret) = secret {
                response["client_secret"] = json!(secret);
                response["client_secret_expires_at"] = json!(issued_at + CLIENT_LIFETIME.as_secs());
            }
            (
                StatusCode::CREATED,
                [(header::PRAGMA, "no-cache")],
                Json(response),
            )
                .into_response()
        }
        None => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

pub(super) fn browser_definition<'a>(
    app: &'a App,
    headers: &HeaderMap,
    uri: &Uri,
) -> Option<(&'a str, &'static str)> {
    if uri.path().starts_with("/ssmcp/") {
        let frontend = app.publisher_frontend(headers)?;
        Some((&frontend.origin, "/ssmcp/oauth"))
    } else {
        Some((&app.settings.public_url, "/oauth"))
    }
}

const MOBILE_SCOPE: &str = "mcp ssmcp.manage";

fn native_callback(uri: &str) -> bool {
    let Some(port) = uri
        .strip_prefix("http://127.0.0.1:")
        .and_then(|tail| tail.strip_suffix("/callback"))
        .and_then(|port| port.parse::<u16>().ok())
    else {
        return false;
    };
    port > 0 && uri == format!("http://127.0.0.1:{port}/callback")
}

async fn authorization(State(app): State<Arc<App>>, headers: HeaderMap, uri: Uri) -> Response {
    let Some((browser_origin, prefix)) = browser_definition(&app, &headers, &uri) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(request) = uri
        .query()
        .filter(|query| query.len() <= 8192)
        .and_then(|query| serde_urlencoded::from_str::<Authorize>(query).ok())
    else {
        return failure("invalid_request");
    };
    let primary_resource = format!("{}/mcp", app.settings.public_url);
    let resource = request.resource.as_deref().unwrap_or(&primary_resource);
    let registration = client(&app, &request.client_id).or_else(|| {
        (prefix == "/oauth" && resource == primary_resource)
            .then(|| legacy_client(&app, &request.client_id))
            .flatten()
    });
    let Some(client) = registration.filter(|client| {
        client
            .redirect_uris
            .iter()
            .any(|uri| redirect_matches(uri, &request.redirect_uri))
    }) else {
        return failure("invalid_client");
    };
    let resource = resource.to_owned();
    let Some(scope) = Scope::for_resource(&app.settings.public_url, &resource) else {
        return failure("invalid_target");
    };
    if prefix == "/ssmcp/oauth"
        && scope != Scope::Publish
        && !app
            .publisher_frontend(&headers)
            .is_some_and(|frontend| frontend.hosts_mcp(app.as_ref()))
    {
        return failure("invalid_target");
    }
    // A publisher, browser integration or single-mount grant cannot opt into account approvals.
    let management = if request
        .scope
        .as_deref()
        .is_some_and(|s| s.split_ascii_whitespace().any(|v| v == "ssmcp.manage"))
    {
        if request.scope.as_deref() != Some(MOBILE_SCOPE)
            || resource != primary_resource
            || client.token_endpoint_auth_method != ClientAuth::None
            || !native_callback(&request.redirect_uri)
            || client.redirect_uris.len() != 1
            || !native_callback(&client.redirect_uris[0])
        {
            return failure("invalid_scope");
        }
        let audience = match request.ssmcp_account.as_deref() {
            Some("1") => "#account",
            None => "",
            _ => return failure("invalid_request"),
        };
        Some(format!("{browser_origin}{prefix}/mobile{audience}"))
    } else if request.ssmcp_account.is_some() {
        return failure("invalid_scope");
    } else {
        None
    };
    if request.response_type != "code"
        || request.code_challenge_method != "S256"
        || request.code_challenge.len() != 43
        || BASE64URL_NOPAD
            .decode(request.code_challenge.as_bytes())
            .is_err()
        || !bounded(&request.state, 1, MAX_OAUTH_STATE)
        || request.scope.as_deref().is_some_and(|value| {
            !value
                .split_ascii_whitespace()
                .any(|name| name == scope.name())
        })
    {
        return failure("invalid_request");
    }
    if scope == Scope::Publish {
        let name = resource
            .rsplit('/')
            .next()
            .expect("publish resource has a name");
        let Ok(directory) = app.directory.lock() else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        if directory.connection_name_status(name).0 == "invalid" {
            return match query_redirect(
                &request.redirect_uri,
                &[
                    ("error", "invalid_connection_name"),
                    ("state", &request.state),
                    ("iss", &response_issuer(&app, &headers)),
                ],
            ) {
                Some(location) => Redirect::to(&location).into_response(),
                None => failure("invalid_connection_name"),
            };
        }
    }
    let terminal_approval = if let Some(intent) = request.owner_terminal.as_deref() {
        if intent != "1"
            || self::client(&app, &request.client_id).is_none()
            || management.is_some()
            || request.scope.as_deref() != Some(scope.name())
            || !native_callback(&request.redirect_uri)
            || client.redirect_uris.len() != 1
            || !native_callback(&client.redirect_uris[0])
        {
            return failure("invalid_scope");
        }
        let Some(approval) = terminal_approval(
            &app,
            scope,
            &resource,
            browser_origin,
            prefix,
            &hash(&request.client_id),
        ) else {
            return failure("invalid_scope");
        };
        Some(approval)
    } else {
        None
    };
    let frontend = app.publisher_frontend(&headers);
    let verify_handle = frontend.is_some_and(|frontend| frontend.identity.profile_handles());
    // subject() checks the signed session, issuer and current account status.
    let subject = app.subject(&headers);
    let linked_account = subject
        .filter(|_| verify_handle && prefix == "/ssmcp/oauth" && scope == Scope::Mcp)
        .and_then(|subject| linked_account(&app, subject));
    let needs_login = subject.is_none() || (verify_handle && linked_account.is_none());
    let now = crate::commerce::now();
    // Skip redundant consent when this already-signed-in browser already holds an
    // active ordinary MCP grant for the exact same client and resource.
    if !needs_login
        && headers
            .get("sec-fetch-dest")
            .is_some_and(|v| v == "document")
        && scope == Scope::Mcp
        && terminal_approval.is_none()
        && management.is_none()
        && let Some(active_subject) = subject
    {
        let client_hash = hash(&request.client_id);
        let already_granted = app.protocol.refresh.lock().is_ok_and(|grants| {
            grants.values().any(|g| {
                g.expires > now
                    && g.subject == active_subject
                    && g.client == client_hash
                    && g.scope == Scope::Mcp
                    && g.resource == resource
                    && g.owner_terminal_v1.is_none()
                    && g.management.is_none()
            })
        });
        if already_granted {
            let (Ok(code), Ok(mut codes)) = (nonce(), app.protocol.codes.lock()) else {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            };
            codes.retain(|_, c| c.expires > now);
            if codes.len() >= MAX_PENDING {
                return StatusCode::TOO_MANY_REQUESTS.into_response();
            }
            let Some(location) = query_redirect(
                &request.redirect_uri,
                &[
                    ("code", &code),
                    ("state", &request.state),
                    ("iss", &response_issuer(&app, &headers)),
                ],
            ) else {
                return failure("invalid_request");
            };
            codes.insert(
                hash(&code),
                Code {
                    grant: Grant {
                        access_hashes: Vec::new(),
                        owner_terminal_v1: None,
                        session_id: String::new(),
                        client_label: client.client_name,
                        management: None,
                        subject: active_subject.into(),
                        client: client_hash,
                        scope,
                        resource,
                        expires: 0,
                    },
                    redirect_uri: request.redirect_uri,
                    challenge: request.code_challenge,
                    expires: now + 60,
                },
            );
            return Redirect::to(&location).into_response();
        }
    }
    let (Ok(key), Ok(mut pending)) = (nonce(), app.protocol.pending.lock()) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    pending.retain(|_, flow| flow.expires > now);
    if pending.len() >= MAX_PENDING {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    pending.insert(
        key.clone(),
        Pending {
            terminal_subject: terminal_approval.as_ref().and(subject.map(str::to_owned)),
            terminal_viewed: false,
            terminal_approval,
            management,
            client,
            request,
            scope,
            resource,
            browser_origin: browser_origin.to_owned(),
            verified_handle: None,
            linked_account,
            expires: now + 600,
        },
    );
    drop(pending);
    if !needs_login
        && headers
            .get("sec-fetch-dest")
            .is_some_and(|v| v == "document")
    {
        if let Some(active_subject) = subject {
            let mut response = render_consent_for_key(
                &app,
                &headers,
                browser_origin,
                prefix,
                active_subject,
                &key,
                false,
            );
            response
                .headers_mut()
                .append(header::SET_COOKIE, flow_cookie(&key, 600));
            return response;
        }
    }
    let mut response = if !needs_login {
        Redirect::to(&consent_target(&headers, prefix, &key)).into_response()
    } else if prefix == "/ssmcp/oauth" {
        let Some(frontend) = frontend else {
            return StatusCode::NOT_FOUND.into_response();
        };
        // Start this exact flow, even when an unrelated device login is pending.
        identity_redirect(&app, frontend, &key)
    } else {
        Redirect::to(crate::email_auth::login_path(&app)).into_response()
    };
    response
        .headers_mut()
        .append(header::SET_COOKIE, flow_cookie(&key, 600));
    response
}

fn flow_cookie(value: &str, lifetime: u64) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{FLOW_COOKIE}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={lifetime}"
    ))
    .expect("OAuth cookie contains only URL-safe data")
}

// A second browser tab replaces the single login cookie. Once a form is displayed,
// keep its exact nonce in a bounded, host-only slot until it is consumed or expires.
const CONSENT_SLOTS: usize = 6;

fn browser_navigation(headers: &HeaderMap) -> bool {
    headers
        .get("sec-fetch-dest")
        .is_some_and(|v| v == "document")
        || headers
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| {
                v.split(',').any(|mime| {
                    mime.split(';')
                        .next()
                        .is_some_and(|s| s.trim() == "text/html")
                })
            })
}

fn consent_target(headers: &HeaderMap, prefix: &str, key: &str) -> String {
    if prefix == "/ssmcp/oauth" && browser_navigation(headers) {
        // A public selector detects replacement before the page is even rendered.
        // Neither the flow nonce nor any token is put in a URL.
        format!("{prefix}/consent?request={}", hash(key))
    } else {
        format!("{prefix}/consent")
    }
}

fn tab_key(headers: &HeaderMap, slot: usize) -> Option<&str> {
    portal::cookie(headers, &format!("__Host-meter-consent-{slot}"))
}

fn tab_cookie(slot: usize, key: &str, ttl: u64) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "__Host-meter-consent-{slot}={key}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={ttl}"
    ))
    .expect("server-generated nonce")
}

fn clear_consent(response: &mut Response, headers: &HeaderMap, key: &str, slot: Option<usize>) {
    if let Some(slot) = slot {
        response
            .headers_mut()
            .append(header::SET_COOKIE, tab_cookie(slot, "", 0));
    }
    if portal::cookie(headers, FLOW_COOKIE) == Some(key) {
        response
            .headers_mut()
            .append(header::SET_COOKIE, flow_cookie("", 0));
    }
}

const STANDALONE_CONSENT_SCRIPT: &str = include_str!("consent-single-submit.js");

fn consent_script(prefix: &str) -> (String, String) {
    if !matches!(prefix, "/oauth" | "/ssmcp/oauth") {
        return (String::new(), String::new());
    }
    let recovery = crate::site::Locale::current()
        .pick("检查当前授权请求", "Check current authorization request");
    let checksum = data_encoding::BASE64
        .encode(digest::digest(&digest::SHA256, STANDALONE_CONSENT_SCRIPT.as_bytes()).as_ref());
    (
        format!("; script-src 'sha256-{checksum}'"),
        format!(
            "<p id=ssmcp-oauth-consent-status role=status></p><p id=ssmcp-oauth-consent-recovery hidden><a href=\"{prefix}/consent?check=1\">{recovery}</a></p><script>{STANDALONE_CONSENT_SCRIPT}</script>"
        ),
    )
}

fn consent_check_unavailable(check: bool, status: StatusCode) -> Response {
    if !check {
        return if status == StatusCode::UNAUTHORIZED {
            status.into_response()
        } else {
            failure("invalid_request")
        };
    }
    let l = crate::site::Locale::current();
    let mut response = (
        status,
        crate::site::page(
            l.pick("检查授权请求","Check authorization"),
            l.pick("<h1>当前授权请求已结束或不可用</h1><p>请求可能已完成、过期或会话已失效。请返回发起连接的 App 查看连接状态；若仍未连接，请在 App 重新发起授权。</p><p>此页面不会重新提交授权或发放凭证。</p>", "<h1>Authorization request ended or unavailable</h1><p>The request may have completed or expired, or the session may no longer be valid. Return to the requesting app to check the connection. If it is still disconnected, start authorization again in the app.</p><p>This page does not resubmit authorization or issue credentials.</p>"),
        ),
    )
        .into_response();
    response.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'",
        ),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

// An opt-in presentation mode for browser clients with HTTPS callbacks.
// Keep the standard OAuth redirect for every other caller, including native
// loopback clients, hosted OAuth, and flows with additional approval semantics.
fn manual_callback_available(prefix: &str, headers: &HeaderMap, flow: &Pending) -> bool {
    prefix == "/oauth"
        && browser_navigation(headers)
        && flow.scope == Scope::Mcp
        && flow.terminal_approval.is_none()
        && flow.management.is_none()
        && Url::parse(&flow.request.redirect_uri).is_ok_and(|uri| uri.scheme() == "https")
}

fn manual_callback_page(location: &str) -> Response {
    let l = crate::site::Locale::current();
    let mut response = crate::site::page(
        l.pick("授权已确认", "Authorization confirmed"),
        &crate::ui_format!(l,
            "<h1>授权已确认</h1><p>请点击下方链接返回发起连接的 App，完成剩余连接步骤。此链接短时有效；过期后请从 App 重新发起授权。</p><p><a id=ssmcp-oauth-return-app href=\"{}\" rel=\"noreferrer\" referrerpolicy=\"no-referrer\">返回 App</a></p>",
            "<h1>Authorization confirmed</h1><p>Return to the requesting app using the link below to finish connecting. This link expires shortly; after expiration, start authorization again in the app.</p><p><a id=ssmcp-oauth-return-app href=\"{}\" rel=\"noreferrer\" referrerpolicy=\"no-referrer\">Return to app</a></p>",
            escape(location)
        ),
    )
    .into_response();
    response.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'",
        ),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}

async fn consent(State(app): State<Arc<App>>, headers: HeaderMap, uri: Uri) -> Response {
    let Some((browser_origin, prefix)) = browser_definition(&app, &headers, &uri) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    // Only the explicit browser recovery GET gets the friendly page.
    // No approval, code or token is created by checking the request.
    let check = matches!(prefix, "/oauth" | "/ssmcp/oauth")
        && uri.query() == Some("check=1")
        && browser_navigation(&headers);
    let Some(subject) = app.subject(&headers) else {
        return consent_check_unavailable(check, StatusCode::UNAUTHORIZED);
    };
    let hosted = prefix == "/ssmcp/oauth" && browser_navigation(&headers);
    let shared = portal::cookie(&headers, FLOW_COOKIE);
    let key = if hosted && let Some(selector) = uri.query().and_then(|q| q.strip_prefix("request="))
    {
        shared
            .into_iter()
            .chain((0..CONSENT_SLOTS).filter_map(|slot| tab_key(&headers, slot)))
            .find(|key| hash(key) == selector)
    } else {
        shared
    };
    let Some(key) = key else {
        return consent_check_unavailable(check, StatusCode::BAD_REQUEST);
    };
    render_consent_for_key(&app, &headers, browser_origin, prefix, subject, key, check)
}

fn render_consent_for_key(
    app: &App,
    headers: &HeaderMap,
    browser_origin: &str,
    prefix: &str,
    subject: &str,
    key: &str,
    check: bool,
) -> Response {
    let hosted = prefix == "/ssmcp/oauth" && browser_navigation(headers);
    let Ok(mut pending) = app.protocol.pending.lock() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Some(flow) = pending.get_mut(key).filter(|flow| {
        flow.expires > crate::commerce::now() && flow.browser_origin == browser_origin
    }) else {
        return consent_check_unavailable(check, StatusCode::BAD_REQUEST);
    };
    if !flow.account_matches(app, subject) {
        return consent_check_unavailable(check, StatusCode::BAD_REQUEST);
    }
    if flow.terminal_approval.is_some() {
        if flow
            .terminal_subject
            .as_deref()
            .is_some_and(|bound| bound != subject)
        {
            return consent_check_unavailable(check, StatusCode::BAD_REQUEST);
        }
        flow.terminal_subject = Some(subject.to_owned());
        flow.terminal_viewed = true;
    }
    let Ok(callback) = Url::parse(&flow.request.redirect_uri) else {
        return consent_check_unavailable(check, StatusCode::BAD_REQUEST);
    };
    let (script_policy, script_html) = consent_script(prefix);
    // Chromium enforces form-action across every redirect hop after a form POST.
    // External HTTPS OAuth callbacks (e.g. Google/Gemini) frequently hop across
    // origins (oauth-redirect.googleusercontent.com -> gemini.google.com), so
    // allow HTTPS redirect targets for HTTPS callbacks while keeping loopback strict.
    let form_target = if callback.scheme() == "https" {
        "https:".to_owned()
    } else {
        callback.origin().ascii_serialization()
    };
    let Ok(policy) = HeaderValue::from_str(&format!(
        "default-src 'none'; style-src 'self'; form-action 'self' {form_target}; base-uri 'none'; frame-ancestors 'none'{script_policy}",
    )) else {
        return consent_check_unavailable(check, StatusCode::BAD_REQUEST);
    };
    let mut detail = String::new();
    let l = crate::site::Locale::current();
    let title = l.pick("授权连接", "Authorize connection");
    let requests = l.pick("请求访问", "requests access to");
    let mut button = l.pick("授权", "Authorize");
    if flow.scope == Scope::Publish {
        let name = flow
            .resource
            .rsplit('/')
            .next()
            .expect("publish resource has a name");
        let Ok(directory) = app.directory.lock() else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        if flow
            .verified_handle
            .as_ref()
            .map(|identity| identity.subject.as_str())
            != Some(subject)
            && !directory.matches_name(subject, name)
        {
            match directory.connection_name_status(name) {
                ("available", _) => {
                    detail = format!(
                        "<p>{} <code>{}</code> {}</p>",
                        l.pick("连接名", "Connection name"),
                        escape(name),
                        l.pick("尚未注册。可以注册到当前账号，或关闭此页后换一个名字重新连接。", "is not registered. Register it to this account, or close this page and reconnect with another name.")
                    );
                    button = l.pick("注册并授权", "Register and authorize");
                }
                ("registered" | "verify", _) => {
                    detail = l.pick("<p>此连接名不属于当前账号，请关闭此页并换一个名字。</p>", "<p>This connection name does not belong to this account. Close this page and choose another name.</p>").into();
                    button = l.pick("返回 SSMCP", "Return to SSMCP");
                }
                (_, reason) => {
                    detail = format!(
                        "<p>{} {}</p>",
                        l.pick("连接名无效。", "Invalid connection name."),
                        escape(reason.as_deref().unwrap_or_default())
                    );
                    button = l.pick("返回 SSMCP", "Return to SSMCP");
                }
            }
        }
    }
    let layout = if prefix == "/ssmcp/oauth" {
        crate::site::Layout::HostedOAuth
    } else {
        crate::site::Layout::Account
    };
    let controls = if flow.terminal_approval.is_some() {
        let description = match flow.scope {
            Scope::Publish => l.pick(
                "发布所选终端，仅允许当前账号访问。",
                "Publish the selected terminal; only this account may access it.",
            ),
            Scope::Mcp => l.pick(
                "访问当前账号亲自发布的终端，并在其设备上执行命令。",
                "Access terminals published by this account and execute commands on their devices.",
            ),
        };
        let allow_terminal = l.pick("允许终端访问", "Allow terminal access");
        let deny = l.pick("拒绝", "Deny");
        format!(
            r#"<p>{description}</p><button type=submit name=terminal value=approve>{allow_terminal}</button> <button type=submit name=terminal value=deny>{deny}</button>"#
        )
    } else if flow
        .management
        .as_deref()
        .is_some_and(|a| a.ends_with("#account"))
    {
        l.pick(r#"<p>允许此应用访问挂载资源、调用允许的工具，查看和批准或拒绝授权请求、资源共享与权限变更。</p>
        <p>应用还可以查看账户、修改用户名、查看流量和订单、预订流量、打开收银台、查看会话并撤销其他客户端的续期权限。实际付款需单独确认。</p>
        <p>如果你是管理员，应用还能查看用户列表、封禁或解封用户、调整额度和编辑服务器公告。授权最长持续 30 天。</p>
        <button type=submit name=management value=account>允许访问 MCP 并管理审批与账户</button> <button type=submit name=management value=deny>拒绝</button>"#, r#"<p>Allow this app to access mounted resources, call permitted tools, and view, approve or deny authorization requests, resource sharing and permission changes.</p>
        <p>It may also view the account, change the username, view traffic and orders, reserve traffic, open checkout, view sessions and revoke other clients’ renewal permissions. Payment requires separate confirmation.</p>
        <p>If you are an administrator, the app may also list users, block or unblock users, adjust quotas and edit server announcements. Authorization lasts up to 30 days.</p>
        <button type=submit name=management value=account>Allow MCP access, approvals and account management</button> <button type=submit name=management value=deny>Deny</button>"#).to_owned()
    } else if flow.management.is_some() {
        l.pick(r#"<p>应用可访问挂载资源、调用允许的工具，并能查看、批准或拒绝确认请求、资源共享和权限变更。授权最长持续 30 天。</p><button type=submit name=management value=yes>允许访问 MCP 并管理审批</button> <button type=submit name=management value=deny>拒绝</button>"#, r#"<p>The app may access mounted resources, call permitted tools, and view, approve or deny confirmation requests, resource sharing and permission changes. Authorization lasts up to 30 days.</p><button type=submit name=management value=yes>Allow MCP access and approval management</button> <button type=submit name=management value=deny>Deny</button>"#).to_owned()
    } else if manual_callback_available(prefix, headers, flow) {
        // Default is unchanged. This second button explicitly selects a
        // manual handoff for browsers that cannot follow a callback chain.
        l.pick("<button type=submit>授权</button> <button type=submit name=return_mode value=manual>授权并手动返回 App</button><p>若自动返回卡住，可以在 App 重新发起连接并选择手动返回。</p>", "<button type=submit>Authorize</button> <button type=submit name=return_mode value=manual>Authorize and return manually</button><p>If the automatic return stalls, start the connection again in the app and choose manual return.</p>").to_owned()
    } else {
        format!("<button>{button}</button>")
    };
    let flow_expires = flow.expires;
    let account_label = app
        .directory
        .lock()
        .ok()
        .map(|directory| directory.account(subject).name())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| subject.to_owned());
    let detail_block = if detail.is_empty() {
        String::new()
    } else {
        format!(r#"<div class="auth-scope-note">{detail}</div>"#)
    };
    let mut response = crate::site::document(
        title,
        layout,
        &format!(
            r#"<div class="signin auth-consent"><header class="signin-heading"><p class="signin-kicker">SSMCP · OAUTH</p><h1>{title}</h1><p>{} {requests}</p></header><dl class="auth-summary"><dt>{app_label}</dt><dd>{}</dd><dt>{res_label}</dt><dd><code>{}</code></dd><dt>{acc_label}</dt><dd><code>{}</code></dd></dl>{detail_block}<form id=ssmcp-oauth-consent method=post action={prefix}/consent><input type=hidden name=flow value="{}">{controls}</form>{script_html}</div>"#,
            escape(&flow.client.client_name),
            escape(&flow.client.client_name),
            escape(&flow.resource),
            escape(&account_label),
            escape(key),
            app_label = l.pick("申请应用", "Application"),
            res_label = l.pick("目标资源", "Resource"),
            acc_label = l.pick("当前账号", "Account"),
        ),
    )
    .into_response();
    response
        .headers_mut()
        .insert(header::CONTENT_SECURITY_POLICY, policy);
    if hosted {
        let now = crate::commerce::now();
        let existing = (0..CONSENT_SLOTS).find(|&i| tab_key(headers, i) == Some(key));
        let available = existing.or_else(|| {
            (0..CONSENT_SLOTS).find(|&i| {
                tab_key(headers, i)
                    .and_then(|name| pending.get(name))
                    .is_none_or(|p| p.expires <= now)
            })
        });
        let Some(slot) = available else {
            return StatusCode::TOO_MANY_REQUESTS.into_response();
        };
        response.headers_mut().append(
            header::SET_COOKIE,
            tab_cookie(slot, key, flow_expires.saturating_sub(now)),
        );
    }
    response
}

#[derive(Deserialize)]
struct Approval {
    flow: String,
    terminal: Option<String>,
    management: Option<String>,
    return_mode: Option<String>,
}

fn same_origin_form(headers: &HeaderMap, browser_origin: &str) -> bool {
    let mut origins = headers.get_all(header::ORIGIN).iter();
    let origin = origins.next();
    let mut fetch_site = headers.get_all("sec-fetch-site").iter();
    let fetch_site_origin = fetch_site
        .next()
        .is_some_and(|value| value == "same-origin")
        && fetch_site.next().is_none();
    origins.next().is_none()
        && (origin.is_some_and(|value| value.as_bytes() == browser_origin.as_bytes())
            || (origin.is_none_or(|value| value == "null") && fetch_site_origin))
}

async fn approve(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    Form(input): Form<Approval>,
) -> Response {
    let Some((browser_origin, prefix)) = browser_definition(&app, &headers, &uri) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(subject) = app.subject(&headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    // Some browser POSTs omit Origin or report null. Fetch Metadata still
    // identifies a same-origin form submission, and the form nonce must match
    // the host-only OAuth flow cookie before any name is registered.
    if !same_origin_form(&headers, browser_origin) {
        return (
            StatusCode::FORBIDDEN,
            crate::site::Locale::current().pick("请从 SSMCP 授权页面提交，或返回终端重新发起连接。","Submit from the SSMCP authorization page, or return to the terminal and reconnect."),
        )
            .into_response();
    }
    let slot = (prefix == "/ssmcp/oauth")
        .then(|| (0..CONSENT_SLOTS).find(|&i| tab_key(&headers, i) == Some(input.flow.as_str())))
        .flatten();
    let Some(key) = slot
        .and_then(|i| tab_key(&headers, i))
        .or_else(|| portal::cookie(&headers, FLOW_COOKIE))
    else {
        return failure("invalid_request");
    };
    if key != input.flow {
        return failure("invalid_request");
    }
    let now = crate::commerce::now();
    let Ok(mut pending) = app.protocol.pending.lock() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Some(flow) = pending
        .remove(key)
        .filter(|flow| flow.expires > now && flow.browser_origin == browser_origin)
    else {
        return failure("invalid_request");
    };
    let manual_callback = match input.return_mode.as_deref() {
        None => false,
        Some("manual") if manual_callback_available(prefix, &headers, &flow) => true,
        _ => return failure("invalid_request"),
    };
    match (flow.terminal_approval.as_ref(), input.terminal.as_deref()) {
        (None, None) => {}
        (Some(_), Some("approve" | "deny"))
            if flow.terminal_viewed && flow.terminal_subject.as_deref() == Some(subject) =>
        {
            if input.terminal.as_deref() == Some("deny") {
                let Some(location) = query_redirect(
                    &flow.request.redirect_uri,
                    &[
                        ("error", "access_denied"),
                        ("state", &flow.request.state),
                        ("iss", &response_issuer(&app, &headers)),
                    ],
                ) else {
                    return failure("access_denied");
                };
                let mut response = Redirect::to(&location).into_response();
                clear_consent(&mut response, &headers, key, slot);
                return response;
            }
        }
        _ => return failure("access_denied"),
    }
    match (flow.management.as_deref(), input.management.as_deref()) {
        (None, None) => {}
        (Some(audience), Some("account")) if audience.ends_with("#account") => {}
        (Some(audience), Some("yes")) if !audience.ends_with("#account") => {}
        (Some(_), Some("deny")) => {
            let Some(location) = query_redirect(
                &flow.request.redirect_uri,
                &[
                    ("error", "access_denied"),
                    ("state", &flow.request.state),
                    ("iss", &response_issuer(&app, &headers)),
                ],
            ) else {
                return failure("access_denied");
            };
            let mut response = Redirect::to(&location).into_response();
            clear_consent(&mut response, &headers, key, slot);
            return response;
        }
        _ => return failure("access_denied"),
    }
    if app
        .publisher_frontend(&headers)
        .is_some_and(|frontend| frontend.identity.profile_handles())
        && flow.verified_handle.is_none()
        && flow.linked_account.is_none()
    {
        return failure("invalid_request");
    }
    if !flow.account_matches(&app, subject) {
        return failure("invalid_request");
    }
    if flow.scope == Scope::Publish || flow.verified_handle.is_some() {
        let Ok(mut directory) = app.directory.lock() else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let registration = if let Some(identity) = flow.verified_handle {
            directory.set_verified_handle(subject, &identity.handle, identity.lmm_user)
        } else if let Some(name) = flow
            .resource
            .strip_prefix(&format!("{}/tunnel/", app.settings.public_url))
        {
            directory.register_connection_with_discovery(subject, name, !app.hosted_admin())
        } else {
            Ok(())
        };
        if let Err(problem) = registration {
            let error = match problem {
                crate::Problem::NameTaken => "connection_name_taken",
                crate::Problem::Invalid => "invalid_connection_name",
                crate::Problem::Limit => "connection_name_limit",
                _ => "server_error",
            };
            return match query_redirect(
                &flow.request.redirect_uri,
                &[
                    ("error", error),
                    ("state", &flow.request.state),
                    ("iss", &response_issuer(&app, &headers)),
                ],
            ) {
                Some(location) => Redirect::to(&location).into_response(),
                None => failure(error),
            };
        }
    }
    let (Ok(code), Ok(mut codes)) = (nonce(), app.protocol.codes.lock()) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    codes.retain(|_, code| code.expires > now);
    if codes.len() >= MAX_PENDING {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let Some(location) = query_redirect(
        &flow.request.redirect_uri,
        &[
            ("code", &code),
            ("state", &flow.request.state),
            ("iss", &response_issuer(&app, &headers)),
        ],
    ) else {
        return failure("invalid_request");
    };
    codes.insert(
        hash(&code),
        Code {
            grant: Grant {
                access_hashes: Vec::new(),
                owner_terminal_v1: flow.terminal_approval,
                session_id: String::new(),
                client_label: flow.client.client_name.clone(),
                management: flow.management,
                subject: subject.into(),
                client: hash(&flow.request.client_id),
                scope: flow.scope,
                resource: flow.resource,
                expires: 0,
            },
            redirect_uri: flow.request.redirect_uri,
            challenge: flow.request.code_challenge,
            expires: now + 60,
        },
    );
    // The code, state, target and expiration are exactly those of the
    // original redirect. The explicitly selected browser presentation only
    // makes the user choose the validated callback link themselves.
    let mut response = if manual_callback {
        manual_callback_page(&location)
    } else {
        Redirect::to(&location).into_response()
    };
    clear_consent(&mut response, &headers, key, slot);
    response
}

async fn exchange(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    input: std::result::Result<Form<Exchange>, axum::extract::rejection::FormRejection>,
) -> Response {
    if !origin_allowed(&app, &headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(Form(input)) = input else {
        return failure("invalid_request");
    };
    if input.grant_type == crate::wag::GRANT_TYPE {
        if headers.contains_key(header::AUTHORIZATION)
            || input.client_secret.is_some()
            || input.code.is_some()
            || input.device_code.is_some()
            || input.refresh_token.is_some()
        {
            return failure("invalid_request");
        }
        let Some(assertion) = input.assertion.as_deref() else {
            return failure("invalid_grant");
        };
        return match app
            .wag
            .exchange(
                assertion,
                input.resource.as_deref(),
                input.scope.as_deref(),
                &app.receiver,
            )
            .await
        {
            Ok(value) => {
                let permitted = value["access_token"]
                    .as_str()
                    .and_then(|token| app.wag.authorize(token, &app.receiver))
                    .is_some_and(|grant| app.allowed(&grant.owner));
                if !permitted {
                    return failure("invalid_grant");
                }
                (
                    [
                        (header::PRAGMA, "no-cache"),
                        (header::CACHE_CONTROL, "no-store"),
                    ],
                    Json(value),
                )
                    .into_response()
            }
            Err("temporarily_unavailable") => (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"error":"temporarily_unavailable"})),
            )
                .into_response(),
            Err(code) => failure(code),
        };
    }
    let credentials = match client_credentials(&headers, &input) {
        Ok(credentials) => credentials,
        Err("invalid_request") => return failure("invalid_request"),
        Err(_) => return client_failure(&headers),
    };
    let public = credentials.method == ClientAuth::None;
    let legacy_refresh =
        public && input.grant_type == "refresh_token" && legacy_id(&credentials.client_id);
    let legacy_exchange = uri.path() == "/oauth/token"
        && public
        && input.grant_type == "authorization_code"
        && legacy_client(&app, &credentials.client_id).is_some();
    // Imported refresh grants already bind a verified public client to its token hash.
    if !legacy_refresh
        && !legacy_exchange
        && client(&app, &credentials.client_id)
            .is_none_or(|client| !client.authenticates(&credentials))
    {
        return client_failure(&headers);
    }
    let client_id = hash(&credentials.client_id);
    let initial = match input.grant_type.as_str() {
        device::GRANT_TYPE => match device::redeem(&app, &headers, &uri, &input, &client_id) {
            Ok(grant) if app.allowed(&grant.subject) => Some(grant),
            Ok(_) => return failure("invalid_grant"),
            Err(response) => return response,
        },
        "authorization_code" => {
            let (Some(code), Some(check), Some(uri)) = (
                input.code.as_deref(),
                input.code_verifier.as_deref(),
                input.redirect_uri.as_deref(),
            ) else {
                return failure("invalid_grant");
            };
            let Ok(mut codes) = app.protocol.codes.lock() else {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            };
            let key = hash(code);
            if !verifier(check)
                || codes.get(&key).is_none_or(|code| {
                    code.expires <= crate::commerce::now()
                        || code.grant.client != client_id
                        || code.redirect_uri != uri
                        || input
                            .resource
                            .as_ref()
                            .is_some_and(|resource| resource != &code.grant.resource)
                        || !matches_secret(&hash(check), &code.challenge)
                        || !app.allowed(&code.grant.subject)
                })
            {
                return failure("invalid_grant");
            }
            codes.remove(&key).map(|code| code.grant)
        }
        "refresh_token" if input.refresh_token.is_some() => None,
        "refresh_token" => return failure("invalid_grant"),
        _ => return failure("unsupported_grant_type"),
    };
    let old = (input.grant_type == "refresh_token")
        .then_some(input.refresh_token)
        .flatten();
    let (refresh, grant, token) = match app.protocol.rotate_with(
        old.as_deref(),
        &client_id,
        input.resource.as_deref(),
        initial,
        |grant, now| {
            let lifetime = ACCESS.min(Duration::from_secs(grant.expires.saturating_sub(now)));
            let token = issue_access(&app, &grant.subject, grant.scope, &grant.resource, lifetime)?;
            let token_hash = hash(&token);
            grant
                .access_hashes
                .retain(|existing| existing != &token_hash);
            grant.access_hashes.push(token_hash.clone());
            if grant.access_hashes.len() > 2 {
                let excess = grant.access_hashes.len() - 2;
                grant.access_hashes.drain(0..excess);
            }
            if let Some(approval) = grant.owner_terminal_v1.as_mut() {
                approval.access_hash = Some(token_hash);
            }
            Ok(token)
        },
    ) {
        Ok(Some(result)) => result,
        Ok(None) => return failure("invalid_grant"),
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    if !app.allowed(&grant.subject) {
        return failure("invalid_grant");
    }
    if grant.scope == Scope::Publish
        && app
            .publisher_frontend(&headers)
            .is_some_and(|frontend| frontend.identity.profile_handles())
        && !app.directory.lock().is_ok_and(|directory| {
            grant
                .resource
                .rsplit('/')
                .next()
                .is_some_and(|name| directory.matches_name(&grant.subject, name))
        })
    {
        return failure("invalid_grant");
    }
    let lifetime = ACCESS.min(Duration::from_secs(
        grant.expires.saturating_sub(crate::commerce::now()),
    ));
    if lifetime.is_zero() {
        return failure("invalid_grant");
    }
    {
        let mut result = json!({"access_token":token,"token_type":"Bearer","expires_in":lifetime.as_secs(),
                "refresh_token":refresh,"scope":grant.scope.name()});
        // Only the stored browser-approved grant can authorize issuance, never the token request.
        if let Some(audience) = grant.management.as_deref()
            && grant.scope == Scope::Mcp
            && grant.resource == format!("{}/mcp", app.settings.public_url)
            && input.scope.as_deref() == Some(MOBILE_SCOPE)
        {
            let Ok(management) = issue_management(
                &app.sessions,
                &grant.subject,
                audience,
                &grant.session_id,
                lifetime,
            ) else {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            };
            result["management_token"] = json!(management);
            result["scope"] = json!(MOBILE_SCOPE);
        }
        ([(header::PRAGMA, "no-cache")], Json(result)).into_response()
    }
}

// Separate signing key and token type from MCP access. No cookie authentication on these routes.
fn issue_management(
    sessions: &auth::Credentials,
    subject: &str,
    audience: &str,
    session_id: &str,
    lifetime: Duration,
) -> Result<String> {
    sessions.sign(
        "mobile-approval1",
        &format!("{subject}~{}~{session_id}", hash(audience)),
        lifetime,
    )
}

fn verify_management<'a>(
    sessions: &auth::Credentials,
    token: &'a str,
    audience: &str,
) -> Option<&'a str> {
    let ("mobile-approval1", claims) = sessions.verify(token)? else {
        return None;
    };
    let (subject, rest) = claims.split_once('~')?;
    let (bound, _) = rest.split_once('~')?;
    (bound == hash(audience)).then_some(subject)
}

pub(super) fn account_session<'a>(app: &App, headers: &'a HeaderMap) -> Option<&'a str> {
    let ("mobile-approval1", claims) = app.sessions.verify(bearer_value(headers)?)? else {
        return None;
    };
    claims
        .rsplit_once('~')
        .map(|(_, id)| id)
        .filter(|id| !id.is_empty())
}

pub(super) fn management_subject<'a>(
    app: &App,
    headers: &'a HeaderMap,
    uri: &Uri,
) -> Option<&'a str> {
    let (origin, prefix) = browser_definition(app, headers, uri)?;
    if !origin_allowed(app, headers) || origin != app.settings.public_url {
        return None;
    }
    let audience = format!("{origin}{prefix}/mobile");
    let token = bearer_value(headers)?;
    let account =
        verify_management(&app.sessions, token, &format!("{audience}#account")).filter(|subject| {
            account_session(app, headers).is_some_and(|id| app.protocol.live_session(subject, id))
        });
    let subject = match uri.query() {
        Some("view=account") => account,
        None | Some("view=notifications") => {
            account.or_else(|| verify_management(&app.sessions, token, &audience))
        }
        _ => None,
    }?;
    app.allowed(subject).then_some(subject)
}

#[test]
fn mobile_consent_cannot_be_replaced_by_mcp_or_web_credentials() {
    let sessions = auth::Credentials::new(b"test mobile issuer");
    let url = "https://relay.example/oauth/mobile";
    let token = issue_management(&sessions, "42", url, &nonce().unwrap(), ACCESS).unwrap();
    assert_eq!(verify_management(&sessions, &token, url), Some("42"));
    assert!(
        verify_management(
            &sessions,
            &token,
            "https://relay.example/ssmcp/oauth/mobile"
        )
        .is_none()
    );
    let access = issue_access_token(
        &sessions,
        "42",
        Scope::Mcp,
        "https://relay.example/mcp",
        ACCESS,
    )
    .unwrap();
    assert!(verify_management(&sessions, &access, url).is_none());
    assert!(
        verify_management(&sessions, &sessions.issue_github_session(42).unwrap(), url).is_none()
    );
    let old: Grant = serde_json::from_value(json!({"scope":"mcp","resource":"https://relay.example/mcp","subject":"42","client":"client","expires":100})).unwrap();
    assert!(old.management.is_none());
    assert!(native_callback("http://127.0.0.1:55443/callback"));
    for invalid in [
        "http://127.0.0.1:0/callback",
        "http://localhost:1111/callback",
        "https://client.example/callback",
        "http://127.0.0.1:443/callback?x",
    ] {
        assert!(!native_callback(invalid));
    }
    let Json(issuer) =
        authorization_metadata("https://relay.example", "", "/oauth", &["mcp", "publish"]);
    assert_eq!(issuer["ssmcp_management_endpoint"], url);
    assert_eq!(issuer["ssmcp_account_management"], true);
    let account_url = format!("{url}#account");
    assert!(verify_management(&sessions, &token, &account_url).is_none());
    let account =
        issue_management(&sessions, "42", &account_url, &nonce().unwrap(), ACCESS).unwrap();
    assert!(verify_management(&sessions, &account, url).is_none());
    assert_eq!(
        verify_management(&sessions, &account, &account_url),
        Some("42")
    );
    let Json(publisher) = authorization_metadata(
        "https://relay.example",
        "/ssmcp",
        "/ssmcp/oauth",
        &["publish"],
    );
    assert!(publisher.get("ssmcp_management_endpoint").is_none());
}

fn authorization_metadata(
    origin: &str,
    issuer_path: &str,
    prefix: &str,
    scopes: &[&str],
) -> Json<Value> {
    let mut metadata = json!({
        "issuer":format!("{origin}{issuer_path}"),
        "authorization_endpoint":format!("{origin}{prefix}/authorize"),
        "token_endpoint":format!("{origin}{prefix}/token"),
        "registration_endpoint":format!("{origin}{prefix}/register"),
        "device_authorization_endpoint":format!("{origin}{prefix}/device/code"),
        "token_endpoint_auth_methods_supported":["none","client_secret_basic","client_secret_post"],"response_types_supported":["code"],
        "grant_types_supported":["authorization_code","refresh_token",device::GRANT_TYPE],"code_challenge_methods_supported":["S256"],
        "scopes_supported":scopes,
        "authorization_response_iss_parameter_supported":true
    });
    if scopes.contains(&"publish") {
        metadata["ssmcp_mobile_device_approval"] = json!(true);
    }
    if scopes.contains(&"mcp") {
        metadata["ssmcp_management_endpoint"] = json!(format!("{origin}{prefix}/mobile"));
        metadata["ssmcp_account_management"] = json!(true);
        metadata["scopes_supported"]
            .as_array_mut()
            .expect("OAuth scopes")
            .push(json!("ssmcp.manage"));
    }
    Json(metadata)
}

fn advertise_wag(app: &App, document: &mut Value) {
    let issuer = format!(
        "{}{}",
        app.settings.public_url, app.settings.oauth_issuer_path
    );
    if app.wag.enabled() && document["issuer"] == issuer {
        document["grant_types_supported"]
            .as_array_mut()
            .expect("metadata grants")
            .push(json!(crate::wag::GRANT_TYPE));
        document["authorization_grant_profiles_supported"] = json!([crate::wag::PROFILE]);
    }
}

async fn metadata(State(app): State<Arc<App>>, headers: HeaderMap) -> Json<Value> {
    let Json(mut document) = authorization_metadata(
        &app.settings.public_url,
        &app.settings.oauth_issuer_path,
        "/oauth",
        &["mcp", "publish"],
    );
    if device::supports_consumer_device_access(&app, &headers) {
        document["ssmcp_device_access_supported"] = json!(true);
    }
    if app.passkeys.is_some() {
        document["ssmcp_passkeys"] = json!(true);
    }
    if app.settings.oauth_issuer_path == "/ssmcp" && app.publisher_frontend.is_some() {
        document["ssmcp_passkey_provider"] = json!("oidc");
    }
    advertise_wag(&app, &mut document);
    Json(document)
}

async fn publisher_metadata(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    let Some(frontend) = app.publisher_frontend(&headers) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let scopes: &[&str] = if frontend.hosts_mcp(&app) {
        &["publish", "mcp"]
    } else {
        &["publish"]
    };
    let Json(mut document) =
        authorization_metadata(&frontend.origin, "/ssmcp", "/ssmcp/oauth", scopes);
    if app.settings.oauth_issuer_path == "/ssmcp" && app.publisher_frontend.is_some() {
        document["ssmcp_passkey_provider"] = json!("oidc");
    }
    advertise_wag(&app, &mut document);
    Json(document).into_response()
}

async fn resource(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(path): Path<String>,
) -> Response {
    let resource = format!("{}/{}", app.settings.public_url, path);
    let Some(scope) = Scope::for_resource(&app.settings.public_url, &resource) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let issuer = if let Some(frontend) = app.publisher_frontend(&headers) {
        if scope != Scope::Publish && !frontend.hosts_mcp(app.as_ref()) {
            return StatusCode::NOT_FOUND.into_response();
        }
        format!("{}/ssmcp", frontend.origin)
    } else {
        format!(
            "{}{}",
            app.settings.public_url, app.settings.oauth_issuer_path
        )
    };
    let mut document = json!({"resource":resource,"authorization_servers":[issuer],
        "scopes_supported":[scope.name()],"bearer_methods_supported":["header"]});
    if scope == Scope::Publish
        && let Some(name) = path.strip_prefix("tunnel/")
    {
        let Ok(directory) = app.directory.lock() else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let (mut status, reason) = directory.connection_name_status(name);
        if status != "invalid"
            && app
                .publisher_frontend(&headers)
                .is_some_and(|frontend| frontend.identity.profile_handles())
        {
            status = "verify";
        }
        document["ssmcp_connection_name"] = json!({"status":status,"reason":reason});
    }
    Json(document).into_response()
}

pub(super) fn bearer_value(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let (scheme, token) = values.next()?.to_str().ok()?.split_once(' ')?;
    (values.next().is_none() && scheme.eq_ignore_ascii_case("Bearer")).then_some(token)
}

pub(super) fn meter_subject<'a>(
    credentials: &auth::Credentials,
    headers: &'a HeaderMap,
) -> Option<&'a str> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let (scheme, token) = values.next()?.to_str().ok()?.split_once(' ')?;
    if values.next().is_some() || !scheme.eq_ignore_ascii_case("Bearer") {
        return None;
    }
    let ("gh-oauth1", value) = credentials.verify(token)? else {
        return None;
    };
    let (subject, _) = value.split_once('~')?;
    Some(subject)
}

pub(super) fn routes(issuer_path: &str, hosted: bool) -> Router<Arc<App>> {
    let routes = if issuer_path == "/ssmcp" && hosted {
        Router::new()
    } else {
        Router::new().route(
            &format!("/.well-known/oauth-authorization-server{issuer_path}"),
            get(metadata),
        )
    };
    routes
        .route(
            "/.well-known/oauth-protected-resource",
            get(|state, headers| resource(state, headers, Path("mcp".into()))),
        )
        .route(
            "/.well-known/oauth-protected-resource/{*path}",
            get(resource),
        )
        .route("/oauth/register", post(registration))
        .route("/oauth/authorize", get(authorization))
        .route("/oauth/consent", get(consent).post(approve))
        .route("/oauth/token", post(exchange))
        .route(
            "/oauth/mobile",
            get(crate::access::mobile_list).post(crate::access::mobile_submit),
        )
        .route("/oauth/device/code", post(device::start))
        .route("/oauth/device", get(device::verify).post(device::approve))
        .layer(axum::extract::DefaultBodyLimit::max(16 * 1024))
}

fn browser_flow<'a>(app: &App, headers: &'a HeaderMap, origin: &str) -> Option<&'a str> {
    let key = portal::cookie(headers, FLOW_COOKIE)?;
    let flows = app.protocol.pending.lock().ok()?;
    flows
        .get(key)
        .filter(|flow| flow.expires > crate::commerce::now() && flow.browser_origin == origin)
        .map(|_| key)
}

async fn identity_start(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    let Some(frontend) = app.publisher_frontend(&headers) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let flow = device::browser_key(&app.protocol, &headers, &frontend.origin, "/ssmcp/oauth")
        .or_else(|| browser_flow(&app, &headers, &frontend.origin).map(str::to_owned));
    let Some(flow) = flow else {
        return failure("invalid_request");
    };
    identity_redirect(&app, frontend, &flow)
}

pub(super) async fn mounts_login(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    let Some(frontend) = app
        .publisher_frontend(&headers)
        .filter(|frontend| frontend.hosts_mcp(&app))
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if app.subject(&headers).is_some() {
        return Redirect::to(crate::mounts::HOSTED_PAGE).into_response();
    }
    identity_redirect(&app, frontend, crate::mounts::IDENTITY_FLOW)
}

pub(super) async fn docs_login(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    let Some(frontend) = app
        .publisher_frontend(&headers)
        .filter(|_| app.docs.is_some())
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if app.subject(&headers).is_some() {
        return Redirect::to(crate::docs::HOSTED_PAGE).into_response();
    }
    identity_redirect(&app, frontend, crate::docs::IDENTITY_FLOW)
}

pub(super) async fn skills_login(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    let Some(frontend) = app
        .publisher_frontend(&headers)
        .filter(|frontend| frontend.hosts_mcp(&app))
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if app.subject(&headers).is_some() {
        return Redirect::to(crate::skills::HOSTED_EDIT).into_response();
    }
    identity_redirect(&app, frontend, crate::skills::IDENTITY_FLOW)
}

fn identity_redirect(app: &App, frontend: &crate::PublisherFrontend, flow: &str) -> Response {
    let Ok((url, cookie)) = frontend.identity.start(&app.sessions, flow) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Ok(cookie) = HeaderValue::from_str(&crate::oidc::cookie(&cookie)) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let mut response = Redirect::to(url.as_str()).into_response();
    response.headers_mut().append(header::SET_COOKIE, cookie);
    response
}

async fn identity_callback(State(app): State<Arc<App>>, headers: HeaderMap, uri: Uri) -> Response {
    let Some(frontend) = app.publisher_frontend(&headers) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if let Some(flow) =
        device::browser_key(&app.protocol, &headers, &frontend.origin, "/ssmcp/oauth")
            .filter(|flow| crate::oidc::is_flow(&app.sessions, &headers, flow))
    {
        return device::finish_identity(app, headers, uri, flow).await;
    }
    let mounts = frontend.hosts_mcp(&app)
        && crate::oidc::is_flow(&app.sessions, &headers, crate::mounts::IDENTITY_FLOW);
    let docs = app.docs.is_some()
        && crate::oidc::is_flow(&app.sessions, &headers, crate::docs::IDENTITY_FLOW);
    let skills = crate::skills::enabled()
        && frontend.hosts_mcp(&app)
        && crate::oidc::is_flow(&app.sessions, &headers, crate::skills::IDENTITY_FLOW);
    let flow = if skills {
        crate::skills::IDENTITY_FLOW
    } else if docs {
        crate::docs::IDENTITY_FLOW
    } else if mounts {
        crate::mounts::IDENTITY_FLOW
    } else if let Some(flow) = browser_flow(&app, &headers, &frontend.origin) {
        flow
    } else {
        return failure("invalid_request");
    };
    let login_failed = |status| {
        if skills {
            (status, crate::site::document("登录未完成", crate::site::Layout::HostedOAuth,
                r#"<h1>登录未完成</h1><p><a href="/ssmcp/docs/_/skills">返回 AGENTS.md 编辑器</a></p>"#,
            )).into_response()
        } else if docs {
            (
                status,
                crate::site::document(
                    "登录未完成",
                    crate::site::Layout::HostedOAuth,
                    r#"<h1>登录未完成</h1><p class="status">请返回文档重新登录。</p><p><a href="/ssmcp/docs">返回文档</a></p>"#,
                ),
            ).into_response()
        } else if mounts {
            (
                status,
                crate::site::document(
                    "登录未完成",
                    crate::site::Layout::HostedMounts,
                    r#"<h1>登录未完成</h1><p class="status">请返回挂载资源重新登录。</p><p><a href="/ssmcp/mounts">返回挂载资源</a></p>"#,
                ),
            ).into_response()
        } else {
            (status, "登录未完成。请返回终端重新连接。").into_response()
        }
    };
    let Some(callback) = uri
        .query()
        .filter(|query| query.len() <= 4096)
        .and_then(|query| serde_urlencoded::from_str::<crate::oidc::Callback>(query).ok())
    else {
        return login_failed(StatusCode::BAD_REQUEST);
    };
    let Ok(identity) = frontend
        .identity
        .finish(&app.sessions, &headers, flow, callback)
        .await
    else {
        return login_failed(StatusCode::UNAUTHORIZED);
    };
    if !app.allowed(&identity.subject) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if !mounts && !docs && !skills && frontend.identity.profile_handles() {
        let Ok(mut pending) = app.protocol.pending.lock() else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let Some(current) = pending.get_mut(flow).filter(|current| {
            current.expires > crate::commerce::now() && current.browser_origin == frontend.origin
        }) else {
            return failure("invalid_request");
        };
        let handle = identity
            .handle
            .as_deref()
            .and_then(|handle| crate::username::normalize(handle).ok());
        let handle_error = match (&handle, current.scope) {
            (None, _) => Some("account_handle_required"),
            (Some(handle), Scope::Publish)
                if !current
                    .resource
                    .rsplit('/')
                    .next()
                    .is_some_and(|requested| handle.eq_ignore_ascii_case(requested)) =>
            {
                Some("account_handle_mismatch")
            }
            _ => None,
        };
        if let Some(error) = handle_error {
            return match query_redirect(
                &current.request.redirect_uri,
                &[
                    ("error", error),
                    ("state", &current.request.state),
                    ("iss", &response_issuer(&app, &headers)),
                ],
            ) {
                Some(location) => Redirect::to(&location).into_response(),
                None => failure(error),
            };
        }
        let user = if app.lmm_wallet.is_some() {
            let Some(user) = identity
                .provider_subject
                .parse::<i64>()
                .ok()
                .filter(|user| *user > 0 && user.to_string() == identity.provider_subject)
            else {
                return failure("invalid_request");
            };
            Some(user)
        } else {
            None
        };
        if let Some(handle) = handle {
            current.verified_handle = Some(VerifiedAccount {
                subject: identity.subject.clone(),
                handle,
                lmm_user: user,
            });
        }
    }
    let Ok(session) = app
        .sessions
        .issue_oidc_session(frontend.identity.issuer(), &identity.subject)
    else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let consent_path = consent_target(&headers, "/ssmcp/oauth", flow);
    let destination = if skills {
        crate::skills::HOSTED_EDIT
    } else if docs {
        crate::docs::HOSTED_PAGE
    } else if mounts {
        crate::mounts::HOSTED_PAGE
    } else {
        &consent_path
    };
    let mut response = portal::session(destination, &session, "");
    if mounts {
        crate::access::resume_login(&app, &headers, &mut response);
    }
    response.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_str(&crate::oidc::cookie("")).expect("fixed cookie"),
    );
    response
}

async fn frontend_host(
    State(app): State<Arc<App>>,
    request: axum::extract::Request,
    next: Next,
) -> Response {
    if app.publisher_frontend(request.headers()).is_none() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let browser_consent =
        request.uri().path() == "/ssmcp/oauth/consent" && browser_navigation(request.headers());
    let mut response = next.run(request).await;
    if browser_consent {
        let status = response.status();
        let reason = match status {
            StatusCode::UNAUTHORIZED => Some("登录已失效。请在同一浏览器中重新登录。"),
            StatusCode::TOO_MANY_REQUESTS => {
                Some("待处理的授权页面过多。请先完成已打开的请求，或等待十分钟。")
            }
            StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => {
                Some("此请求已过期、已提交，或当前账号与发起请求时不同。")
            }
            _ => None,
        };
        if let Some(reason) = reason {
            response = (status, crate::site::document("授权未完成", crate::site::Layout::HostedOAuth,
                &format!(r#"<h1>授权未完成</h1><p>{reason}</p><p>请返回发起连接的应用检查状态。若仍未连接，请重新发起登录，使用最新的授权页面。</p><p><a href="/ssmcp">返回 SSMCP</a></p>"#)
            )).into_response();
        }
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response.headers_mut().insert(
            header::REFERRER_POLICY,
            HeaderValue::from_static("same-origin"),
        );
    }
    response
}

pub(super) fn publisher_routes(app: Arc<App>) -> Router<Arc<App>> {
    Router::new()
        .route(
            "/.well-known/oauth-authorization-server/ssmcp",
            get(publisher_metadata),
        )
        .route("/ssmcp/oauth/identity", get(identity_start))
        .route("/ssmcp/oauth/identity/callback", get(identity_callback))
        .route("/ssmcp/oauth/register", post(registration))
        .route("/ssmcp/oauth/authorize", get(authorization))
        .route("/ssmcp/oauth/consent", get(consent).post(approve))
        .route("/ssmcp/oauth/token", post(exchange))
        .route(
            "/ssmcp/oauth/mobile",
            get(crate::access::mobile_list).post(crate::access::mobile_submit),
        )
        .route("/ssmcp/oauth/device/code", post(device::start))
        .route(
            "/ssmcp/oauth/device",
            get(device::verify).post(device::approve),
        )
        .route("/ssmcp/oauth/style.css", get(crate::site::stylesheet))
        .layer(axum::extract::DefaultBodyLimit::max(16 * 1024))
        .route_layer(middleware::from_fn_with_state(app, frontend_host))
}

#[cfg(test)]
mod consent_submit_policy_tests {
    use super::*;

    #[test]
    fn standalone_adds_only_exact_script_hash_and_hosted_keeps_existing_policy() {
        let (policy, html) = consent_script("/oauth");
        let script = html
            .split_once("<script>")
            .unwrap()
            .1
            .strip_suffix("</script>")
            .unwrap();
        assert_eq!(script, STANDALONE_CONSENT_SCRIPT);
        let checksum = data_encoding::BASE64
            .encode(digest::digest(&digest::SHA256, script.as_bytes()).as_ref());
        assert_eq!(policy, format!("; script-src 'sha256-{checksum}'"));
        let (hosted_policy, hosted_html) = consent_script("/ssmcp/oauth");
        assert_eq!(hosted_policy, format!("; script-src 'sha256-{checksum}'"));
        assert!(hosted_html.contains("/ssmcp/oauth/consent?check=1"));
    }
}

#[test]
fn oauth_client_id_survives_refresh_and_isolates_distinct_grants() {
    let dir = std::env::temp_dir().join(format!("meter-oauth-client-test-{}", nonce().unwrap()));
    fs::create_dir_all(&dir).unwrap();
    let dir_file = File::open(&dir).unwrap();
    let protocol = Flow::open(&dir_file, None, "https://relay.example").unwrap();
    let receiver = auth::Credentials::new(b"oauth-client-id-test-signing-key");
    let resource = "https://relay.example/mcp";

    let initial_grant = |client: &str| Grant {
        access_hashes: Vec::new(),
        owner_terminal_v1: None,
        session_id: String::new(),
        client_label: String::new(),
        management: None,
        subject: "42".into(),
        client: client.into(),
        scope: Scope::Mcp,
        resource: resource.into(),
        expires: 0,
    };

    let (refresh1, _, access1) = protocol
        .rotate_with(
            None,
            "client-a",
            Some(resource),
            Some(initial_grant("client-a")),
            |g, _| {
                let tok = issue_access_token(&receiver, &g.subject, g.scope, &g.resource, ACCESS)?;
                g.access_hashes.push(hash(&tok));
                Ok(tok)
            },
        )
        .unwrap()
        .unwrap();

    let (_, _, access2) = protocol
        .rotate_with(Some(&refresh1), "client-a", Some(resource), None, |g, _| {
            let tok = issue_access_token(&receiver, &g.subject, g.scope, &g.resource, ACCESS)?;
            g.access_hashes.push(hash(&tok));
            if g.access_hashes.len() > 2 {
                let excess = g.access_hashes.len() - 2;
                g.access_hashes.drain(0..excess);
            }
            Ok(tok)
        })
        .unwrap()
        .unwrap();
    assert_ne!(access1, access2);

    let (_, _, other_access) = protocol
        .rotate_with(
            None,
            "client-b",
            Some(resource),
            Some(initial_grant("client-b")),
            |g, _| {
                let tok = issue_access_token(&receiver, &g.subject, g.scope, &g.resource, ACCESS)?;
                g.access_hashes.push(hash(&tok));
                Ok(tok)
            },
        )
        .unwrap()
        .unwrap();

    let mk_headers = |tok: &str| {
        let mut h = HeaderMap::new();
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {tok}")).unwrap(),
        );
        h
    };

    let c1 = protocol
        .oauth_client_for_bearer("42", &mk_headers(&access1))
        .unwrap();
    let c2 = protocol
        .oauth_client_for_bearer("42", &mk_headers(&access2))
        .unwrap();
    let c_other = protocol
        .oauth_client_for_bearer("42", &mk_headers(&other_access))
        .unwrap();

    assert_eq!(c1.len(), 64);
    assert!(
        c1.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    assert_eq!(
        c1, c2,
        "refreshed access token must map to the same stable OAuth client ID"
    );
    assert_ne!(c1, c_other, "distinct OAuth grants must remain isolated");
    assert!(
        protocol
            .oauth_client_for_bearer("99", &mk_headers(&access1))
            .is_none()
    );

    let _ = fs::remove_dir_all(&dir);
}
