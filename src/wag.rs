//! Workload Authorization Grant (draft-carleton-workload-authz-grant-02).
//!
//! Trust and resource policy are operator-owned. An assertion supplies identity;
//! it cannot select keys, a local account, or additional permissions.
use crate::{Result, auth::Credentials};
use data_encoding::BASE64URL_NOPAD;
use ring::{digest, signature};
use serde::{
    Deserialize, Serialize,
    de::{self, MapAccess, Visitor},
};
use serde_json::{Map, Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fmt,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::Mutex as AsyncMutex;

pub(crate) const GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
pub(crate) const PROFILE: &str = "urn:ietf:params:oauth:grant-profile:wag";
const TOKEN_KIND: &str = "wag-oauth1";
const MAX_CONFIG: usize = 1024 * 1024;
const MAX_STATE: usize = 64 * 1024 * 1024;
const MAX_ENTRIES: usize = 16_384;
const MAX_JWKS: usize = 64 * 1024;
const CLOCK_SKEW: u64 = 30;

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Permission {
    pub device: String,
    pub path: String,
    pub operations: Vec<String>,
}

#[derive(Clone)]
pub(crate) struct Authorization {
    pub owner: String,
    pub principal: String,
    pub issuer: String,
    pub subject: String,
    pub registration: String,
    pub permissions: Vec<Permission>,
    pub session: String,
}

impl Authorization {
    /// Ancestors permit navigation only; they do not confer data or tool access.
    pub(crate) fn allows(&self, device: &str, path: &str, operation: &str) -> bool {
        valid_path(path)
            && self.permissions.iter().any(|permission| {
                permission.device == device
                    && ((within(path, &permission.path)
                        && permission.operations.iter().any(|value| value == operation))
                        || (path != permission.path
                            && within(&permission.path, path)
                            && matches!(operation, "list" | "inspect" | "traverse")))
            })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    #[serde(default)]
    providers: Vec<Provider>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Provider {
    id: String,
    issuer: String,
    owner: String,
    resources: Vec<String>,
    jwks_uri: Option<String>,
    jwks_file: Option<PathBuf>,
    #[serde(default = "algorithms")]
    allowed_algorithms: Vec<String>,
    #[serde(default)]
    required_claims: BTreeMap<String, String>,
    aud_tenant: Option<String>,
    #[serde(default)]
    disabled: bool,
    #[serde(default)]
    denied_subjects: Vec<String>,
    #[serde(default = "assertion_lifetime")]
    max_assertion_lifetime_seconds: u64,
    #[serde(default = "access_lifetime")]
    access_token_lifetime_seconds: u64,
    permissions: Vec<Permission>,
}

fn algorithms() -> Vec<String> {
    vec!["ES256".into()]
}
fn assertion_lifetime() -> u64 {
    600
}
fn access_lifetime() -> u64 {
    300
}

impl Provider {
    fn constraints(&self) -> BTreeMap<String, String> {
        let mut values = self.required_claims.clone();
        if let Some(tenant) = &self.aud_tenant {
            values.insert("aud_tenant".into(), tenant.clone());
        }
        values
    }

    fn matches(&self, claims: &Map<String, Value>) -> bool {
        claims.get("iss").and_then(Value::as_str) == Some(self.issuer.as_str())
            && self.constraints().iter().all(|(key, expected)| {
                claims.get(key).and_then(Value::as_str) == Some(expected.as_str())
            })
    }

    fn namespace(&self) -> String {
        hash(
            json!([self.id, self.issuer, self.constraints()])
                .to_string()
                .as_bytes(),
        )
    }

    fn fingerprint(&self) -> String {
        // A subject denylist affects only that subject. All other policy changes
        // invalidate grants issued under the previous authorization snapshot.
        let mut policy = self.clone();
        policy.denied_subjects.clear();
        policy.disabled = false;
        hash(
            serde_json::to_vec(&policy)
                .expect("serializable provider")
                .as_slice(),
        )
    }

    fn accepts(&self, subject: &str) -> bool {
        !self.disabled && !self.denied_subjects.iter().any(|denied| denied == subject)
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    owner: String,
    principal: String,
    issuer: String,
    subject: String,
    registration: String,
    namespace: String,
    policy: String,
    resource: String,
    token_hash: String,
    expires: u64,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    version: u8,
    replay: BTreeMap<String, u64>,
    grants: BTreeMap<String, Grant>,
}

struct State {
    data: Stored,
    failed: bool,
}

#[derive(Default)]
struct CachedKeys {
    keys: Option<Vec<Value>>,
    attempted: Option<Instant>,
    fetched: Option<Instant>,
}

pub(crate) struct Service {
    config_path: Option<PathBuf>,
    root: PathBuf,
    directory: File,
    origin: String,
    issuer: String,
    client: reqwest::Client,
    cache: Mutex<HashMap<String, Arc<AsyncMutex<CachedKeys>>>>,
    state: Mutex<State>,
}

impl Service {
    pub(crate) fn open(
        config_path: Option<&Path>,
        state_dir: &File,
        origin: &str,
        issuer: &str,
    ) -> Result<Self> {
        if let Some(path) = config_path
            && (!path.is_absolute()
                || path
                    .components()
                    .any(|part| matches!(part, std::path::Component::ParentDir)))
        {
            return Err("wag_file must be an absolute path without '..'".into());
        }
        let directory = state_dir.try_clone()?;
        let root = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
        let stored = if config_path.is_some() {
            match private_bytes(&root.join("wag-state.json"), MAX_STATE) {
                Ok(bytes) => serde_json::from_slice::<Stored>(&bytes)?,
                Err(error)
                    if error
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
                {
                    Stored {
                        version: 1,
                        replay: BTreeMap::new(),
                        grants: BTreeMap::new(),
                    }
                }
                Err(error) => return Err(error),
            }
        } else {
            Stored {
                version: 1,
                replay: BTreeMap::new(),
                grants: BTreeMap::new(),
            }
        };
        if stored.version != 1
            || stored.replay.len() > MAX_ENTRIES
            || stored.grants.len() > MAX_ENTRIES
        {
            return Err("invalid WAG state version or capacity".into());
        }
        let service = Self {
            config_path: config_path.map(Path::to_owned),
            root,
            directory,
            origin: origin.into(),
            issuer: issuer.into(),
            client: crate::http_client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .timeout(Duration::from_secs(5))
                .build()?,
            cache: Mutex::default(),
            state: Mutex::new(State {
                data: stored,
                failed: false,
            }),
        };
        if service.enabled() {
            service.configuration()?;
        }
        Ok(service)
    }

    pub(crate) fn enabled(&self) -> bool {
        self.config_path.is_some()
    }

    pub(crate) fn is_token(token: &str) -> bool {
        token.starts_with("wag-oauth1.")
    }

    fn configuration(&self) -> Result<Configuration> {
        let bytes = private_bytes(
            self.config_path.as_deref().ok_or("WAG is disabled")?,
            MAX_CONFIG,
        )?;
        let config: Configuration = toml::from_str(std::str::from_utf8(&bytes)?)?;
        if config.providers.len() > 128 {
            return Err("too many WAG providers".into());
        }
        let mut ids = BTreeSet::new();
        for provider in &config.providers {
            if !identifier(&provider.id, 64)
                || !ids.insert(&provider.id)
                || !https_url(&provider.issuer, true)
                || !crate::commerce::valid_subject(&provider.owner)
                || provider.resources.is_empty()
                || provider.resources.len() > 128
                || provider
                    .resources
                    .iter()
                    .any(|resource| !valid_resource(&self.origin, resource))
                || provider.allowed_algorithms.is_empty()
                || provider
                    .allowed_algorithms
                    .iter()
                    .any(|algorithm| !matches!(algorithm.as_str(), "ES256" | "RS256"))
                || provider.jwks_uri.is_some() == provider.jwks_file.is_some()
                || provider
                    .jwks_uri
                    .as_ref()
                    .is_some_and(|uri| !https_url(uri, false))
                || provider.jwks_file.as_ref().is_some_and(|path| {
                    !path.is_absolute()
                        || path
                            .components()
                            .any(|part| matches!(part, std::path::Component::ParentDir))
                })
                || !(1..=3600).contains(&provider.max_assertion_lifetime_seconds)
                || !(1..=3600).contains(&provider.access_token_lifetime_seconds)
                || provider.denied_subjects.len() > 4096
                || provider
                    .denied_subjects
                    .iter()
                    .any(|subject| !opaque(subject, 512))
                || provider.required_claims.len() > 32
                || provider.required_claims.iter().any(|(key, value)| {
                    !identifier(key, 128)
                        || !opaque(value, 512)
                        || matches!(
                            key.as_str(),
                            "iss"
                                | "sub"
                                | "aud"
                                | "exp"
                                | "iat"
                                | "nbf"
                                | "jti"
                                | "scope"
                                | "nickname"
                                | "aud_tenant"
                        )
                })
                || provider
                    .aud_tenant
                    .as_ref()
                    .is_some_and(|tenant| !opaque(tenant, 512))
                || provider.permissions.is_empty()
                || provider.permissions.len() > 256
                || provider.permissions.iter().any(|permission| {
                    !identifier(&permission.device, 64)
                        || !valid_path(&permission.path)
                        || permission.operations.is_empty()
                        || permission.operations.len() > 7
                        || permission.operations.iter().any(|operation| {
                            !matches!(
                                operation.as_str(),
                                "list"
                                    | "read"
                                    | "traverse"
                                    | "write"
                                    | "create"
                                    | "call"
                                    | "inspect"
                            )
                        })
                })
            {
                return Err("invalid WAG provider configuration".into());
            }
        }
        for (index, left) in config.providers.iter().enumerate() {
            for right in &config.providers[index + 1..] {
                if left.issuer == right.issuer {
                    let left_constraints = left.constraints();
                    let right_constraints = right.constraints();
                    if !left_constraints.iter().any(|(claim, value)| {
                        right_constraints
                            .get(claim)
                            .is_some_and(|other| value != other)
                    }) {
                        return Err("WAG registrations sharing an issuer must have disjoint tenant constraints".into());
                    }
                }
            }
        }
        Ok(config)
    }

    async fn keys(&self, provider: &Provider, header: &Map<String, Value>) -> Result<Vec<Value>> {
        if let Some(path) = &provider.jwks_file {
            let mut options = OpenOptions::new();
            options
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            let file = options.open(path)?;
            let metadata = file.metadata()?;
            // Only the daemon operator or root may replace trusted public keys.
            if !metadata.is_file()
                || metadata.mode() & 0o022 != 0
                || !(metadata.uid() == 0 || metadata.uid() == unsafe { libc::geteuid() })
            {
                return Err("unsafe WAG public key file".into());
            }
            return keyset(read_limited(file, MAX_JWKS)?);
        }
        let uri = provider.jwks_uri.as_deref().ok_or("missing WAG keys")?;
        let cache_key = hash(
            json!([provider.id, provider.issuer, uri])
                .to_string()
                .as_bytes(),
        );
        let cache = {
            let mut caches = self.cache.lock().map_err(|_| "WAG cache unavailable")?;
            if !caches.contains_key(&cache_key) && caches.len() >= 128 {
                // Registration edits are operator-driven; retain only sources
                // still referenced by the currently validated configuration.
                let config = self.configuration()?;
                let active: BTreeSet<_> = config
                    .providers
                    .iter()
                    .filter_map(|p| {
                        p.jwks_uri
                            .as_ref()
                            .map(|uri| hash(json!([p.id, p.issuer, uri]).to_string().as_bytes()))
                    })
                    .collect();
                caches.retain(|key, _| active.contains(key));
                if caches.len() >= 128 {
                    return Err("WAG key cache is full".into());
                }
            }
            caches.entry(cache_key).or_default().clone()
        };
        let mut cache = cache.lock().await;
        if cache
            .fetched
            .is_some_and(|when| when.elapsed() < Duration::from_secs(300))
            && cache
                .keys
                .as_ref()
                .is_some_and(|keys| select_key(keys, header).is_ok())
        {
            return Ok(cache.keys.clone().expect("cached keys"));
        }
        if cache
            .attempted
            .is_some_and(|when| when.elapsed() < Duration::from_secs(10))
        {
            return Err("WAG key refresh is rate limited".into());
        }
        cache.attempted = Some(Instant::now());
        let mut response = self.client.get(uri).send().await?;
        if !response.status().is_success() {
            return Err("WAG key endpoint refused the request".into());
        }
        if response
            .content_length()
            .is_some_and(|size| size > MAX_JWKS as u64)
        {
            return Err("WAG key response too large".into());
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            if bytes.len() + chunk.len() > MAX_JWKS {
                return Err("WAG key response too large".into());
            }
            bytes.extend_from_slice(&chunk);
        }
        let keys = keyset(bytes)?;
        cache.keys = Some(keys.clone());
        cache.fetched = Some(Instant::now());
        Ok(keys)
    }

    pub(crate) async fn exchange(
        &self,
        assertion: &str,
        resource: Option<&str>,
        scope: Option<&str>,
        receiver: &Credentials,
    ) -> std::result::Result<Value, &'static str> {
        if !self.enabled() {
            return Err("unsupported_grant_type");
        }
        let config = self
            .configuration()
            .map_err(|_| "temporarily_unavailable")?;
        if assertion.len() > 16 * 1024 {
            return Err("invalid_grant");
        }
        let (signed, signature) = assertion.rsplit_once('.').ok_or("invalid_grant")?;
        let (header, payload) = signed.split_once('.').ok_or("invalid_grant")?;
        let header = unique_object(&decode(header).map_err(|_| "invalid_grant")?)
            .map_err(|_| "invalid_grant")?;
        let claims = unique_object(&decode(payload).map_err(|_| "invalid_grant")?)
            .map_err(|_| "invalid_grant")?;
        let typ = header
            .get("typ")
            .and_then(Value::as_str)
            .ok_or("invalid_grant")?;
        if !(typ.eq_ignore_ascii_case("oauth-wag+jwt")
            || typ.eq_ignore_ascii_case("application/oauth-wag+jwt"))
            || ["jwk", "jku", "x5u", "x5c", "crit", "b64"]
                .iter()
                .any(|key| header.contains_key(*key))
            || header
                .get("kid")
                .is_some_and(|value| value.as_str().is_none_or(|kid| !opaque(kid, 256)))
        {
            return Err("invalid_grant");
        }
        let algorithm = header
            .get("alg")
            .and_then(Value::as_str)
            .ok_or("invalid_grant")?;
        let mut matches = config
            .providers
            .iter()
            .filter(|provider| provider.matches(&claims));
        let provider = matches.next().ok_or("invalid_grant")?;
        if matches.next().is_some()
            || !provider
                .allowed_algorithms
                .iter()
                .any(|allowed| allowed == algorithm)
        {
            return Err("invalid_grant");
        }
        let subject = text_claim(&claims, "sub", 512)?;
        let jti = text_claim(&claims, "jti", 256)?;
        let audience = match claims.get("aud") {
            Some(Value::String(value)) => Some(value.as_str()),
            Some(Value::Array(values)) if values.len() == 1 => values[0].as_str(),
            _ => None,
        };
        let now = crate::commerce::now();
        let expires = claims
            .get("exp")
            .and_then(Value::as_u64)
            .ok_or("invalid_grant")?;
        let issued = claims
            .get("iat")
            .and_then(Value::as_u64)
            .ok_or("invalid_grant")?;
        let nbf = claims
            .get("nbf")
            .map(|value| value.as_u64().ok_or("invalid_grant"))
            .transpose()?;
        if !provider.accepts(subject)
            || audience != Some(self.issuer.as_str())
            || expires <= now
            || expires <= issued
            || issued > now.saturating_add(CLOCK_SKEW)
            || expires.saturating_sub(issued) > provider.max_assertion_lifetime_seconds
            || nbf.is_some_and(|time| time > now.saturating_add(CLOCK_SKEW) || time >= expires)
        {
            return Err("invalid_grant");
        }
        let resource = resource
            .filter(|resource| {
                provider
                    .resources
                    .iter()
                    .any(|allowed| allowed.as_str() == *resource)
            })
            .ok_or("invalid_target")?;
        let requested = scope.unwrap_or("mcp");
        if requested != "mcp" {
            return Err("invalid_scope");
        }
        if let Some(asserted) = claims.get("scope") {
            let asserted = asserted.as_str().ok_or("invalid_grant")?;
            if !valid_scopes(asserted) {
                return Err("invalid_grant");
            }
            if !asserted.split(' ').any(|value| value == "mcp") {
                return Err("invalid_scope");
            }
        }
        let keys = self
            .keys(provider, &header)
            .await
            .map_err(|_| "invalid_grant")?;
        let key = select_key(&keys, &header).map_err(|_| "invalid_grant")?;
        verify_signature(
            key,
            algorithm,
            signed.as_bytes(),
            &decode(signature).map_err(|_| "invalid_grant")?,
        )
        .map_err(|_| "invalid_grant")?;

        // An operator edit while a JWKS request was in flight must take effect.
        let current = self
            .configuration()
            .map_err(|_| "temporarily_unavailable")?;
        let Some(current) = current
            .providers
            .iter()
            .find(|current| current.id == provider.id)
        else {
            return Err("invalid_grant");
        };
        if !current.accepts(subject) || current.fingerprint() != provider.fingerprint() {
            return Err("invalid_grant");
        }
        let now = crate::commerce::now();
        let lifetime = expires
            .saturating_sub(now)
            .min(provider.access_token_lifetime_seconds);
        if lifetime == 0 {
            return Err("invalid_grant");
        }
        let grant_id = crate::random().map_err(|_| "temporarily_unavailable")?;
        let value = format!(
            "{}~mcp~{}~{grant_id}",
            provider.owner,
            hash(resource.as_bytes())
        );
        let token = receiver
            .sign(TOKEN_KIND, &value, Duration::from_secs(lifetime))
            .map_err(|_| "temporarily_unavailable")?;
        if token.len() > 256 {
            return Err("temporarily_unavailable");
        }
        let namespace = provider.namespace();
        let principal = format!(
            "wg-{}",
            hash(json!([namespace, subject]).to_string().as_bytes())
        );
        // Local policy edits do not reset a registration's replay namespace.
        // Distinct tenant registrations have distinct, immutable operator IDs.
        let replay_key = hash(
            json!([provider.id, provider.issuer, jti])
                .to_string()
                .as_bytes(),
        );
        let grant = Grant {
            owner: provider.owner.clone(),
            principal: principal.clone(),
            issuer: provider.issuer.clone(),
            subject: subject.into(),
            registration: provider.id.clone(),
            namespace,
            policy: provider.fingerprint(),
            resource: resource.into(),
            token_hash: hash(token.as_bytes()),
            expires: now + lifetime,
        };
        {
            let mut state = self.state.lock().map_err(|_| "temporarily_unavailable")?;
            if state.failed {
                return Err("temporarily_unavailable");
            }
            let mut next = state.data.clone();
            next.replay.retain(|_, expiry| *expiry > now);
            next.grants.retain(|_, grant| grant.expires > now);
            if next.replay.contains_key(&replay_key) {
                return Err("invalid_grant");
            }
            if next.replay.len() >= MAX_ENTRIES
                || next.grants.len() >= MAX_ENTRIES
                || next.grants.contains_key(&grant_id)
            {
                return Err("temporarily_unavailable");
            }
            next.replay
                .insert(replay_key, expires.saturating_add(CLOCK_SKEW));
            next.grants.insert(grant_id, grant);
            if self.persist(&next).is_err() {
                state.failed = true;
                return Err("temporarily_unavailable");
            }
            state.data = next;
        }
        eprintln!(
            "{}",
            json!({"event":"wag_exchange","registration":provider.id,"issuer":provider.issuer,"subject":subject,"principal":principal})
        );
        Ok(json!({"access_token":token,"token_type":"Bearer","expires_in":lifetime,"scope":"mcp"}))
    }

    pub(crate) fn authorize(&self, token: &str, receiver: &Credentials) -> Option<Authorization> {
        let (kind, value) = receiver.verify(token)?;
        if kind != TOKEN_KIND {
            return None;
        }
        let parts: Vec<_> = value.split('~').collect();
        if parts.len() != 4 || parts[1] != "mcp" {
            return None;
        }
        let grant = {
            let state = self.state.lock().ok()?;
            if state.failed {
                return None;
            }
            state.data.grants.get(parts[3])?.clone()
        };
        if grant.expires <= crate::commerce::now()
            || grant.owner != parts[0]
            || hash(grant.resource.as_bytes()) != parts[2]
            || hash(token.as_bytes()) != grant.token_hash
        {
            return None;
        }
        let configuration = self.configuration().ok()?;
        let provider = configuration
            .providers
            .iter()
            .find(|provider| provider.id == grant.registration)?;
        if !provider.accepts(&grant.subject)
            || provider.namespace() != grant.namespace
            || provider.fingerprint() != grant.policy
            || provider.owner != grant.owner
        {
            return None;
        }
        let session = data_encoding::HEXLOWER.encode(
            digest::digest(
                &digest::SHA256,
                json!([grant.principal, grant.resource, grant.policy])
                    .to_string()
                    .as_bytes(),
            )
            .as_ref(),
        );
        Some(Authorization {
            owner: grant.owner,
            principal: grant.principal,
            issuer: grant.issuer,
            subject: grant.subject,
            registration: grant.registration,
            permissions: provider.permissions.clone(),
            session,
        })
    }

    fn persist(&self, next: &Stored) -> Result<()> {
        let bytes = serde_json::to_vec(next)?;
        if bytes.len() > MAX_STATE {
            return Err("WAG state exceeds its size limit".into());
        }
        let temporary = self.root.join(format!(".wag-{}.tmp", crate::random()?));
        let result = (|| -> Result<()> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&temporary)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temporary, self.root.join("wag-state.json"))?;
            self.directory.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(temporary);
        }
        result
    }
}

fn hash(bytes: &[u8]) -> String {
    BASE64URL_NOPAD.encode(digest::digest(&digest::SHA256, bytes).as_ref())
}
fn decode(value: &str) -> Result<Vec<u8>> {
    Ok(BASE64URL_NOPAD.decode(value.as_bytes())?)
}
fn opaque(value: &str, limit: usize) -> bool {
    !value.is_empty() && value.len() <= limit && !value.chars().any(char::is_control)
}
fn identifier(value: &str, limit: usize) -> bool {
    !matches!(value, "" | "." | "..")
        && value.len() <= limit
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}
fn within(path: &str, prefix: &str) -> bool {
    prefix == "/"
        || path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}
fn valid_path(path: &str) -> bool {
    path == "/"
        || (path.starts_with('/')
            && !path.ends_with('/')
            && path.len() <= 1024
            && path[1..].split('/').all(|part| {
                !matches!(part, "" | "." | "..")
                    && !part.contains('\\')
                    && !part.chars().any(char::is_control)
            }))
}
fn valid_resource(origin: &str, resource: &str) -> bool {
    resource.strip_prefix(origin).is_some_and(|path| {
        (path == "/mcp" || path.starts_with("/mcp/"))
            && path.len() <= 480
            && path[1..].split('/').all(|part| {
                !matches!(part, "" | "." | "..")
                    && part
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"._~-".contains(&byte))
            })
    })
}
fn https_url(value: &str, issuer: bool) -> bool {
    reqwest::Url::parse(value).is_ok_and(|url| {
        url.scheme() == "https"
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
            && (!issuer || url.query().is_none())
            && opaque(value, 2048)
    })
}
fn valid_scopes(value: &str) -> bool {
    value.len() <= 512
        && value.split(' ').count() <= 32
        && value.split(' ').all(|scope| {
            !scope.is_empty()
                && scope.bytes().all(|byte| {
                    byte == 0x21 || (0x23..=0x5b).contains(&byte) || (0x5d..=0x7e).contains(&byte)
                })
        })
}
fn text_claim<'a>(
    claims: &'a Map<String, Value>,
    name: &str,
    limit: usize,
) -> std::result::Result<&'a str, &'static str> {
    claims
        .get(name)
        .and_then(Value::as_str)
        .filter(|value| opaque(value, limit))
        .ok_or("invalid_grant")
}
fn private_bytes(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    crate::private_file(&file)?;
    read_limited(file, limit)
}
fn read_limited(file: File, limit: usize) -> Result<Vec<u8>> {
    if file.metadata()?.len() > limit as u64 {
        return Err("WAG file exceeds its size limit".into());
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err("WAG file exceeds its size limit".into());
    }
    Ok(bytes)
}
fn keyset(bytes: Vec<u8>) -> Result<Vec<Value>> {
    let document = unique_object(&bytes)?;
    let keys = document
        .get("keys")
        .and_then(Value::as_array)
        .filter(|keys| !keys.is_empty() && keys.len() <= 64)
        .ok_or("invalid WAG key set")?;
    if keys
        .iter()
        .any(|key| !key.is_object() || key.get("d").is_some())
    {
        return Err("WAG key set must contain only public JWKs".into());
    }
    Ok(keys.clone())
}
fn select_key<'a>(keys: &'a [Value], header: &Map<String, Value>) -> Result<&'a Value> {
    let alg = header
        .get("alg")
        .and_then(Value::as_str)
        .ok_or("missing algorithm")?;
    let kid = header.get("kid").and_then(Value::as_str);
    let mut matches = keys.iter().filter(|key| {
        kid.is_none_or(|kid| key.get("kid").and_then(Value::as_str) == Some(kid))
            && key
                .get("use")
                .is_none_or(|value| value.as_str() == Some("sig"))
            && key
                .get("alg")
                .is_none_or(|value| value.as_str() == Some(alg))
            && key.get("key_ops").is_none_or(|value| {
                value.as_array().is_some_and(|values| {
                    !values.is_empty()
                        && values.iter().all(|value| value.as_str() == Some("verify"))
                })
            })
            && ((alg == "ES256" && key["kty"] == "EC" && key["crv"] == "P-256")
                || (alg == "RS256" && key["kty"] == "RSA"))
    });
    let key = matches.next().ok_or("WAG signing key unavailable")?;
    if matches.next().is_some() {
        return Err("ambiguous WAG signing key".into());
    }
    Ok(key)
}
fn verify_signature(
    key: &Value,
    algorithm: &str,
    signed: &[u8],
    signature_bytes: &[u8],
) -> Result<()> {
    match algorithm {
        "ES256" => {
            let x = decode(key["x"].as_str().ok_or("missing EC x")?)?;
            let y = decode(key["y"].as_str().ok_or("missing EC y")?)?;
            if x.len() != 32 || y.len() != 32 || signature_bytes.len() != 64 {
                return Err("invalid ES256 key or signature".into());
            }
            let mut public = vec![4];
            public.extend_from_slice(&x);
            public.extend_from_slice(&y);
            signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, public)
                .verify(signed, signature_bytes)
                .map_err(|_| "invalid WAG signature")?;
        }
        "RS256" => {
            let n = decode(key["n"].as_str().ok_or("missing RSA modulus")?)?;
            let e = decode(key["e"].as_str().ok_or("missing RSA exponent")?)?;
            signature::RsaPublicKeyComponents { n: &n, e: &e }
                .verify(
                    &signature::RSA_PKCS1_2048_8192_SHA256,
                    signed,
                    signature_bytes,
                )
                .map_err(|_| "invalid WAG signature")?;
        }
        _ => return Err("unsupported WAG signature algorithm".into()),
    }
    Ok(())
}

fn unique_object(bytes: &[u8]) -> Result<Map<String, Value>> {
    struct ObjectVisitor;
    impl<'de> Visitor<'de> for ObjectVisitor {
        type Value = Map<String, Value>;
        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a JSON object with unique member names")
        }
        fn visit_map<A: MapAccess<'de>>(
            self,
            mut input: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut result = Map::new();
            while let Some(key) = input.next_key::<String>()? {
                if result.contains_key(&key) {
                    return Err(de::Error::custom("duplicate JSON member"));
                }
                result.insert(key, input.next_value()?);
            }
            Ok(result)
        }
    }
    use serde::Deserializer;
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let value = deserializer.deserialize_map(ObjectVisitor)?;
    deserializer.end()?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::{
        rand::SystemRandom,
        signature::{EcdsaKeyPair, KeyPair},
    };
    use std::os::unix::fs::PermissionsExt;

    const ORIGIN: &str = "https://mcp.example.test";
    const ISSUER: &str = "https://identity.example.test/agents";

    struct Fixture {
        root: PathBuf,
        config: PathBuf,
        keys: PathBuf,
        directory: File,
        signer: EcdsaKeyPair,
        receiver: Credentials,
    }

    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!("meter-wag-{}", crate::random().unwrap()));
            fs::create_dir(&root).unwrap();
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
            let directory = File::open(&root).unwrap();
            let config = root.join("wag.toml");
            let keys = root.join("keys.json");
            let random = SystemRandom::new();
            let pkcs8 =
                EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &random)
                    .unwrap();
            let signer = EcdsaKeyPair::from_pkcs8(
                &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                pkcs8.as_ref(),
                &random,
            )
            .unwrap();
            let public = signer.public_key().as_ref();
            write_private(&keys, &json!({"keys":[{"kty":"EC","crv":"P-256","kid":"first","alg":"ES256","use":"sig","key_ops":["verify"],"x":BASE64URL_NOPAD.encode(&public[1..33]),"y":BASE64URL_NOPAD.encode(&public[33..65])}]}).to_string());
            let fixture = Self {
                root,
                config,
                keys,
                directory,
                signer,
                receiver: Credentials::new(b"wag-unit-tests-use-an-isolated-receiver-key"),
            };
            fixture.configure("");
            fixture
        }

        fn configure(&self, extra: &str) {
            write_private(&self.config, &self.provider("team-a", "acme", extra));
        }

        fn provider(&self, id: &str, tenant: &str, extra: &str) -> String {
            format!(
                r#"[[providers]]
id = "{id}"
issuer = "{ISSUER}"
owner = "42"
resources = ["{ORIGIN}/mcp"]
jwks_file = {keys}
{extra}
[providers.required_claims]
tenant = "{tenant}"
[[providers.permissions]]
device = "light"
path = "/docs"
operations = ["list", "read", "traverse", "inspect"]
"#,
                keys = serde_json::to_string(&self.keys.to_str().unwrap()).unwrap()
            )
        }

        fn service(&self) -> Service {
            Service::open(Some(&self.config), &self.directory, ORIGIN, ORIGIN).unwrap()
        }

        fn claims(&self, subject: &str, jti: &str) -> Value {
            let now = crate::commerce::now();
            json!({"iss":ISSUER,"sub":subject,"aud":ORIGIN,"iat":now,"exp":now+60,"jti":jti,"tenant":"acme"})
        }

        fn sign(&self, claims: &Value) -> String {
            self.sign_header(
                &json!({"alg":"ES256","typ":"oauth-wag+jwt","kid":"first"}),
                claims,
            )
        }

        fn sign_header(&self, header: &Value, claims: &Value) -> String {
            let signed = format!(
                "{}.{}",
                BASE64URL_NOPAD.encode(header.to_string().as_bytes()),
                BASE64URL_NOPAD.encode(claims.to_string().as_bytes())
            );
            let signature = self
                .signer
                .sign(&SystemRandom::new(), signed.as_bytes())
                .unwrap();
            format!("{signed}.{}", BASE64URL_NOPAD.encode(signature.as_ref()))
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn write_private(path: &Path, text: &str) {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        file.write_all(text.as_bytes()).unwrap();
    }

    #[tokio::test]
    async fn new_workload_uses_scoped_short_lived_token_and_persists_replay() {
        let fixture = Fixture::new();
        let service = fixture.service();
        let assertion = fixture.sign(&fixture.claims("brand-new-agent", "nonce-1"));
        let result = service
            .exchange(
                &assertion,
                Some(&format!("{ORIGIN}/mcp")),
                None,
                &fixture.receiver,
            )
            .await
            .unwrap();
        assert_eq!(result["scope"], "mcp");
        assert!(result["expires_in"].as_u64().unwrap() <= 60);
        assert!(result.get("refresh_token").is_none());
        let token = result["access_token"].as_str().unwrap();
        let authorized = service.authorize(token, &fixture.receiver).unwrap();
        assert_eq!(authorized.subject, "brand-new-agent");
        assert_eq!(authorized.owner, "42");
        assert!(authorized.allows("light", "/docs/file", "read"));
        assert!(!authorized.allows("light", "/docs/file", "write"));
        assert!(!authorized.allows("other", "/docs/file", "read"));
        assert!(!authorized.allows("light", "/docs-private", "read"));
        assert!(authorized.allows("light", "/", "list"));
        assert!(!authorized.allows("light", "/", "read"));
        assert!(!authorized.allows("light", "/docs/../secret", "read"));
        let repeated = service
            .exchange(
                &assertion,
                Some(&format!("{ORIGIN}/mcp")),
                None,
                &fixture.receiver,
            )
            .await;
        assert_eq!(repeated.unwrap_err(), "invalid_grant");
        drop(service);
        let restarted = fixture.service();
        assert!(restarted.authorize(token, &fixture.receiver).is_some());
        assert_eq!(
            restarted
                .exchange(
                    &assertion,
                    Some(&format!("{ORIGIN}/mcp")),
                    None,
                    &fixture.receiver
                )
                .await
                .unwrap_err(),
            "invalid_grant"
        );
        let state = fs::read_to_string(fixture.root.join("wag-state.json")).unwrap();
        assert!(!state.contains(token));
        assert!(!state.contains(&assertion));
    }

    #[tokio::test]
    async fn tenant_namespace_and_single_subject_revocation_are_independent() {
        let fixture = Fixture::new();
        write_private(
            &fixture.config,
            &(fixture.provider("team-a", "acme", "") + &fixture.provider("team-b", "other", "")),
        );
        let service = fixture.service();
        let claims_a = fixture.claims("same-agent-id", "same-jti");
        let mut claims_b = claims_a.clone();
        claims_b["tenant"] = json!("other");
        let resource = format!("{ORIGIN}/mcp");
        let a = service
            .exchange(
                &fixture.sign(&claims_a),
                Some(&resource),
                None,
                &fixture.receiver,
            )
            .await
            .unwrap();
        let b = service
            .exchange(
                &fixture.sign(&claims_b),
                Some(&resource),
                None,
                &fixture.receiver,
            )
            .await
            .unwrap();
        let a = a["access_token"].as_str().unwrap();
        let b = b["access_token"].as_str().unwrap();
        assert_ne!(
            service.authorize(a, &fixture.receiver).unwrap().principal,
            service.authorize(b, &fixture.receiver).unwrap().principal
        );
        write_private(
            &fixture.config,
            &(fixture.provider("team-a", "acme", "denied_subjects = [\"same-agent-id\"]")
                + &fixture.provider("team-b", "other", "")),
        );
        assert!(service.authorize(a, &fixture.receiver).is_none());
        assert!(service.authorize(b, &fixture.receiver).is_some());
        write_private(
            &fixture.config,
            &(fixture.provider("team-a", "acme", "")
                + &fixture.provider("team-b", "other", "disabled = true")),
        );
        assert!(service.authorize(b, &fixture.receiver).is_none());
    }

    #[tokio::test]
    async fn concurrent_exchange_consumes_assertion_once() {
        let fixture = Fixture::new();
        let service = fixture.service();
        let assertion = fixture.sign(&fixture.claims("agent", "same-concurrent-jti"));
        let resource = format!("{ORIGIN}/mcp");
        let (a, b) = tokio::join!(
            service.exchange(&assertion, Some(&resource), None, &fixture.receiver),
            service.exchange(&assertion, Some(&resource), None, &fixture.receiver)
        );
        assert_ne!(a.is_ok(), b.is_ok());
        assert_eq!(a.err().or(b.err()), Some("invalid_grant"));
    }

    #[tokio::test]
    async fn invalid_identity_time_audience_and_headers_are_rejected() {
        let fixture = Fixture::new();
        let service = fixture.service();
        let base = fixture.claims("agent", "jti");
        let now = crate::commerce::now();
        for (field, value) in [
            ("iss", json!("https://untrusted.example")),
            ("tenant", json!("other")),
            ("aud", json!([ORIGIN, "https://another.example"])),
            ("aud", json!(format!("{ORIGIN}/oauth/token"))),
            ("exp", json!(now)),
            ("iat", json!(now + CLOCK_SKEW + 1)),
            ("nbf", json!(now + CLOCK_SKEW + 1)),
            ("jti", json!("")),
            ("jti", Value::Null),
            ("exp", json!(now + 3601)),
        ] {
            let mut claims = base.clone();
            claims[field] = value;
            assert_eq!(
                service
                    .exchange(
                        &fixture.sign(&claims),
                        Some(&format!("{ORIGIN}/mcp")),
                        None,
                        &fixture.receiver
                    )
                    .await
                    .unwrap_err(),
                "invalid_grant",
                "{field}"
            );
        }
        for header in [
            json!({"alg":"none","typ":"oauth-wag+jwt"}),
            json!({"alg":"HS256","typ":"oauth-wag+jwt"}),
            json!({"alg":"ES256","typ":"JWT"}),
            json!({"alg":"ES256","typ":"oauth-wag+jwt","jku":"https://attacker.example/keys"}),
            json!({"alg":"ES256","typ":"oauth-wag+jwt","crit":["b64"]}),
            json!({"alg":"ES256","typ":"oauth-wag+jwt","kid":"missing"}),
        ] {
            assert_eq!(
                service
                    .exchange(
                        &fixture.sign_header(&header, &base),
                        Some(&format!("{ORIGIN}/mcp")),
                        None,
                        &fixture.receiver
                    )
                    .await
                    .unwrap_err(),
                "invalid_grant"
            );
        }
        let assertion = fixture.sign(&base);
        let (prefix, signature) = assertion.rsplit_once('.').unwrap();
        let mut signature = decode(signature).unwrap();
        signature[0] ^= 1;
        let changed = format!("{prefix}.{}", BASE64URL_NOPAD.encode(&signature));
        assert_eq!(
            service
                .exchange(
                    &changed,
                    Some(&format!("{ORIGIN}/mcp")),
                    None,
                    &fixture.receiver
                )
                .await
                .unwrap_err(),
            "invalid_grant"
        );
    }

    #[tokio::test]
    async fn resource_scope_and_policy_edits_fail_closed() {
        let fixture = Fixture::new();
        let service = fixture.service();
        let assertion = fixture.sign(&fixture.claims("agent", "jti"));
        for resource in [
            None,
            Some("https://another.example/mcp"),
            Some("https://mcp.example.test/tunnel/alice"),
        ] {
            assert_eq!(
                service
                    .exchange(&assertion, resource, None, &fixture.receiver)
                    .await
                    .unwrap_err(),
                "invalid_target"
            );
        }
        let resource = format!("{ORIGIN}/mcp");
        assert_eq!(
            service
                .exchange(
                    &assertion,
                    Some(&resource),
                    Some("mcp publish"),
                    &fixture.receiver
                )
                .await
                .unwrap_err(),
            "invalid_scope"
        );
        let mut claims = fixture.claims("agent", "scope-jti");
        claims["scope"] = json!("publish");
        assert_eq!(
            service
                .exchange(
                    &fixture.sign(&claims),
                    Some(&resource),
                    Some("mcp"),
                    &fixture.receiver
                )
                .await
                .unwrap_err(),
            "invalid_scope"
        );
        let result = service
            .exchange(&assertion, Some(&resource), None, &fixture.receiver)
            .await
            .unwrap();
        let token = result["access_token"].as_str().unwrap();
        assert!(service.authorize(token, &fixture.receiver).is_some());
        let config = fs::read_to_string(&fixture.config)
            .unwrap()
            .replace("/docs", "/other");
        write_private(&fixture.config, &config);
        assert!(service.authorize(token, &fixture.receiver).is_none());
        write_private(&fixture.config, "not valid TOML !");
        assert!(service.authorize(token, &fixture.receiver).is_none());
    }

    #[tokio::test]
    async fn single_audience_array_is_valid_and_live_replay_entries_are_not_evicted() {
        let fixture = Fixture::new();
        let service = fixture.service();
        let mut claims = fixture.claims("agent", "singleton-audience");
        claims["aud"] = json!([ORIGIN]);
        claims["scope"] = json!("mcp other-scope");
        let resource = format!("{ORIGIN}/mcp");
        assert!(
            service
                .exchange(
                    &fixture.sign(&claims),
                    Some(&resource),
                    Some("mcp"),
                    &fixture.receiver
                )
                .await
                .is_ok()
        );
        {
            let mut state = service.state.lock().unwrap();
            for index in 0..MAX_ENTRIES {
                state
                    .data
                    .replay
                    .insert(format!("entry-{index}"), crate::commerce::now() + 600);
            }
        }
        let assertion = fixture.sign(&fixture.claims("agent", "when-full"));
        assert_eq!(
            service
                .exchange(&assertion, Some(&resource), None, &fixture.receiver)
                .await
                .unwrap_err(),
            "temporarily_unavailable"
        );
        assert!(
            service
                .state
                .lock()
                .unwrap()
                .data
                .replay
                .contains_key("entry-0")
        );
    }

    #[tokio::test]
    async fn tighter_claim_policy_does_not_make_consumed_assertion_reusable() {
        let fixture = Fixture::new();
        let service = fixture.service();
        let mut claims = fixture.claims("agent", "jti-before-policy-edit");
        claims["workspace"] = json!("engineering");
        let assertion = fixture.sign(&claims);
        let resource = format!("{ORIGIN}/mcp");
        assert!(
            service
                .exchange(&assertion, Some(&resource), None, &fixture.receiver)
                .await
                .is_ok()
        );
        let config = fs::read_to_string(&fixture.config).unwrap().replace(
            "tenant = \"acme\"",
            "tenant = \"acme\"\nworkspace = \"engineering\"",
        );
        write_private(&fixture.config, &config);
        assert_eq!(
            service
                .exchange(&assertion, Some(&resource), None, &fixture.receiver)
                .await
                .unwrap_err(),
            "invalid_grant"
        );
    }

    #[test]
    fn ambiguous_registrations_and_duplicate_claims_are_rejected() {
        let fixture = Fixture::new();
        write_private(
            &fixture.config,
            &(fixture.provider("team-a", "acme", "") + &fixture.provider("team-b", "acme", "")),
        );
        assert!(Service::open(Some(&fixture.config), &fixture.directory, ORIGIN, ORIGIN).is_err());
        assert!(unique_object(br#"{"iss":"a","iss":"b"}"#).is_err());
        assert!(unique_object(br#"{"tenant":"a","tenant":"b"}"#).is_err());
        assert!(unique_object(br#"{"alg":"none","alg":"ES256"}"#).is_err());
        assert!(unique_object(br#"{} {}"#).is_err());
    }
}
