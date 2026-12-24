//! Storage and identity contract, plus explicitly disabled-by-default owner review bridge.
//! A verified publisher manifest and an explicit owner approval are distinct
//! prerequisites. Existing OAuth publisher credentials alone cannot create routes.
pub(crate) mod runtime;
use super::store::{Resource, valid_resource};
use crate::{Result, commerce::valid_subject, private_file, random};
use ring::{digest, signature};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read, Write},
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::PathBuf,
};

const FILE: &str = "personal-route-registry.json";
const MAX: u64 = 8 * 1024 * 1024;
const LIMIT: usize = 10_000;

fn hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn explicit_device(name: &str) -> bool {
    name != "default"
        && name.len() <= 64
        && name
            .as_bytes()
            .first()
            .is_some_and(|first| first.is_ascii_alphanumeric() || *first == b'_')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn alias_path(path: &str) -> bool {
    let Some(tail) = path.strip_prefix("~/") else {
        return false;
    };
    !tail.is_empty()
        && path.len() <= 4096
        && !tail.starts_with('_')
        && tail.split('/').all(|p| {
            !matches!(p, "" | "." | "..")
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._~-!$".contains(&b))
        })
}

fn alias_overlap(a: &str, b: &str) -> bool {
    a == b
        || a.strip_prefix(b).is_some_and(|r| r.starts_with('/'))
        || b.strip_prefix(a).is_some_and(|r| r.starts_with('/'))
}

fn device_segment(path: &str) -> &str {
    path.strip_prefix("~/")
        .unwrap_or_default()
        .split('/')
        .next()
        .unwrap_or_default()
}

/// The challenge belongs to a previously authenticated publisher owner.
/// In a future negotiated transport, the server must issue and consume this
/// challenge once and bind its origin and owner to the validated credential.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Challenge {
    nonce: String,
    origin: String,
    owner: String,
    expires: u64,
    // Server-observed active names lacking a negotiated installation identity.
    // Real handshake must hold/revalidate the corresponding route lease.
    #[serde(skip)]
    legacy_devices: BTreeSet<String>,
}

/// Source identity is an installation-local random mount key, not a native
/// path or a hash of a potentially guessable native path. Publisher integration
/// must rotate it on mount source replacement. No tunnel/session ID is used.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: u32,
    expected_revision: u64,
    route_id: Option<String>,
    mount_key: String,
    device: String,
    target: String,
}

fn signed_payload(challenge: &Challenge, manifest: &Manifest) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&(
        "ssmcp-owner-route-registration-v1",
        challenge,
        manifest,
    ))?)
}

struct VerifiedManifest {
    owner: String,
    installation: String,
    manifest: Manifest,
    receipt: String,
}

fn verify_manifest(
    challenge: &Challenge,
    manifest: Manifest,
    key: &[u8],
    proof: &[u8],
    now: u64,
) -> Result<VerifiedManifest> {
    if !hex(&challenge.nonce, 32)
        || !valid_subject(&challenge.owner)
        || !challenge.origin.starts_with("https://")
        || challenge.expires <= now
        || challenge.expires.saturating_sub(now) > 120
        || !explicit_device(&manifest.device)
        || challenge.legacy_devices.len() > LIMIT
        || challenge.legacy_devices.contains(&manifest.device)
        || manifest.schema != 1
        || !hex(&manifest.mount_key, 32)
        || manifest.route_id.as_deref().is_some_and(|id| !hex(id, 32))
        || !valid_resource(&Resource {
            owner: challenge.owner.clone(),
            device: manifest.device.clone(),
            path: manifest.target.clone(),
        })
    {
        return Err("invalid route registration manifest".into());
    }
    let bytes = signed_payload(challenge, &manifest)?;
    signature::UnparsedPublicKey::new(&signature::ED25519, key)
        .verify(&bytes, proof)
        .map_err(|_| "publisher identity proof not verified")?;
    let installation =
        data_encoding::HEXLOWER.encode(digest::digest(&digest::SHA256, key).as_ref());
    // The owner must approve the specific installation as well as the route
    // manifest. Identical payloads signed by two installations have distinct
    // approval receipts.
    let receipt_bytes =
        serde_json::to_vec(&("ssmcp-route-owner-consent-v1", &installation, &bytes))?;
    Ok(VerifiedManifest {
        owner: challenge.owner.clone(),
        installation,
        receipt: data_encoding::HEXLOWER
            .encode(digest::digest(&digest::SHA256, &receipt_bytes).as_ref()),
        manifest,
    })
}

// Trusted receiver snapshot for the synthetic negotiated exchange. The
// connection identity is ephemeral and never becomes a durable route ID.
// Production must construct this only from the current authenticated live
// publisher lease, not from any client-supplied JSON fields.
#[derive(Clone, PartialEq, Eq)]
struct LeaseIdentity {
    owner: String,
    origin: String,
    connection: String,
    device: String,
}
struct LiveLease {
    identity: LeaseIdentity,
    declared_targets: BTreeMap<String, String>,
    legacy_devices: BTreeSet<String>,
}

impl LiveLease {
    fn accepts(&self, target: &str) -> bool {
        valid_subject(&self.identity.owner)
            && self.identity.origin.starts_with("https://")
            && hex(&self.identity.connection, 32)
            && explicit_device(&self.identity.device)
            && self.declared_targets.len() <= LIMIT
            && self
                .declared_targets
                .get(target)
                .is_some_and(|key| hex(key, 32))
            && self.legacy_devices.len() <= LIMIT
            && !self.legacy_devices.contains(&self.identity.device)
            && valid_resource(&Resource {
                owner: self.identity.owner.clone(),
                device: self.identity.device.clone(),
                path: target.into(),
            })
    }

    fn accepts_mount(&self, target: &str, mount_key: &str) -> bool {
        self.accepts(target)
            && self.declared_targets.get(target).map(String::as_str) == Some(mount_key)
    }
}

const CHALLENGE_TTL: u64 = 120;
const MAX_TICKETS: usize = 256;
const MAX_OWNER_TICKETS: usize = 8;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChallengeOffer {
    challenge: Challenge,
    expected_revision: u64,
    device: String,
    target: String,
}

/// Verified receipt for only that current negotiated live connection.
struct RegisteredLease {
    identity: LeaseIdentity,
    route_id: String,
    installation: String,
    mount_key: String,
}
struct AwaitingProof {
    challenge: Challenge,
    lease: LeaseIdentity,
    target: String,
    issued: u64,
    revision: u64,
}

struct AwaitingCommit {
    verified: VerifiedManifest,
    lease: LeaseIdentity,
    target: String,
    issued: u64,
    expires: u64,
}

#[derive(Default)]
struct RegistrationFlow {
    challenges: BTreeMap<String, AwaitingProof>,
    verified: BTreeMap<String, AwaitingCommit>,
}

impl RegistrationFlow {
    fn reap(&mut self, now: u64) {
        self.challenges
            .retain(|_, p| p.issued <= now && now < p.challenge.expires);
        self.verified
            .retain(|_, p| p.issued <= now && now < p.expires);
    }

    fn issue(
        &mut self,
        registry: &Registry,
        live: &LiveLease,
        target: &str,
        now: u64,
    ) -> Result<Vec<u8>> {
        self.reap(now);
        if registry.failed || !live.accepts(target) {
            return Err("publisher route lease unavailable".into());
        }
        let owner = &live.identity.owner;
        let count = self
            .challenges
            .values()
            .filter(|p| &p.lease.owner == owner)
            .count()
            + self
                .verified
                .values()
                .filter(|p| &p.lease.owner == owner)
                .count();
        if count >= MAX_OWNER_TICKETS || self.challenges.len() + self.verified.len() >= MAX_TICKETS
        {
            return Err("publisher identity challenge capacity reached".into());
        }
        let nonce = random()?;
        if self.challenges.contains_key(&nonce) || self.verified.contains_key(&nonce) {
            return Err("publisher identity challenge collision".into());
        }
        let challenge = Challenge {
            nonce: nonce.clone(),
            owner: owner.clone(),
            origin: live.identity.origin.clone(),
            expires: now
                .checked_add(CHALLENGE_TTL)
                .ok_or("challenge clock invalid")?,
            // Membership was checked against the trusted catalog above and
            // will be checked again on submit and commit. Never multiply a
            // large catalog by the number of outstanding tickets.
            legacy_devices: BTreeSet::new(),
        };
        let wire = serde_json::to_vec(&ChallengeOffer {
            challenge: challenge.clone(),
            expected_revision: registry.revision(),
            device: live.identity.device.clone(),
            target: target.into(),
        })?;
        self.challenges.insert(
            nonce,
            AwaitingProof {
                challenge,
                lease: live.identity.clone(),
                target: target.into(),
                issued: now,
                revision: registry.revision(),
            },
        );
        Ok(wire)
    }

    fn submit(
        &mut self,
        live: &LiveLease,
        nonce: &str,
        manifest: Manifest,
        key: &[u8],
        proof: &[u8],
        now: u64,
    ) -> Result<String> {
        self.reap(now);
        let ticket = self.challenges.get(nonce).ok_or("challenge unavailable")?;
        // An unrelated connection cannot consume another connection's ticket.
        if live.identity != ticket.lease {
            return Err("publisher route lease changed".into());
        }
        // Consume every actual proof attempt, including invalid signatures.
        let ticket = self
            .challenges
            .remove(nonce)
            .ok_or("challenge unavailable")?;
        if manifest.device != live.identity.device
            || manifest.target != ticket.target
            || manifest.expected_revision != ticket.revision
            || !live.accepts_mount(&ticket.target, &manifest.mount_key)
        {
            return Err("publisher route manifest changed".into());
        }
        let result = verify_manifest(&ticket.challenge, manifest, key, proof, now)?;
        let receipt = result.receipt.clone();
        if self.verified.contains_key(nonce) {
            return Err("publisher identity proof collision".into());
        }
        self.verified.insert(
            nonce.into(),
            AwaitingCommit {
                verified: result,
                lease: ticket.lease,
                target: ticket.target,
                issued: ticket.issued,
                expires: ticket.challenge.expires,
            },
        );
        Ok(receipt)
    }

    fn commit(
        &mut self,
        registry: &mut Registry,
        live: &LiveLease,
        nonce: &str,
        approval: Option<RegistrationConsent>,
        now: u64,
    ) -> Result<RegisteredLease> {
        self.reap(now);
        let ticket = self
            .verified
            .get(nonce)
            .ok_or("verified challenge unavailable")?;
        if live.identity != ticket.lease {
            return Err("publisher route lease changed".into());
        }
        // Only an explicit commit consumes a verified proof. Recheck the live
        // lease and current authoritative target catalog before durable CAS.
        let ticket = self
            .verified
            .remove(nonce)
            .ok_or("verified challenge unavailable")?;
        if !live.accepts_mount(&ticket.target, &ticket.verified.manifest.mount_key) {
            return Err("publisher route lease unavailable".into());
        }
        let installation = ticket.verified.installation.clone();
        let mount_key = ticket.verified.manifest.mount_key.clone();
        let route_id = registry.register(ticket.verified, approval)?;
        Ok(RegisteredLease {
            identity: ticket.lease,
            route_id,
            installation,
            mount_key,
        })
    }
}

/// Future constructor belongs to the existing human-confirmation flow.
/// Deliberately test-only here; do not derive it from a publisher token.
struct RegistrationConsent {
    owner: String,
    manifest_receipt: String,
}
struct RouteRetirementConsent {
    owner: String,
    route: String,
    revision: u64,
}
struct AliasConsent {
    owner: String,
    alias: String,
    route: String,
    revision: u64,
    // From the relay's trusted catalog when owner approval is confirmed.
    legacy_devices: BTreeSet<String>,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Route {
    owner: String,
    installation: String,
    mount_key: String,
    device: String,
    target: String,
    retired: bool,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    schema: u32,
    revision: u64,
    routes: BTreeMap<String, Route>,
    aliases: BTreeMap<String, BTreeMap<String, String>>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            schema: 1,
            revision: 0,
            routes: BTreeMap::new(),
            aliases: BTreeMap::new(),
        }
    }
}

impl State {
    fn validate(&self) -> bool {
        if self.schema != 1
            || self.routes.len() > LIMIT
            || self.aliases.values().map(BTreeMap::len).sum::<usize>() > LIMIT
        {
            return false;
        }
        let mut active = BTreeMap::<(&str, &str), &str>::new();
        let mut keys = BTreeSet::new();
        let mut active_targets = BTreeSet::new();
        for (id, route) in &self.routes {
            if !hex(id, 32)
                || !valid_subject(&route.owner)
                || !hex(&route.installation, 64)
                || !hex(&route.mount_key, 32)
                || !explicit_device(&route.device)
                || !valid_resource(&Resource {
                    owner: route.owner.clone(),
                    device: route.device.clone(),
                    path: route.target.clone(),
                })
                || !keys.insert((&route.owner, &route.installation, &route.mount_key))
            {
                return false;
            }
            if !route.retired
                && (!active_targets.insert((&route.owner, &route.device, &route.target))
                    || active
                        .insert((&route.owner, &route.device), &route.installation)
                        .is_some_and(|old| old != route.installation))
            {
                return false;
            }
        }
        for (owner, aliases) in &self.aliases {
            if !valid_subject(owner) || aliases.len() > 128 {
                return false;
            }
            let mut previous: Vec<&str> = vec![];
            for (alias, id) in aliases {
                if !alias_path(alias)
                    || previous.iter().any(|p| alias_overlap(p, alias))
                    || self
                        .routes
                        .get(id)
                        .is_none_or(|route| route.owner != *owner)
                    || active.contains_key(&(owner.as_str(), device_segment(alias)))
                {
                    return false;
                }
                previous.push(alias);
            }
        }
        true
    }
}

struct Registry {
    directory: File,
    _lease: File,
    root: PathBuf,
    state: State,
    failed: bool,
}

impl Registry {
    fn open(directory: &File, initialize: bool) -> Result<Self> {
        let directory = directory.try_clone()?;
        let root = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
        let lease = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(root.join("personal-route-registry.lock"))?;
        private_file(&lease)?;
        lease
            .try_lock()
            .map_err(|_| "route registry already has an active writer")?;
        let state = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(root.join(FILE))
        {
            Ok(file) => {
                private_file(&file)?;
                let mut bytes = vec![];
                file.take(MAX + 1).read_to_end(&mut bytes)?;
                if bytes.len() as u64 > MAX {
                    return Err("route registry too large".into());
                }
                serde_json::from_slice::<State>(&bytes)?
            }
            Err(error) if error.kind() == ErrorKind::NotFound && initialize => State::default(),
            Err(error) => return Err(error.into()),
        };
        if !state.validate() {
            return Err("route registry invalid".into());
        }
        Ok(Self {
            directory,
            _lease: lease,
            root,
            state,
            failed: false,
        })
    }
    fn revision(&self) -> u64 {
        self.state.revision
    }
    fn commit(&mut self, mut next: State, expected: u64) -> Result<()> {
        if self.failed || self.state.revision != expected {
            return Err("route registry changed or unavailable".into());
        }
        next.revision = expected
            .checked_add(1)
            .ok_or("route registry revision exhausted")?;
        if !next.validate() {
            return Err("route registry collision or invalid binding".into());
        }
        let bytes = serde_json::to_vec(&next)?;
        if bytes.len() as u64 > MAX {
            return Err("route registry too large".into());
        }
        let path = self.root.join(FILE);
        let tmp = self.root.join("personal-route-registry.pending");
        // Bound crash-recovery staging to one name under the exclusive writer
        // lease; never follow a symlink or remove an unrelated non-private file.
        match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(&tmp)
        {
            Ok(file) => {
                private_file(&file)?;
                drop(file);
                fs::remove_file(&tmp)?;
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => {
                self.failed = true;
                return Err(error.into());
            }
        }
        let result = (|| -> std::io::Result<()> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp, &path)?;
            self.directory.sync_all()
        })();
        if let Err(error) = result {
            let _ = fs::remove_file(tmp);
            self.failed = true;
            return Err(error.into());
        }
        self.state = next;
        Ok(())
    }
    fn register(
        &mut self,
        verified: VerifiedManifest,
        approval: Option<RegistrationConsent>,
    ) -> Result<String> {
        let m = verified.manifest;
        if self.failed || self.revision() != m.expected_revision {
            return Err("route registry changed or unavailable".into());
        }
        let mut next = self.state.clone();
        let route = Route {
            owner: verified.owner.clone(),
            installation: verified.installation,
            mount_key: m.mount_key,
            device: m.device,
            target: m.target,
            retired: false,
        };
        let id = if let Some(id) = m.route_id {
            let old = next
                .routes
                .get(&id)
                .ok_or("route registration unavailable")?;
            if old.retired
                || old.owner != route.owner
                || old.installation != route.installation
                || old.mount_key != route.mount_key
                || old.target != route.target
            {
                return Err(
                    "route identity or mount manifest changed; new owner approval required".into(),
                );
            }
            if *old == route {
                return Ok(id);
            } // idempotent reconnect; no state mutation
            id
        } else {
            let consent = approval.ok_or("new route requires owner approval")?;
            if consent.owner != verified.owner || consent.manifest_receipt != verified.receipt {
                return Err("owner registration approval mismatch".into());
            }
            let id = random()?;
            if next.routes.contains_key(&id) {
                return Err("route ID collision".into());
            }
            id
        };
        next.routes.insert(id.clone(), route);
        self.commit(next, m.expected_revision)?;
        Ok(id)
    }
    fn bind(&mut self, approval: AliasConsent) -> Result<()> {
        let mut next = self.state.clone();
        let route = next
            .routes
            .get(&approval.route)
            .ok_or("route unavailable")?;
        if route.retired
            || route.owner != approval.owner
            || !alias_path(&approval.alias)
            || approval
                .legacy_devices
                .contains(device_segment(&approval.alias))
        {
            return Err("personal alias requires an active owner route".into());
        }
        let aliases = next.aliases.entry(approval.owner).or_default();
        if aliases.contains_key(&approval.alias) {
            return Err("alias already bound; revoke before replacing".into());
        }
        aliases.insert(approval.alias, approval.route);
        self.commit(next, approval.revision)
    }
    fn unbind(&mut self, approval: AliasConsent) -> Result<()> {
        let mut next = self.state.clone();
        let aliases = next
            .aliases
            .get_mut(&approval.owner)
            .ok_or("owner alias unavailable")?;
        if aliases.get(&approval.alias) != Some(&approval.route) {
            return Err("exact owner alias binding unavailable".into());
        }
        aliases.remove(&approval.alias);
        if aliases.is_empty() {
            next.aliases.remove(&approval.owner);
        }
        self.commit(next, approval.revision)
    }
    fn retire(&mut self, approval: RouteRetirementConsent) -> Result<()> {
        let mut next = self.state.clone();
        let route = next
            .routes
            .get_mut(&approval.route)
            .filter(|route| route.owner == approval.owner && !route.retired)
            .ok_or("active owner route unavailable")?;
        route.retired = true;
        self.commit(next, approval.revision)
    }
    /// Test-only negotiated alias resolution. A current trusted publisher
    /// lease AND its receipt from the successful proof/commit are required.
    /// Caller still must recheck canonical resource access before dispatch.
    fn resolve_owner_live(
        &self,
        owner: &str,
        alias: &str,
        live: &LiveLease,
        registered: &RegisteredLease,
    ) -> Option<Resource> {
        if owner != live.identity.owner || live.identity != registered.identity {
            return None;
        }
        let id = self.state.aliases.get(owner)?.get(alias)?;
        let route = self.state.routes.get(id)?;
        if id != &registered.route_id
            || route.installation != registered.installation
            || route.mount_key != registered.mount_key
            || route.device != live.identity.device
            || !live.accepts_mount(&route.target, &route.mount_key)
        {
            return None;
        }
        self.resolve_owner(owner, alias, &live.legacy_devices)
    }

    fn resolve_owner(
        &self,
        owner: &str,
        alias: &str,
        legacy_devices: &BTreeSet<String>,
    ) -> Option<Resource> {
        if self.failed || legacy_devices.contains(device_segment(alias)) {
            return None;
        }
        let id = self.state.aliases.get(owner)?.get(alias)?;
        let route = self
            .state
            .routes
            .get(id)
            .filter(|r| !r.retired && r.owner == owner)?;
        // A routing identity is not a grant. Future reader must use existing
        // canonical ACL, publisher checks and lock policy before every operation.
        Some(Resource {
            owner: owner.into(),
            device: route.device.clone(),
            path: route.target.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::{
        rand::SystemRandom,
        signature::{Ed25519KeyPair, KeyPair},
    };
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    fn key() -> Ed25519KeyPair {
        Ed25519KeyPair::from_pkcs8(
            Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                .unwrap()
                .as_ref(),
        )
        .unwrap()
    }
    fn proof(
        key: &Ed25519KeyPair,
        owner: &str,
        device: &str,
        mount: &str,
        target: &str,
        id: Option<String>,
        revision: u64,
    ) -> VerifiedManifest {
        let c = Challenge {
            nonce: random().unwrap(),
            origin: "https://fixture.invalid".into(),
            owner: owner.into(),
            expires: 100,
            legacy_devices: BTreeSet::new(),
        };
        let m = Manifest {
            schema: 1,
            expected_revision: revision,
            route_id: id,
            mount_key: mount.into(),
            device: device.into(),
            target: target.into(),
        };
        let bytes = signed_payload(&c, &m).unwrap();
        let sig = key.sign(&bytes);
        assert!(
            verify_manifest(&c, m.clone(), key.public_key().as_ref(), sig.as_ref(), 100).is_err()
        );
        let mut wrong = m.clone();
        wrong.target = "/changed".into();
        assert!(verify_manifest(&c, wrong, key.public_key().as_ref(), sig.as_ref(), 1).is_err());
        verify_manifest(&c, m, key.public_key().as_ref(), sig.as_ref(), 1).unwrap()
    }
    fn consent(v: &VerifiedManifest) -> RegistrationConsent {
        RegistrationConsent {
            owner: v.owner.clone(),
            manifest_receipt: v.receipt.clone(),
        }
    }
    #[test]
    fn local_socket_pair_publisher_exchange_uses_explicit_wire_manifest() {
        use std::{os::unix::net::UnixStream, time::Duration};
        #[derive(Serialize, Deserialize)]
        #[serde(deny_unknown_fields)]
        struct WireProof {
            nonce: String,
            manifest: Manifest,
            public_key: Vec<u8>,
            proof: Vec<u8>,
        }
        fn send(s: &mut UnixStream, bytes: &[u8]) {
            assert!(bytes.len() <= 16 * 1024);
            s.write_all(&(bytes.len() as u32).to_be_bytes()).unwrap();
            s.write_all(bytes).unwrap();
        }
        fn recv(s: &mut UnixStream) -> Vec<u8> {
            let mut frame = [0; 4];
            s.read_exact(&mut frame).unwrap();
            let length = u32::from_be_bytes(frame) as usize;
            assert!(length <= 16 * 1024);
            let mut data = vec![0; length];
            s.read_exact(&mut data).unwrap();
            data
        }
        let path = std::env::temp_dir().join(format!("meter-route-wire-{}", random().unwrap()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let dir = File::open(&path).unwrap();
        let mut reg = Registry::open(&dir, true).unwrap();
        let source = random().unwrap();
        let live = LiveLease {
            identity: LeaseIdentity {
                owner: "42".into(),
                origin: "https://fixture.invalid".into(),
                connection: random().unwrap(),
                device: "fixture".into(),
            },
            declared_targets: BTreeMap::from([("/docs".into(), source.clone())]),
            legacy_devices: BTreeSet::from(["private-legacy-name".into()]),
        };
        let (mut receiver, mut publisher) = UnixStream::pair().unwrap();
        for stream in [&receiver, &publisher] {
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
        }
        let publisher = std::thread::spawn(move || {
            let bytes = recv(&mut publisher);
            assert!(!String::from_utf8_lossy(&bytes).contains("private-legacy-name"));
            let offer: ChallengeOffer = serde_json::from_slice(&bytes).unwrap();
            // Publisher signs only its independently expected device + declared target.
            assert_eq!(offer.device, "fixture");
            assert_eq!(offer.target, "/docs");
            assert_eq!(offer.challenge.origin, "https://fixture.invalid");
            assert_eq!(offer.challenge.owner, "42");
            let installation = key();
            let manifest = Manifest {
                schema: 1,
                expected_revision: offer.expected_revision,
                route_id: None,
                mount_key: source,
                device: offer.device,
                target: offer.target,
            };
            let proof = installation.sign(&signed_payload(&offer.challenge, &manifest).unwrap());
            let wire = WireProof {
                nonce: offer.challenge.nonce,
                manifest,
                public_key: installation.public_key().as_ref().to_vec(),
                proof: proof.as_ref().to_vec(),
            };
            send(&mut publisher, &serde_json::to_vec(&wire).unwrap());
        });
        let mut flow = RegistrationFlow::default();
        send(&mut receiver, &flow.issue(&reg, &live, "/docs", 1).unwrap());
        let proof: WireProof = serde_json::from_slice(&recv(&mut receiver)).unwrap();
        let receipt = flow
            .submit(
                &live,
                &proof.nonce,
                proof.manifest,
                &proof.public_key,
                &proof.proof,
                2,
            )
            .unwrap();
        assert_eq!(reg.revision(), 0);
        let registered = flow
            .commit(
                &mut reg,
                &live,
                &proof.nonce,
                Some(RegistrationConsent {
                    owner: "42".into(),
                    manifest_receipt: receipt,
                }),
                3,
            )
            .unwrap();
        assert!(hex(&registered.route_id, 32));
        assert_eq!(reg.revision(), 1);
        publisher.join().unwrap();
        drop(reg);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn negotiated_exchange_requires_one_shot_live_proof_and_owner_commit() {
        let path = std::env::temp_dir().join(format!("meter-route-flow-{}", random().unwrap()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let dir = File::open(&path).unwrap();
        let mut reg = Registry::open(&dir, true).unwrap();
        let install = key();
        let source = random().unwrap();
        let other = key();
        let mut flow = RegistrationFlow::default();
        let live = |device: &str| LiveLease {
            identity: LeaseIdentity {
                owner: "42".into(),
                origin: "https://fixture.invalid".into(),
                connection: random().unwrap(),
                device: device.into(),
            },
            declared_targets: BTreeMap::from([("/docs".into(), source.clone())]),
            legacy_devices: BTreeSet::new(),
        };
        let first = live("phone");
        let rogue = live("phone");
        // Publisher observes only wire challenge, then signs declared target.
        let offer = |flow: &mut RegistrationFlow, reg: &Registry, current: &LiveLease, now| {
            serde_json::from_slice::<ChallengeOffer>(
                &flow.issue(reg, current, "/docs", now).unwrap(),
            )
            .unwrap()
        };
        let packet = |offer: &ChallengeOffer, source: &str, id: Option<String>| {
            let manifest = Manifest {
                schema: 1,
                expected_revision: offer.expected_revision,
                route_id: id,
                mount_key: source.into(),
                device: offer.device.clone(),
                target: offer.target.clone(),
            };
            serde_json::from_slice::<Manifest>(&serde_json::to_vec(&manifest).unwrap()).unwrap()
        };
        let sign = |offer: &ChallengeOffer, m: &Manifest, k: &Ed25519KeyPair| {
            k.sign(&signed_payload(&offer.challenge, m).unwrap())
        };
        let allow = |receipt: String| RegistrationConsent {
            owner: "42".into(),
            manifest_receipt: receipt,
        };
        let challenge = offer(&mut flow, &reg, &first, 1);
        let nonce = &challenge.challenge.nonce;
        let m = packet(&challenge, &source, None);
        let sig = sign(&challenge, &m, &install);
        assert!(
            flow.submit(
                &rogue,
                nonce,
                m.clone(),
                install.public_key().as_ref(),
                sig.as_ref(),
                2
            )
            .is_err()
        );
        let receipt = flow
            .submit(
                &first,
                nonce,
                m.clone(),
                install.public_key().as_ref(),
                sig.as_ref(),
                2,
            )
            .unwrap();
        assert!(
            flow.submit(
                &first,
                nonce,
                m,
                install.public_key().as_ref(),
                sig.as_ref(),
                2
            )
            .is_err()
        );
        assert!(
            flow.commit(&mut reg, &rogue, nonce, Some(allow(receipt.clone())), 3)
                .is_err()
        );
        assert!(flow.commit(&mut reg, &first, nonce, None, 3).is_err());
        assert!(
            flow.commit(&mut reg, &first, nonce, Some(allow(receipt)), 3)
                .is_err()
        );
        assert_eq!(reg.revision(), 0);
        // Invalid proof consumes its own ticket; a valid retry needs a fresh challenge.
        let invalid = offer(&mut flow, &reg, &first, 3);
        let n = &invalid.challenge.nonce;
        let attempted = packet(&invalid, &source, None);
        let valid = sign(&invalid, &attempted, &install);
        assert!(
            flow.submit(
                &first,
                n,
                attempted.clone(),
                install.public_key().as_ref(),
                &[],
                3
            )
            .is_err()
        );
        assert!(
            flow.submit(
                &first,
                n,
                attempted,
                install.public_key().as_ref(),
                valid.as_ref(),
                3
            )
            .is_err()
        );
        // A real owner approval for verified packet, before expiry.
        let challenge = offer(&mut flow, &reg, &first, 4);
        let nonce = &challenge.challenge.nonce;
        let m = packet(&challenge, &source, None);
        let sig = sign(&challenge, &m, &install);
        let receipt = flow
            .submit(
                &first,
                nonce,
                m,
                install.public_key().as_ref(),
                sig.as_ref(),
                5,
            )
            .unwrap();
        let registered = flow
            .commit(&mut reg, &first, nonce, Some(allow(receipt)), 6)
            .unwrap();
        let id = registered.route_id.clone();
        let before = reg.revision();
        reg.bind(AliasConsent {
            owner: "42".into(),
            alias: "~/docs".into(),
            route: id.clone(),
            revision: before,
            legacy_devices: BTreeSet::new(),
        })
        .unwrap();
        assert!(
            reg.resolve_owner_live("42", "~/docs", &first, &registered)
                .is_some()
        );
        assert!(
            reg.resolve_owner_live("43", "~/docs", &first, &registered)
                .is_none()
        );
        assert!(
            reg.resolve_owner_live("42", "~/docs", &rogue, &registered)
                .is_none()
        );
        // The same connection must stop resolving a prior source once its
        // current declared mount key changes, even before durable retirement.
        let mut swapped = live("phone");
        swapped.identity = first.identity.clone();
        swapped
            .declared_targets
            .insert("/docs".into(), random().unwrap());
        assert!(
            reg.resolve_owner_live("42", "~/docs", &swapped, &registered)
                .is_none()
        );
        // New proof under a fresh authenticated connection can retain route ID,
        // but cannot substitute a different installation or a changed source.
        let renamed = live("renamed");
        for (key, mount) in [(&other, source.clone()), (&install, random().unwrap())] {
            let mut changed = live("renamed");
            changed.identity = renamed.identity.clone();
            changed
                .declared_targets
                .insert("/docs".into(), mount.clone());
            let challenge = offer(&mut flow, &reg, &changed, 7);
            let nonce = &challenge.challenge.nonce;
            let m = packet(&challenge, &mount, Some(id.clone()));
            let sig = sign(&challenge, &m, key);
            flow.submit(
                &changed,
                nonce,
                m,
                key.public_key().as_ref(),
                sig.as_ref(),
                8,
            )
            .unwrap();
            assert!(flow.commit(&mut reg, &changed, nonce, None, 9).is_err());
        }
        let challenge = offer(&mut flow, &reg, &renamed, 10);
        let nonce = &challenge.challenge.nonce;
        let m = packet(&challenge, &source, Some(id.clone()));
        let sig = sign(&challenge, &m, &install);
        flow.submit(
            &renamed,
            nonce,
            m.clone(),
            install.public_key().as_ref(),
            sig.as_ref(),
            11,
        )
        .unwrap();
        // Expiry is checked at commit, not just at signature verification.
        assert!(flow.commit(&mut reg, &renamed, nonce, None, 130).is_err());
        let challenge = offer(&mut flow, &reg, &renamed, 131);
        let nonce = &challenge.challenge.nonce;
        let m = packet(&challenge, &source, Some(id.clone()));
        let sig = sign(&challenge, &m, &install);
        flow.submit(
            &renamed,
            nonce,
            m.clone(),
            install.public_key().as_ref(),
            sig.as_ref(),
            132,
        )
        .unwrap();
        let mut unavailable = live("renamed");
        unavailable.identity = renamed.identity.clone();
        unavailable.declared_targets.clear();
        assert!(
            flow.commit(&mut reg, &unavailable, nonce, None, 133)
                .is_err()
        );
        // The target still exists, but its source key changed after proof.
        // A stale proof must never become a fresh receipt on that same lease.
        let challenge = offer(&mut flow, &reg, &renamed, 134);
        let nonce = &challenge.challenge.nonce;
        let m = packet(&challenge, &source, Some(id.clone()));
        let sig = sign(&challenge, &m, &install);
        flow.submit(
            &renamed,
            nonce,
            m,
            install.public_key().as_ref(),
            sig.as_ref(),
            135,
        )
        .unwrap();
        let mut swapped = live("renamed");
        swapped.identity = renamed.identity.clone();
        swapped
            .declared_targets
            .insert("/docs".into(), random().unwrap());
        let revision = reg.revision();
        assert!(flow.commit(&mut reg, &swapped, nonce, None, 136).is_err());
        assert_eq!(reg.revision(), revision);
        assert!(flow.commit(&mut reg, &renamed, nonce, None, 136).is_err());
        let challenge = offer(&mut flow, &reg, &renamed, 137);
        let nonce = &challenge.challenge.nonce;
        let m = packet(&challenge, &source, Some(id.clone()));
        let sig = sign(&challenge, &m, &install);
        flow.submit(
            &renamed,
            nonce,
            m,
            install.public_key().as_ref(),
            sig.as_ref(),
            138,
        )
        .unwrap();
        let new_lease = flow.commit(&mut reg, &renamed, nonce, None, 139).unwrap();
        assert_eq!(new_lease.route_id, id);
        assert!(
            reg.resolve_owner_live("42", "~/docs", &first, &registered)
                .is_none()
        );
        assert_eq!(
            reg.resolve_owner_live("42", "~/docs", &renamed, &new_lease)
                .unwrap()
                .device,
            "renamed"
        );
        reg.retire(RouteRetirementConsent {
            owner: "42".into(),
            route: id,
            revision: reg.revision(),
        })
        .unwrap();
        assert!(
            reg.resolve_owner_live("42", "~/docs", &renamed, &new_lease)
                .is_none()
        );
        // Expiry and per-owner bounds hold independently of network activity.
        for _ in 0..MAX_OWNER_TICKETS {
            let _ = offer(&mut flow, &reg, &first, 140);
        }
        assert!(flow.issue(&reg, &first, "/docs", 140).is_err());
        assert!(flow.issue(&reg, &first, "/docs", 260).is_ok());
        drop(reg);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn proof_rejects_legacy_device_name_and_wrong_owner_origin_or_challenge() {
        let publisher = key();
        let mut challenge = Challenge {
            nonce: random().unwrap(),
            origin: "https://fixture.invalid".into(),
            owner: "42".into(),
            expires: 100,
            legacy_devices: BTreeSet::new(),
        };
        let manifest = Manifest {
            schema: 1,
            expected_revision: 0,
            route_id: None,
            mount_key: random().unwrap(),
            device: "phone".into(),
            target: "/docs".into(),
        };
        let proof = publisher.sign(&signed_payload(&challenge, &manifest).unwrap());
        let other = key();
        let same_payload = other.sign(&signed_payload(&challenge, &manifest).unwrap());
        let first = verify_manifest(
            &challenge,
            manifest.clone(),
            publisher.public_key().as_ref(),
            proof.as_ref(),
            1,
        )
        .unwrap();
        let second = verify_manifest(
            &challenge,
            manifest.clone(),
            other.public_key().as_ref(),
            same_payload.as_ref(),
            1,
        )
        .unwrap();
        assert_ne!(first.receipt, second.receipt);
        assert_ne!(first.installation, second.installation);
        let public = publisher.public_key();
        assert!(verify_manifest(&challenge, manifest.clone(), public.as_ref(), &[], 1).is_err());
        challenge.owner = "43".into();
        assert!(
            verify_manifest(
                &challenge,
                manifest.clone(),
                public.as_ref(),
                proof.as_ref(),
                1
            )
            .is_err()
        );
        challenge.owner = "42".into();
        challenge.origin = "https://other.invalid".into();
        assert!(
            verify_manifest(
                &challenge,
                manifest.clone(),
                public.as_ref(),
                proof.as_ref(),
                1
            )
            .is_err()
        );
        challenge.origin = "https://fixture.invalid".into();
        challenge.nonce = random().unwrap();
        assert!(
            verify_manifest(
                &challenge,
                manifest.clone(),
                public.as_ref(),
                proof.as_ref(),
                1
            )
            .is_err()
        );
        challenge.legacy_devices.insert("phone".into());
        let fresh = publisher.sign(&signed_payload(&challenge, &manifest).unwrap());
        assert!(verify_manifest(&challenge, manifest, public.as_ref(), fresh.as_ref(), 1).is_err());
    }

    #[test]
    fn verified_route_persists_rename_does_not_rebind_and_owner_alias_is_exact() {
        let path = std::env::temp_dir().join(format!("meter-route-registry-{}", random().unwrap()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let dir = File::open(&path).unwrap();
        assert!(Registry::open(&dir, false).is_err());
        let install = key();
        let replacement = key();
        let mount = random().unwrap();
        let mut reg = Registry::open(&dir, true).unwrap();
        assert!(Registry::open(&dir, true).is_err());
        let make = |r| proof(&install, "42", "phone", &mount, "/docs", None, r);
        assert!(reg.register(make(0), None).is_err());
        let v = make(0);
        let approval = consent(&v);
        let id = reg.register(v, Some(approval)).unwrap();
        assert_eq!(
            fs::metadata(path.join(FILE)).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let binding = |owner: &str, alias: &str, r| AliasConsent {
            owner: owner.into(),
            alias: alias.into(),
            route: id.clone(),
            revision: r,
            legacy_devices: BTreeSet::new(),
        };
        assert!(reg.bind(binding("43", "~/photos", reg.revision())).is_err());
        assert!(reg.bind(binding("42", "~/phone", reg.revision())).is_err());
        let mut legacy = binding("42", "~/legacy-only", reg.revision());
        legacy.legacy_devices.insert("legacy-only".into());
        assert!(reg.bind(legacy).is_err());
        assert!(reg.bind(binding("42", "~/photos", 0)).is_err());
        reg.bind(binding("42", "~/photos", reg.revision())).unwrap();
        assert!(
            reg.bind(binding("42", "~/photos/nested", reg.revision()))
                .is_err()
        );
        assert_eq!(
            reg.resolve_owner("42", "~/photos", &BTreeSet::new())
                .unwrap()
                .device,
            "phone"
        );
        assert!(
            reg.resolve_owner("43", "~/photos", &BTreeSet::new())
                .is_none()
        );
        assert!(
            reg.resolve_owner("42", "~/photos", &BTreeSet::from(["photos".into()]))
                .is_none()
        );
        let revision = reg.revision();
        drop(reg);
        let mut reg = Registry::open(&dir, false).unwrap();
        assert_eq!(reg.revision(), revision);
        let wrong = proof(
            &replacement,
            "42",
            "phone",
            &mount,
            "/docs",
            Some(id.clone()),
            revision,
        );
        assert!(reg.register(wrong, None).is_err());
        let wrong_target = proof(
            &install,
            "42",
            "phone",
            &mount,
            "/other",
            Some(id.clone()),
            revision,
        );
        assert!(reg.register(wrong_target, None).is_err());
        let renamed = proof(
            &install,
            "42",
            "renamed",
            &mount,
            "/docs",
            Some(id.clone()),
            revision,
        );
        assert_eq!(reg.register(renamed, None).unwrap(), id);
        assert_eq!(
            reg.resolve_owner("42", "~/photos", &BTreeSet::new())
                .unwrap()
                .device,
            "renamed"
        );
        // A changed source key cannot register a second active identity at the
        // same canonical target, even for the same installation.
        let changed_mount = random().unwrap();
        let same_install_replacement = proof(
            &install,
            "42",
            "renamed",
            &changed_mount,
            "/docs",
            None,
            reg.revision(),
        );
        let permit = consent(&same_install_replacement);
        let before = reg.revision();
        assert!(
            reg.register(same_install_replacement, Some(permit))
                .is_err()
        );
        assert_eq!(reg.revision(), before);
        let duplicate = proof(
            &replacement,
            "42",
            "renamed",
            &random().unwrap(),
            "/docs",
            None,
            reg.revision(),
        );
        let permit = consent(&duplicate);
        assert!(reg.register(duplicate, Some(permit)).is_err());
        assert!(
            reg.retire(RouteRetirementConsent {
                owner: "43".into(),
                route: id.clone(),
                revision: reg.revision()
            })
            .is_err()
        );
        reg.retire(RouteRetirementConsent {
            owner: "42".into(),
            route: id.clone(),
            revision: reg.revision(),
        })
        .unwrap();
        assert!(
            reg.resolve_owner("42", "~/photos", &BTreeSet::new())
                .is_none()
        );
        let newer = proof(
            &install,
            "42",
            "renamed",
            &changed_mount,
            "/docs",
            None,
            reg.revision(),
        );
        let permit = consent(&newer);
        let new_id = reg.register(newer, Some(permit)).unwrap();
        assert_ne!(new_id, id);
        assert!(
            reg.resolve_owner("42", "~/photos", &BTreeSet::new())
                .is_none()
        );
        drop(reg);
        assert!(
            Registry::open(&dir, false)
                .unwrap()
                .resolve_owner("42", "~/photos", &BTreeSet::new())
                .is_none()
        );
        let mut reg = Registry::open(&dir, false).unwrap();
        assert!(
            reg.unbind(binding("43", "~/photos", reg.revision()))
                .is_err()
        );
        assert!(reg.unbind(binding("42", "~/photos", 0)).is_err());
        reg.unbind(binding("42", "~/photos", reg.revision()))
            .unwrap();
        reg.bind(AliasConsent {
            owner: "42".into(),
            alias: "~/photos".into(),
            route: new_id,
            revision: reg.revision(),
            legacy_devices: BTreeSet::new(),
        })
        .unwrap();
        assert_eq!(
            reg.resolve_owner("42", "~/photos", &BTreeSet::new())
                .unwrap()
                .device,
            "renamed"
        );
        drop(reg);
        fs::remove_dir_all(path).unwrap();
    }
}
