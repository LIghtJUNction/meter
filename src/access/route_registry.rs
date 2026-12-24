//! Storage and identity contract fixture only; no network endpoint or production flag.
//! A verified publisher manifest and an explicit owner approval are distinct
//! prerequisites. Existing OAuth publisher credentials alone cannot create routes.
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
#[derive(Serialize)]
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
#[derive(Clone, Serialize)]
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
        let tmp = self.root.join(format!(".personal-route-{}.tmp", random()?));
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
