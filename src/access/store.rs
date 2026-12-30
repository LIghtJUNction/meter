//! Persistent resource permissions and session-scoped password unlocks.
//!
//! Callers pass canonical resource paths without receiver namespaces. Human
//! confirmation and authenticated identities are checked by the HTTP layer;
//! mutations also check resource ownership and the expected store revision here.

use super::sharing::Export;
use ring::pbkdf2;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::num::NonZeroU32;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

const MAX_FILE_SIZE: usize = 16 * 1024 * 1024;
const MAX_RULES: usize = 10_000;
const MAX_MEMBERS: usize = 128;
const MAX_SESSIONS: usize = 4096;
const PASSWORD_ITERATIONS: u32 = 600_000;
const UNLOCK_SECONDS: u64 = 30 * 60;
const ATTEMPT_WINDOW: u64 = 60;
const MAX_ATTEMPTS: u8 = 5;

pub const READ: u8 = 4;
pub const WRITE: u8 = 2;
pub const EXECUTE: u8 = 1;
pub const PERMISSION_VERSION: u8 = 2;

fn legacy_permission_version() -> u8 {
    1
}

fn unrestricted_grant_mask() -> u8 {
    7
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resource {
    pub owner: String,
    pub device: String,
    pub path: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    List,
    Read,
    Traverse,
    Write,
    /// The resource is the directory in which an entry will be created.
    Create,
    Exec,
    /// Permission-aware metadata, including a visible lock indicator.
    Inspect,
}

#[derive(Clone, Debug, Serialize)]
pub struct Decision {
    pub allowed: bool,
    pub locked: Option<Resource>,
    pub reason: String,
    pub mode: u16,
    pub read_only: bool,
    /// Effective rw/search bits for this actor; file execution is separate.
    pub permissions: u8,
    /// Legacy directory-search grants never silently become executable files.
    pub exec_allowed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub subject: String,
    pub permissions: u8,
    /// Zero means no expiry.
    pub expires_at: u64,
    #[serde(default = "legacy_permission_version")]
    pub permission_version: u8,
}

/// Safe to return to an authenticated owner; password material is omitted.
#[derive(Clone, Debug, Serialize)]
pub struct PolicyView {
    pub mode: u16,
    pub group: Vec<String>,
    pub permission_version: u8,
    pub grants: Vec<Grant>,
    /// Whether this exact resource has its own password lock.
    pub locked: bool,
    /// The global revision used when freezing human action requests.
    pub version: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyChange {
    pub mode: Option<u16>,
    pub group: Option<Vec<String>>,
}

// These types deliberately have no Debug implementation. Only the private disk
// representation serializes password derivation material.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Password {
    salt: [u8; 16],
    hash: [u8; 32],
    iterations: u32,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    mode: u16,
    group: Vec<String>,
    // Retained only to load old policies without deleting or broadening them.
    read_only: bool,
    #[serde(default = "legacy_permission_version")]
    permission_version: u8,
    #[serde(default = "unrestricted_grant_mask")]
    grant_mask: u8,
    grants: Vec<Grant>,
    password: Option<Password>,
    version: u64,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            mode: 0o700,
            group: Vec::new(),
            read_only: false,
            permission_version: PERMISSION_VERSION,
            grant_mask: 7,
            grants: Vec::new(),
            password: None,
            version: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ExportDenial {
    Invalid,
    Expired,
    OutOfScope,
    KindConflict,
    Locked,
    Forbidden,
}

#[derive(Clone, Default)]
struct State {
    revision: u64,
    visible: BTreeSet<String>,
    rules: BTreeMap<Resource, Policy>,
    exports: BTreeMap<String, Export>,
    retired: BTreeMap<String, (String, u64)>,
    revoked_exports: BTreeMap<String, u64>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DiskState {
    schema: u32,
    revision: u64,
    visible: BTreeSet<String>,
    rules: Vec<Rule>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    exports: BTreeMap<String, Export>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    retired: BTreeMap<String, (String, u64)>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    revoked_exports: BTreeMap<String, u64>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    resource: Resource,
    policy: Policy,
}

#[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
struct UnlockKey {
    actor: String,
    client: String,
    resource: Resource,
}

struct Unlock {
    policy_version: u64,
    expires_at: u64,
}

struct Attempts {
    started_at: u64,
    count: u8,
}

pub struct Store {
    directory: File,
    state: State,
    unlocks: BTreeMap<UnlockKey, Unlock>,
    attempts: BTreeMap<(String, Resource), Attempts>,
    /// A persistence failure requires reopening the store before more access.
    failed: bool,
}

fn invalid(message: &str) -> Box<dyn std::error::Error + Send + Sync> {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, message).into()
}

fn valid_subject(value: &str) -> bool {
    !value.is_empty() && value.len() <= 512 && !value.chars().any(char::is_control)
}

pub(super) fn valid_resource(resource: &Resource) -> bool {
    if !valid_subject(&resource.owner)
        || resource.device.is_empty()
        || resource.device.len() > 64
        || !resource
            .device
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        || resource.path.len() > 4096
        || !resource.path.starts_with('/')
        || resource.path.contains('\\')
        || resource.path.chars().any(char::is_control)
    {
        return false;
    }
    if resource.path == "/" {
        return true;
    }
    let mut components = resource.path[1..].split('/');
    let Some(first) = components.next() else {
        return false;
    };
    !first.starts_with('_')
        && !first.is_empty()
        && first != "."
        && first != ".."
        && components.all(|part| !part.is_empty() && part != "." && part != "..")
}

fn same_namespace(left: &Resource, right: &Resource) -> bool {
    left.owner == right.owner && left.device == right.device
}

fn contains_path(parent: &str, child: &str) -> bool {
    parent == child
        || parent == "/"
        || child
            .strip_prefix(parent)
            .is_some_and(|suffix| suffix.starts_with('/'))
}

fn ancestors(resource: &Resource) -> Vec<Resource> {
    let mut paths = vec!["/".to_owned()];
    if resource.path != "/" {
        for (index, byte) in resource.path.bytes().enumerate().skip(1) {
            if byte == b'/' {
                paths.push(resource.path[..index].to_owned());
            }
        }
        paths.push(resource.path.clone());
    }
    paths
        .into_iter()
        .map(|path| Resource {
            owner: resource.owner.clone(),
            device: resource.device.clone(),
            path,
        })
        .collect()
}

fn active(grant: &Grant, now: u64) -> bool {
    grant.permissions != 0 && (grant.expires_at == 0 || grant.expires_at > now)
}

fn class_permissions(policy: &Policy, actor: &str, owner: &str) -> u8 {
    let shift = if actor == owner {
        6
    } else if policy.group.iter().any(|member| member == actor) {
        3
    } else {
        0
    };
    ((policy.mode >> shift) & 7) as u8
}

impl Store {
    pub fn open(directory: &File) -> crate::Result<Self> {
        if !directory.metadata()?.is_dir() {
            return Err(invalid("access store directory is not a directory"));
        }
        let directory = directory.try_clone()?;
        let path = PathBuf::from(format!(
            "/proc/self/fd/{}/access.json",
            directory.as_raw_fd()
        ));
        let state = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(path)
        {
            Ok(file) => {
                crate::private_file(&file)?;
                if !file.metadata()?.is_file() || file.metadata()?.len() > MAX_FILE_SIZE as u64 {
                    return Err(invalid("invalid access store file"));
                }
                let mut bytes = Vec::new();
                file.take(MAX_FILE_SIZE as u64 + 1)
                    .read_to_end(&mut bytes)?;
                if bytes.len() > MAX_FILE_SIZE {
                    return Err(invalid("access store exceeds size limit"));
                }
                let disk: DiskState = serde_json::from_slice(&bytes)?;
                if !matches!(disk.schema, 1 | 2)
                    || disk.rules.len() > MAX_RULES
                    || disk.visible.len() > MAX_RULES
                {
                    return Err(invalid("unsupported or oversized access store"));
                }
                if disk.retired.len() > 2 * MAX_RULES
                    || disk.retired.iter().any(|(key, (origin, _))| {
                        !super::valid_id(key) || !super::snapshot::digest(origin)
                    })
                    || disk.exports.values().any(|e| {
                        e.object
                            .as_ref()
                            .is_some_and(|o| disk.retired.contains_key(&o.key))
                    })
                    || disk.exports.len() > MAX_RULES
                    || disk.exports.iter().any(|(id, link)| {
                        !super::valid_id(id) || !valid_resource(&link.root) || !link.valid()
                    })
                    || disk.revoked_exports.len() > MAX_RULES
                    || disk.revoked_exports.keys().any(|id| !super::valid_id(id))
                {
                    return Err(invalid("invalid file share"));
                }
                let mut state = State {
                    exports: disk.exports,
                    retired: disk.retired,
                    revoked_exports: disk.revoked_exports,
                    revision: disk.revision,
                    visible: disk.visible,
                    rules: BTreeMap::new(),
                };
                if state.visible.iter().any(|subject| !valid_subject(subject)) {
                    return Err(invalid("invalid visible account"));
                }
                for rule in disk.rules {
                    validate_policy(&rule.resource, &rule.policy, disk.revision)?;
                    if state.rules.insert(rule.resource, rule.policy).is_some() {
                        return Err(invalid("duplicate access rule"));
                    }
                }
                state
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => State::default(),
            Err(error) => return Err(error.into()),
        };
        Ok(Self {
            directory,
            state,
            unlocks: BTreeMap::new(),
            attempts: BTreeMap::new(),
            failed: false,
        })
    }

    pub(super) fn exports(&self) -> &BTreeMap<String, Export> {
        &self.state.exports
    }

    pub(super) fn is_revoked_export(&self, id: &str) -> bool {
        self.state.revoked_exports.contains_key(id)
    }

    pub(super) fn stage_object(&mut self, object: &super::snapshot::Object) -> crate::Result<()> {
        let mut next = self.state.clone();
        if next.retired.len() >= MAX_RULES
            || next
                .exports
                .values()
                .any(|e| e.object.as_ref().is_some_and(|o| o.key == object.key))
            || next
                .retired
                // Delay cleanup of uncommitted PUTs so a late write cannot
                // race an immediate DELETE after a timeout or restart.
                .insert(
                    object.key.clone(),
                    (object.store.clone(), crate::commerce::now() + 600),
                )
                .is_some()
        {
            return Err(invalid("snapshot cleanup pending"));
        }
        self.commit(next)?;
        Ok(())
    }

    pub(super) fn retired_objects(
        &mut self,
        origin: &str,
        deleted: impl Fn(&str) -> bool,
    ) -> crate::Result<Vec<String>> {
        if self.failed {
            return Err(invalid("access store unavailable"));
        }
        let retire = |x: &Export| x.object.is_some() && (!x.active() || deleted(&x.root.owner));
        if self.state.exports.values().any(retire) {
            let mut next = self.state.clone();
            next.exports.retain(|_, x| !retire(x));
            self.commit(next)?;
        }
        Ok(self
            .state
            .retired
            .iter()
            .filter(|(_, (store, after))| {
                store.as_str() == origin && *after <= crate::commerce::now()
            })
            .map(|(key, _)| key.clone())
            .collect())
    }

    pub(super) fn forget_objects(&mut self, keys: &[String]) -> crate::Result<()> {
        let mut next = self.state.clone();
        for key in keys {
            next.retired.remove(key);
        }
        self.commit(next)?;
        Ok(())
    }

    pub(super) fn change_export(
        &mut self,
        actor: &str,
        root: &Resource,
        revision: u64,
        id: &str,
        link: Option<Export>,
    ) -> crate::Result<()> {
        self.owned(actor, root, revision)?;
        let mut next = self.state.clone();
        next.revision = revision.checked_add(1).ok_or("access revision exhausted")?;
        if let Some(link) = link {
            if &link.root != root
                || !super::valid_id(id)
                || !link.valid()
                || !self.export_allowed(&link, root, link.directory)
            {
                return Err(invalid("resource unavailable for sharing"));
            }
            if let Some(obj) = &link.object
                && next.retired.remove(&obj.key).map(|v| v.0).as_ref() != Some(&obj.store)
            {
                return Err(invalid("snapshot not staged"));
            }
            next.exports.retain(|_, x| {
                x.active()
                    && !(x.root == *root && link.subject.is_some() && x.subject == link.subject)
            });
            next.revoked_exports.remove(id);
            if next.exports.len() >= MAX_RULES
                || next
                    .exports
                    .values()
                    .filter(|x| x.root.owner == actor)
                    .count()
                    >= MAX_MEMBERS
                || next.exports.insert(id.to_owned(), link).is_some()
            {
                return Err(invalid("share limit reached"));
            }
        } else if next.exports.remove(id).is_none_or(|x| x.root != *root) {
            return Err(invalid("no matching share"));
        } else {
            if next.revoked_exports.len() >= MAX_RULES
                && let Some(oldest) = next
                    .revoked_exports
                    .iter()
                    .min_by_key(|(_, ts)| *ts)
                    .map(|(key, _)| key.clone())
            {
                next.revoked_exports.remove(&oldest);
            }
            next.revoked_exports
                .insert(id.to_owned(), crate::commerce::now());
        }
        self.commit(next)?;
        Ok(())
    }

    pub(super) fn export_allowed(&self, link: &Export, target: &Resource, directory: bool) -> bool {
        self.check_export(link, target, directory).is_ok()
    }

    pub(super) fn check_export(
        &self,
        link: &Export,
        target: &Resource,
        directory: bool,
    ) -> std::result::Result<(), ExportDenial> {
        if !link.valid() {
            return Err(ExportDenial::Invalid);
        }
        if !link.active() {
            return Err(ExportDenial::Expired);
        }
        if !same_namespace(&link.root, target) || !contains_path(&link.root.path, &target.path) {
            return Err(ExportDenial::OutOfScope);
        }
        if (link.root == *target && directory != link.directory)
            || (!link.directory && target != &link.root)
        {
            return Err(ExportDenial::KindConflict);
        }
        // Active grants never inherit down a directory. The owner must retain
        // the corresponding permission at use time, including parent access
        // for atomic file replacement. No create right is delegated to peers.
        if link.rights() == "--x" {
            if target != &link.root || directory {
                return Err(ExportDenial::KindConflict);
            }
            let decision = self.check(&target.owner, "external-share", target, Operation::Exec);
            if decision.locked.is_some() {
                return Err(ExportDenial::Locked);
            }
            if !decision.allowed || !decision.exec_allowed {
                return Err(ExportDenial::Forbidden);
            }
            return Ok(());
        }
        if link.rights() == "rw-" {
            if target != &link.root || directory {
                return Err(ExportDenial::KindConflict);
            }
            let Some((base, _)) = target.path.rsplit_once('/') else {
                return Err(ExportDenial::OutOfScope);
            };
            let parent = Resource {
                path: if base.is_empty() {
                    "/".into()
                } else {
                    base.into()
                },
                ..target.clone()
            };
            for (node, op) in [(target, Operation::Write), (&parent, Operation::Create)] {
                let d = self.check(&target.owner, "external-share", node, op);
                if d.locked.is_some() {
                    return Err(ExportDenial::Locked);
                }
                if !d.allowed {
                    return Err(ExportDenial::Forbidden);
                }
            }
        }
        let decision = self.check(
            &target.owner,
            "external-share",
            target,
            if directory {
                Operation::List
            } else {
                Operation::Read
            },
        );
        if decision.locked.is_some() {
            return Err(ExportDenial::Locked);
        }
        if !decision.allowed
            || decision.permissions & 4 == 0
            || (directory && decision.permissions & 1 == 0)
        {
            return Err(ExportDenial::Forbidden);
        }
        // A separately restricted descendant must never inherit a broader directory export.
        let allowed = ancestors(target)
            .iter()
            .filter(|r| r.path != link.root.path && contains_path(&link.root.path, &r.path))
            .all(|r| {
                let required = if r == target && !directory {
                    READ
                } else {
                    READ | EXECUTE
                };
                self.state
                    .rules
                    .get(r)
                    .is_none_or(|p| p.grant_mask & required == required)
            });
        if !allowed {
            return Err(ExportDenial::Forbidden);
        }
        Ok(())
    }

    /// List only the authenticated owner's explicit grants. Bounded, ordered
    /// projection of the authoritative store; never inherited or invented grants.
    pub(super) fn owner_grants(
        &self,
        owner: &str,
        offset: usize,
        limit: usize,
        now: u64,
    ) -> crate::Result<(Vec<(Resource, Grant)>, bool)> {
        if self.failed || !valid_subject(owner) {
            return Err(invalid("access store unavailable"));
        }
        let mut rows = self
            .state
            .rules
            .iter()
            .filter(|(resource, _)| resource.owner == owner)
            .flat_map(|(resource, policy)| {
                policy
                    .grants
                    .iter()
                    .filter(move |grant| active(grant, now))
                    .map(move |grant| (resource, grant))
            })
            .skip(offset)
            .take(limit + 1)
            .map(|(resource, grant)| (resource.clone(), grant.clone()))
            .collect::<Vec<_>>();
        let more = rows.len() > limit;
        rows.truncate(limit);
        Ok((rows, more))
    }

    pub fn revision(&self) -> u64 {
        self.state.revision
    }

    pub fn visible(&self, subject: &str) -> bool {
        !self.failed && self.state.visible.contains(subject)
    }

    pub fn view(&self, resource: &Resource) -> PolicyView {
        let policy = self
            .state
            .rules
            .get(resource)
            .cloned()
            .unwrap_or_else(|| self.inherited_policy(resource));
        PolicyView {
            mode: policy.mode,
            group: policy.group,
            permission_version: policy.permission_version,
            grants: policy.grants,
            locked: policy.password.is_some(),
            version: self.state.revision,
        }
    }

    fn inherited_policy(&self, resource: &Resource) -> Policy {
        let mut inherited = Policy::default();
        if !valid_resource(resource) {
            return inherited;
        }
        for ancestor in ancestors(resource) {
            if ancestor == *resource {
                break;
            }
            if let Some(policy) = self.state.rules.get(&ancestor) {
                inherited.mode = policy.mode;
                inherited.group = policy.group.clone();
                inherited.permission_version = policy.permission_version;
                inherited.grant_mask = policy.grant_mask;
            }
        }
        // Passwords, shares, and read-only limits remain on their original
        // ancestors and are enforced there on every check.
        inherited
    }

    /// Every actual operation, including execution in resumed sessions, must use this
    /// method. Inspect exposes only metadata: it may return allowed with a lock.
    pub fn check(
        &self,
        actor: &str,
        client: &str,
        resource: &Resource,
        operation: Operation,
    ) -> Decision {
        let deny = |reason: &str| Decision {
            allowed: false,
            locked: None,
            reason: reason.to_owned(),
            mode: 0o700,
            read_only: false,
            permissions: 0,
            exec_allowed: false,
        };
        if self.failed {
            return deny("access store unavailable");
        }
        if !valid_subject(actor) || !valid_resource(resource) {
            return deny("invalid resource or identity");
        }
        let now = crate::commerce::now();
        let path = ancestors(resource);
        let default = Policy::default();
        let mut policy = &default;
        let mut inherited_grant = 0u8;
        let mut executable_grant = 0u8;
        let mut read_only = false;
        let mut first_lock = None;
        let scaffold = self.has_descendant_grant(actor, resource, now);
        let mut traversal = true;
        let mut parent_name_access = false;

        for (index, ancestor) in path.iter().enumerate() {
            if let Some(explicit) = self.state.rules.get(ancestor) {
                policy = explicit;
                read_only |= explicit.read_only;
                for grant in &explicit.grants {
                    if grant.subject == actor && active(grant, now) {
                        inherited_grant |= grant.permissions;
                        if grant.permission_version == PERMISSION_VERSION {
                            executable_grant |= grant.permissions;
                        }
                    }
                }
                if explicit.password.is_some()
                    && first_lock.is_none()
                    && !self.is_unlocked(actor, client, ancestor, explicit.version, now)
                {
                    first_lock = Some(ancestor.clone());
                }
            }
            let permissions = class_permissions(policy, actor, &resource.owner)
                | (inherited_grant & policy.grant_mask);
            // A real directory read permission exposes immediate child names even
            // without search permission. Synthetic shared-path ancestors do not.
            if index + 2 == path.len() {
                parent_name_access = traversal && permissions & READ != 0 && first_lock.is_none();
            }
            if index + 1 < path.len()
                && permissions & EXECUTE == 0
                && !self.is_scaffold_ancestor(actor, ancestor, resource, now)
            {
                traversal = false;
            }
        }

        let permissions = class_permissions(policy, actor, &resource.owner)
            | (inherited_grant & policy.grant_mask);
        let executable = (if policy.permission_version == PERMISSION_VERSION {
            class_permissions(policy, actor, &resource.owner)
        } else {
            0
        }) | (executable_grant & policy.grant_mask);
        let can_scaffold = scaffold
            && matches!(
                operation,
                Operation::List | Operation::Traverse | Operation::Inspect
            );
        let target_allowed = can_scaffold
            || match operation {
                Operation::List => permissions & (READ | EXECUTE) == (READ | EXECUTE),
                Operation::Read => permissions & READ != 0,
                Operation::Traverse => permissions & EXECUTE != 0,
                Operation::Write => permissions & WRITE != 0,
                Operation::Create => permissions & (WRITE | EXECUTE) == (WRITE | EXECUTE),
                Operation::Exec => executable & EXECUTE != 0,
                Operation::Inspect => actor == resource.owner || permissions != 0,
            };
        let mut result = Decision {
            allowed: false,
            locked: None,
            reason: "permission denied".to_owned(),
            mode: policy.mode,
            read_only,
            permissions: if traversal && first_lock.is_none() {
                permissions & if read_only { !WRITE } else { 7 }
            } else {
                0
            },
            exec_allowed: traversal && first_lock.is_none() && executable & EXECUTE != 0,
        };
        if !traversal || !target_allowed {
            if operation == Operation::Inspect && parent_name_access {
                result.allowed = true;
                result.locked = first_lock;
                result.reason = "name_only".to_owned();
            }
            return result;
        }
        // Do not reveal password-protected ancestors to identities with no access.
        result.locked = first_lock;
        if read_only && matches!(operation, Operation::Write | Operation::Create) {
            result.reason = "read-only mount".to_owned();
        } else if result.locked.is_some() && operation != Operation::Inspect {
            result.reason = "human unlock required".to_owned();
        } else {
            result.allowed = true;
            result.reason = if can_scaffold {
                "shared path scaffold".to_owned()
            } else {
                "allowed".to_owned()
            };
        }
        result
    }

    fn has_descendant_grant(&self, actor: &str, resource: &Resource, now: u64) -> bool {
        self.state.rules.iter().any(|(candidate, policy)| {
            same_namespace(resource, candidate)
                && candidate.path != resource.path
                && contains_path(&resource.path, &candidate.path)
                && policy
                    .grants
                    .iter()
                    .any(|grant| grant.subject == actor && active(grant, now))
        })
    }

    fn is_scaffold_ancestor(
        &self,
        actor: &str,
        ancestor: &Resource,
        target: &Resource,
        now: u64,
    ) -> bool {
        self.state.rules.iter().any(|(candidate, policy)| {
            same_namespace(ancestor, candidate)
                && ancestor.path != candidate.path
                && contains_path(&ancestor.path, &candidate.path)
                && (contains_path(&candidate.path, &target.path)
                    || contains_path(&target.path, &candidate.path))
                && policy
                    .grants
                    .iter()
                    .any(|grant| grant.subject == actor && active(grant, now))
        })
    }

    fn is_unlocked(
        &self,
        actor: &str,
        client: &str,
        resource: &Resource,
        version: u64,
        now: u64,
    ) -> bool {
        self.unlocks
            .get(&UnlockKey {
                actor: actor.to_owned(),
                client: client.to_owned(),
                resource: resource.clone(),
            })
            .is_some_and(|unlock| unlock.policy_version == version && unlock.expires_at > now)
    }

    fn expected(&self, expected: u64) -> crate::Result<()> {
        if self.failed {
            return Err(invalid("access store unavailable"));
        }
        if expected != self.state.revision {
            return Err(invalid(
                "resource permissions changed; create a new confirmation request",
            ));
        }
        Ok(())
    }

    fn owned(&self, actor: &str, resource: &Resource, expected: u64) -> crate::Result<()> {
        self.expected(expected)?;
        if !valid_resource(resource) || actor != resource.owner {
            return Err(invalid("only the resource owner can change access"));
        }
        Ok(())
    }

    fn modify<F>(
        &mut self,
        actor: &str,
        resource: &Resource,
        expected: u64,
        change: F,
    ) -> crate::Result<u64>
    where
        F: FnOnce(&mut Policy) -> crate::Result<()>,
    {
        self.owned(actor, resource, expected)?;
        let initial = self.inherited_policy(resource);
        let mut next = self.state.clone();
        next.revision = next
            .revision
            .checked_add(1)
            .ok_or_else(|| invalid("access revision exhausted"))?;
        let policy = next.rules.entry(resource.clone()).or_insert(initial);
        change(policy)?;
        policy.version = next.revision;
        validate_policy(resource, policy, next.revision)?;
        if next.rules.len() > MAX_RULES {
            return Err(invalid("access rule limit reached"));
        }
        self.commit(next)
    }

    pub fn update(
        &mut self,
        actor: &str,
        resource: &Resource,
        change: PolicyChange,
        expected: u64,
    ) -> crate::Result<u64> {
        self.modify(actor, resource, expected, |policy| {
            if let Some(mode) = change.mode {
                policy.mode = mode;
                policy.permission_version = PERMISSION_VERSION;
                policy.grant_mask = ((mode >> 3) & 7) as u8;
                policy.read_only = false;
            }
            if let Some(group) = change.group {
                policy.group = group;
            }
            Ok(())
        })
    }

    pub(super) fn shares<'a>(
        &'a self,
        actor: &'a str,
    ) -> impl Iterator<Item = (&'a Resource, &'a Grant)> {
        let clock = crate::commerce::now();
        self.state.rules.iter().flat_map(move |(r, p)| {
            p.grants
                .iter()
                .filter(move |g| {
                    !self.failed && (r.owner == actor || g.subject == actor) && active(g, clock)
                })
                .map(move |g| (r, g))
        })
    }

    pub fn grant(
        &mut self,
        actor: &str,
        resource: &Resource,
        grant: Grant,
        expected: u64,
    ) -> crate::Result<u64> {
        self.grant_many(actor, std::slice::from_ref(resource), grant, expected)
    }

    // A subset selected on the approval form must commit together.
    pub(super) fn grant_many(
        &mut self,
        actor: &str,
        resources: &[Resource],
        mut grant: Grant,
        expected: u64,
    ) -> crate::Result<u64> {
        if resources.is_empty()
            || resources.len() > 12
            || !valid_subject(&grant.subject)
            || !(1..=7).contains(&grant.permissions)
            || !matches!(grant.permission_version, 1 | PERMISSION_VERSION)
            || (grant.expires_at != 0 && grant.expires_at <= crate::commerce::now())
        {
            return Err(invalid("invalid grant subject, permissions or expiry"));
        }
        grant.permission_version = PERMISSION_VERSION;
        let mut next = self.state.clone();
        next.revision = expected
            .checked_add(1)
            .ok_or_else(|| invalid("access revision exhausted"))?;
        for resource in resources {
            self.owned(actor, resource, expected)?;
            let policy = next
                .rules
                .entry(resource.clone())
                .or_insert_with(|| self.inherited_policy(resource));
            policy.grant_mask |= grant.permissions;
            policy
                .grants
                .retain(|existing| existing.subject != grant.subject);
            policy.grants.push(grant.clone());
            policy
                .grants
                .sort_by(|left, right| left.subject.cmp(&right.subject));
            policy.version = next.revision;
            validate_policy(resource, policy, next.revision)?;
        }
        if next.rules.len() > MAX_RULES {
            return Err(invalid("access rule limit reached"));
        }
        self.commit(next)
    }

    pub fn revoke(
        &mut self,
        actor: &str,
        resource: &Resource,
        subject: &str,
        expected: u64,
    ) -> crate::Result<u64> {
        self.modify(actor, resource, expected, |policy| {
            if !policy.grants.iter().any(|grant| grant.subject == subject) {
                return Err(invalid("resource has no matching access grant"));
            }
            policy.grants.retain(|grant| grant.subject != subject);
            Ok(())
        })
    }

    pub fn set_visibility(
        &mut self,
        actor: &str,
        subject: &str,
        visible: bool,
        expected: u64,
    ) -> crate::Result<u64> {
        self.expected(expected)?;
        if actor != subject || !valid_subject(subject) {
            return Err(invalid("only the account owner can change visibility"));
        }
        let mut next = self.state.clone();
        next.revision = next
            .revision
            .checked_add(1)
            .ok_or_else(|| invalid("access revision exhausted"))?;
        if visible {
            next.visible.insert(subject.to_owned());
        } else {
            next.visible.remove(subject);
        }
        if next.visible.len() > MAX_RULES {
            return Err(invalid("visible account limit reached"));
        }
        self.commit(next)
    }

    pub fn set_password(
        &mut self,
        actor: &str,
        resource: &Resource,
        new_password: &str,
        expected: u64,
    ) -> crate::Result<u64> {
        self.owned(actor, resource, expected)?;
        if self
            .state
            .rules
            .get(resource)
            .is_some_and(|policy| policy.password.is_some())
        {
            return Err(invalid(
                "resource already has a password; change or reset it",
            ));
        }
        let password = derive_password(new_password)?;
        self.modify(actor, resource, expected, |policy| {
            policy.password = Some(password);
            Ok(())
        })
    }

    pub fn change_password(
        &mut self,
        actor: &str,
        resource: &Resource,
        old_password: &str,
        new_password: &str,
        expected: u64,
    ) -> crate::Result<u64> {
        self.owned(actor, resource, expected)?;
        self.verify_password(actor, resource, old_password)?;
        let password = derive_password(new_password)?;
        self.modify(actor, resource, expected, |policy| {
            policy.password = Some(password);
            Ok(())
        })
    }

    pub fn reset_password(
        &mut self,
        actor: &str,
        resource: &Resource,
        new_password: &str,
        expected: u64,
    ) -> crate::Result<u64> {
        self.owned(actor, resource, expected)?;
        if !self
            .state
            .rules
            .get(resource)
            .is_some_and(|policy| policy.password.is_some())
        {
            return Err(invalid("resource has no password lock"));
        }
        let password = derive_password(new_password)?;
        self.modify(actor, resource, expected, |policy| {
            policy.password = Some(password);
            Ok(())
        })
    }

    pub fn remove_password(
        &mut self,
        actor: &str,
        resource: &Resource,
        expected: u64,
    ) -> crate::Result<u64> {
        self.modify(actor, resource, expected, |policy| {
            if policy.password.take().is_none() {
                return Err(invalid("resource has no password lock"));
            }
            Ok(())
        })
    }

    pub fn unlock(
        &mut self,
        actor: &str,
        client: &str,
        resource: &Resource,
        password: &str,
    ) -> crate::Result<()> {
        let decision = self.check(actor, client, resource, Operation::Inspect);
        if !valid_subject(client) || !decision.allowed || decision.reason == "name_only" {
            return Err(invalid("permission denied"));
        }
        self.verify_password(actor, resource, password)?;
        let now = crate::commerce::now();
        self.unlocks.retain(|_, unlock| unlock.expires_at > now);
        let key = UnlockKey {
            actor: actor.to_owned(),
            client: client.to_owned(),
            resource: resource.clone(),
        };
        if self.unlocks.len() >= MAX_SESSIONS && !self.unlocks.contains_key(&key) {
            return Err(invalid("unlock session limit reached"));
        }
        let policy_version = self
            .state
            .rules
            .get(resource)
            .ok_or_else(|| invalid("resource has no password lock"))?
            .version;
        self.unlocks.insert(
            key,
            Unlock {
                policy_version,
                expires_at: now.saturating_add(UNLOCK_SECONDS),
            },
        );
        Ok(())
    }

    fn verify_password(
        &mut self,
        actor: &str,
        resource: &Resource,
        input: &str,
    ) -> crate::Result<()> {
        if self.failed {
            return Err(invalid("access store unavailable"));
        }
        let password = self
            .state
            .rules
            .get(resource)
            .and_then(|policy| policy.password.as_ref())
            .cloned()
            .ok_or_else(|| invalid("resource has no password lock"))?;
        let now = crate::commerce::now();
        self.attempts.retain(|_, attempt| {
            now < attempt.started_at || now - attempt.started_at < ATTEMPT_WINDOW
        });
        let key = (actor.to_owned(), resource.clone());
        if self.attempts.len() >= MAX_SESSIONS && !self.attempts.contains_key(&key) {
            return Err(invalid("password attempt limit reached; try again later"));
        }
        let attempt = self.attempts.entry(key).or_insert(Attempts {
            started_at: now,
            count: 0,
        });
        if attempt.count >= MAX_ATTEMPTS {
            return Err(invalid(
                "too many password attempts; try again in one minute",
            ));
        }
        attempt.count += 1;
        if input.len() > 1024
            || pbkdf2::verify(
                pbkdf2::PBKDF2_HMAC_SHA256,
                NonZeroU32::new(password.iterations)
                    .ok_or_else(|| invalid("invalid password parameters"))?,
                &password.salt,
                input.as_bytes(),
                &password.hash,
            )
            .is_err()
        {
            return Err(invalid("incorrect password"));
        }
        Ok(())
    }

    fn commit(&mut self, mut next: State) -> crate::Result<u64> {
        if self.failed {
            return Err(invalid("access store unavailable"));
        }
        for (id, old) in &self.state.exports {
            if let Some(object) = &old.object
                && !next.exports.contains_key(id)
            {
                next.retired
                    .insert(object.key.clone(), (object.store.clone(), 0));
                super::snapshot::notify();
            }
        }
        let disk = DiskState {
            schema: 2,
            revision: next.revision,
            exports: next.exports.clone(),
            retired: next.retired.clone(),
            revoked_exports: next.revoked_exports.clone(),
            visible: next.visible.clone(),
            rules: next
                .rules
                .iter()
                .map(|(resource, policy)| Rule {
                    resource: resource.clone(),
                    policy: policy.clone(),
                })
                .collect(),
        };
        let bytes = serde_json::to_vec(&disk)?;
        if bytes.len() > MAX_FILE_SIZE {
            return Err(invalid("access store exceeds size limit"));
        }
        if let Err(error) = self.persist(&bytes) {
            // A rename may have succeeded before a directory fsync failed. Deny
            // further access rather than continuing with potentially stale policy.
            self.failed = true;
            return Err(error);
        }
        if self.state.revision != next.revision {
            self.unlocks.clear();
        }
        self.state = next;
        Ok(self.state.revision)
    }

    fn persist(&self, bytes: &[u8]) -> crate::Result<()> {
        let directory = PathBuf::from(format!("/proc/self/fd/{}", self.directory.as_raw_fd()));
        let temporary = directory.join(format!(".access-{}.tmp", crate::random()?));
        let result = (|| -> crate::Result<()> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&temporary)?;
            crate::private_file(&file)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            std::fs::rename(&temporary, directory.join("access.json"))?;
            self.directory.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&temporary);
        }
        result
    }
}

fn validate_policy(resource: &Resource, policy: &Policy, revision: u64) -> crate::Result<()> {
    if !valid_resource(resource)
        || policy.mode & !0o777 != 0
        || !matches!(policy.permission_version, 1 | PERMISSION_VERSION)
        || policy.grant_mask > 7
        || policy.version > revision
        || policy.group.len() > MAX_MEMBERS
        || policy.grants.len() > MAX_MEMBERS
        || policy.group.iter().any(|subject| !valid_subject(subject))
    {
        return Err(invalid("invalid access policy"));
    }
    let mut subjects = BTreeSet::new();
    for grant in &policy.grants {
        if !valid_subject(&grant.subject)
            || grant.permissions == 0
            || grant.permissions > 7
            || !matches!(grant.permission_version, 1 | PERMISSION_VERSION)
            || !subjects.insert(&grant.subject)
        {
            return Err(invalid("invalid or duplicate access grant"));
        }
    }
    if let Some(password) = &policy.password
        && password.iterations != PASSWORD_ITERATIONS
    {
        return Err(invalid("unsupported password derivation parameters"));
    }
    Ok(())
}

fn derive_password(input: &str) -> crate::Result<Password> {
    if input.chars().count() < 8 || input.len() > 1024 {
        return Err(invalid(
            "password must contain at least 8 characters and at most 1024 bytes",
        ));
    }
    // Reuse the crate's CSPRNG-backed hexadecimal nonce source.
    let nonce = crate::random()?;
    let bytes = data_encoding::HEXLOWER
        .decode(nonce.as_bytes())
        .map_err(|_| invalid("invalid password salt source"))?;
    let salt: [u8; 16] = bytes
        .try_into()
        .map_err(|_| invalid("invalid password salt length"))?;
    let mut password = Password {
        salt,
        hash: [0; 32],
        iterations: PASSWORD_ITERATIONS,
    };
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(PASSWORD_ITERATIONS).expect("positive iteration count"),
        &password.salt,
        input.as_bytes(),
        &mut password.hash,
    );
    Ok(password)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    struct TestDirectory(PathBuf, File);

    impl TestDirectory {
        fn new() -> Self {
            let path = std::env::temp_dir()
                .join(format!("ssmcp-access-test-{}", crate::random().unwrap()));
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .unwrap();
            let file = File::open(&path).unwrap();
            Self(path, file)
        }
        fn store(&self) -> Store {
            Store::open(&self.1).unwrap()
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn resource(path: &str) -> Resource {
        Resource {
            owner: "owner".into(),
            device: "light".into(),
            path: path.into(),
        }
    }

    fn share(store: &mut Store, path: &str, subject: &str, permissions: u8) {
        store
            .grant(
                "owner",
                &resource(path),
                Grant {
                    subject: subject.into(),
                    permissions,
                    expires_at: 0,
                    permission_version: PERMISSION_VERSION,
                },
                store.revision(),
            )
            .unwrap();
    }

    #[test]
    fn owner_grant_projection_tracks_revoke_and_excludes_foreign_or_expired() {
        let fixture = TestDirectory::new();
        let mut store = fixture.store();
        let clock = crate::commerce::now() + 120;
        share(&mut store, "/docs/a", "alice", READ);
        share(&mut store, "/docs/b", "bob", WRITE);
        let target = Resource {
            owner: "other".into(),
            ..resource("/secret")
        };
        store
            .grant(
                "other",
                &target,
                Grant {
                    subject: "alice".into(),
                    permissions: READ,
                    expires_at: 0,
                    permission_version: PERMISSION_VERSION,
                },
                store.revision(),
            )
            .unwrap();
        store
            .grant(
                "owner",
                &resource("/expired"),
                Grant {
                    subject: "alice".into(),
                    permissions: READ,
                    expires_at: clock - 60,
                    permission_version: PERMISSION_VERSION,
                },
                store.revision(),
            )
            .unwrap();
        let (rows, more) = store.owner_grants("owner", 0, 1, clock).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0.path, "/docs/a");
        assert!(more);
        let (rows, more) = store.owner_grants("owner", 1, 1, clock).unwrap();
        assert_eq!(rows[0].0.path, "/docs/b");
        assert!(!more);
        assert_eq!(
            store.owner_grants("alice", 0, 100, clock).unwrap().0.len(),
            0
        );
        let stale = store.revision() - 1;
        assert!(
            store
                .revoke("other", &resource("/docs/a"), "alice", store.revision())
                .is_err()
        );
        assert!(
            store
                .revoke("owner", &resource("/docs/a"), "alice", stale)
                .is_err()
        );
        store
            .revoke("owner", &resource("/docs/a"), "alice", store.revision())
            .unwrap();
        assert_eq!(
            store.owner_grants("owner", 0, 100, clock).unwrap().0.len(),
            1
        );
        assert!(
            store
                .revoke("owner", &resource("/docs/a"), "alice", store.revision())
                .is_err()
        );
        drop(store);
        assert_eq!(
            fixture
                .store()
                .owner_grants("owner", 0, 100, clock)
                .unwrap()
                .0[0]
                .0
                .path,
            "/docs/b"
        );
    }

    #[test]
    fn active_exports_stay_exact_through_restart_chmod_and_revoke() {
        use serde_json::json;
        let fixture = TestDirectory::new();
        let target = resource("/docs/single");
        for rights in ["rw-", "--x"] {
            let mut store = fixture.store();
            let grant: Export = serde_json::from_value(json!({
                "root":target, "directory":false, "visibility":"restricted",
                "recipient":"alice@peer.example", "subject":"45@peer.example",
                "permissions":rights, "expires":0,
                "sha256":(rights=="--x").then(||"ab".repeat(32))
            }))
            .unwrap();
            let id = crate::random().unwrap();
            store
                .change_export("owner", &target, store.revision(), &id, Some(grant))
                .unwrap();
            drop(store);
            let mut store = fixture.store();
            let link = store.exports().get(&id).unwrap().clone();
            assert_eq!(link.rights(), rights);
            assert!(store.export_allowed(&link, &target, false));
            assert!(!store.export_allowed(&link, &target, true));
            for path in [
                "/docs",
                "/docs/single/child",
                "/docs/sibling",
                "/docs/single2",
            ] {
                assert!(!store.export_allowed(&link, &resource(path), false));
            }
            let mut other = target.clone();
            other.device = "second".into();
            assert!(!store.export_allowed(&link, &other, false));
            for (mode, permitted) in [
                (0o400, false),
                (0o600, rights == "rw-"),
                (0o100, rights == "--x"),
                (0o700, true),
            ] {
                store
                    .update(
                        "owner",
                        &target,
                        PolicyChange {
                            mode: Some(mode),
                            group: None,
                        },
                        store.revision(),
                    )
                    .unwrap();
                assert_eq!(store.export_allowed(&link, &target, false), permitted);
            }
            store
                .change_export("owner", &target, store.revision(), &id, None)
                .unwrap();
            assert!(fixture.store().exports().get(&id).is_none());
        }
    }

    #[test]
    fn private_by_default_and_visibility_does_not_grant_access() {
        let directory = TestDirectory::new();
        let mut store = directory.store();
        assert!(
            store
                .check("owner", "agent", &resource("/docs/a"), Operation::Read)
                .allowed
        );
        assert!(
            !store
                .check("guest", "agent", &resource("/docs/a"), Operation::Read)
                .allowed
        );
        assert!(!store.visible("owner"));
        store.set_visibility("owner", "owner", true, 0).unwrap();
        assert!(store.visible("owner"));
        assert!(
            !store
                .check("guest", "agent", &resource("/"), Operation::List)
                .allowed
        );
        assert!(
            store
                .set_visibility("guest", "owner", false, store.revision())
                .is_err()
        );
    }

    #[test]
    fn group_and_other_mode_classes_are_distinct() {
        let directory = TestDirectory::new();
        let mut store = directory.store();
        store
            .update(
                "owner",
                &resource("/"),
                PolicyChange {
                    mode: Some(0o751),
                    group: Some(vec!["member".into()]),
                },
                0,
            )
            .unwrap();
        assert!(
            store
                .check("member", "agent", &resource("/docs"), Operation::Read)
                .allowed
        );
        assert!(
            !store
                .check("other", "agent", &resource("/docs"), Operation::Read)
                .allowed
        );
        assert!(
            store
                .check("other", "agent", &resource("/docs"), Operation::Traverse)
                .allowed
        );
        assert!(
            !store
                .check("member", "agent", &resource("/docs"), Operation::Write)
                .allowed
        );
    }

    #[test]
    fn directory_listing_requires_read_and_search() {
        let directory = TestDirectory::new();
        let mut store = directory.store();
        store
            .update(
                "owner",
                &resource("/"),
                PolicyChange {
                    mode: Some(0o704),
                    ..Default::default()
                },
                0,
            )
            .unwrap();
        assert!(
            !store
                .check("guest", "agent", &resource("/"), Operation::List)
                .allowed
        );
        let name = store.check("guest", "agent", &resource("/docs"), Operation::Inspect);
        assert!(name.allowed);
        assert_eq!(name.reason, "name_only");
        assert!(
            !store
                .check("guest", "agent", &resource("/docs"), Operation::Read)
                .allowed
        );
        assert!(
            !store
                .check(
                    "guest",
                    "agent",
                    &resource("/docs/file"),
                    Operation::Inspect
                )
                .allowed
        );
        store
            .update(
                "owner",
                &resource("/"),
                PolicyChange {
                    mode: Some(0o705),
                    ..Default::default()
                },
                store.revision(),
            )
            .unwrap();
        store
            .update(
                "owner",
                &resource("/private"),
                PolicyChange {
                    mode: Some(0o700),
                    ..Default::default()
                },
                store.revision(),
            )
            .unwrap();
        assert_eq!(
            store
                .check("guest", "agent", &resource("/private"), Operation::Inspect)
                .reason,
            "name_only"
        );
        assert!(
            !store
                .check("guest", "agent", &resource("/private"), Operation::List)
                .allowed
        );
        assert!(
            !store
                .check("guest", "agent", &resource("/private"), Operation::Exec)
                .allowed
        );
    }

    #[test]
    fn deep_grant_supplies_only_required_ancestors() {
        let directory = TestDirectory::new();
        let mut store = directory.store();
        share(&mut store, "/docs/private/report.txt", "guest", READ);
        for path in ["/", "/docs", "/docs/private"] {
            assert!(
                store
                    .check("guest", "agent", &resource(path), Operation::List)
                    .allowed
            );
            assert!(
                store
                    .check("guest", "agent", &resource(path), Operation::Traverse)
                    .allowed
            );
            assert!(
                !store
                    .check("guest", "agent", &resource(path), Operation::Read)
                    .allowed
            );
        }
        assert!(
            store
                .check(
                    "guest",
                    "agent",
                    &resource("/docs/private/report.txt"),
                    Operation::Read
                )
                .allowed
        );
        assert!(
            !store
                .check(
                    "guest",
                    "agent",
                    &resource("/docs/private/secret.txt"),
                    Operation::Inspect
                )
                .allowed
        );
        assert!(
            !store
                .check("guest", "agent", &resource("/docs2"), Operation::Inspect)
                .allowed
        );
        // A grant in one branch must not bypass private ancestors of another.
        store
            .update(
                "owner",
                &resource("/other/file"),
                PolicyChange {
                    mode: Some(0o704),
                    ..Default::default()
                },
                store.revision(),
            )
            .unwrap();
        assert!(
            !store
                .check("guest", "agent", &resource("/other/file"), Operation::Read)
                .allowed
        );
    }

    #[test]
    fn legacy_permissions_preserve_traversal_without_granting_execution() {
        let directory = TestDirectory::new();
        let mut store = directory.store();
        share(&mut store, "/docs", "guest", READ | EXECUTE);
        let revision = store.revision();
        let policy = store.state.rules.get_mut(&resource("/docs")).unwrap();
        policy.permission_version = 1;
        policy.grants[0].permission_version = 1;
        policy.read_only = true;
        // Exercise the schema-1 on-disk migration, including missing new fields.
        let mut disk = serde_json::json!({
            "schema": 1, "revision": revision, "visible": [],
            "rules": [{"resource": resource("/docs"), "policy": policy}]
        });
        let old = disk["rules"][0]["policy"].as_object_mut().unwrap();
        old.remove("permission_version");
        old.remove("grant_mask");
        for grant in old.get_mut("grants").unwrap().as_array_mut().unwrap() {
            grant.as_object_mut().unwrap().remove("permission_version");
        }
        store.persist(&serde_json::to_vec(&disk).unwrap()).unwrap();
        let mut store = directory.store();
        for actor in ["owner", "guest"] {
            assert!(
                store
                    .check(actor, "agent", &resource("/docs"), Operation::List)
                    .allowed
            );
            assert!(
                store
                    .check(actor, "agent", &resource("/docs/file"), Operation::Read)
                    .allowed
            );
            assert!(
                !store
                    .check(actor, "agent", &resource("/docs/file"), Operation::Exec)
                    .allowed
            );
            assert!(
                !store
                    .check(actor, "agent", &resource("/docs/file"), Operation::Write)
                    .allowed
            );
        }
        // A password-only update must not reinterpret inherited x as file execution.
        store
            .set_password(
                "owner",
                &resource("/docs/file"),
                "test-password",
                store.revision(),
            )
            .unwrap();
        store
            .unlock("guest", "agent", &resource("/docs/file"), "test-password")
            .unwrap();
        assert!(
            !store
                .check("guest", "agent", &resource("/docs/file"), Operation::Exec)
                .allowed
        );
        store
            .remove_password("owner", &resource("/docs/file"), store.revision())
            .unwrap();
        share(&mut store, "/docs/file", "guest", READ | EXECUTE);
        assert!(
            store
                .check("guest", "agent", &resource("/docs/file"), Operation::Exec)
                .allowed
        );
        assert!(
            !store
                .check("guest", "agent", &resource("/docs/file"), Operation::Write)
                .allowed
        );
        store
            .update(
                "owner",
                &resource("/docs/file"),
                PolicyChange {
                    mode: Some(0o500),
                    ..Default::default()
                },
                store.revision(),
            )
            .unwrap();
        assert!(
            store
                .check("owner", "agent", &resource("/docs/file"), Operation::Exec)
                .allowed
        );
        assert!(
            !store
                .check("guest", "agent", &resource("/docs/file"), Operation::Exec)
                .allowed
        );
        // Persistence keeps the migration markers; another restart cannot widen it.
        let store = directory.store();
        assert!(
            store
                .check("owner", "agent", &resource("/docs/file"), Operation::Exec)
                .allowed
        );
        assert!(
            !store
                .check("guest", "agent", &resource("/docs/file"), Operation::Exec)
                .allowed
        );
    }

    #[test]
    fn executable_files_require_x_without_write_and_chmod_caps_inherited_grants() {
        let directory = TestDirectory::new();
        let mut store = directory.store();
        assert!(
            store
                .check("owner", "agent", &resource("/new/tool"), Operation::Exec)
                .allowed
        );
        share(&mut store, "/tools", "guest", READ | EXECUTE);
        assert!(
            store
                .check("guest", "agent", &resource("/tools/run"), Operation::Exec)
                .allowed
        );
        assert!(
            !store
                .check("guest", "agent", &resource("/tools/run"), Operation::Write)
                .allowed
        );
        store
            .update(
                "owner",
                &resource("/tools/run"),
                PolicyChange {
                    mode: Some(0o600),
                    ..Default::default()
                },
                store.revision(),
            )
            .unwrap();
        assert!(
            !store
                .check("guest", "agent", &resource("/tools/run"), Operation::Exec)
                .allowed
        );
        assert!(
            !store
                .check("owner", "agent", &resource("/tools/run"), Operation::Exec)
                .allowed
        );
        assert!(
            store
                .check("guest", "agent", &resource("/tools/other"), Operation::Exec)
                .allowed
        );
        share(&mut store, "/tools/run", "guest", EXECUTE);
        assert!(
            store
                .check("guest", "agent", &resource("/tools/run"), Operation::Exec)
                .allowed
        );
        store
            .update(
                "owner",
                &resource("/tools"),
                PolicyChange {
                    mode: Some(0o600),
                    ..Default::default()
                },
                store.revision(),
            )
            .unwrap();
        assert!(
            !store
                .check("owner", "agent", &resource("/tools/run"), Operation::Exec)
                .allowed
        );
    }

    #[test]
    fn adding_a_lock_preserves_inherited_mode() {
        let directory = TestDirectory::new();
        let mut store = directory.store();
        store
            .update(
                "owner",
                &resource("/"),
                PolicyChange {
                    mode: Some(0o755),
                    ..Default::default()
                },
                0,
            )
            .unwrap();
        store
            .set_password(
                "owner",
                &resource("/docs"),
                "first-password",
                store.revision(),
            )
            .unwrap();
        assert_eq!(store.view(&resource("/docs")).mode, 0o755);
        store
            .unlock("guest", "agent", &resource("/docs"), "first-password")
            .unwrap();
        assert!(
            store
                .check("guest", "agent", &resource("/docs/file"), Operation::Read)
                .allowed
        );
    }

    #[test]
    fn ancestor_lock_and_reset_bind_unlock_to_actor_and_client() {
        let directory = TestDirectory::new();
        let mut store = directory.store();
        share(&mut store, "/docs/sub", "guest", 5);
        store
            .set_password(
                "owner",
                &resource("/docs"),
                "first-password",
                store.revision(),
            )
            .unwrap();
        let child = resource("/docs/sub/file");
        let decision = store.check("guest", "agent-1", &child, Operation::Read);
        assert!(!decision.allowed);
        assert_eq!(decision.locked, Some(resource("/docs")));
        assert!(
            store
                .check("guest", "agent-1", &child, Operation::Inspect)
                .allowed
        );
        assert!(
            store
                .unlock("stranger", "agent-1", &resource("/docs"), "first-password")
                .is_err()
        );
        store
            .unlock("guest", "agent-1", &resource("/docs"), "first-password")
            .unwrap();
        assert!(
            store
                .check("guest", "agent-1", &child, Operation::Read)
                .allowed
        );
        assert!(
            !store
                .check("guest", "agent-2", &child, Operation::Read)
                .allowed
        );
        assert!(
            !store
                .check("owner", "agent-1", &child, Operation::Read)
                .allowed
        );
        store
            .reset_password(
                "owner",
                &resource("/docs"),
                "second-password",
                store.revision(),
            )
            .unwrap();
        assert!(
            !store
                .check("guest", "agent-1", &child, Operation::Read)
                .allowed
        );
        assert!(
            store
                .unlock("guest", "agent-1", &resource("/docs"), "first-password")
                .is_err()
        );
        store
            .unlock("guest", "agent-1", &resource("/docs"), "second-password")
            .unwrap();
        assert!(
            store
                .check("guest", "agent-1", &child, Operation::Read)
                .allowed
        );
        store
            .revoke("owner", &resource("/docs/sub"), "guest", store.revision())
            .unwrap();
        assert!(
            !store
                .check("guest", "agent-1", &child, Operation::Read)
                .allowed
        );
    }

    #[test]
    fn password_attempts_are_bounded_and_change_requires_current_password() {
        let directory = TestDirectory::new();
        let mut store = directory.store();
        store
            .set_password("owner", &resource("/docs"), "first-password", 0)
            .unwrap();
        assert!(
            store
                .change_password(
                    "owner",
                    &resource("/docs"),
                    "incorrect",
                    "second-password",
                    store.revision()
                )
                .is_err()
        );
        store
            .change_password(
                "owner",
                &resource("/docs"),
                "first-password",
                "second-password",
                store.revision(),
            )
            .unwrap();
        store
            .unlock("owner", "agent", &resource("/docs"), "second-password")
            .unwrap();
        for _ in 0..2 {
            assert!(
                store
                    .unlock("owner", "agent", &resource("/docs"), "incorrect")
                    .is_err()
            );
        }
        assert!(
            store
                .unlock("owner", "agent", &resource("/docs"), "second-password")
                .unwrap_err()
                .to_string()
                .contains("too many")
        );
        store
            .remove_password("owner", &resource("/docs"), store.revision())
            .unwrap();
        assert!(
            store
                .check("owner", "agent", &resource("/docs/file"), Operation::Read)
                .allowed
        );
    }

    #[test]
    fn persistence_preserves_policy_but_not_unlocks_or_plaintext() {
        let directory = TestDirectory::new();
        let mut store = directory.store();
        share(&mut store, "/docs", "guest", 5);
        store
            .set_visibility("owner", "owner", true, store.revision())
            .unwrap();
        store
            .set_password(
                "owner",
                &resource("/docs"),
                "not-stored-in-plaintext",
                store.revision(),
            )
            .unwrap();
        store
            .unlock(
                "guest",
                "agent",
                &resource("/docs"),
                "not-stored-in-plaintext",
            )
            .unwrap();
        assert!(
            store
                .check("guest", "agent", &resource("/docs/file"), Operation::Read)
                .allowed
        );
        let reloaded = directory.store();
        assert_eq!(reloaded.revision(), store.revision());
        assert!(reloaded.visible("owner"));
        assert!(
            !reloaded
                .check("guest", "agent", &resource("/docs/file"), Operation::Read)
                .allowed
        );
        let serialized = std::fs::read_to_string(directory.0.join("access.json")).unwrap();
        assert!(!serialized.contains("not-stored-in-plaintext"));
        assert!(
            !serde_json::to_string(&store.view(&resource("/docs")))
                .unwrap()
                .contains("hash")
        );
        assert_eq!(
            std::fs::metadata(directory.0.join("access.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[test]
    fn stale_actions_and_invalid_paths_are_rejected() {
        let directory = TestDirectory::new();
        let mut store = directory.store();
        share(&mut store, "/docs", "guest", 5);
        assert!(
            store
                .update(
                    "owner",
                    &resource("/docs"),
                    PolicyChange {
                        mode: Some(0o777),
                        ..Default::default()
                    },
                    0
                )
                .is_err()
        );
        assert!(
            store
                .update(
                    "guest",
                    &resource("/docs"),
                    PolicyChange::default(),
                    store.revision()
                )
                .is_err()
        );
        for path in [
            "/_hosts/light",
            "/_users/owner",
            "/docs/../secret",
            "/docs//a",
            "/docs/",
        ] {
            assert!(
                !store
                    .check("owner", "agent", &resource(path), Operation::Read)
                    .allowed
            );
            assert!(
                store
                    .update(
                        "owner",
                        &resource(path),
                        PolicyChange::default(),
                        store.revision()
                    )
                    .is_err()
            );
        }
    }

    #[test]
    fn corrupt_or_public_store_fails_closed() {
        let directory = TestDirectory::new();
        let path = directory.0.join("access.json");
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        file.write_all(b"invalid json").unwrap();
        assert!(Store::open(&directory.1).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Store::open(&directory.1).is_err());
    }

    #[test]
    fn check_export_distinguishes_kind_conflict_lock_expiry_and_revocation() {
        use serde_json::json;
        let fixture = TestDirectory::new();
        let target = resource("/docs/file.txt");
        let mut store = fixture.store();
        let link: Export = serde_json::from_value(json!({
            "root": target,
            "directory": false,
            "visibility": "unlisted",
            "expires": 0
        }))
        .unwrap();
        let id = crate::random().unwrap();
        store
            .change_export("owner", &target, store.revision(), &id, Some(link.clone()))
            .unwrap();
        assert_eq!(store.check_export(&link, &target, false), Ok(()));
        assert_eq!(
            store.check_export(&link, &target, true),
            Err(ExportDenial::KindConflict)
        );
        assert_eq!(
            store.check_export(&link, &resource("/docs/file.txt/sub"), false),
            Err(ExportDenial::KindConflict)
        );
        assert_eq!(
            store.check_export(&link, &resource("/other/file.txt"), false),
            Err(ExportDenial::OutOfScope)
        );

        // Password lock surfaces ExportDenial::Locked
        store
            .set_password(
                "owner",
                &target,
                "correct horse battery staple",
                store.revision(),
            )
            .unwrap();
        assert_eq!(
            store.check_export(&link, &target, false),
            Err(ExportDenial::Locked)
        );
        store
            .remove_password("owner", &target, store.revision())
            .unwrap();
        assert_eq!(store.check_export(&link, &target, false), Ok(()));

        // Expired export surfaces ExportDenial::Expired
        let expired: Export = serde_json::from_value(json!({
            "root": target,
            "directory": false,
            "visibility": "unlisted",
            "expires": 1
        }))
        .unwrap();
        assert_eq!(
            store.check_export(&expired, &target, false),
            Err(ExportDenial::Expired)
        );

        // Revocation persists across store reload
        store
            .change_export("owner", &target, store.revision(), &id, None)
            .unwrap();
        assert!(store.is_revoked_export(&id));
        drop(store);
        let reloaded = fixture.store();
        assert!(reloaded.is_revoked_export(&id));
        assert!(!reloaded.is_revoked_export(&"0".repeat(32)));
    }
}
