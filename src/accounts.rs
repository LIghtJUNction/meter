use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::PathBuf,
};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{Problem, Result, commerce, private_file, random, username};

const MAX_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ALIASES: usize = 64;
const MAX_NOTICE_CHARS: usize = 2048;
const MAX_ADMIN_AUDIT: usize = 10_000;

#[derive(Clone, Default, Deserialize, Serialize)]
struct Accounts {
    #[serde(default)]
    announcement: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    admin_audit: Vec<AdminAudit>,
    accounts: BTreeMap<String, Account>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    deleted_subjects: BTreeSet<String>,
    #[serde(flatten)]
    previous_fields: BTreeMap<String, Value>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AdminAudit {
    actor: String,
    at: u64,
    change: AdminChange,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum AdminChange {
    Announcement {
        before_sha256: String,
        after_sha256: String,
    },
    Ban {
        target: String,
        before: bool,
        after: bool,
    },
    Delete {
        target: String,
    },
}

fn sha256(text: &str) -> String {
    data_encoding::HEXLOWER
        .encode(ring::digest::digest(&ring::digest::SHA256, text.as_bytes()).as_ref())
}

fn append_admin_audit(
    next: &mut Accounts,
    actor: &str,
    change: AdminChange,
) -> std::result::Result<(), Problem> {
    if !commerce::valid_subject(actor) || next.admin_audit.len() >= MAX_ADMIN_AUDIT {
        return Err(Problem::Limit);
    }
    next.admin_audit.push(AdminAudit {
        actor: actor.into(),
        at: commerce::now(),
        change,
    });
    Ok(())
}

#[derive(Clone, Default, Deserialize, Serialize)]
pub(super) struct Account {
    subject: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) webauthn_keys: Option<crate::passkeys::Keys>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) handle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) lmm_user: Option<i64>,
    #[serde(
        default,
        skip_serializing_if = "BTreeSet::is_empty",
        rename = "handle_aliases"
    )]
    aliases: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    username_renames: Option<Renames>,
    #[serde(default)]
    pub(super) banned: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(super) announcement: String,
    #[serde(flatten)]
    previous_fields: BTreeMap<String, Value>,
}

#[derive(Clone, Deserialize, Serialize)]
struct Renames {
    period: String,
    count: u32,
}

pub(super) struct Directory {
    root: PathBuf,
    db: Accounts,
    failed: bool,
    system_resources_v1: bool,
}

impl Account {
    pub(super) fn name(&self) -> String {
        self.handle.clone().unwrap_or_else(|| {
            if self.subject.starts_with("oidc-") {
                "未设置连接名".into()
            } else {
                format!("github-{}", self.subject)
            }
        })
    }
}

impl Directory {
    pub(super) fn open(directory: &File, established: bool) -> Result<Self> {
        let root = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
        let db: Accounts = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(root.join("accounts.json"))
        {
            Ok(file) => {
                private_file(&file)?;
                let mut bytes = Vec::new();
                file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
                if bytes.len() as u64 > MAX_BYTES {
                    return Err("account directory exceeds the size limit".into());
                }
                serde_json::from_slice(&bytes)?
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound && !established => {
                Accounts::default()
            }
            Err(error) => return Err(error.into()),
        };
        if db.admin_audit.len() > MAX_ADMIN_AUDIT
            || db
                .admin_audit
                .iter()
                .any(|a| !commerce::valid_subject(&a.actor) || a.at == 0)
        {
            return Err("invalid administrator audit records".into());
        }
        let mut names = BTreeMap::new();
        if db
            .deleted_subjects
            .iter()
            .any(|id| !commerce::valid_subject(id) || db.accounts.contains_key(id))
        {
            return Err("invalid deleted account identity".into());
        }
        for (id, account) in &db.accounts {
            if id != &account.subject || !commerce::valid_subject(id) {
                return Err("invalid account identity".into());
            }
            for alias in account.handle.iter().chain(account.aliases.iter()) {
                if !valid_saved_name(alias, id)
                    || names
                        .insert(alias.to_ascii_lowercase(), id)
                        .is_some_and(|owner| owner != id)
                {
                    return Err("invalid or conflicting stored account name".into());
                }
            }
        }
        Ok(Self {
            root,
            db,
            failed: false,
            system_resources_v1: false,
        })
    }

    pub(super) fn deleted(&self, subject: &str) -> bool {
        !self.failed && self.db.deleted_subjects.contains(subject)
    }

    pub(super) fn enable_system_resources(&mut self, enabled: bool) -> Result<()> {
        if enabled && self.public_name_conflict() {
            return Err(
                "system resource activation blocked by historical public name collision".into(),
            );
        }
        self.system_resources_v1 = enabled;
        Ok(())
    }

    fn normalize_name(&self, raw: &str) -> std::result::Result<String, String> {
        let name = username::normalize(raw)?;
        if self.system_resources_v1 && name == "public" {
            return Err("this username is reserved by the server; choose another name".into());
        }
        Ok(name)
    }

    pub(super) fn public_name_conflict(&self) -> bool {
        self.failed || self.name_taken("", "public")
    }

    pub(super) fn allowed(&self, subject: &str) -> bool {
        subject != "public"
            && !self.failed
            && !self.db.deleted_subjects.contains(subject)
            && !self
                .db
                .accounts
                .get(subject)
                .is_some_and(|account| account.banned)
    }

    pub(super) fn resolve_name(&self, name: &str) -> Option<String> {
        self.db
            .accounts
            .keys()
            .find(|subject| self.matches_name(subject, name))
            .cloned()
    }

    pub(super) fn access_names(&self) -> Vec<(String, String)> {
        self.db
            .accounts
            .iter()
            .filter(|(subject, _)| self.allowed(subject))
            .map(|(subject, account)| (subject.clone(), account.name()))
            .collect()
    }

    pub(super) fn matches_name(&self, subject: &str, name: &str) -> bool {
        if !self.allowed(subject) {
            return false;
        }
        (subject.parse::<u64>().is_ok()
            && (name.eq_ignore_ascii_case(&format!("github-{subject}"))
                || name.eq_ignore_ascii_case(&format!("gh-{subject}"))))
            || self.db.accounts.get(subject).is_some_and(|a| {
                a.handle
                    .iter()
                    .chain(a.aliases.iter())
                    .any(|alias| alias.eq_ignore_ascii_case(name))
            })
    }

    pub(super) fn account(&self, subject: &str) -> Account {
        self.db
            .accounts
            .get(subject)
            .cloned()
            .unwrap_or_else(|| Account {
                subject: subject.to_owned(),
                previous_fields: if subject.starts_with("oidc-") {
                    BTreeMap::new()
                } else {
                    BTreeMap::from([
                        ("username".into(), Value::String(format!("gh-{subject}"))),
                        (
                            "github_login".into(),
                            Value::String(format!("github-{subject}")),
                        ),
                        ("keys".into(), Value::Array(Vec::new())),
                    ])
                },
                ..Account::default()
            })
    }

    pub(super) fn accounts(&self) -> &BTreeMap<String, Account> {
        &self.db.accounts
    }

    pub(super) fn announcement(&self) -> &str {
        &self.db.announcement
    }

    pub(super) fn register(&mut self, subject: &str) -> Result<()> {
        if !self.allowed(subject) {
            return Err("account cannot register".into());
        }
        if self.db.accounts.contains_key(subject) {
            return Ok(());
        }
        let mut next = self.db.clone();
        next.accounts
            .insert(subject.to_owned(), self.account(subject));
        self.save(next)
    }

    pub(super) fn connection_name_status(&self, name: &str) -> (&'static str, Option<String>) {
        if self.name_taken("", name) {
            return ("registered", None);
        }
        if let Some(id) = name
            .strip_prefix("github-")
            .or_else(|| name.strip_prefix("gh-"))
            && id.parse::<u64>().is_ok_and(|id| id > 0)
        {
            return ("verify", None);
        }
        match self.normalize_name(name) {
            Ok(_) => ("available", None),
            Err(reason) => ("invalid", Some(reason)),
        }
    }

    pub(super) fn register_connection(
        &mut self,
        subject: &str,
        name: &str,
    ) -> std::result::Result<(), Problem> {
        if !self.allowed(subject) {
            return Err(Problem::Invalid);
        }
        if self.matches_name(subject, name) {
            return Ok(());
        }
        let name = self.normalize_name(name).map_err(|_| Problem::Invalid)?;
        if self.name_taken(subject, &name) {
            return Err(Problem::NameTaken);
        }
        let mut account = self.account(subject);
        if account.handle.is_none() {
            account.handle = Some(name);
        } else if account.aliases.len() >= MAX_ALIASES {
            return Err(Problem::Limit);
        } else {
            account.aliases.insert(name);
        }
        let mut next = self.db.clone();
        next.accounts.insert(subject.to_owned(), account);
        self.save(next).map_err(|_| Problem::Storage)
    }

    pub(super) fn set_verified_handle(
        &mut self,
        subject: &str,
        handle: &str,
        lmm_user: Option<i64>,
    ) -> std::result::Result<(), Problem> {
        if !self.allowed(subject) {
            return Err(Problem::Invalid);
        }
        let handle = self.normalize_name(handle).map_err(|_| Problem::Invalid)?;
        if self.name_taken(subject, &handle) {
            return Err(Problem::NameTaken);
        }
        let mut account = self.account(subject);
        if account.handle.as_deref() == Some(handle.as_str())
            && account.aliases.is_empty()
            && account.lmm_user == lmm_user
        {
            return Ok(());
        }
        account.handle = Some(handle);
        account.aliases.clear();
        account.lmm_user = lmm_user;
        let mut next = self.db.clone();
        next.accounts.insert(subject.to_owned(), account);
        self.save(next).map_err(|_| Problem::Storage)
    }

    fn name_taken(&self, subject: &str, name: &str) -> bool {
        self.db.accounts.iter().any(|(owner, other)| {
            owner != subject
                && other
                    .handle
                    .iter()
                    .chain(other.aliases.iter())
                    .any(|alias| alias.eq_ignore_ascii_case(name))
        })
    }

    pub(super) fn rename(
        &mut self,
        subject: &str,
        name: &str,
        period: &str,
    ) -> std::result::Result<(), Problem> {
        let name = self
            .normalize_name(name.trim())
            .map_err(|_| Problem::Invalid)?;
        let mut account = self.account(subject);
        if account.handle.as_deref() == Some(name.as_str()) {
            return Ok(());
        }
        if self.name_taken(subject, &name) {
            return Err(Problem::NameTaken);
        }
        if account.handle.is_some() {
            if account
                .username_renames
                .as_ref()
                .is_some_and(|r| r.period.as_str() >= period && r.count >= 1)
            {
                return Err(Problem::RenameLimit);
            }
            if account.aliases.len() >= MAX_ALIASES && !account.aliases.contains(&name) {
                return Err(Problem::Limit);
            }
            account.username_renames = Some(Renames {
                period: period.to_owned(),
                count: 1,
            });
        }
        account.aliases.remove(&name);
        if let Some(previous) = account.handle.replace(name) {
            account.aliases.insert(previous);
        }
        account.previous_fields.remove("generated_handle");
        let mut next = self.db.clone();
        next.accounts.insert(subject.to_owned(), account);
        self.save(next).map_err(|_| Problem::Storage)
    }

    pub(super) fn admin_notice(
        &mut self,
        actor: &str,
        text: &str,
    ) -> std::result::Result<(), Problem> {
        let mut next = self.db.clone();
        let text = notice(text)?;
        if next.announcement == text {
            return Ok(());
        }
        let change = AdminChange::Announcement {
            before_sha256: sha256(&next.announcement),
            after_sha256: sha256(&text),
        };
        next.announcement = text;
        if self.system_resources_v1 {
            append_admin_audit(&mut next, actor, change)?;
        }
        self.save(next).map_err(|_| Problem::Storage)
    }

    pub(super) fn admin_ban(
        &mut self,
        actor: &str,
        subject: &str,
        banned: bool,
    ) -> std::result::Result<(), Problem> {
        let mut next = self.db.clone();
        let account = next.accounts.get_mut(subject).ok_or(Problem::Invalid)?;
        let before = account.banned;
        if before == banned {
            return Ok(());
        }
        account.banned = banned;
        if self.system_resources_v1 {
            append_admin_audit(
                &mut next,
                actor,
                AdminChange::Ban {
                    target: subject.into(),
                    before,
                    after: banned,
                },
            )?;
        }
        self.save(next).map_err(|_| Problem::Storage)
    }

    pub(super) fn admin_delete(
        &mut self,
        actor: &str,
        subject: &str,
    ) -> std::result::Result<(), Problem> {
        if self.db.deleted_subjects.contains(subject) {
            return Ok(());
        }
        let mut next = self.db.clone();
        next.accounts.remove(subject).ok_or(Problem::Invalid)?;
        next.deleted_subjects.insert(subject.to_owned());
        if self.system_resources_v1 {
            append_admin_audit(
                &mut next,
                actor,
                AdminChange::Delete {
                    target: subject.into(),
                },
            )?;
        }
        self.save(next).map_err(|_| Problem::Storage)
    }

    pub(super) fn store_passkeys(
        &mut self,
        subject: &str,
        keys: Option<crate::passkeys::Keys>,
    ) -> Result<()> {
        if !self.allowed(subject) {
            return Err("account unavailable".into());
        }
        let mut next = self.db.clone();
        let account = next
            .accounts
            .get_mut(subject)
            .ok_or("account unavailable")?;
        account.webauthn_keys = keys;
        self.save(next)
    }

    fn save(&mut self, next: Accounts) -> Result<()> {
        if self.failed {
            return Err("account directory failed to persist".into());
        }
        let bytes = serde_json::to_vec(&next)?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err("account directory exceeds the size limit".into());
        }
        let temporary = self.root.join(format!(".accounts-{}.tmp", random()?));
        let result = (|| -> std::io::Result<()> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temporary)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::rename(&temporary, self.root.join("accounts.json"))?;
            File::open(&self.root)?.sync_all()
        })();
        if let Err(error) = result {
            let _ = fs::remove_file(temporary);
            self.failed = true;
            return Err(error.into());
        }
        self.db = next;
        Ok(())
    }
}

fn valid_saved_name(raw: &str, subject: &str) -> bool {
    raw == format!("gh-{subject}")
        || raw == format!("github-{subject}")
        // Historical names are not seized. The virtual public resource is
        // disabled when an existing account owns this name or alias.
        || raw.eq_ignore_ascii_case("public")
        || username::normalize(raw).is_ok()
}

fn notice(text: &str) -> std::result::Result<String, Problem> {
    if text.chars().count() > MAX_NOTICE_CHARS
        || text
            .chars()
            .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'))
    {
        return Err(Problem::Invalid);
    }
    Ok(text.trim().to_owned())
}
