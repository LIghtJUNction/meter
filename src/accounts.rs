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

#[derive(Clone, Default, Deserialize, Serialize)]
struct Accounts {
    #[serde(default)]
    announcement: String,
    #[serde(default, skip_serializing_if = "NotificationChannels::is_default")]
    notification_channels: NotificationChannels,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    notification_mail_enabled_since: Option<u64>,
    accounts: BTreeMap<String, Account>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    deleted_subjects: BTreeSet<String>,
    #[serde(flatten)]
    previous_fields: BTreeMap<String, Value>,
}

/// Notification channel preferences, not approval permissions. Defaults preserve
/// the existing in-app view and require explicit administrative mail enablement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NotificationChannels {
    pub(super) in_app: bool,
    pub(super) email: bool,
}
impl Default for NotificationChannels {
    fn default() -> Self {
        Self {
            in_app: true,
            email: false,
        }
    }
}
impl NotificationChannels {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

#[derive(Clone, Default, Deserialize, Serialize)]
pub(super) struct Account {
    subject: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) webauthn_keys: Option<crate::passkeys::Keys>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) handle: Option<String>,
    /// A suggested onboarding choice only; the access store is the authority.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(super) discovery_setup_pending: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) lmm_user: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    verified_login_email: Option<VerifiedEmail>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    notification_email_generation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    notification_email_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    notification_email_since: Option<u64>,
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
struct VerifiedEmail {
    address: String,
    generation: String,
}

#[derive(Clone, Deserialize, Serialize)]
struct Renames {
    period: String,
    count: u32,
}

pub(super) struct Directory {
    root: PathBuf,
    db: Accounts,
    email_index: BTreeMap<String, String>,
    failed: bool,
}

impl Account {
    pub(super) fn public_handle(&self) -> Option<&str> {
        let handle = self.handle.as_deref()?;
        (handle != "public" && username::normalize(handle).ok().as_deref() == Some(handle))
            .then_some(handle)
    }

    pub(super) fn uses_default_name(&self) -> bool {
        self.handle.is_none() || self.previous_fields.contains_key("generated_handle")
    }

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
        let mut names = BTreeMap::new();
        let email_index = email_index(&db)?;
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
            email_index,
            failed: false,
        })
    }

    pub(super) fn deleted(&self, subject: &str) -> bool {
        !self.failed && self.db.deleted_subjects.contains(subject)
    }

    pub(super) fn allowed(&self, subject: &str) -> bool {
        !self.failed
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

    /// Only an explicitly chosen current handle is eligible for discovery.
    pub(super) fn discoverable_names(&self) -> Vec<(String, String)> {
        self.db
            .accounts
            .iter()
            .filter(|(subject, _)| self.allowed(subject))
            .filter_map(|(subject, account)| {
                Some((subject.clone(), account.public_handle()?.to_owned()))
            })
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

    pub(super) fn email_owner(&self, address: &str) -> Option<(&str, &str)> {
        if self.failed {
            return None;
        }
        let subject = self.email_index.get(address)?;
        let binding = self
            .db
            .accounts
            .get(subject)?
            .verified_login_email
            .as_ref()?;
        Some((subject, &binding.generation))
    }

    pub(super) fn email_generation(&self, subject: &str) -> Option<&str> {
        if !self.allowed(subject) {
            return None;
        }
        Some(
            &self
                .db
                .accounts
                .get(subject)?
                .verified_login_email
                .as_ref()?
                .generation,
        )
    }

    pub(super) fn set_login_email(&mut self, subject: &str, address: Option<String>) -> Result<()> {
        if !self.allowed(subject) || !self.db.accounts.contains_key(subject) {
            return Err("registered account required".into());
        }
        if let Some(address) = &address
            && (crate::email_auth::normalize(address).as_deref() != Some(address)
                || self
                    .email_owner(address)
                    .is_some_and(|(owner, _)| owner != subject))
        {
            return Err("email cannot be linked".into());
        }
        let mut next = self.db.clone();
        let account = next
            .accounts
            .get_mut(subject)
            .ok_or("registered account required")?;
        account.notification_email_generation = None;
        account.notification_email_revision = Some(random()?);
        account.notification_email_since = None;
        account.verified_login_email = match address {
            Some(address) => Some(VerifiedEmail {
                address,
                generation: random()?,
            }),
            None => None,
        };
        self.save(next)
    }

    pub(super) fn notification_channels(&self) -> Result<NotificationChannels> {
        if self.failed {
            return Err("account directory unavailable".into());
        }
        Ok(self.db.notification_channels)
    }

    pub(super) fn set_notification_channels(
        &mut self,
        channels: NotificationChannels,
    ) -> Result<()> {
        let mut next = self.db.clone();
        if channels.email
            && (!next.notification_channels.email || next.notification_mail_enabled_since.is_none())
        {
            next.notification_mail_enabled_since = Some(crate::commerce::now());
        } else if !channels.email {
            next.notification_mail_enabled_since = None;
        }
        next.notification_channels = channels;
        self.save(next)
    }

    /// Consent is bound to one verified mailbox generation; rebind/unbind
    /// automatically revokes old consent, including queued delivery eligibility.
    pub(super) fn notification_email_opted_in(&self, subject: &str) -> bool {
        let Some(generation) = self.email_generation(subject) else {
            return false;
        };
        self.db
            .accounts
            .get(subject)
            .is_some_and(|a| a.notification_email_generation.as_deref() == Some(generation))
    }

    /// A review digest binds the exact current verified mailbox generation and
    /// consent revision. The browser never receives the raw generation.
    pub(super) fn notification_review(&self, subject: &str) -> Option<String> {
        if !self.allowed(subject) {
            return None;
        }
        let a = self.db.accounts.get(subject)?;
        let binding = a
            .verified_login_email
            .as_ref()
            .map(|e| e.generation.as_str())
            .unwrap_or("");
        let revision = a.notification_email_revision.as_deref().unwrap_or("");
        let payload = format!("{subject}\0{binding}\0{revision}");
        Some(
            data_encoding::HEXLOWER
                .encode(ring::digest::digest(&ring::digest::SHA256, payload.as_bytes()).as_ref()),
        )
    }

    pub(super) fn notification_mailbox_summary(&self, subject: &str) -> Option<String> {
        if !self.allowed(subject) {
            return None;
        }
        let address = &self
            .db
            .accounts
            .get(subject)?
            .verified_login_email
            .as_ref()?
            .address;
        let (local, domain) = address.split_once('@')?;
        Some(format!("{}•••@{domain}", local.chars().next()?))
    }

    /// Internal delivery epoch. Relink, opt-out and new opt-in change it, so
    /// queued intents for a prior consent cannot be resumed.
    pub(super) fn notification_consent_epoch(&self, subject: &str) -> Option<&str> {
        if !self.notification_email_opted_in(subject) {
            return None;
        }
        self.db
            .accounts
            .get(subject)?
            .notification_email_revision
            .as_deref()
    }

    pub(super) fn set_notification_email_opt_in(
        &mut self,
        subject: &str,
        enabled: bool,
        expected: &str,
    ) -> Result<()> {
        if self.notification_review(subject).as_deref() != Some(expected) {
            return Err("notification consent review expired".into());
        }
        let generation = if enabled {
            Some(
                self.email_generation(subject)
                    .ok_or("verified email required")?
                    .to_owned(),
            )
        } else {
            None
        };
        let mut next = self.db.clone();
        let account = next
            .accounts
            .get_mut(subject)
            .ok_or("registered account required")?;
        if account.notification_email_generation == generation
            && account.notification_email_revision.is_some()
            && (!enabled || account.notification_email_since.is_some())
        {
            return Ok(());
        }
        account.notification_email_generation = generation;
        account.notification_email_revision = Some(random()?);
        account.notification_email_since = enabled.then(crate::commerce::now);
        self.save(next)
    }

    /// Resolve current delivery authority only inside server code. No older
    /// request may be backfilled after an admin enables mail or a user opts in.
    pub(super) fn notification_binding(
        &self,
        subject: &str,
        event_created: u64,
    ) -> Option<(&str, &str)> {
        if !self.db.notification_channels.email
            || self.db.notification_mail_enabled_since? >= event_created
            || !self.notification_email_opted_in(subject)
        {
            return None;
        }
        let account = self.db.accounts.get(subject)?;
        if account.notification_email_since? >= event_created {
            return None;
        }
        Some((
            self.email_generation(subject)?,
            self.notification_consent_epoch(subject)?,
        ))
    }

    pub(super) fn notification_delivery(
        &self,
        subject: &str,
        binding: &str,
        epoch: &str,
        event_created: u64,
    ) -> Option<String> {
        if self.notification_binding(subject, event_created) != Some((binding, epoch)) {
            return None;
        }
        let verified = self
            .db
            .accounts
            .get(subject)?
            .verified_login_email
            .as_ref()?;
        Some(verified.address.clone())
    }

    pub(super) fn accounts(&self) -> &BTreeMap<String, Account> {
        &self.db.accounts
    }

    pub(super) fn announcement(&self) -> &str {
        &self.db.announcement
    }

    #[cfg(test)]
    pub(super) fn register(&mut self, subject: &str) -> Result<()> {
        self.register_with_discovery(subject, false)
    }

    pub(super) fn register_with_discovery(&mut self, subject: &str, suggest: bool) -> Result<()> {
        if !self.allowed(subject) {
            return Err("account cannot register".into());
        }
        if self.db.accounts.contains_key(subject) {
            return Ok(());
        }
        let mut next = self.db.clone();
        let mut account = self.account(subject);
        account.discovery_setup_pending = suggest;
        next.accounts.insert(subject.to_owned(), account);
        self.save(next)
    }

    pub(super) fn clear_discovery_pending(&mut self, subject: &str) -> Result<()> {
        if !self.allowed(subject) {
            return Err("account unavailable".into());
        }
        if !self.account(subject).discovery_setup_pending {
            return Ok(());
        }
        let mut next = self.db.clone();
        next.accounts
            .get_mut(subject)
            .ok_or("account unavailable")?
            .discovery_setup_pending = false;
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
        match username::normalize(name) {
            Ok(_) => ("available", None),
            Err(reason) => ("invalid", Some(reason)),
        }
    }

    #[cfg(test)]
    pub(super) fn register_connection(
        &mut self,
        subject: &str,
        name: &str,
    ) -> std::result::Result<(), Problem> {
        self.register_connection_with_discovery(subject, name, false)
    }

    pub(super) fn register_connection_with_discovery(
        &mut self,
        subject: &str,
        name: &str,
        suggest: bool,
    ) -> std::result::Result<(), Problem> {
        if !self.allowed(subject) {
            return Err(Problem::Invalid);
        }
        if self.matches_name(subject, name) {
            return Ok(());
        }
        let name = username::normalize(name).map_err(|_| Problem::Invalid)?;
        if self.name_taken(subject, &name) {
            return Err(Problem::NameTaken);
        }
        let mut account = self.account(subject);
        if !self.db.accounts.contains_key(subject) {
            account.discovery_setup_pending = suggest;
        }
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
        let handle = username::normalize(handle).map_err(|_| Problem::Invalid)?;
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
        let name = username::normalize(name.trim()).map_err(|_| Problem::Invalid)?;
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

    pub(super) fn server_notice(&mut self, text: &str) -> std::result::Result<(), Problem> {
        let mut next = self.db.clone();
        next.announcement = notice(text)?;
        self.save(next).map_err(|_| Problem::Storage)
    }

    pub(super) fn ban(&mut self, subject: &str, banned: bool) -> std::result::Result<(), Problem> {
        let mut next = self.db.clone();
        let account = next.accounts.get_mut(subject).ok_or(Problem::Invalid)?;
        account.banned = banned;
        self.save(next).map_err(|_| Problem::Storage)
    }

    pub(super) fn delete(&mut self, subject: &str) -> std::result::Result<(), Problem> {
        if self.db.deleted_subjects.contains(subject) {
            return Ok(());
        }
        let mut next = self.db.clone();
        next.accounts.remove(subject).ok_or(Problem::Invalid)?;
        next.deleted_subjects.insert(subject.to_owned());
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
        let email_index = email_index(&next)?;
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
        self.email_index = email_index;
        Ok(())
    }
}

fn email_index(db: &Accounts) -> Result<BTreeMap<String, String>> {
    let mut index = BTreeMap::new();
    for (subject, account) in &db.accounts {
        if let Some(email) = &account.verified_login_email
            && (crate::email_auth::normalize(&email.address).as_deref() != Some(&email.address)
                || !crate::email_auth::valid_generation(&email.generation)
                || index
                    .insert(email.address.clone(), subject.clone())
                    .is_some())
        {
            return Err("invalid or conflicting verified login email".into());
        }
    }
    Ok(index)
}

fn valid_saved_name(raw: &str, subject: &str) -> bool {
    raw == format!("gh-{subject}")
        || raw == format!("github-{subject}")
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

#[cfg(test)]
mod notification_preference_tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;

    #[test]
    fn notification_preferences_persist_and_rebinding_invalidates_consent() {
        let root = std::env::temp_dir().join(format!("meter-notify-prefs-{}", random().unwrap()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let file = File::open(&root).unwrap();
        let mut db = Directory::open(&file, false).unwrap();
        db.register("123").unwrap();
        db.register("456").unwrap();
        assert_eq!(
            db.notification_channels().unwrap(),
            NotificationChannels::default()
        );
        assert!(
            db.set_notification_email_opt_in("123", true, &db.notification_review("123").unwrap())
                .is_err()
        );
        db.set_login_email("123", Some("fixture@example.invalid".into()))
            .unwrap();
        db.set_notification_email_opt_in("123", true, &db.notification_review("123").unwrap())
            .unwrap();
        assert!(db.notification_email_opted_in("123"));
        assert!(!db.notification_email_opted_in("456"));
        db.set_notification_channels(NotificationChannels {
            in_app: false,
            email: true,
        })
        .unwrap();
        drop(db);
        let mut db = Directory::open(&file, true).unwrap();
        assert!(db.notification_email_opted_in("123"));
        assert_eq!(
            db.notification_channels().unwrap(),
            NotificationChannels {
                in_app: false,
                email: true
            }
        );
        // Simulate a saved opt-in from the preference-only release, which
        // predates dispatch activation timestamps. Explicitly reconfirm it.
        let prior_epoch = db.notification_consent_epoch("123").unwrap().to_owned();
        let mut legacy = db.db.clone();
        legacy
            .accounts
            .get_mut("123")
            .unwrap()
            .notification_email_since = None;
        db.save(legacy).unwrap();
        let reviewed = db.notification_review("123").unwrap();
        db.set_notification_email_opt_in("123", true, &reviewed)
            .unwrap();
        assert_ne!(db.notification_consent_epoch("123").unwrap(), prior_epoch);
        assert!(db.db.accounts["123"].notification_email_since.is_some());
        let old_review = db.notification_review("123").unwrap();
        let old_epoch = db.notification_consent_epoch("123").unwrap().to_owned();
        db.set_login_email("123", Some("fixture@example.invalid".into()))
            .unwrap();
        assert!(
            db.set_notification_email_opt_in("123", true, &old_review)
                .is_err()
        );
        assert!(!db.notification_email_opted_in("123"));
        db.set_notification_email_opt_in("123", true, &db.notification_review("123").unwrap())
            .unwrap();
        let opted_review = db.notification_review("123").unwrap();
        let opted_epoch = db.notification_consent_epoch("123").unwrap().to_owned();
        assert_ne!(old_epoch, opted_epoch);
        db.set_notification_email_opt_in("123", false, &opted_review)
            .unwrap();
        assert!(!db.notification_email_opted_in("123"));
        assert!(db.notification_consent_epoch("123").is_none());
        assert!(
            db.set_notification_email_opt_in("123", true, &opted_review)
                .is_err()
        );
        db.set_notification_email_opt_in("123", true, &db.notification_review("123").unwrap())
            .unwrap();
        assert_ne!(db.notification_consent_epoch("123").unwrap(), opted_epoch);

        db.set_login_email("123", None).unwrap();
        assert!(
            db.set_notification_email_opt_in("123", true, &db.notification_review("123").unwrap())
                .is_err()
        );
        drop(db);
        fs::remove_dir_all(root).unwrap();
    }
}
