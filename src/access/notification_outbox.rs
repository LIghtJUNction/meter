//! Durable, bounded transactional notification intent store. The dispatcher must re-verify current
//! authoritative action/recipient, administrator enablement and mailbox generation
//! before delivery; uncertain attempts must never be silently retried.
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::PathBuf,
};

const NAME: &str = "notification-outbox.json";
const MAX_ITEMS: usize = 4096;
const MAX_BYTES: usize = 4 * 1024 * 1024;
const TTL: u64 = 600;
const RATE_WINDOW: u64 = 600;
const RATE_MAX: usize = 5;
const MAX_ATTEMPTS: u8 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Request,
    Invite,
    Withdraw,
    Revoke,
    Accept,
    Deny,
}

/// Projection of actual access action state. No event supplied by an external
/// client can select a recipient. Owner self-review does not send email; a
/// real invitation becomes eligible only after owner approval transfers the
/// approver to the invited account. Test/demo actions are never projected.
fn event_recipient(action: &super::Action, now: u64) -> Option<(Kind, &str)> {
    use super::Outcome;
    if action.expires <= now {
        return None;
    }
    let cross = action.requester != action.approver;
    match (action.spec.kind.as_str(), &action.status) {
        ("request", Outcome::Pending) if cross && action.approver == action.resource.owner => {
            Some((Kind::Request, &action.approver))
        }
        ("invite", Outcome::Pending)
            if cross
                && action.requester == action.resource.owner
                && action.recipient.as_deref() == Some(&action.approver) =>
        {
            Some((Kind::Invite, &action.approver))
        }
        ("request" | "invite", Outcome::Cancelled) if cross => {
            Some((Kind::Withdraw, &action.approver))
        }
        ("request" | "invite", Outcome::Approved(_)) if cross => {
            Some((Kind::Accept, &action.requester))
        }
        ("request" | "invite", Outcome::Rejected) if cross => Some((Kind::Deny, &action.requester)),
        ("revoke", Outcome::Approved(_))
            if action.approver == action.requester && action.requester == action.resource.owner =>
        {
            action
                .recipient
                .as_deref()
                .filter(|recipient| *recipient != action.requester)
                .map(|id| (Kind::Revoke, id))
        }
        _ => None,
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Key {
    action: String,
    kind: Kind,
    recipient: String,
    binding: String,
    consent_epoch: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Pending,
    Reserved,
    Delivered,
    Cancelled,
    Unknown,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Item {
    key: Key,
    created: u64,
    expires: u64,
    next_attempt: u64,
    attempts: u8,
    status: Status,
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    version: u8,
    floor: u64,
    items: Vec<Item>,
}

fn valid_key(key: &Key) -> bool {
    super::valid_id(&key.action)
        && crate::commerce::valid_subject(&key.recipient)
        && crate::email_auth::valid_generation(&key.binding)
        && crate::email_auth::valid_generation(&key.consent_epoch)
}

fn valid_item(item: &Item) -> bool {
    valid_key(&item.key)
        && item.created < item.expires
        && item.expires <= item.created.saturating_add(TTL)
        && item.next_attempt >= item.created
        && item.attempts <= MAX_ATTEMPTS
        && (item.status != Status::Reserved || item.attempts > 0)
}

/// The caller owns the service state-directory writer lease. File descriptors
/// are held privately; no mail address, message body, tool path, code or token
/// is recorded in this independent file.
struct Outbox {
    root: PathBuf,
    items: BTreeMap<Key, Item>,
    floor: u64,
    failed: bool,
}

impl Outbox {
    fn open(directory: &File) -> crate::Result<Self> {
        let root = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
        let mut snapshot = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(root.join(NAME))
        {
            Ok(file) => {
                crate::private_file(&file)?;
                let mut bytes = Vec::new();
                file.take((MAX_BYTES + 1) as u64).read_to_end(&mut bytes)?;
                if bytes.len() > MAX_BYTES {
                    return Err("outbox capacity exceeded".into());
                }
                serde_json::from_slice::<Snapshot>(&bytes)?
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Snapshot {
                version: 1,
                ..Default::default()
            },
            Err(err) => return Err(err.into()),
        };
        if snapshot.version != 1
            || snapshot.items.len() > MAX_ITEMS
            || snapshot
                .items
                .iter()
                .any(|item| !valid_item(item) || item.created > snapshot.floor)
        {
            return Err("invalid notification outbox".into());
        }
        let mut recovered = false;
        let mut items = BTreeMap::new();
        for item in &mut snapshot.items {
            // Crash after claiming could mean provider accepted. Do not replay.
            if item.status == Status::Reserved {
                item.status = Status::Unknown;
                recovered = true;
            }
            if items.insert(item.key.clone(), item.clone()).is_some() {
                return Err("duplicate notification intent".into());
            }
        }
        let mut out = Self {
            root,
            items,
            floor: snapshot.floor,
            failed: false,
        };
        if recovered {
            out.commit(out.items.clone(), out.floor)?;
        }
        Ok(out)
    }

    fn commit(&mut self, next: BTreeMap<Key, Item>, floor: u64) -> crate::Result<()> {
        if self.failed || next.len() > MAX_ITEMS || floor < self.floor {
            return Err("outbox unavailable or full".into());
        }
        let bytes = serde_json::to_vec(&Snapshot {
            version: 1,
            floor,
            items: next.values().cloned().collect(),
        })?;
        if bytes.len() > MAX_BYTES {
            return Err("outbox capacity exceeded".into());
        }
        let temp = self
            .root
            .join(format!(".notification-{}.tmp", crate::random()?));
        let result = (|| -> std::io::Result<()> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temp)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::rename(&temp, self.root.join(NAME))?;
            File::open(&self.root)?.sync_all()
        })();
        if let Err(err) = result {
            let _ = fs::remove_file(temp);
            self.failed = true;
            return Err(err.into());
        }
        self.items = next;
        self.floor = floor;
        Ok(())
    }

    /// Accept only a current authoritative event and verified generation supplied
    /// by trusted server code. Duplicate intents are idempotent across restart.
    /// The eligibility check includes the global mail flag and user's opt-in.
    fn enqueue(&mut self, key: Key, now: u64, expires: u64, eligible: bool) -> crate::Result<bool> {
        if self.failed || now < self.floor || !valid_key(&key) {
            return Err("invalid notification intent".into());
        }
        if !eligible || expires <= now || expires > now.saturating_add(TTL) {
            return Ok(false);
        }
        // Avoid cloning the entire snapshot for every already-recorded event.
        if self.items.values().any(|item| {
            (item.expires > now || item.created.saturating_add(RATE_WINDOW) > now)
                && item.key.action == key.action
                && item.key.kind == key.kind
                && item.key.recipient == key.recipient
        }) {
            return Ok(false);
        }
        let mut next = self.items.clone();
        next.retain(|_, item| item.expires > now || item.created.saturating_add(RATE_WINDOW) > now);
        if next.keys().any(|known| {
            known.action == key.action && known.kind == key.kind && known.recipient == key.recipient
        }) {
            return Ok(false);
        }
        if next
            .values()
            .filter(|item| {
                item.key.recipient == key.recipient
                    && item.created.saturating_add(RATE_WINDOW) > now
            })
            .count()
            >= RATE_MAX
        {
            return Ok(false);
        }
        let item = Item {
            key: key.clone(),
            created: now,
            expires,
            next_attempt: now,
            attempts: 0,
            status: Status::Pending,
        };
        next.insert(key, item);
        self.commit(next, now)?;
        Ok(true)
    }

    /// A dispatcher would call this after a fresh recipient+action validation.
    /// The closure returns only eligibility, never email or authorization data.
    fn claim(
        &mut self,
        now: u64,
        mut eligible: impl FnMut(&Key) -> bool,
    ) -> crate::Result<Option<Key>> {
        if self.failed || now < self.floor {
            return Err("outbox unavailable".into());
        }
        let mut next = self.items.clone();
        let mut picked = None;
        for item in next.values_mut() {
            if item.status != Status::Pending {
                continue;
            }
            if item.expires <= now || !eligible(&item.key) {
                item.status = Status::Cancelled;
                continue;
            }
            if picked.is_none() && item.next_attempt <= now && item.attempts < MAX_ATTEMPTS {
                item.attempts += 1;
                item.status = Status::Reserved;
                picked = Some(item.key.clone());
            }
        }
        next.retain(|_, item| item.expires > now || item.created.saturating_add(RATE_WINDOW) > now);
        if next != self.items {
            self.commit(next, now)?;
        }
        Ok(picked)
    }

    /// The only retryable outcome is a definite provider refusal to accept the
    /// message. Timeout or ambiguous acceptance must be terminal Unknown.
    fn finish(&mut self, key: &Key, now: u64, result: Delivery) -> crate::Result<()> {
        if self.failed || now < self.floor {
            return Err("outbox unavailable".into());
        }
        let mut next = self.items.clone();
        let item = next
            .get_mut(key)
            .filter(|item| item.status == Status::Reserved)
            .ok_or("no reserved notification")?;
        item.status = match result {
            Delivery::Accepted => Status::Delivered,
            Delivery::Ambiguous => Status::Unknown,
            Delivery::Cancelled => Status::Cancelled,
            Delivery::DefiniteRefusal | Delivery::PreSendRetry
                if item.attempts < MAX_ATTEMPTS
                    && now.saturating_add(30u64 << (item.attempts - 1)) < item.expires =>
            {
                item.next_attempt = now.saturating_add(30u64 << (item.attempts - 1));
                Status::Pending
            }
            Delivery::DefiniteRefusal | Delivery::PreSendRetry => Status::Failed,
        };
        self.commit(next, now)
    }
}

enum Delivery {
    Accepted,
    DefiniteRefusal,
    Ambiguous,
    Cancelled,
    PreSendRetry,
}

/// Current authority snapshot, no mailbox addresses in queue records.
/// The global/admin and user consent times prevent historic backfill.
fn eligible_events(app: &super::App, now: u64) -> crate::Result<BTreeMap<Key, u64>> {
    let state = app.access.try_lock().map_err(|_| "access busy")?;
    let directory = app.directory.try_lock().map_err(|_| "directory busy")?;
    let mut events = BTreeMap::new();
    for (id, action) in &state.actions {
        let Some((kind, recipient)) = event_recipient(action, now) else {
            continue;
        };
        let configured_allowed = |subject: &str| {
            subject
                .parse::<u64>()
                .ok()
                .is_none_or(|id| !app.settings.banned_github_ids.contains(&id))
        };
        if !directory.allowed(&action.requester)
            || !configured_allowed(&action.requester)
            || !configured_allowed(recipient)
        {
            continue;
        }
        if action.status == super::Outcome::Pending
            && (action.revision != super::collaboration::revision(&state, action)
                || !super::recipient_snapshot_valid(&directory, action))
        {
            continue;
        }
        let created = action.expires.saturating_sub(super::ACTION_SECONDS);
        let Some((binding, epoch)) = directory.notification_binding(recipient, created) else {
            continue;
        };
        let key = Key {
            action: id.clone(),
            kind,
            recipient: recipient.to_owned(),
            binding: binding.to_owned(),
            consent_epoch: epoch.to_owned(),
        };
        events.insert(key, action.expires);
    }
    Ok(events)
}

fn prepare(app: &super::App, queue: &mut Outbox) -> crate::Result<Option<Key>> {
    let now = crate::commerce::now();
    let events = eligible_events(app, now)?;
    let mut admitted = 0;
    for (key, expires) in &events {
        if admitted >= 16 {
            break;
        }
        if queue.enqueue(key.clone(), now, *expires, true)? {
            admitted += 1;
        }
    }
    queue.claim(now, |key| events.contains_key(key))
}

fn fresh_address(app: &super::App, key: &Key) -> crate::Result<Option<String>> {
    let now = crate::commerce::now();
    let events = eligible_events(app, now)?;
    let Some(expires) = events.get(key) else {
        return Ok(None);
    };
    let directory = app.directory.try_lock().map_err(|_| "directory busy")?;
    Ok(directory.notification_delivery(
        &key.recipient,
        &key.binding,
        &key.consent_epoch,
        expires.saturating_sub(super::ACTION_SECONDS),
    ))
}

/// Explicit operator gate, independently of admin and mailbox preferences.
/// One attempt per interval, separate blocking outbox IO. Never touches
/// approval or billing state and never sends without fresh authorization.
pub(crate) fn start(app: std::sync::Arc<super::App>) -> crate::Result<()> {
    if !app.settings.notification_mail_dispatch {
        return Ok(());
    }
    if !crate::site::standalone(&app) || app.settings.lmm_wallet.is_some() || app.email.is_none() {
        return Err("notification_mail_dispatch requires standalone verified email service".into());
    }
    let outbox = match Outbox::open(&app.state_dir) {
        Ok(outbox) => outbox,
        Err(_) => {
            // Mail is optional. A corrupt/unavailable private outbox must not
            // stop authorization, billing, or the in-app approval interface.
            eprintln!("notification email disabled: outbox unavailable");
            return Ok(());
        }
    };
    use std::sync::atomic::Ordering;
    app.notification_mail_ready.store(true, Ordering::Release);
    let queue = std::sync::Arc::new(std::sync::Mutex::new(outbox));
    tokio::spawn(async move {
        let mut ticks = tokio::time::interval(std::time::Duration::from_secs(10));
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticks.tick().await;
            let a = app.clone();
            let q = queue.clone();
            let prepared = tokio::task::spawn_blocking(move || {
                let Ok(mut q) = q.lock() else {
                    return (Err("outbox unavailable".into()), true);
                };
                let result = prepare(&a, &mut q);
                (result, q.failed)
            })
            .await;
            let key = match prepared {
                Ok((Ok(Some(key)), false)) => key,
                Ok((_, false)) => continue,
                _ => {
                    app.notification_mail_ready.store(false, Ordering::Release);
                    eprintln!("notification email disabled: outbox worker unavailable");
                    break;
                }
            };
            let a = app.clone();
            let k = key.clone();
            let result = match tokio::task::spawn_blocking(move || fresh_address(&a, &k)).await {
                Ok(Ok(Some(address))) => match app
                    .email
                    .as_ref()
                    .expect("email configured")
                    .deliver_notification(&address)
                    .await
                {
                    crate::email_auth::NotificationDelivery::Accepted => Delivery::Accepted,
                    crate::email_auth::NotificationDelivery::DefiniteRefusal => {
                        Delivery::DefiniteRefusal
                    }
                    crate::email_auth::NotificationDelivery::Ambiguous => Delivery::Ambiguous,
                },
                Ok(Ok(None)) => Delivery::Cancelled,
                // No network attempt took place. A temporary lock/worker
                // failure may retry within the original bounded lifetime.
                _ => Delivery::PreSendRetry,
            };
            let q = queue.clone();
            let done = tokio::task::spawn_blocking(move || {
                q.lock()
                    .map_err(|_| "outbox busy")?
                    .finish(&key, crate::commerce::now(), result)
            })
            .await;
            if !matches!(done, Ok(Ok(()))) {
                app.notification_mail_ready.store(false, Ordering::Release);
                eprintln!("notification email disabled: outbox result unavailable");
                break;
            }
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;

    #[test]
    fn actual_action_projection_is_recipient_bound_and_excludes_self_or_demo() {
        use super::super::{Action, ActionSpec, Outcome, Resource};
        let mut action = Action {
            requester: "123".into(),
            approver: "456".into(),
            client: "a".repeat(64),
            resource: Resource {
                owner: "456".into(),
                device: "fixture".into(),
                path: "/private-do-not-mail".into(),
            },
            owner_name: "fixture".into(),
            spec: ActionSpec {
                kind: "request".into(),
                ..Default::default()
            },
            resolved_group: vec![],
            recipient: None,
            revision: 0,
            expires: 700,
            csrf: "never-mail".into(),
            status: Outcome::Pending,
        };
        assert_eq!(event_recipient(&action, 100), Some((Kind::Request, "456")));
        action.status = Outcome::Cancelled;
        assert_eq!(event_recipient(&action, 100), Some((Kind::Withdraw, "456")));
        action.status = Outcome::Approved(None);
        assert_eq!(event_recipient(&action, 100), Some((Kind::Accept, "123")));
        action.status = Outcome::Rejected;
        assert_eq!(event_recipient(&action, 100), Some((Kind::Deny, "123")));
        assert!(event_recipient(&action, 700).is_none());
        action.spec.kind = "invite".into();
        action.status = Outcome::Pending;
        action.resource.owner = "123".into();
        action.approver = "123".into();
        action.recipient = Some("456".into());
        assert!(event_recipient(&action, 100).is_none());
        action.approver = "456".into();
        assert_eq!(event_recipient(&action, 100), Some((Kind::Invite, "456")));
        action.spec.kind = "test_invite".into();
        assert!(event_recipient(&action, 100).is_none());
        action.spec.kind = "revoke".into();
        action.status = Outcome::Approved(None);
        action.approver = "123".into();
        assert_eq!(event_recipient(&action, 100), Some((Kind::Revoke, "456")));
    }

    #[test]
    fn durable_dedupe_rate_recovery_optout_expiry_and_sink_outcomes() {
        let root = std::env::temp_dir().join(format!("meter-outbox-{}", crate::random().unwrap()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let dir = File::open(&root).unwrap();
        let key = |i, kind| Key {
            action: format!("{i:032x}"),
            kind,
            recipient: "123".into(),
            binding: "a".repeat(32),
            consent_epoch: "b".repeat(32),
        };
        let mut q = Outbox::open(&dir).unwrap();
        let first = key(1, Kind::Request);
        assert!(!q.enqueue(first.clone(), 100, 700, false).unwrap());
        assert!(q.enqueue(first.clone(), 100, 700, true).unwrap());
        assert!(!q.enqueue(first.clone(), 100, 700, true).unwrap());
        drop(q);
        let mut q = Outbox::open(&dir).unwrap();
        assert!(!q.enqueue(first.clone(), 101, 700, true).unwrap());
        let event = q.claim(101, |_| true).unwrap().unwrap();
        assert_eq!(event, first);
        q.finish(&first, 101, Delivery::DefiniteRefusal).unwrap();
        assert!(q.claim(130, |_| true).unwrap().is_none());
        assert_eq!(q.claim(131, |_| true).unwrap(), Some(first.clone()));
        q.finish(&first, 131, Delivery::Accepted).unwrap();
        assert!(q.claim(132, |_| true).unwrap().is_none());
        for i in 2..=5 {
            assert!(q.enqueue(key(i, Kind::Invite), 132, 700, true).unwrap());
        }
        assert!(!q.enqueue(key(6, Kind::Invite), 132, 700, true).unwrap());
        // Revoked consent cancels pending rows without a sender invocation.
        assert!(q.claim(133, |_| false).unwrap().is_none());
        // A renewed consent epoch never revives old pending intents.
        // A separate recipient keeps the rate-limit fixture independent.
        let mut stale = key(20, Kind::Invite);
        stale.recipient = "789".into();
        assert!(q.enqueue(stale.clone(), 133, 700, true).unwrap());
        let new_epoch = "c".repeat(32);
        assert!(
            q.claim(134, |intent| intent.consent_epoch == new_epoch)
                .unwrap()
                .is_none()
        );
        assert_eq!(q.items[&stale].status, Status::Cancelled);
        let mut renewed = stale.clone();
        renewed.consent_epoch = new_epoch.clone();
        // Same action under a later opt-in must not get a second delivery.
        assert!(!q.enqueue(renewed, 134, 700, true).unwrap());

        let mut busy = key(21, Kind::Invite);
        busy.recipient = "321".into();
        assert!(q.enqueue(busy.clone(), 134, 700, true).unwrap());
        assert_eq!(q.claim(134, |_| true).unwrap(), Some(busy.clone()));
        q.finish(&busy, 134, Delivery::PreSendRetry).unwrap();
        assert!(q.claim(135, |_| true).unwrap().is_none());
        assert_eq!(q.items[&busy].status, Status::Pending);
        assert_eq!(q.items[&busy].next_attempt, 164);
        // A real revocation meanwhile must still suppress this deferred intent.
        assert!(q.claim(135, |key| key != &busy).unwrap().is_none());
        assert_eq!(q.items[&busy].status, Status::Cancelled);
        let mut crash = key(7, Kind::Withdraw);
        crash.recipient = "456".into();
        assert!(q.enqueue(crash.clone(), 136, 700, true).unwrap());
        assert_eq!(q.claim(136, |_| true).unwrap(), Some(crash.clone()));
        drop(q);
        let mut q = Outbox::open(&dir).unwrap();
        assert_eq!(q.items[&crash].status, Status::Unknown);
        assert!(q.claim(137, |_| true).unwrap().is_none());
        let mut unknown = key(8, Kind::Deny);
        unknown.recipient = "456".into();
        assert!(q.enqueue(unknown.clone(), 138, 700, true).unwrap());
        assert_eq!(q.claim(138, |_| true).unwrap(), Some(unknown.clone()));
        q.finish(&unknown, 138, Delivery::Ambiguous).unwrap();
        assert!(q.claim(139, |_| true).unwrap().is_none());
        assert!(!q.enqueue(key(9, Kind::Revoke), 701, 700, true).unwrap());
        assert!(q.claim(800, |_| true).unwrap().is_none());
        assert!(q.items.is_empty());
        drop(q);
        fs::remove_dir_all(root).unwrap();
    }
}
