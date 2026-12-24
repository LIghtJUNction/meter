//! Durable monthly quota journal. The account Store's writer lease and mutex
//! serialize reservations and paid grants across every connection.
//!
//! Each reservation appends one small record and syncs it before forwarding.
//! Periodic compaction replaces only this journal, never the account database.
//! A reservation may remain charged if forwarding fails after it is committed.
use super::{Problem, private_file};
use crate::user_policy::{
    FREE_MONTHLY_TRAFFIC_BYTES, TrafficBudget, TrafficFrame, TrafficQuota, valid_traffic_period,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::PathBuf,
};

const COMPACT_AFTER: u64 = 4 * 1024 * 1024;
const MAX_SNAPSHOT: usize = 64 * 1024 * 1024;
const MAX_JOURNAL: u64 = MAX_SNAPSHOT as u64 + COMPACT_AFTER + 4096;
const MAX_ORDERS: usize = 200_000;
const MAX_ADMIN_ADJUSTMENTS: usize = 10_000;
const MAX_ACCOUNT_PERIODS: usize = 500_000;
const FILE_NAME: &str = "traffic.jsonl";

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Usage {
    used_bytes: u64,
    paid_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    directional: Option<DirectionalUsage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    adjusted_limit_bytes: Option<u64>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DirectionalUsage {
    legacy_used_bytes: u64,
    uploaded_bytes: u64,
    downloaded_bytes: u64,
}

impl DirectionalUsage {
    fn billed(&self) -> Option<u64> {
        self.legacy_used_bytes
            .checked_add(self.uploaded_bytes.max(self.downloaded_bytes))
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    subject: String,
    period: String,
    bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum QuotaMode {
    Add,
    Subtract,
    Set,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AdminAdjustment {
    pub actor: String,
    pub subject: String,
    pub period: String,
    pub mode: QuotaMode,
    pub bytes: u64,
    pub before: u64,
    pub after: u64,
    pub limit_bytes: u64,
    pub at: u64,
}

fn adjustment_result(mode: QuotaMode, before: u64, bytes: u64) -> Option<u64> {
    match mode {
        QuotaMode::Add => before.checked_add(bytes),
        QuotaMode::Subtract => before.checked_sub(bytes),
        QuotaMode::Set => Some(bytes),
    }
}

fn valid_adjustment_id(id: &str) -> bool {
    (16..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}

impl AdminAdjustment {
    fn valid(&self) -> bool {
        crate::commerce::valid_subject(&self.actor)
            && crate::commerce::valid_subject(&self.subject)
            && valid_traffic_period(&self.period)
            && self.at > 0
            && adjustment_result(self.mode, self.before, self.bytes) == Some(self.after)
            && self.limit_bytes >= self.after
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LedgerState {
    periods: BTreeMap<String, BTreeMap<String, Usage>>,
    orders: BTreeMap<String, Grant>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    admin_adjustments: BTreeMap<String, AdminAdjustment>,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Record {
    Snapshot {
        version: u8,
        state: LedgerState,
    },
    Used {
        subject: String,
        period: String,
        used_bytes: u64,
    },
    DirectionalUsed {
        subject: String,
        period: String,
        uploaded_bytes: u64,
        downloaded_bytes: u64,
    },
    Adjusted {
        subject: String,
        period: String,
        limit_bytes: u64,
    },
    AdminAdjusted {
        request_id: String,
        adjustment: AdminAdjustment,
    },
    Paid {
        order_id: String,
        grant: Grant,
    },
}

fn valid_order_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 256 && id.bytes().all(|b| b.is_ascii_graphic())
}

impl LedgerState {
    fn usage(&self, subject: &str, period: &str) -> Usage {
        self.periods
            .get(period)
            .and_then(|p| p.get(subject))
            .cloned()
            .unwrap_or_default()
    }

    fn validate(&self) -> Result<(), Problem> {
        if self.orders.len() > MAX_ORDERS
            || self.admin_adjustments.len() > MAX_ADMIN_ADJUSTMENTS
            || self
                .admin_adjustments
                .iter()
                .any(|(id, a)| !valid_adjustment_id(id) || !a.valid())
            || self.periods.values().map(BTreeMap::len).sum::<usize>() > MAX_ACCOUNT_PERIODS
        {
            return Err(Problem::Storage);
        }
        let mut paid: BTreeMap<(String, String), u64> = BTreeMap::new();
        for (id, grant) in &self.orders {
            if !valid_order_id(id)
                || !crate::commerce::valid_subject(&grant.subject)
                || !valid_traffic_period(&grant.period)
                || grant.bytes == 0
            {
                return Err(Problem::Storage);
            }
            let total = paid
                .entry((grant.period.clone(), grant.subject.clone()))
                .or_default();
            *total = total.checked_add(grant.bytes).ok_or(Problem::Storage)?;
        }
        for (period, accounts) in &self.periods {
            if !valid_traffic_period(period) {
                return Err(Problem::Storage);
            }
            for (subject, usage) in accounts {
                if !crate::commerce::valid_subject(subject)
                    || usage
                        .directional
                        .as_ref()
                        .is_some_and(|directional| directional.billed() != Some(usage.used_bytes))
                    || usage
                        .paid_bytes
                        .checked_add(FREE_MONTHLY_TRAFFIC_BYTES)
                        .is_none()
                    || usage.paid_bytes
                        != paid
                            .remove(&(period.clone(), subject.clone()))
                            .unwrap_or_default()
                {
                    return Err(Problem::Storage);
                }
            }
        }
        if !paid.is_empty() {
            return Err(Problem::Storage);
        }
        Ok(())
    }

    fn apply(&mut self, record: Record) -> Result<(), Problem> {
        match record {
            Record::Snapshot { .. } => return Err(Problem::Storage),
            Record::Used {
                subject,
                period,
                used_bytes,
            } => {
                if !crate::commerce::valid_subject(&subject) || !valid_traffic_period(&period) {
                    return Err(Problem::Storage);
                }
                let usage = self
                    .periods
                    .entry(period)
                    .or_default()
                    .entry(subject)
                    .or_default();
                if used_bytes < usage.used_bytes {
                    return Err(Problem::Storage);
                }
                if let Some(directional) = &mut usage.directional {
                    directional.legacy_used_bytes = directional
                        .legacy_used_bytes
                        .checked_add(used_bytes - usage.used_bytes)
                        .ok_or(Problem::Storage)?;
                }
                usage.used_bytes = used_bytes;
            }
            Record::DirectionalUsed {
                subject,
                period,
                uploaded_bytes,
                downloaded_bytes,
            } => {
                if !crate::commerce::valid_subject(&subject) || !valid_traffic_period(&period) {
                    return Err(Problem::Storage);
                }
                let usage = self
                    .periods
                    .entry(period)
                    .or_default()
                    .entry(subject)
                    .or_default();
                let previous = usage.directional.as_ref();
                if previous.is_some_and(|value| {
                    uploaded_bytes < value.uploaded_bytes
                        || downloaded_bytes < value.downloaded_bytes
                }) {
                    return Err(Problem::Storage);
                }
                let directional = DirectionalUsage {
                    legacy_used_bytes: previous
                        .map_or(usage.used_bytes, |value| value.legacy_used_bytes),
                    uploaded_bytes,
                    downloaded_bytes,
                };
                usage.used_bytes = directional.billed().ok_or(Problem::Storage)?;
                usage.directional = Some(directional);
            }
            Record::Adjusted {
                subject,
                period,
                limit_bytes,
            } => {
                if !crate::commerce::valid_subject(&subject) || !valid_traffic_period(&period) {
                    return Err(Problem::Storage);
                }
                self.periods
                    .entry(period)
                    .or_default()
                    .entry(subject)
                    .or_default()
                    .adjusted_limit_bytes = Some(limit_bytes);
            }
            Record::AdminAdjusted {
                request_id,
                adjustment,
            } => {
                if !valid_adjustment_id(&request_id)
                    || !adjustment.valid()
                    || self.admin_adjustments.len() >= MAX_ADMIN_ADJUSTMENTS
                    || self.admin_adjustments.contains_key(&request_id)
                {
                    return Err(Problem::Storage);
                }
                let usage = self
                    .periods
                    .entry(adjustment.period.clone())
                    .or_default()
                    .entry(adjustment.subject.clone())
                    .or_default();
                if usage.used_bytes.checked_add(adjustment.after) != Some(adjustment.limit_bytes) {
                    return Err(Problem::Storage);
                }
                usage.adjusted_limit_bytes = Some(adjustment.limit_bytes);
                self.admin_adjustments.insert(request_id, adjustment);
            }
            Record::Paid { order_id, grant } => {
                if !valid_order_id(&order_id)
                    || !crate::commerce::valid_subject(&grant.subject)
                    || !valid_traffic_period(&grant.period)
                    || grant.bytes == 0
                    || self.orders.contains_key(&order_id)
                {
                    return Err(Problem::Storage);
                }
                let usage = self
                    .periods
                    .entry(grant.period.clone())
                    .or_default()
                    .entry(grant.subject.clone())
                    .or_default();
                let total = usage
                    .paid_bytes
                    .checked_add(grant.bytes)
                    .ok_or(Problem::Storage)?;
                total
                    .checked_add(FREE_MONTHLY_TRAFFIC_BYTES)
                    .ok_or(Problem::Storage)?;
                if let Some(limit) = &mut usage.adjusted_limit_bytes {
                    *limit = limit.checked_add(grant.bytes).ok_or(Problem::Storage)?;
                }
                usage.paid_bytes = total;
                self.orders.insert(order_id, grant);
            }
        }
        Ok(())
    }
}

pub(super) struct TrafficLedger {
    file: File,
    state: LedgerState,
    appended: u64,
    failed: bool,
    version: u8,
}

impl TrafficLedger {
    /// Offline read-only rollout probe; never calls the repairing/writing
    /// ledger opener or dumps account, usage or receipt data.
    pub(super) fn requires_admin_reader(directory: &File) -> crate::Result<bool> {
        let path =
            PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd())).join(FILE_NAME);
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)?;
        private_file(&file)?;
        let mut bytes = Vec::new();
        file.take(MAX_JOURNAL + 1).read_to_end(&mut bytes)?;
        if bytes.is_empty() || bytes.len() as u64 > MAX_JOURNAL || bytes.last() != Some(&b'\n') {
            return Err("traffic journal needs normal reader validation before rollout".into());
        }
        let mut requires_v1 = false;
        for (index, line) in bytes[..bytes.len() - 1]
            .split(|byte| *byte == b'\n')
            .enumerate()
        {
            if line.is_empty() || line.len() > if index == 0 { MAX_SNAPSHOT } else { 4096 } {
                return Err("invalid traffic journal record size".into());
            }
            let record: Record =
                serde_json::from_slice(line).map_err(|_| "invalid traffic journal record")?;
            match record {
                Record::Snapshot {
                    version: 1 | 2,
                    state,
                } if index == 0 => {
                    state.validate().map_err(|_| "invalid traffic snapshot")?;
                    requires_v1 |= !state.admin_adjustments.is_empty();
                }
                Record::Snapshot { .. } => return Err("invalid traffic snapshot position".into()),
                Record::AdminAdjusted { .. } if index > 0 => requires_v1 = true,
                _ if index == 0 => return Err("traffic journal missing snapshot".into()),
                _ => {}
            }
        }
        Ok(requires_v1)
    }

    #[cfg(test)]
    pub(super) fn open(directory: &File) -> crate::Result<Self> {
        Self::open_for_store(directory, false)
    }

    pub(super) fn open_for_store(directory: &File, established: bool) -> crate::Result<Self> {
        let dir = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
        let mut file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(!established)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(dir.join(FILE_NAME))?;
        private_file(&file)?;
        if established && file.metadata()?.len() == 0 {
            return Err("established external accounting journal is empty".into());
        }
        if file.metadata()?.len() > MAX_JOURNAL {
            return Err("traffic journal exceeds its bounded storage limit".into());
        }
        let mut bytes = Vec::new();
        (&mut file).take(MAX_JOURNAL + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_JOURNAL {
            return Err("traffic journal exceeds its bounded storage limit".into());
        }
        let complete = bytes.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
        if !bytes.is_empty() && complete == 0 {
            return Err("incomplete traffic snapshot; refusing to reset quota".into());
        }
        if complete != bytes.len() {
            // An incomplete final append was never acknowledged for forwarding.
            // Complete but malformed records fail closed instead of resetting quota.
            file.set_len(complete as u64)?;
            file.sync_all()?;
            bytes.truncate(complete);
        }
        let mut state = LedgerState::default();
        let mut appended = 0;
        let mut version = 2;
        for (index, line) in bytes.split_inclusive(|b| *b == b'\n').enumerate() {
            let line = &line[..line.len() - 1];
            if line.is_empty()
                || (index == 0 && line.len() > MAX_SNAPSHOT)
                || (index > 0 && line.len() > 4096)
            {
                return Err("invalid traffic journal record size".into());
            }
            let record = serde_json::from_slice::<Record>(line)
                .map_err(|_| "invalid traffic journal; refusing to reset quota")?;
            if index == 0 {
                match record {
                    Record::Snapshot {
                        version: snapshot_version @ (1 | 2),
                        state: snapshot,
                    } => {
                        version = snapshot_version;
                        if version == 1
                            && snapshot
                                .periods
                                .values()
                                .flat_map(BTreeMap::values)
                                .any(|usage| usage.directional.is_some())
                        {
                            return Err("directional traffic requires a version 2 snapshot".into());
                        }
                        state = snapshot;
                    }
                    _ => return Err("traffic journal is missing its initial snapshot".into()),
                }
                state
                    .validate()
                    .map_err(|_| "invalid traffic quota snapshot")?;
            } else {
                if version == 1 && matches!(record, Record::DirectionalUsed { .. }) {
                    return Err("directional traffic requires a version 2 journal".into());
                }
                appended += line.len() as u64 + 1;
                state
                    .apply(record)
                    .map_err(|_| "invalid traffic quota reservation")?;
            }
        }
        state
            .validate()
            .map_err(|_| "invalid traffic quota ledger")?;
        if bytes.is_empty() {
            let mut initial = serde_json::to_vec(&Record::Snapshot {
                version: 2,
                state: LedgerState::default(),
            })?;
            initial.push(b'\n');
            file.write_all(&initial)?;
            file.sync_all()?;
            directory.sync_all()?;
        }
        Ok(Self {
            file,
            state,
            appended,
            failed: false,
            version,
        })
    }

    pub(super) fn verify_grant(
        &self,
        order: &crate::commerce::store::Order,
    ) -> Result<(), Problem> {
        let expected = Grant {
            subject: order.subject.clone(),
            period: order.period.clone(),
            bytes: order.bytes,
        };
        if self.state.orders.get(&order.id) != Some(&expected) {
            return Err(Problem::TrafficGrantConflict);
        }
        Ok(())
    }

    pub(super) fn snapshot(
        &self,
        subject: &str,
        period: &str,
        utc_offset_minutes: i32,
        budget: impl Into<TrafficBudget>,
    ) -> Result<TrafficQuota, Problem> {
        let budget = budget.into();
        if self.failed {
            return Err(Problem::Storage);
        }
        if !crate::commerce::valid_subject(subject) || !valid_traffic_period(period) {
            return Err(Problem::Invalid);
        }
        let usage = self.state.usage(subject, period);
        let mut quota = TrafficQuota::new(
            period.to_owned(),
            utc_offset_minutes,
            usage.used_bytes,
            usage.paid_bytes,
            budget,
        );
        if let Some(directional) = &usage.directional {
            quota.uploaded_bytes = directional.uploaded_bytes;
            quota.downloaded_bytes = directional.downloaded_bytes;
            quota.legacy_used_bytes = directional.legacy_used_bytes;
        }
        if let Some(limit) = usage.adjusted_limit_bytes.filter(|_| !budget.unlimited) {
            quota.limit_bytes = Some(limit);
            quota.remaining_bytes = Some(limit.saturating_sub(usage.used_bytes));
        }
        Ok(quota)
    }

    #[cfg(test)]
    pub(super) fn reserve(
        &mut self,
        directory: &File,
        subject: &str,
        period: &str,
        utc_offset_minutes: i32,
        bytes: u64,
        budget: impl Into<TrafficBudget>,
    ) -> Result<(), Problem> {
        let quota = self.snapshot(subject, period, utc_offset_minutes, budget)?;
        if quota
            .remaining_bytes
            .is_some_and(|remaining| bytes > remaining)
        {
            return Err(Problem::TrafficQuotaExceeded);
        }
        if bytes == 0 {
            return Ok(());
        }
        let used_bytes = quota.used_bytes.checked_add(bytes).ok_or(Problem::Limit)?;
        self.require_period_capacity(subject, period)?;
        self.append(
            directory,
            Record::Used {
                subject: subject.into(),
                period: period.into(),
                used_bytes,
            },
        )
    }

    pub(super) fn reserve_frame(
        &mut self,
        directory: &File,
        subject: &str,
        period: &str,
        utc_offset_minutes: i32,
        frame: TrafficFrame,
        budget: impl Into<TrafficBudget>,
    ) -> Result<(), Problem> {
        let quota = self.snapshot(subject, period, utc_offset_minutes, budget)?;
        if frame.bytes == 0 {
            return Ok(());
        }
        let mut directional = DirectionalUsage {
            legacy_used_bytes: quota.legacy_used_bytes,
            uploaded_bytes: quota.uploaded_bytes,
            downloaded_bytes: quota.downloaded_bytes,
        };
        let counter = if frame.uploaded {
            &mut directional.uploaded_bytes
        } else {
            &mut directional.downloaded_bytes
        };
        *counter = counter.checked_add(frame.bytes).ok_or(Problem::Limit)?;
        let billed = directional.billed().ok_or(Problem::Limit)?;
        if quota.limit_bytes.is_some_and(|limit| billed > limit) {
            return Err(Problem::TrafficQuotaExceeded);
        }
        self.require_period_capacity(subject, period)?;
        self.append(
            directory,
            Record::DirectionalUsed {
                subject: subject.into(),
                period: period.into(),
                uploaded_bytes: directional.uploaded_bytes,
                downloaded_bytes: directional.downloaded_bytes,
            },
        )
    }

    pub(super) fn set_remaining(
        &mut self,
        directory: &File,
        subject: &str,
        period: &str,
        utc_offset_minutes: i32,
        remaining_bytes: u64,
        free_bytes: u64,
    ) -> Result<(), Problem> {
        let quota = self.snapshot(
            subject,
            period,
            utc_offset_minutes,
            TrafficBudget {
                free_bytes,
                unlimited: false,
            },
        )?;
        let limit_bytes = quota
            .used_bytes
            .checked_add(remaining_bytes)
            .ok_or(Problem::Invalid)?;
        // A same-value administrator edit still establishes an override. It
        // must survive a later tier/configuration change in this same month.
        if self.state.usage(subject, period).adjusted_limit_bytes == Some(limit_bytes) {
            return Ok(());
        }
        self.require_period_capacity(subject, period)?;
        self.append(
            directory,
            Record::Adjusted {
                subject: subject.into(),
                period: period.into(),
                limit_bytes,
            },
        )
    }

    /// The existing ledger lock covers computation and durable append. Replays
    /// return the original committed receipt; conflicting ID reuse is rejected.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn admin_adjust(
        &mut self,
        directory: &File,
        actor: &str,
        subject: &str,
        period: &str,
        current_period: &str,
        utc_offset_minutes: i32,
        free_bytes: u64,
        request_id: &str,
        mode: QuotaMode,
        bytes: u64,
    ) -> Result<AdminAdjustment, Problem> {
        if self.failed {
            return Err(Problem::Storage);
        }
        if !valid_adjustment_id(request_id)
            || !crate::commerce::valid_subject(actor)
            || !crate::commerce::valid_subject(subject)
            || !valid_traffic_period(period)
        {
            return Err(Problem::Invalid);
        }
        if let Some(old) = self.state.admin_adjustments.get(request_id) {
            if old.actor == actor
                && old.subject == subject
                && old.period == period
                && old.mode == mode
                && old.bytes == bytes
            {
                return Ok(old.clone());
            }
            return Err(Problem::Invalid);
        }
        if period != current_period {
            return Err(Problem::Invalid);
        }
        if self.state.admin_adjustments.len() >= MAX_ADMIN_ADJUSTMENTS {
            return Err(Problem::Limit);
        }
        let quota = self.snapshot(
            subject,
            period,
            utc_offset_minutes,
            TrafficBudget {
                free_bytes,
                unlimited: false,
            },
        )?;
        let before = quota.remaining_bytes.ok_or(Problem::Invalid)?;
        let after = adjustment_result(mode, before, bytes).ok_or(Problem::Invalid)?;
        let limit_bytes = quota
            .used_bytes
            .checked_add(after)
            .ok_or(Problem::Invalid)?;
        self.require_period_capacity(subject, period)?;
        let adjustment = AdminAdjustment {
            actor: actor.into(),
            subject: subject.into(),
            period: period.into(),
            mode,
            bytes,
            before,
            after,
            limit_bytes,
            at: crate::commerce::now(),
        };
        self.append(
            directory,
            Record::AdminAdjusted {
                request_id: request_id.into(),
                adjustment: adjustment.clone(),
            },
        )?;
        Ok(adjustment)
    }

    fn require_period_capacity(&self, subject: &str, period: &str) -> Result<(), Problem> {
        if !self
            .state
            .periods
            .get(period)
            .is_some_and(|p| p.contains_key(subject))
            && self
                .state
                .periods
                .values()
                .map(BTreeMap::len)
                .sum::<usize>()
                >= MAX_ACCOUNT_PERIODS
        {
            return Err(Problem::Limit);
        }
        Ok(())
    }

    /// Returns false only for an identical, already durable grant. Late first-time
    /// payments are rejected; they must be resolved by commerce, never shifted to
    /// another month. Deduplication survives monthly rollover and compaction.
    pub(super) fn grant(
        &mut self,
        directory: &File,
        subject: &str,
        period: &str,
        current_period: &str,
        order_id: &str,
        bytes: u64,
    ) -> Result<bool, Problem> {
        if self.failed {
            return Err(Problem::Storage);
        }
        if !crate::commerce::valid_subject(subject)
            || !valid_traffic_period(period)
            || !valid_order_id(order_id)
            || bytes == 0
        {
            return Err(Problem::Invalid);
        }
        let grant = Grant {
            subject: subject.into(),
            period: period.into(),
            bytes,
        };
        if let Some(existing) = self.state.orders.get(order_id) {
            return if existing == &grant {
                Ok(false)
            } else {
                Err(Problem::TrafficGrantConflict)
            };
        }
        if period != current_period {
            return Err(Problem::TrafficPeriodMismatch);
        }
        if self.state.orders.len() >= MAX_ORDERS {
            return Err(Problem::Limit);
        }
        self.require_period_capacity(subject, period)?;
        let usage = self.state.usage(subject, period);
        usage
            .paid_bytes
            .checked_add(bytes)
            .and_then(|total| total.checked_add(FREE_MONTHLY_TRAFFIC_BYTES))
            .ok_or(Problem::Limit)?;
        if let Some(limit) = usage.adjusted_limit_bytes {
            limit.checked_add(bytes).ok_or(Problem::Limit)?;
        }
        self.append(
            directory,
            Record::Paid {
                order_id: order_id.into(),
                grant,
            },
        )?;
        Ok(true)
    }

    fn append(&mut self, directory: &File, record: Record) -> Result<(), Problem> {
        if self.failed {
            return Err(Problem::Storage);
        }
        if self.version < 2 || self.appended >= COMPACT_AFTER {
            self.compact(directory)?;
        }
        let mut bytes = serde_json::to_vec(&record).map_err(|_| Problem::Storage)?;
        bytes.push(b'\n');
        if self
            .file
            .write_all(&bytes)
            .and_then(|_| self.file.sync_data())
            .is_err()
        {
            self.failed = true;
            return Err(Problem::Storage);
        }
        self.appended += bytes.len() as u64;
        if self.state.apply(record).is_err() {
            self.failed = true;
            return Err(Problem::Storage);
        }
        Ok(())
    }

    fn compact(&mut self, directory: &File) -> Result<(), Problem> {
        #[derive(Serialize)]
        struct Snapshot<'a> {
            r#type: &'static str,
            version: u8,
            state: &'a LedgerState,
        }
        let mut bytes = serde_json::to_vec(&Snapshot {
            r#type: "snapshot",
            version: 2,
            state: &self.state,
        })
        .map_err(|_| Problem::Storage)?;
        if bytes.len() > MAX_SNAPSHOT {
            return Err(Problem::Limit);
        }
        bytes.push(b'\n');
        let dir = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
        let temporary = dir.join(format!(
            ".traffic-{}.tmp",
            super::random().map_err(|_| Problem::Storage)?
        ));
        let result = (|| -> std::io::Result<File> {
            let mut file = OpenOptions::new()
                .read(true)
                .append(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&temporary)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::rename(&temporary, dir.join(FILE_NAME))?;
            directory.sync_all()?;
            Ok(file)
        })();
        match result {
            Ok(file) => {
                self.file = file;
                self.appended = 0;
                self.version = 2;
                Ok(())
            }
            Err(_) => {
                let _ = fs::remove_file(&temporary);
                self.failed = true;
                Err(Problem::Storage)
            }
        }
    }
}

#[cfg(test)]
mod tests;
