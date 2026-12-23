// Durable, private delivery admission ledger: no address, OTP, IP or account ID.
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};

use super::{DAY, HOUR, Purpose};
use crate::{Result, private_file, random};

const MAX_BYTES: u64 = 16 * 1024;
const NAME: &str = "email-delivery-budget-v1.json";

pub(super) struct Budget {
    directory: File,
    root: PathBuf,
    registration_daily_limit: usize,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Spend {
    purpose: Purpose,
    mailbox: String,
    second: u64,
}

pub(super) fn daily_site(p: Purpose) -> usize {
    match p {
        Purpose::Bind => 15,
        Purpose::Login => 60,
        Purpose::Register => 10,
    }
}

pub(super) fn daily_mailbox(p: Purpose) -> usize {
    match p {
        Purpose::Bind => 4,
        Purpose::Login => 6,
        Purpose::Register => 2,
    }
}

pub(super) fn hourly_mailbox(p: Purpose) -> usize {
    match p {
        Purpose::Bind => 2,
        Purpose::Login => 3,
        Purpose::Register => 1,
    }
}

impl Budget {
    pub(super) fn open(directory: &File, registration_daily_limit: usize) -> Result<Self> {
        let directory = directory.try_clone()?;
        let root = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
        Ok(Self {
            directory,
            root,
            registration_daily_limit,
        })
    }

    pub(super) fn reserve(&self, purpose: Purpose, mailbox: &str) -> Result<bool> {
        self.reserve_at(
            purpose,
            mailbox,
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
        )
    }

    fn reserve_at(&self, purpose: Purpose, mailbox: &str, now: u64) -> Result<bool> {
        let file = self.root.join(NAME);
        let mut entries = read(&file)?;
        // A rolled-back clock must never refund spent capacity.
        if entries.iter().any(|row| row.second > now) {
            return Err("system clock precedes email budget timestamp".into());
        }
        entries.retain(|row| now - row.second < DAY.as_secs());
        let buckets = entries.iter().filter(|row| row.purpose == purpose);
        let limit = if purpose == Purpose::Register {
            self.registration_daily_limit
        } else {
            daily_site(purpose)
        };
        if buckets.clone().count() >= limit {
            return Ok(false);
        }
        let mailbox_rows = buckets.filter(|row| row.mailbox == mailbox);
        if mailbox_rows.clone().count() >= daily_mailbox(purpose)
            || mailbox_rows
                .filter(|row| now - row.second < HOUR.as_secs())
                .count()
                >= hourly_mailbox(purpose)
        {
            return Ok(false);
        }
        entries.push(Spend {
            purpose,
            mailbox: mailbox.into(),
            second: now,
        });
        let bytes = serde_json::to_vec(&entries)?;
        let stage = self.root.join(format!("email-delivery-{}.tmp", random()?));
        let update = (|| -> Result<()> {
            let mut writer = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
                .open(&stage)?;
            writer.write_all(&bytes)?;
            writer.sync_all()?;
            fs::rename(&stage, file)?;
            self.directory.sync_all()?;
            Ok(())
        })();
        if update.is_err() {
            let _ = fs::remove_file(stage);
        }
        update.map(|()| true)
    }
}

fn read(path: &Path) -> Result<Vec<Spend>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    private_file(&file)?;
    let mut data = Vec::new();
    file.take(MAX_BYTES + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_BYTES {
        return Err("email budget exceeds size limit".into());
    }
    let entries: Vec<Spend> = serde_json::from_slice(&data)?;
    if entries.len()
        > daily_site(Purpose::Bind) + daily_site(Purpose::Login) + daily_site(Purpose::Register)
        || entries.iter().any(|row| {
            row.mailbox.len() != 64
                || !row
                    .mailbox
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
    {
        return Err("invalid email budget ledger".into());
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    #[test]
    fn registration_cap_survives_restart_without_spending_login_capacity() -> Result<()> {
        let path = std::env::temp_dir().join(format!("meter-register-budget-{}", random()?));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        let file = File::open(&path)?;
        let mailbox = "a".repeat(64);
        let other = "b".repeat(64);
        let now = 200_000;
        let budget = Budget::open(&file, 1)?;
        assert!(budget.reserve_at(Purpose::Register, &mailbox, now)?);
        drop(budget);
        let budget = Budget::open(&file, 1)?;
        assert!(!budget.reserve_at(Purpose::Register, &other, now + 300)?);
        assert!(budget.reserve_at(Purpose::Login, &other, now + 300)?);
        assert!(budget.reserve_at(Purpose::Bind, &other, now + 300)?);
        assert!(budget.reserve_at(Purpose::Register, &other, now + DAY.as_secs())?);
        drop(budget);
        fs::remove_dir_all(path)?;
        Ok(())
    }

    #[test]
    fn spent_capacity_survives_reopen_and_malformed_ledger_fails_closed() -> Result<()> {
        let path = std::env::temp_dir().join(format!("meter-email-budget-test-{}", random()?));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        let file = File::open(&path)?;
        let budget = Budget::open(&file, 10)?;
        let mailbox = "a".repeat(64);
        let now = 200_000;
        for i in 0..3 {
            assert!(budget.reserve_at(Purpose::Login, &mailbox, now + i * 300)?);
        }
        drop(budget);
        let budget = Budget::open(&file, 10)?;
        assert!(!budget.reserve_at(Purpose::Login, &mailbox, now + 900)?);
        assert!(budget.reserve_at(Purpose::Bind, &mailbox, now + 900)?);
        assert!(budget.reserve_at(Purpose::Login, &mailbox, now + HOUR.as_secs())?);
        assert!(budget.reserve_at(Purpose::Login, &mailbox, now).is_err());
        assert!(budget.reserve_at(Purpose::Login, &mailbox, now + DAY.as_secs())?);
        assert_eq!(
            fs::metadata(path.join(NAME))?.permissions().mode() & 0o777,
            0o600
        );
        fs::write(path.join(NAME), b"not JSON")?;
        assert!(
            budget
                .reserve_at(Purpose::Login, &mailbox, now + DAY.as_secs())
                .is_err()
        );
        fs::remove_dir_all(path)?;
        Ok(())
    }
}
