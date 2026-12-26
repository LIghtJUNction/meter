//! Independent admission statistics. The existing account writer lease serializes
//! this store; it is deliberately separate from traffic and billing.
use super::{App, private_file};
use axum::{
    Json,
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::PathBuf,
    sync::Arc,
};

const NAME: &str = "tool-calls.jsonl";
const WINDOW: u64 = 120;
const FUTURE: u64 = 10;
const COMPACT_AFTER: u64 = 4 * 1024 * 1024;
const MAX_SNAPSHOT: usize = 64 * 1024 * 1024;
const MAX_RECENT: usize = 100_000;
const MAX_USERS: usize = 500_000;
const MAX_JOURNAL: u64 = MAX_SNAPSHOT as u64 + COMPACT_AFTER + 4096;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Counts {
    since: u64,
    floor: u64,
    total: u64,
    users: BTreeMap<String, u64>,
    recent: BTreeSet<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Record {
    Snapshot {
        version: u8,
        state: Counts,
    },
    Accepted {
        at: u64,
        subject: String,
        event: String,
    },
}

fn event(value: &str) -> Option<(u64, &str)> {
    let (time, nonce) = value.split_once(':')?;
    if time.len() != 20
        || nonce.len() != 32
        || !time.bytes().all(|b| b.is_ascii_digit())
        || !nonce
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    Some((time.parse().ok()?, nonce))
}
fn valid_event(value: &str, now: u64) -> bool {
    event(value)
        .is_some_and(|(at, _)| at >= now.saturating_sub(WINDOW) && at <= now.saturating_add(FUTURE))
}
fn recent_key(subject: &str, id: &str) -> String {
    format!("{id}:{subject}")
}
fn recent_time(key: &str) -> Option<u64> {
    let mut pieces = key.splitn(3, ':');
    let time = pieces.next()?;
    let nonce = pieces.next()?;
    let id = format!("{time}:{nonce}");
    let subject = pieces.next()?;
    if !crate::commerce::valid_subject(subject) {
        return None;
    }
    event(&id).map(|(at, _)| at)
}

impl Counts {
    fn new(now: u64) -> Self {
        Self {
            since: now,
            floor: now,
            total: 0,
            users: BTreeMap::new(),
            recent: BTreeSet::new(),
        }
    }
    fn prune(&mut self, now: u64) {
        while self
            .recent
            .first()
            .and_then(|key| recent_time(key))
            .is_some_and(|at| at < now.saturating_sub(WINDOW))
        {
            self.recent.pop_first();
        }
    }
    fn validate(&self) -> bool {
        self.since <= self.floor
            && self.users.len() <= MAX_USERS
            && self.recent.len() <= MAX_RECENT
            && self
                .users
                .iter()
                .all(|(subject, count)| crate::commerce::valid_subject(subject) && *count > 0)
            && self
                .users
                .values()
                .try_fold(0u64, |sum, count| sum.checked_add(*count))
                == Some(self.total)
            && self.recent.iter().all(|key| {
                recent_time(key).is_some_and(|at| {
                    at >= self.floor.saturating_sub(WINDOW)
                        && at <= self.floor.saturating_add(FUTURE)
                }) && key
                    .splitn(3, ':')
                    .nth(2)
                    .is_some_and(|subject| self.users.contains_key(subject))
            })
    }
    fn apply(&mut self, at: u64, subject: &str, id: &str) -> crate::Result<()> {
        if at < self.floor || !valid_event(id, at) || !crate::commerce::valid_subject(subject) {
            return Err("invalid tool count admission record".into());
        }
        self.prune(at);
        let key = recent_key(subject, id);
        if self.recent.contains(&key)
            || self.recent.len() >= MAX_RECENT
            || (!self.users.contains_key(subject) && self.users.len() >= MAX_USERS)
        {
            return Err("duplicate or oversized tool count journal".into());
        }
        let total = self.total.checked_add(1).ok_or("tool count overflow")?;
        let count = self
            .users
            .get(subject)
            .copied()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or("tool count overflow")?;
        self.total = total;
        self.users.insert(subject.to_owned(), count);
        self.recent.insert(key);
        self.floor = at;
        Ok(())
    }
}

pub(super) struct Ledger {
    file: File,
    state: Counts,
    appended: u64,
    failed: bool,
}

fn root(directory: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()))
}

impl Ledger {
    pub(super) fn open(directory: &File) -> crate::Result<Self> {
        let path = root(directory).join(NAME);
        let mut file = match OpenOptions::new()
            .read(true)
            .append(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(&path)
        {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let state = Counts::new(crate::commerce::now());
                let file = Self::checkpoint(directory, &state)?;
                return Ok(Self {
                    file,
                    state,
                    appended: 0,
                    failed: false,
                });
            }
            Err(e) => return Err(e.into()),
        };
        private_file(&file)?;
        if file.metadata()?.len() > MAX_JOURNAL {
            return Err("tool count journal too large".into());
        }
        let mut bytes = Vec::new();
        (&mut file).take(MAX_JOURNAL + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_JOURNAL {
            return Err("tool count journal too large".into());
        }
        let complete = bytes.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
        if complete == 0 {
            return Err("missing tool count checkpoint".into());
        }
        if complete != bytes.len() {
            file.set_len(complete as u64)?;
            file.sync_all()?;
            bytes.truncate(complete);
        }
        let mut lines = bytes.split_inclusive(|b| *b == b'\n');
        let first = lines.next().ok_or("missing tool count checkpoint")?;
        if first.len() > MAX_SNAPSHOT {
            return Err("tool count checkpoint too large".into());
        }
        let Record::Snapshot {
            version: 1,
            mut state,
        } = serde_json::from_slice::<Record>(first)?
        else {
            return Err("invalid tool count checkpoint".into());
        };
        if !state.validate() {
            return Err("invalid tool count checkpoint".into());
        }
        let mut appended = 0;
        for line in lines {
            if line.len() > 4096 {
                return Err("tool count record too large".into());
            }
            let Record::Accepted { at, subject, event } = serde_json::from_slice::<Record>(line)?
            else {
                return Err("invalid tool count record".into());
            };
            state.apply(at, &subject, &event)?;
            appended += line.len() as u64;
        }
        if !state.validate() {
            return Err("invalid tool count journal".into());
        }
        Ok(Self {
            file,
            state,
            appended,
            failed: false,
        })
    }
    fn checkpoint(directory: &File, state: &Counts) -> crate::Result<File> {
        // Atomic independent snapshot, old binary ignores this additional file.
        let mut bytes = serde_json::to_vec(&json!({"type":"snapshot","version":1,"state":state}))?;
        bytes.push(b'\n');
        if bytes.len() > MAX_SNAPSHOT {
            return Err("tool count checkpoint too large".into());
        }
        let dir = root(directory);
        let tmp = dir.join(format!(".tool-count-{}.tmp", super::random()?));
        let result = (|| -> crate::Result<File> {
            let mut file = OpenOptions::new()
                .read(true)
                .append(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&tmp)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::rename(&tmp, dir.join(NAME))?;
            directory.sync_all()?;
            Ok(file)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result
    }
    fn record_at(
        &mut self,
        directory: &File,
        subject: &str,
        id: &str,
        now: u64,
    ) -> crate::Result<()> {
        if self.failed {
            return Err("tool count storage unavailable".into());
        }
        let now = now.max(self.state.floor);
        if !valid_event(id, now) || !crate::commerce::valid_subject(subject) {
            return Err("invalid tool call event".into());
        }
        // Never prune beyond the durable floor without recording that advance.
        // Duplicates within the accepted replay window return the same result.
        if self.state.recent.contains(&recent_key(subject, id)) {
            return Ok(());
        }
        self.state.floor = now;
        self.state.prune(now);
        if self.state.recent.len() >= MAX_RECENT
            || self.state.total == u64::MAX
            || (!self.state.users.contains_key(subject) && self.state.users.len() >= MAX_USERS)
        {
            return Err("tool count capacity exceeded".into());
        }
        if self.appended >= COMPACT_AFTER {
            // A checkpoint's replay floor must include any IDs pruned before it.
            self.state.floor = now;
            match Self::checkpoint(directory, &self.state) {
                Ok(file) => {
                    self.file = file;
                    self.appended = 0;
                }
                Err(error) => {
                    self.failed = true;
                    return Err(error);
                }
            }
        }
        let mut bytes = serde_json::to_vec(&Record::Accepted {
            at: now,
            subject: subject.into(),
            event: id.into(),
        })?;
        bytes.push(b'\n');
        if self
            .file
            .write_all(&bytes)
            .and_then(|_| self.file.sync_data())
            .is_err()
        {
            self.failed = true;
            return Err("tool count journal write failed".into());
        }
        self.appended += bytes.len() as u64;
        if let Err(error) = self.state.apply(now, subject, id) {
            self.failed = true;
            return Err(error);
        }
        Ok(())
    }
    pub(super) fn total(&self) -> u64 {
        self.state.total
    }
    pub(super) fn count(&self, subject: &str) -> u64 {
        self.state.users.get(subject).copied().unwrap_or(0)
    }
    pub(super) fn since(&self) -> u64 {
        self.state.since
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Admission {
    event: String,
}
fn consumer_subject(app: &App, headers: &HeaderMap) -> Option<String> {
    if !app.verify_meter(headers) {
        return None;
    }
    let token = super::mcp_oauth::bearer_value(headers)?;
    let (_, signed) = app.receiver.verify(token)?;
    let audience = data_encoding::BASE64URL_NOPAD.encode(
        ring::digest::digest(
            &ring::digest::SHA256,
            format!("{}/mcp", app.settings.public_url).as_bytes(),
        )
        .as_ref(),
    );
    let parts: Vec<_> = signed.split('~').collect();
    if !matches!(parts.len(), 3 | 4) || parts[1] != "mcp" || parts[2] != audience {
        return None;
    }
    let workload = app.workload(headers);
    workload
        .as_ref()
        .map(|grant| grant.owner.as_str())
        .or_else(|| super::mcp_oauth::meter_subject(&app.receiver, headers))
        .filter(|subject| app.allowed(subject))
        .map(str::to_owned)
}
// Internal version negotiation. No capability or per-user statistics are
// exposed to callers lacking both the trusted Meter key and root MCP bearer.
pub(super) async fn capability(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    if consumer_subject(&app, &headers).is_none() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if app.tool_calls.is_none() {
        return StatusCode::NOT_FOUND.into_response();
    }
    (StatusCode::NO_CONTENT, [("x-ssmcp-tool-calls", "v1")]).into_response()
}

pub(super) async fn accept(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Json(input): Json<Admission>,
) -> Response {
    let Some(subject) = consumer_subject(&app, &headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if app.tool_calls.is_none() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let result = tokio::task::spawn_blocking(move || {
        let ledger = app.tool_calls.as_ref().ok_or(StatusCode::NOT_FOUND)?;
        let mut ledger = ledger.lock().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let now = crate::commerce::now();
        if !valid_event(&input.event, now.max(ledger.state.floor)) {
            return Err(StatusCode::BAD_REQUEST);
        }
        ledger
            .record_at(&app.state_dir, &subject, &input.event, now)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    })
    .await;
    match result {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err(status)) => status.into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

fn try_read(
    ledger: &std::sync::Mutex<Ledger>,
) -> Result<std::sync::MutexGuard<'_, Ledger>, StatusCode> {
    let guard = ledger
        .try_lock()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    if guard.failed {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    Ok(guard)
}

pub(super) async fn public(State(app): State<Arc<App>>) -> Response {
    let Some(ledger) = &app.tool_calls else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Ok(ledger) = try_read(ledger) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    Json(json!({"accepted_tool_calls":ledger.total(),"since_unix":ledger.since()})).into_response()
}
pub(super) async fn own(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    let Some(subject) = app.subject(&headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Some(ledger) = &app.tool_calls else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Ok(ledger) = try_read(ledger) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    Json(json!({"accepted_tool_calls":ledger.count(subject),"since_unix":ledger.since()}))
        .into_response()
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AdminQuery {
    subject: Option<String>,
}
pub(super) async fn admin(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Query(query): Query<AdminQuery>,
) -> Response {
    let Some(actor) = app.subject(&headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if !crate::manage::web_admin(&app, &headers, actor) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if let Some(subject) = &query.subject {
        if !crate::commerce::valid_subject(subject) {
            return StatusCode::BAD_REQUEST.into_response();
        }
        let Ok(directory) = app.directory.lock() else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        if !directory.accounts().contains_key(subject) {
            return StatusCode::NOT_FOUND.into_response();
        }
    }
    let Some(ledger) = &app.tool_calls else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Ok(ledger) = try_read(ledger) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let count = query
        .subject
        .as_deref()
        .map_or(ledger.total(), |subject| ledger.count(subject));
    Json(json!({"accepted_tool_calls":count,"since_unix":ledger.since()})).into_response()
}
pub(super) fn display(app: &App, subject: Option<&str>) -> String {
    let Some(ledger) = &app.tool_calls else {
        return String::new();
    };
    let l = crate::site::Locale::current();
    let title = if subject.is_some() {
        l.pick("我的工具调用", "My tool calls")
    } else {
        l.pick("全站工具调用", "Server tool calls")
    };
    let Ok(ledger) = try_read(ledger) else {
        let notice = l.pick(
            "统计暂不可用，请稍后刷新。",
            "Statistics temporarily unavailable. Refresh later.",
        );
        return format!(
            r#"<section class="tool-calls"><h2>{title}</h2><p class="tool-calls-note">{notice}</p></section>"#
        );
    };
    let count = subject.map_or(ledger.total(), |s| ledger.count(s));
    let explanation = l.pick(
        "累计统计启用期间已接受的工具调用，不代表执行成功。",
        "Cumulative accepted tool calls during periods when statistics were enabled; not a success count.",
    );
    let first_enabled = crate::commerce::expiry_label(ledger.since(), 0)
        .unwrap_or_else(|_| ledger.since().to_string());
    let since_label = l.pick("首次启用时间", "First enabled");
    format!(
        r#"<section class="tool-calls"><h2>{title}</h2><p class="tool-calls-count"><strong>{count}</strong></p><p class="tool-calls-note">{explanation}</p><p class="tool-calls-since">{since_label}: {first_enabled}</p></section>"#
    )
}

pub(super) fn display_home(app: &App, subject: Option<&str>) -> String {
    let Some(ledger) = &app.tool_calls else {
        return String::new();
    };
    let l = crate::site::Locale::current();
    let title = l.pick("全站工具调用", "Server tool calls");
    let Ok(ledger) = try_read(ledger) else {
        let notice = l.pick(
            "统计暂不可用，请稍后刷新。",
            "Statistics temporarily unavailable. Refresh later.",
        );
        return format!(
            r#"<section class="tool-calls"><h2>{title}</h2><p class="tool-calls-note">{notice}</p></section>"#
        );
    };
    let total = ledger.total();
    let mine_html = subject
        .map(|s| {
            let mine = ledger.count(s);
            let label = l.pick("我的调用", "Yours");
            format!(r#" <span class="tool-calls-mine">{label} <span>{mine}</span></span>"#)
        })
        .unwrap_or_default();
    let explanation = l.pick("累计统计启用期间已接受的工具调用，不代表执行成功。", "Cumulative accepted tool calls during periods when statistics were enabled; not a success count.");
    let first_enabled = crate::commerce::expiry_label(ledger.since(), 0)
        .unwrap_or_else(|_| ledger.since().to_string());
    let since_label = l.pick("首次启用时间", "First enabled");
    format!(
        r#"<section class="tool-calls"><h2>{title}</h2><p class="tool-calls-count"><strong>{total}</strong>{mine_html}</p><p class="tool-calls-note">{explanation}</p><p class="tool-calls-since">{since_label}: {first_enabled}</p></section>"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "ssmcp-tool-count-test-{}",
                crate::random().unwrap()
            ));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
        fn dir(&self) -> File {
            File::open(&self.0).unwrap()
        }
        fn append(&self, value: &[u8]) {
            let mut f = OpenOptions::new()
                .append(true)
                .open(self.0.join(NAME))
                .unwrap();
            f.write_all(value).unwrap();
            f.sync_all().unwrap();
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn id(at: u64, n: u64) -> String {
        format!("{at:020}:{n:032x}")
    }

    #[test]
    fn retry_idempotency_is_subject_scoped_and_survives_restart() {
        let tmp = Temp::new();
        let dir = tmp.dir();
        let mut l = Ledger::open(&dir).unwrap();
        let at = l.since();
        let event = id(at, 1);
        l.record_at(&dir, "123", &event, at).unwrap();
        l.record_at(&dir, "123", &event, at).unwrap();
        l.record_at(&dir, "456", &event, at).unwrap();
        assert_eq!((l.total(), l.count("123"), l.count("456")), (2, 1, 1));
        drop(l);
        // Commit-before-ack crash: the same event is still recognized on reopen.
        let mut l = Ledger::open(&dir).unwrap();
        l.record_at(&dir, "123", &event, at).unwrap();
        assert_eq!(l.total(), 2);
        assert_eq!(l.count("789"), 0);
    }
    #[test]
    fn torn_tail_is_truncated_but_complete_corruption_fails_closed() {
        let tmp = Temp::new();
        let dir = tmp.dir();
        let mut l = Ledger::open(&dir).unwrap();
        let at = l.since();
        l.record_at(&dir, "123", &id(at, 1), at).unwrap();
        drop(l);
        let len = fs::metadata(tmp.0.join(NAME)).unwrap().len();
        tmp.append(b"{\"type\":");
        let l = Ledger::open(&dir).unwrap();
        assert_eq!(l.total(), 1);
        drop(l);
        assert_eq!(fs::metadata(tmp.0.join(NAME)).unwrap().len(), len);
        tmp.append(b"{\"type\":\"bad\"}\n");
        assert!(Ledger::open(&dir).is_err());
    }
    #[test]
    fn compaction_retains_counts_and_rejects_expired_ids_even_after_clock_rollback() {
        let tmp = Temp::new();
        let dir = tmp.dir();
        let mut l = Ledger::open(&dir).unwrap();
        let at = l.since();
        let old = id(at, 1);
        l.record_at(&dir, "123", &old, at).unwrap();
        let live = id(at + WINDOW + 1, 2);
        l.appended = COMPACT_AFTER;
        l.record_at(&dir, "123", &live, at + WINDOW + 1).unwrap();
        drop(l);
        let mut l = Ledger::open(&dir).unwrap();
        assert_eq!(l.total(), 2);
        assert!(l.record_at(&dir, "123", &old, at).is_err());
        l.record_at(&dir, "123", &live, at + WINDOW + 1).unwrap();
        assert_eq!(l.total(), 2);
        assert!(
            l.record_at(
                &dir,
                "123",
                &id(at + WINDOW + FUTURE + 2, 3),
                at + WINDOW + 1
            )
            .is_err()
        );
    }
    #[test]
    fn busy_writer_read_is_immediate_and_never_reports_zero() {
        let tmp = Temp::new();
        let ledger = std::sync::Mutex::new(Ledger::open(&tmp.dir()).unwrap());
        let _writer = ledger.lock().unwrap();
        let start = std::time::Instant::now();
        assert!(matches!(
            try_read(&ledger),
            Err(StatusCode::SERVICE_UNAVAILABLE)
        ));
        assert!(start.elapsed() < std::time::Duration::from_millis(50));
    }

    #[test]
    fn capacity_failure_after_prune_cannot_duplicate_after_clock_rollback_or_restart() {
        let tmp = Temp::new();
        let dir = tmp.dir();
        let mut l = Ledger::open(&dir).unwrap();
        let at = l.since();
        let old = id(at, 1);
        l.record_at(&dir, "123", &old, at).unwrap();
        // Model the checked admission capacity limit without filling 64 MiB.
        l.state.total = u64::MAX;
        let future = at + WINDOW + 1;
        assert!(l.record_at(&dir, "123", &id(future, 2), future).is_err());
        assert!(l.state.recent.is_empty() && l.state.floor == future);
        assert!(l.record_at(&dir, "123", &old, at).is_err());
        l.state.total = 1;
        drop(l);
        // The failed write never checkpointed the prune. On restart the prior
        // durable replay entry still protects the count even with a rolled clock.
        let mut l = Ledger::open(&dir).unwrap();
        l.record_at(&dir, "123", &old, at).unwrap();
        assert_eq!(l.total(), 1);
        l.record_at(&dir, "123", &id(future, 2), future).unwrap();
        assert_eq!(l.total(), 2);
    }

    #[test]
    fn concurrent_duplicate_and_distinct_admissions_are_serialized() {
        let tmp = Temp::new();
        let dir = Arc::new(tmp.dir());
        let ledger = Arc::new(std::sync::Mutex::new(Ledger::open(&dir).unwrap()));
        let at = ledger.lock().unwrap().since();
        let workers: Vec<_> = (0..8)
            .map(|n| {
                let dir = dir.clone();
                let l = ledger.clone();
                std::thread::spawn(move || {
                    l.lock()
                        .unwrap()
                        .record_at(&dir, "123", &id(at, 0), at)
                        .unwrap();
                    l.lock()
                        .unwrap()
                        .record_at(&dir, "123", &id(at, n + 1), at)
                        .unwrap();
                })
            })
            .collect();
        for worker in workers {
            worker.join().unwrap();
        }
        assert_eq!(ledger.lock().unwrap().total(), 9);
        drop(ledger);
        assert_eq!(Ledger::open(&dir).unwrap().count("123"), 9);
    }
}
