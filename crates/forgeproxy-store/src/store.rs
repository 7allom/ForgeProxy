//! The traffic store: every recorded exchange, kept in a SQLite database on disk.
//!
//! Memory holds only the rows the tables, the site map and the filters read ([`EntryRow`]: the
//! columns, no bodies). Requests and responses stay on disk until something opens one, and the
//! few opened last are kept in a small cache, so a long engagement's traffic costs disk space
//! rather than memory.
//!
//! The store is one shared handle (`Clone` shares it) that lives as long as the app: opening
//! another project points the same handle at another database, so every recorder already
//! holding it carries on recording into the right place.

use crate::http::{self, EntryRow, HttpEntry, Message};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Recorded traffic: rows in memory, requests and responses on disk.
pub type History = Store;

/// The traffic store every tool records into -- Proxy, Repeater, Intruder, Scanner and
/// Sequencer -- with the ids it hands out and the switch that pauses recording. Workers are
/// given a clone of it and keep it for as long as they run.
#[derive(Clone)]
pub struct Recorder {
    pub history: History,
    /// Hands out entry ids, counting up for the life of the project.
    pub next_id: Arc<Mutex<usize>>,
    /// Logger's capture switch. While it is set nothing is recorded at all, and every tool
    /// goes on sending exactly as it was: pausing stops the record, not the work.
    pub paused: Arc<std::sync::atomic::AtomicBool>,
    /// How many entries the store keeps. Shared, so changing it in Settings reaches the
    /// senders already running rather than only the next one to start.
    pub limit: Arc<std::sync::atomic::AtomicUsize>,
    /// What to do once the store is full: hold the capture rather than drop the oldest. The
    /// choice between keeping the start of an engagement and keeping the end of it.
    pub pause_when_full: Arc<std::sync::atomic::AtomicBool>,
}

impl Recorder {
    /// Build a recorder backed by `history` with shared `next_id` and entry `limit`.
    pub fn for_store(history: History, next_id: Arc<Mutex<usize>>, limit: usize) -> Self {
        Self {
            history,
            next_id,
            paused: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            limit: Arc::new(std::sync::atomic::AtomicUsize::new(limit.max(1))),
            pause_when_full: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    /// A store nothing else can reach, for a tool that is being tested on its own.
    #[cfg(any(test, feature = "test-support"))]
    pub fn new(limit: usize) -> Self {
        Self {
            history: Store::temporary(),
            next_id: Arc::new(Mutex::new(0)),
            paused: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            limit: Arc::new(std::sync::atomic::AtomicUsize::new(limit)),
            pause_when_full: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    /// The same, but holding the capture once full instead of dropping the oldest.
    #[cfg(any(test, feature = "test-support"))]
    pub fn new_pausing(limit: usize) -> Self {
        let r = Self::new(limit);
        r.pause_when_full
            .store(true, std::sync::atomic::Ordering::Relaxed);
        r
    }

    /// Is recording paused?
    pub fn paused(&self) -> bool {
        self.paused.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Record one request and whatever came back, if anything. The entry is built before
    /// acquiring the store lock so formatting large bodies never stalls other tools, and its
    /// monotonic id is assigned atomically under the insert lock so concurrent recorders can
    /// never insert out of id order. Returns the id the entry was recorded under, or `None`
    /// when it was not recorded at all.
    pub fn record(&self, entry: impl FnOnce(usize) -> HttpEntry) -> Option<usize> {
        if self.paused() {
            return None;
        }
        // Build before locking the store: formatting a large response must not hold up the
        // window's snapshot of the history, nor every other tool recording at the same time.
        // The real monotonic id is assigned atomically under the store's insert lock below.
        let built = entry(0);
        let limit = self
            .limit
            .load(std::sync::atomic::Ordering::Relaxed)
            .max(1);
        let keep_oldest = self
            .pause_when_full
            .load(std::sync::atomic::Ordering::Relaxed);
        match self.history.record_bounded(&self.next_id, built, limit, !keep_oldest) {
            Some(id) => Some(id),
            None => {
                // the store is full and the oldest entries are the ones worth keeping: stop
                // recording instead, and say so by setting the capture switch the Logger shows
                self.paused
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                None
            }
        }
    }
}

/// Default Site Map eligibility for a tool when callers do not supply an explicit flag.
pub fn default_site_map_eligibility(tool: &str) -> Option<bool> {
    if tool.eq_ignore_ascii_case("Intruder") {
        Some(false)
    } else if tool.eq_ignore_ascii_case("Proxy")
        || tool.eq_ignore_ascii_case("Repeater")
        || tool.eq_ignore_ascii_case("Sequencer")
        || tool.eq_ignore_ascii_case("Discovery")
    {
        Some(true)
    } else {
        None
    }
}

/// Record a request sent by a tool, storing `request` verbatim: the full raw HTTP request
/// (request line, headers and body) actually sent.
pub fn record_bg_full(
    rec: &Recorder,
    tool: &str,
    method: &str,
    url: &str,
    request: String,
    elapsed: Duration,
    r: &http::SendResult,
) -> usize {
    record_bg_full_message_with_eligibility(
        rec,
        tool,
        method,
        url,
        request.into(),
        elapsed,
        r,
        default_site_map_eligibility(tool),
    )
}

/// Same as [`record_bg_full`] with an explicit [`EntryRow::site_map_eligible`] flag.
#[allow(clippy::too_many_arguments)]
pub fn record_bg_full_with_eligibility(
    rec: &Recorder,
    tool: &str,
    method: &str,
    url: &str,
    request: String,
    elapsed: Duration,
    r: &http::SendResult,
    site_map_eligible: Option<bool>,
) -> usize {
    record_bg_full_message_with_eligibility(
        rec,
        tool,
        method,
        url,
        request.into(),
        elapsed,
        r,
        site_map_eligible,
    )
}

/// Byte-safe counterpart to [`record_bg_full`] that stores binary request payloads losslessly in
/// SQLite `entries.request` BLOBs.
pub fn record_bg_full_message(
    rec: &Recorder,
    tool: &str,
    method: &str,
    url: &str,
    request: Message,
    elapsed: Duration,
    r: &http::SendResult,
) -> usize {
    record_bg_full_message_with_eligibility(
        rec,
        tool,
        method,
        url,
        request,
        elapsed,
        r,
        default_site_map_eligibility(tool),
    )
}

/// Byte-safe counterpart to [`record_bg_full_with_eligibility`].
#[allow(clippy::too_many_arguments)]
pub fn record_bg_full_message_with_eligibility(
    rec: &Recorder,
    tool: &str,
    method: &str,
    url: &str,
    request: Message,
    elapsed: Duration,
    r: &http::SendResult,
    site_map_eligible: Option<bool>,
) -> usize {
    let (host, path) = http::split_url(url);
    let graphql = crate::graphql::operation_label(&request.text());
    rec.record(|id| HttpEntry {
        row: EntryRow {
            id,
            tool: tool.into(),
            method: method.into(),
            host,
            path,
            status: r.status.clone(),
            length: r.length,
            mime: r.mime.clone(),
            url: url.to_string(),
            truncated: false,
            time: http::now_ms(),
            elapsed_ms: elapsed.as_millis() as u64,
            graphql,
            protocol: if r.version.is_empty() {
                "HTTP/1.1".into()
            } else {
                r.version.clone()
            },
            site_map_eligible,
            ..Default::default()
        },
        request,
        response: r.recorded_response(),
    })
    .unwrap_or(0)
}

/// How many bytes of opened requests and responses the cache keeps (the newest one opened is
/// kept whatever its size).
const CACHE_BYTES: usize = 8 * 1024 * 1024;

/// Current SQLite schema version recorded in `PRAGMA user_version`.
///
/// - v1: initial `meta`, `entries(id, row, request, response)`, `websocket_messages`, `tool_runs`.
/// - v2: adds indexed metadata columns (`host`, `method`, `status`, `tool`, `time`, `mime`) on `entries`.
/// - v3: adds SQLite-backed `intruder_results` table + indexes for bounded-RAM batch request runs.
/// - v4: offloads `repeater_history` and `organizer_payloads` out of monolithic `meta` JSON.
/// - v5: adds `path`, `status_code`, `length`, `elapsed_ms`, `flags` columns and `entries_fts` FTS5 index.
pub const SCHEMA_VERSION: u32 = 5;

/// Maximum historical exchanges stored per Repeater tab in SQLite.
pub const MAX_REPEATER_HISTORY_PER_TAB: usize = 50;
/// Maximum byte length of a stored Repeater history request or response snapshot.
pub const MAX_REPEATER_HISTORY_TEXT_BYTES: usize = 256 * 1024;
/// Maximum byte length of a stored Organizer request or response payload in SQLite.
pub const MAX_ORGANIZER_PAYLOAD_BYTES: usize = 2 * 1024 * 1024;

/// How long SQLite connections wait for a concurrent writer before returning `SQLITE_BUSY`.
const SQLITE_BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum number of queued write operations coalesced into a single SQLite transaction.
const WRITE_BATCH_MAX_OPS: usize = 128;
/// Coalescing window before the background writer commits a non-full batch.
const WRITE_BATCH_WINDOW: Duration = Duration::from_millis(15);

/// A project file (format 2) is this database: `meta` holds the project itself as JSON under
/// [`PROJECT_KEY`], `entries` the traffic (each row as JSON plus indexed metadata columns beside
/// its request and response), and `websocket_messages` the captured WebSocket messages as JSON.
const BASE_SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS entries (
        id INTEGER PRIMARY KEY,
        row TEXT NOT NULL,
        request BLOB NOT NULL,
        response BLOB NOT NULL,
        host TEXT NOT NULL DEFAULT '',
        method TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT '',
        tool TEXT NOT NULL DEFAULT '',
        time INTEGER NOT NULL DEFAULT 0,
        mime TEXT NOT NULL DEFAULT '',
        path TEXT NOT NULL DEFAULT '',
        status_code INTEGER,
        length INTEGER NOT NULL DEFAULT 0,
        elapsed_ms INTEGER NOT NULL DEFAULT 0,
        flags INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS websocket_messages (id INTEGER PRIMARY KEY, message TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS tool_runs (
        id INTEGER PRIMARY KEY,
        started_at INTEGER NOT NULL,
        label TEXT NOT NULL,
        tool_name TEXT NOT NULL,
        target_url TEXT NOT NULL,
        command_line TEXT NOT NULL,
        status TEXT NOT NULL,
        exit_code INTEGER,
        elapsed_ms INTEGER NOT NULL,
        imported_count INTEGER NOT NULL,
        output_segments_json TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS intruder_results (
        attack_id INTEGER NOT NULL,
        request_idx INTEGER NOT NULL,
        payload TEXT NOT NULL,
        status TEXT NOT NULL,
        status_code INTEGER,
        length INTEGER NOT NULL,
        elapsed_ms INTEGER NOT NULL,
        differs_from_baseline INTEGER NOT NULL DEFAULT 0,
        grep_matches_json TEXT NOT NULL DEFAULT '[]',
        extracts_json TEXT NOT NULL DEFAULT '[]',
        error TEXT NOT NULL DEFAULT '',
        history_id INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (attack_id, request_idx)
    );
    CREATE TABLE IF NOT EXISTS repeater_history (
        tab_id INTEGER NOT NULL,
        seq INTEGER NOT NULL,
        method TEXT NOT NULL,
        url TEXT NOT NULL,
        request TEXT NOT NULL,
        response TEXT,
        response_status INTEGER,
        response_time_ms INTEGER,
        response_bytes INTEGER,
        status_text TEXT NOT NULL DEFAULT '',
        time_ms INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (tab_id, seq)
    );
    CREATE TABLE IF NOT EXISTS organizer_payloads (
        item_id INTEGER PRIMARY KEY,
        request TEXT NOT NULL,
        response TEXT NOT NULL
    );
";

const INDEX_SCHEMA: &str = "
    CREATE INDEX IF NOT EXISTS idx_entries_host ON entries(host);
    CREATE INDEX IF NOT EXISTS idx_entries_method ON entries(method);
    CREATE INDEX IF NOT EXISTS idx_entries_status ON entries(status);
    CREATE INDEX IF NOT EXISTS idx_entries_tool ON entries(tool);
    CREATE INDEX IF NOT EXISTS idx_entries_time ON entries(time);
    CREATE INDEX IF NOT EXISTS idx_entries_mime ON entries(mime);
    CREATE INDEX IF NOT EXISTS idx_intruder_results_attack_status ON intruder_results(attack_id, status_code);
    CREATE INDEX IF NOT EXISTS idx_intruder_results_attack_length ON intruder_results(attack_id, length);
    CREATE INDEX IF NOT EXISTS idx_intruder_results_attack_elapsed ON intruder_results(attack_id, elapsed_ms);
";

const V2_COLUMNS: [(&str, &str); 6] = [
    ("host", "TEXT NOT NULL DEFAULT ''"),
    ("method", "TEXT NOT NULL DEFAULT ''"),
    ("status", "TEXT NOT NULL DEFAULT ''"),
    ("tool", "TEXT NOT NULL DEFAULT ''"),
    ("time", "INTEGER NOT NULL DEFAULT 0"),
    ("mime", "TEXT NOT NULL DEFAULT ''"),
];

/// Maximum bytes of `output_segments_json` persisted per external tool run.
pub const MAX_TOOL_RUN_OUTPUT_BYTES: usize = 64 * 1024;
/// Maximum number of external tool runs kept in SQLite (oldest pruned first).
pub const MAX_TOOL_RUNS_STORED: usize = 200;

/// One completed external tool run persisted in the `.forge` SQLite `tool_runs` table.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StoredToolRun {
    pub id: u64,
    pub started_at: u64,
    pub label: String,
    pub tool_name: String,
    pub target_url: String,
    pub command_line: String,
    pub status: String,
    pub exit_code: Option<i32>,
    pub elapsed_ms: u64,
    pub imported_count: usize,
    pub output_segments_json: String,
}

/// One batch-request (Intruder) result row persisted in the SQLite `intruder_results` table so
/// large parameter substitution runs stay strictly within the memory budget.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StoredIntruderResult {
    pub attack_id: u64,
    pub request: usize,
    pub payload: String,
    pub status: String,
    pub status_code: Option<u16>,
    pub length: usize,
    pub elapsed_ms: u64,
    pub differs_from_baseline: bool,
    pub grep_matches: Vec<String>,
    pub extracts: Vec<String>,
    pub error: String,
    pub history_id: usize,
}

/// Sort column for SQLite-backed Intruder result queries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IntruderStoreSort {
    #[default]
    Request,
    Payload,
    StatusCode,
    Length,
    ElapsedMs,
    DiffersBaseline,
    GrepMatches,
    Extract(usize),
    Error,
}

/// Filter criteria for SQLite-backed Intruder result queries.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IntruderStoreFilter {
    pub search: String,
    pub differs_only: bool,
    pub matched_only: bool,
    pub status_filter: String,
}

impl IntruderStoreFilter {
    pub fn is_empty(&self) -> bool {
        self.search.trim().is_empty()
            && !self.differs_only
            && !self.matched_only
            && self.status_filter.trim().is_empty()
    }

    pub fn matches(&self, r: &StoredIntruderResult) -> bool {
        if self.differs_only && !r.differs_from_baseline {
            return false;
        }
        if self.matched_only && r.grep_matches.is_empty() {
            return false;
        }
        let sf = self.status_filter.trim();
        if !sf.is_empty() && !matches_status_filter(r.status_code, sf) {
            return false;
        }
        let q = self.search.trim();
        if !q.is_empty() {
            let ql = q.to_ascii_lowercase();
            let hit = r.payload.to_ascii_lowercase().contains(&ql)
                || r.status.to_ascii_lowercase().contains(&ql)
                || r.error.to_ascii_lowercase().contains(&ql)
                || r.grep_matches.iter().any(|m| m.to_ascii_lowercase().contains(&ql))
                || r.extracts.iter().any(|e| e.to_ascii_lowercase().contains(&ql));
            if !hit {
                return false;
            }
        }
        true
    }
}

fn matches_status_filter(code: Option<u16>, filter: &str) -> bool {
    let mut includes = Vec::new();
    let mut excludes = Vec::new();
    for tok in filter.split([',', ' ']).map(str::trim).filter(|t| !t.is_empty()) {
        if let Some(rest) = tok.strip_prefix('!') {
            excludes.push(rest);
        } else {
            includes.push(tok);
        }
    }
    let token_matches = |tok: &str, c: Option<u16>| -> bool {
        let Some(c) = c else { return false };
        let tl = tok.to_ascii_lowercase();
        if let Some(d) = tl.strip_suffix("xx") {
            d.parse::<u16>().is_ok_and(|cls| c / 100 == cls)
        } else {
            tl.parse::<u16>().is_ok_and(|n| n == c)
        }
    };
    if excludes.iter().any(|t| token_matches(t, code)) {
        return false;
    }
    if !includes.is_empty() && !includes.iter().any(|t| token_matches(t, code)) {
        return false;
    }
    true
}

fn cmp_stored_intruder(
    a: &StoredIntruderResult,
    b: &StoredIntruderResult,
    col: IntruderStoreSort,
    ascending: bool,
) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let ord = match col {
        IntruderStoreSort::Request => a.request.cmp(&b.request),
        IntruderStoreSort::Payload => a.payload.cmp(&b.payload),
        IntruderStoreSort::StatusCode => a.status_code.unwrap_or(0).cmp(&b.status_code.unwrap_or(0)),
        IntruderStoreSort::Length => a.length.cmp(&b.length),
        IntruderStoreSort::ElapsedMs => a.elapsed_ms.cmp(&b.elapsed_ms),
        IntruderStoreSort::DiffersBaseline => a.differs_from_baseline.cmp(&b.differs_from_baseline),
        IntruderStoreSort::GrepMatches => a.grep_matches.len().cmp(&b.grep_matches.len()),
        IntruderStoreSort::Extract(i) => {
            let av = a.extracts.get(i).map(String::as_str).unwrap_or("");
            let bv = b.extracts.get(i).map(String::as_str).unwrap_or("");
            av.cmp(bv)
        }
        IntruderStoreSort::Error => a.error.cmp(&b.error),
    };
    let ord = if ascending { ord } else { ord.reverse() };
    if ord == Ordering::Equal {
        a.request.cmp(&b.request)
    } else {
        ord
    }
}

/// The `meta` key the project's own state is kept under.
const PROJECT_KEY: &str = "project";

/// The first bytes of every SQLite database: how a format-2 project file is told from the
/// JSON of format 1.
pub const MAGIC: &[u8] = b"SQLite format 3\0";

/// One historical Repeater exchange persisted in the `repeater_history` table.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct StoredRepeaterExchange {
    pub tab_id: usize,
    pub seq: usize,
    pub method: String,
    pub url: String,
    pub request: String,
    pub response: Option<String>,
    pub response_status: Option<u16>,
    pub response_time_ms: Option<u64>,
    pub response_bytes: Option<usize>,
    pub status_text: String,
    pub time_ms: u64,
}

/// Request and response payloads for one Organizer item persisted in `organizer_payloads`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct StoredOrganizerPayload {
    pub item_id: usize,
    pub request: String,
    pub response: String,
}

/// Truncate UTF-8 text cleanly on a character boundary when it exceeds `max_bytes`.
pub fn cap_utf8(s: &str, max_bytes: usize, label: &str) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let cut = s.floor_char_boundary(max_bytes);
    format!("{}\n\n[truncated in {label}: {} bytes total]", &s[..cut], s.len())
}

/// What a project file holds besides its traffic, as [`read_project`] gives it back.
pub struct StoredProject {
    /// The project as JSON, or `None` in a database that has none yet.
    pub meta: Option<String>,
    /// The WebSocket messages, each as JSON, oldest first.
    pub websocket_messages: Vec<String>,
    /// The highest entry id in the file (0 when it holds none).
    pub max_entry_id: usize,
    /// Offloaded Repeater tab history entries (empty for older un-migrated v2/v3 databases).
    pub repeater_history: Vec<StoredRepeaterExchange>,
    /// Offloaded Organizer request/response payloads (empty for older un-migrated v2/v3 databases).
    pub organizer_payloads: Vec<StoredOrganizerPayload>,
}

#[derive(Clone)]
pub struct Store(Arc<Inner>);

enum WriteOp {
    Insert(u64, Arc<HttpEntry>),
    Delete(Vec<usize>),
    UpdateRow(EntryRow),
    InsertIntruderResult(StoredIntruderResult),
    ClearIntruderResults(Option<u64>),
    Flush(mpsc::Sender<()>),
    Shutdown,
}

type PendingMap = HashMap<usize, (u64, Arc<HttpEntry>)>;

struct WriterHandle {
    tx: mpsc::Sender<WriteOp>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl WriterHandle {
    fn spawn(db: Arc<Mutex<Db>>, pending: Arc<Mutex<PendingMap>>) -> Self {
        let (tx, rx) = mpsc::channel::<WriteOp>();
        let thread = std::thread::Builder::new()
            .name("forgeproxy-store-writer".into())
            .spawn(move || run_writer(rx, db, pending))
            .ok();
        Self { tx, thread }
    }

    fn send(&self, op: WriteOp) {
        let _ = self.tx.send(op);
    }

    fn flush(&self) {
        if self.thread.is_none() {
            return;
        }
        let (ack_tx, ack_rx) = mpsc::channel();
        if self.tx.send(WriteOp::Flush(ack_tx)).is_ok() {
            let _ = ack_rx.recv();
        }
    }
}

impl Drop for WriterHandle {
    fn drop(&mut self) {
        let _ = self.tx.send(WriteOp::Shutdown);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

fn run_writer(
    rx: mpsc::Receiver<WriteOp>,
    db: Arc<Mutex<Db>>,
    pending: Arc<Mutex<PendingMap>>,
) {
    let mut batch: Vec<WriteOp> = Vec::with_capacity(WRITE_BATCH_MAX_OPS);
    let mut flushes: Vec<mpsc::Sender<()>> = Vec::new();
    loop {
        let first = match rx.recv() {
            Ok(op) => op,
            Err(_) => break,
        };
        let mut shutdown = false;
        let mut need_immediate_flush = false;
        match first {
            WriteOp::Flush(ack) => {
                flushes.push(ack);
                need_immediate_flush = true;
            }
            WriteOp::Shutdown => {
                shutdown = true;
                need_immediate_flush = true;
            }
            op => batch.push(op),
        }

        if !need_immediate_flush {
            let deadline = Instant::now() + WRITE_BATCH_WINDOW;
            while batch.len() < WRITE_BATCH_MAX_OPS {
                match rx.try_recv() {
                    Ok(WriteOp::Flush(ack)) => {
                        flushes.push(ack);
                        break;
                    }
                    Ok(WriteOp::Shutdown) => {
                        shutdown = true;
                        break;
                    }
                    Ok(op) => batch.push(op),
                    Err(mpsc::TryRecvError::Disconnected) => {
                        shutdown = true;
                        break;
                    }
                    Err(mpsc::TryRecvError::Empty) => {
                        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                            break;
                        };
                        match rx.recv_timeout(rem) {
                            Ok(WriteOp::Flush(ack)) => {
                                flushes.push(ack);
                                break;
                            }
                            Ok(WriteOp::Shutdown) => {
                                shutdown = true;
                                break;
                            }
                            Ok(op) => batch.push(op),
                            Err(mpsc::RecvTimeoutError::Timeout) => break,
                            Err(mpsc::RecvTimeoutError::Disconnected) => {
                                shutdown = true;
                                break;
                            }
                        }
                    }
                }
            }
        }

        // Drain any remaining queued ops on shutdown so nothing buffered is lost.
        if shutdown {
            while let Ok(op) = rx.try_recv() {
                match op {
                    WriteOp::Flush(ack) => flushes.push(ack),
                    WriteOp::Shutdown => {}
                    op => batch.push(op),
                }
            }
        }

        if !batch.is_empty() {
            let mut committed_inserts: Vec<(usize, u64)> = Vec::new();
            let mut db_guard = db.lock().unwrap_or_else(|e| e.into_inner());
            db_guard.apply_batch(&batch, &mut committed_inserts);
            drop(db_guard);
            if !committed_inserts.is_empty() {
                let mut pend = pending.lock().unwrap_or_else(|e| e.into_inner());
                for (id, seq) in committed_inserts {
                    if pend.get(&id).is_some_and(|(cur_seq, _)| *cur_seq == seq) {
                        pend.remove(&id);
                    }
                }
            }
            batch.clear();
        }

        for ack in flushes.drain(..) {
            let _ = ack.send(());
        }
        if shutdown {
            break;
        }
    }
}

struct BackfillHandle {
    cancel: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl BackfillHandle {
    fn stop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for BackfillHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

struct Inner {
    /// Declared FIRST so `WriterHandle::drop` flushes all pending ops and joins the writer
    /// thread before `db` closes and cleans up its lock or temporary database file.
    writer: WriterHandle,
    /// Active background FTS5 backfill worker (cancelled and joined on open/reset/clear/drop).
    backfill: Mutex<Option<BackfillHandle>>,
    /// `(done, total)` progress while chunked FTS5 backfill is running.
    backfill_progress: Arc<Mutex<Option<(usize, usize)>>>,
    /// In strictly monotonic id order for recorded entries; `VecDeque` gives `O(1)` eviction.
    rows: Mutex<VecDeque<Arc<EntryRow>>>,
    db: Arc<Mutex<Db>>,
    cache: Mutex<Cache>,
    /// Entries queued for the background writer and not yet committed to SQLite, so `load(id)`
    /// can serve them even if they leave the bounded LRU cache before the batch commits.
    /// Keyed by entry id with a monotonic insert sequence so `update_row` can refresh row
    /// metadata without preventing commit cleanup.
    pending: Arc<Mutex<PendingMap>>,
    /// Monotonic sequence assigned to each queued `WriteOp::Insert`.
    pending_seq: AtomicU64,
    /// Bumped whenever rows are added, evicted, replaced, or annotated, so table caches
    /// notice in-place annotation edits as well as new traffic.
    revision: AtomicU64,
    /// Bumped whenever the logical store is replaced or cleared (`open`, `reset_temporary`,
    /// `clear`), so derived caches reset even when the new project has `last_id >= cursor`.
    epoch: AtomicU64,
    /// Bumped whenever SQLite-backed Intruder results are added, cleared, or the store resets.
    intruder_revision: AtomicU64,
    /// Optional UI wake callback invoked when traffic or Intruder rows change.
    on_change: std::sync::RwLock<Option<Arc<dyn Fn() + Send + Sync>>>,
}

/// Exclusive cross-platform advisory lock for a `.forge` project file.
///
/// Uses a sidecar `<path>.lock` file with `std::fs::File::try_lock()` (`flock` on Unix,
/// `LockFileEx` on Windows) so SQLite's own file handles on `<path>` are never blocked by
/// mandatory Windows locks while concurrent ForgeProxy instances still fail fast.
struct ProjectLock {
    file: Option<std::fs::File>,
    path: PathBuf,
}

impl ProjectLock {
    fn acquire(db_path: &Path) -> Result<Self, String> {
        let lock_path = lock_file_path(db_path);
        crate::paths::refuse_symlink(&lock_path)
            .map_err(|e| format!("Couldn't lock {}: {e}", db_path.display()))?;
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts
            .open(&lock_path)
            .map_err(|e| format!("Couldn't lock {}: {e}", db_path.display()))?;
        match file.try_lock() {
            Ok(()) => Ok(Self {
                file: Some(file),
                path: lock_path,
            }),
            Err(std::fs::TryLockError::WouldBlock) => Err(format!(
                "Project {} is already open in another ForgeProxy instance.",
                db_path.display()
            )),
            Err(std::fs::TryLockError::Error(e)) => {
                Err(format!("Couldn't lock {}: {e}", db_path.display()))
            }
        }
    }
}

impl Drop for ProjectLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            // Remove while still holding the lock (after SQLite has closed) so we never
            // unlink a newly created lock file belonging to another process.
            let _ = std::fs::remove_file(&self.path);
            self.file = None;
        }
        #[cfg(not(unix))]
        {
            // Windows forbids deleting an open handle; release first, then remove best-effort.
            self.file = None;
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

fn lock_file_path(path: &Path) -> PathBuf {
    with_suffix(path, ".lock")
}

fn same_path(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

struct Db {
    /// `None` when no database could be opened: bodies are then kept in `fallback`.
    conn: Option<Connection>,
    /// Exclusive advisory lock on `path` (declared after `conn` so SQLite closes first).
    lock: Option<ProjectLock>,
    path: Option<PathBuf>,
    /// A database the app made for a temporary project: deleted when it is let go of.
    temporary: bool,
    /// Bodies with nowhere else to go: no database, or a write that failed (disk full).
    fallback: HashMap<usize, (Message, Message)>,
    /// In-memory fallback for `intruder_results` when no SQLite connection is open.
    intruder_fallback: HashMap<(u64, usize), StoredIntruderResult>,
    /// The last write that failed, until someone takes it to report.
    error: Option<String>,
}

#[derive(Default)]
struct Cache {
    entries: VecDeque<Arc<HttpEntry>>,
    bytes: usize,
}

impl Cache {
    fn get(&mut self, id: usize) -> Option<Arc<HttpEntry>> {
        let i = self.entries.iter().position(|e| e.id == id)?;
        let e = self.entries.remove(i)?;
        self.entries.push_back(e.clone());
        Some(e)
    }

    fn put(&mut self, e: Arc<HttpEntry>) {
        self.bytes += e.request.bytes().len() + e.response.bytes().len();
        self.entries.push_back(e);
        while self.bytes > CACHE_BYTES && self.entries.len() > 1 {
            if let Some(old) = self.entries.pop_front() {
                self.bytes -= old.request.bytes().len() + old.response.bytes().len();
            }
        }
    }

    fn forget(&mut self, ids: &[usize]) {
        self.entries.retain(|e| !ids.contains(&e.id));
        self.bytes = self.entries.iter().map(|e| e.request.bytes().len() + e.response.bytes().len()).sum();
    }

    fn update_row(&mut self, row: &EntryRow) {
        if let Some(slot) = self.entries.iter_mut().find(|e| e.id == row.id) {
            *slot = Arc::new(HttpEntry {
                row: row.clone(),
                request: slot.request.clone(),
                response: slot.response.clone(),
            });
        }
    }
}

impl Drop for Db {
    fn drop(&mut self) {
        self.close();
    }
}

impl Db {
    fn none() -> Db {
        Db {
            conn: None,
            lock: None,
            path: None,
            temporary: false,
            fallback: HashMap::new(),
            intruder_fallback: HashMap::new(),
            error: None,
        }
    }

    /// Let go of the database, deleting it (and SQLite's side files) when it was temporary.
    fn close(&mut self) {
        self.conn = None;
        if self.temporary {
            if let Some(path) = self.path.take() {
                for p in side_files(&path) {
                    let _ = std::fs::remove_file(p);
                }
            }
        }
        self.lock = None;
        self.path = None;
        self.temporary = false;
        self.fallback.clear();
        self.intruder_fallback.clear();
    }

    fn insert(&mut self, e: &HttpEntry) {
        let written = match &self.conn {
            Some(conn) => insert_entry(conn, e).map_err(|err| err.to_string()),
            None => Err(String::new()),
        };
        if let Err(err) = written {
            if !err.is_empty() {
                self.error = Some(format!("Couldn't write entry #{} to the project database: {err}. It is kept in memory instead.", e.id));
            }
            self.fallback.insert(e.id, (e.request.clone(), e.response.clone()));
        }
    }

    fn delete(&mut self, ids: &[usize]) {
        for id in ids {
            self.fallback.remove(id);
        }
        if let Some(conn) = &self.conn {
            let gone = (|| -> rusqlite::Result<()> {
                let tx = conn.unchecked_transaction()?;
                {
                    let mut st = tx.prepare_cached("DELETE FROM entries WHERE id = ?1")?;
                    for id in ids {
                        st.execute(params![*id as i64])?;
                        crate::fts::delete_fts(&tx, *id as i64)?;
                    }
                }
                tx.commit()
            })();
            if let Err(err) = gone {
                self.error = Some(format!("Couldn't remove old entries from the project database: {err}"));
            }
        }
    }

    fn update_row(&mut self, row: &EntryRow) {
        if let Some(conn) = &self.conn {
            if let Err(err) = update_row_conn(conn, row) {
                self.error = Some(format!("Couldn't update entry #{} in the project database: {err}", row.id));
            }
        }
    }

    fn insert_intruder_result(&mut self, row: &StoredIntruderResult) {
        let written = match &self.conn {
            Some(conn) => insert_intruder_result_conn(conn, row).map_err(|e| e.to_string()),
            None => Err(String::new()),
        };
        if let Err(err) = written {
            if !err.is_empty() {
                self.error = Some(format!(
                    "Couldn't write Intruder result #{} to the project database: {err}",
                    row.request
                ));
            }
            self.intruder_fallback.insert((row.attack_id, row.request), row.clone());
        }
    }

    fn clear_intruder_results(&mut self, attack_id: Option<u64>) {
        match attack_id {
            Some(id) => self.intruder_fallback.retain(|(aid, _), _| *aid != id),
            None => self.intruder_fallback.clear(),
        }
        if let Some(conn) = &self.conn {
            let res = match attack_id {
                Some(id) => conn.execute("DELETE FROM intruder_results WHERE attack_id = ?1", params![id as i64]),
                None => conn.execute("DELETE FROM intruder_results", []),
            };
            if let Err(err) = res {
                self.error = Some(format!("Couldn't clear Intruder results from the project database: {err}"));
            }
        }
    }

    /// Execute a coalesced batch of inserts, deletes, and row updates inside one SQLite
    /// transaction so recording throughput is decoupled from per-request fsync latency.
    fn apply_batch(&mut self, ops: &[WriteOp], committed_inserts: &mut Vec<(usize, u64)>) {
        if self.conn.is_none() {
            for op in ops {
                match op {
                    WriteOp::Insert(seq, e) => {
                        self.fallback.insert(e.id, (e.request.clone(), e.response.clone()));
                        committed_inserts.push((e.id, *seq));
                    }
                    WriteOp::Delete(ids) => {
                        for id in ids {
                            self.fallback.remove(id);
                        }
                    }
                    WriteOp::InsertIntruderResult(row) => {
                        self.intruder_fallback.insert((row.attack_id, row.request), row.clone());
                    }
                    WriteOp::ClearIntruderResults(attack_id) => match attack_id {
                        Some(id) => self.intruder_fallback.retain(|(aid, _), _| *aid != *id),
                        None => self.intruder_fallback.clear(),
                    },
                    WriteOp::UpdateRow(_) | WriteOp::Flush(_) | WriteOp::Shutdown => {}
                }
            }
            return;
        }
        // Try the whole batch in a single transaction first (fast path).
        let tx_ok = if let Some(conn) = &self.conn {
            (|| -> rusqlite::Result<()> {
                let tx = conn.unchecked_transaction()?;
                for op in ops {
                    match op {
                        WriteOp::Insert(_, e) => insert_entry(&tx, e)?,
                        WriteOp::Delete(ids) => {
                            let mut st = tx.prepare_cached("DELETE FROM entries WHERE id = ?1")?;
                            for id in ids {
                                st.execute(params![*id as i64])?;
                                crate::fts::delete_fts(&tx, *id as i64)?;
                            }
                        }
                        WriteOp::UpdateRow(row) => update_row_conn(&tx, row)?,
                        WriteOp::InsertIntruderResult(row) => insert_intruder_result_conn(&tx, row)?,
                        WriteOp::ClearIntruderResults(attack_id) => match attack_id {
                            Some(id) => {
                                tx.prepare_cached("DELETE FROM intruder_results WHERE attack_id = ?1")?
                                    .execute(params![*id as i64])?;
                            }
                            None => {
                                tx.prepare_cached("DELETE FROM intruder_results")?.execute([])?;
                            }
                        },
                        WriteOp::Flush(_) | WriteOp::Shutdown => {}
                    }
                }
                tx.commit()
            })()
        } else {
            Ok(())
        };
        match tx_ok {
            Ok(()) => {
                for op in ops {
                    match op {
                        WriteOp::Insert(seq, e) => committed_inserts.push((e.id, *seq)),
                        WriteOp::Delete(ids) => {
                            for id in ids {
                                self.fallback.remove(id);
                            }
                        }
                        WriteOp::ClearIntruderResults(attack_id) => match attack_id {
                            Some(id) => self.intruder_fallback.retain(|(aid, _), _| *aid != *id),
                            None => self.intruder_fallback.clear(),
                        },
                        WriteOp::UpdateRow(_)
                        | WriteOp::InsertIntruderResult(_)
                        | WriteOp::Flush(_)
                        | WriteOp::Shutdown => {}
                    }
                }
            }
            Err(_) => {
                // Fall back to per-operation handling so individual write failures land in
                // `self.fallback` with an actionable error instead of losing the whole batch.
                for op in ops {
                    match op {
                        WriteOp::Insert(seq, e) => {
                            self.insert(e);
                            committed_inserts.push((e.id, *seq));
                        }
                        WriteOp::Delete(ids) => self.delete(ids),
                        WriteOp::UpdateRow(row) => self.update_row(row),
                        WriteOp::InsertIntruderResult(row) => self.insert_intruder_result(row),
                        WriteOp::ClearIntruderResults(attack_id) => self.clear_intruder_results(*attack_id),
                        WriteOp::Flush(_) | WriteOp::Shutdown => {}
                    }
                }
            }
        }
    }
}

/// The database file and the journal files SQLite keeps beside it.
fn side_files(path: &Path) -> [PathBuf; 3] {
    let with = |suffix: &str| {
        let mut s = path.as_os_str().to_owned();
        s.push(suffix);
        PathBuf::from(s)
    };
    [path.to_path_buf(), with("-wal"), with("-shm")]
}

fn insert_entry(conn: &Connection, e: &HttpEntry) -> rusqlite::Result<()> {
    let row = serde_json::to_string(&e.row).map_err(|err| rusqlite::Error::ToSqlConversionFailure(Box::new(err)))?;
    let doc = crate::fts::extract_doc(e);
    let status_code = e.row.status_code().map(i64::from);
    conn.prepare_cached(
        "INSERT OR REPLACE INTO entries \
         (id, row, request, response, host, method, status, tool, time, mime, \
          path, status_code, length, elapsed_ms, flags) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
    )?
    .execute(params![
        e.id as i64,
        row,
        e.request.bytes(),
        e.response.bytes(),
        &e.row.host,
        &e.row.method,
        &e.row.status,
        &e.row.tool,
        e.row.time as i64,
        &e.row.mime,
        &e.row.path,
        status_code,
        e.row.length as i64,
        e.row.elapsed_ms as i64,
        doc.flags,
    ])?;
    crate::fts::upsert_fts(conn, e.id as i64, &doc)?;
    Ok(())
}

fn insert_intruder_result_conn(conn: &Connection, r: &StoredIntruderResult) -> rusqlite::Result<()> {
    let grep_json = serde_json::to_string(&r.grep_matches).unwrap_or_else(|_| "[]".into());
    let ext_json = serde_json::to_string(&r.extracts).unwrap_or_else(|_| "[]".into());
    conn.prepare_cached(
        "INSERT OR REPLACE INTO intruder_results \
         (attack_id, request_idx, payload, status, status_code, length, elapsed_ms, \
          differs_from_baseline, grep_matches_json, extracts_json, error, history_id) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
    )?
    .execute(params![
        r.attack_id as i64,
        r.request as i64,
        &r.payload,
        &r.status,
        r.status_code.map(i64::from),
        r.length as i64,
        r.elapsed_ms as i64,
        if r.differs_from_baseline { 1i64 } else { 0i64 },
        &grep_json,
        &ext_json,
        &r.error,
        r.history_id as i64,
    ])?;
    Ok(())
}

fn read_intruder_result_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<StoredIntruderResult> {
    let grep_json: String = r.get(8)?;
    let ext_json: String = r.get(9)?;
    Ok(StoredIntruderResult {
        attack_id: r.get::<_, i64>(0)?.max(0) as u64,
        request: r.get::<_, i64>(1)?.max(0) as usize,
        payload: r.get(2)?,
        status: r.get(3)?,
        status_code: r.get::<_, Option<i64>>(4)?.and_then(|v| u16::try_from(v).ok()),
        length: r.get::<_, i64>(5)?.max(0) as usize,
        elapsed_ms: r.get::<_, i64>(6)?.max(0) as u64,
        differs_from_baseline: r.get::<_, i64>(7)? != 0,
        grep_matches: serde_json::from_str(&grep_json).unwrap_or_default(),
        extracts: serde_json::from_str(&ext_json).unwrap_or_default(),
        error: r.get(10)?,
        history_id: r.get::<_, i64>(11)?.max(0) as usize,
    })
}

fn update_row_conn(conn: &Connection, row: &EntryRow) -> rusqlite::Result<()> {
    let json = serde_json::to_string(row).map_err(|err| rusqlite::Error::ToSqlConversionFailure(Box::new(err)))?;
    let status_code = row.status_code().map(i64::from);
    let row_flags = crate::fts::compute_row_flags(row);
    let meta_text = crate::fts::build_meta_text(row);
    conn.prepare_cached(
        "UPDATE entries SET row = ?1, host = ?2, method = ?3, status = ?4, tool = ?5, time = ?6, mime = ?7, \
         path = ?8, status_code = ?9, length = ?10, elapsed_ms = ?11, \
         flags = (flags & ?12) | ?13 WHERE id = ?14",
    )?
    .execute(params![
        json,
        &row.host,
        &row.method,
        &row.status,
        &row.tool,
        row.time as i64,
        &row.mime,
        &row.path,
        status_code,
        row.length as i64,
        row.elapsed_ms as i64,
        crate::fts::MESSAGE_FLAG_MASK,
        row_flags,
        row.id as i64,
    ])?;
    crate::fts::update_fts_meta(conn, row.id as i64, &meta_text)?;
    Ok(())
}

/// Migrate a v0/v1 database in place to [`SCHEMA_VERSION`] (v2): add any missing metadata
/// columns on `entries`, backfill them from each row's JSON payload, create indexes, and bump
/// `PRAGMA user_version`.
fn migrate_to_v2(conn: &Connection, current_version: u32) -> Result<(), String> {
    let existing_cols: HashSet<String> = {
        let mut st = conn
            .prepare("PRAGMA table_info(entries)")
            .map_err(|e| e.to_string())?;
        let names = st
            .query_map([], |r| r.get::<_, String>(1))
            .map_err(|e| e.to_string())?
            .collect::<rusqlite::Result<HashSet<_>>>()
            .map_err(|e| e.to_string())?;
        names
    };
    let mut added_columns = false;
    for (col, decl) in V2_COLUMNS {
        if !existing_cols.contains(col) {
            conn.execute(&format!("ALTER TABLE entries ADD COLUMN {col} {decl}"), [])
                .map_err(|e| e.to_string())?;
            added_columns = true;
        }
    }
    if added_columns || current_version == 1 {
        let to_backfill: Vec<(i64, EntryRow)> = {
            let mut st = conn
                .prepare("SELECT id, row FROM entries")
                .map_err(|e| e.to_string())?;
            let mut rows = st.query([]).map_err(|e| e.to_string())?;
            let mut out = Vec::new();
            while let Some(r) = rows.next().map_err(|e| e.to_string())? {
                let id: i64 = r.get(0).map_err(|e| e.to_string())?;
                let text = r.get_ref(1).map_err(|e| e.to_string())?.as_str().map_err(|e| e.to_string())?;
                if let Ok(parsed) = serde_json::from_str::<EntryRow>(text) {
                    out.push((id, parsed));
                }
            }
            out
        };
        if !to_backfill.is_empty() {
            let tx = conn.unchecked_transaction().map_err(|e| e.to_string())?;
            {
                let mut upd = tx
                    .prepare_cached(
                        "UPDATE entries SET host = ?1, method = ?2, status = ?3, tool = ?4, time = ?5, mime = ?6 WHERE id = ?7",
                    )
                    .map_err(|e| e.to_string())?;
                for (id, row) in &to_backfill {
                    upd.execute(params![
                        &row.host,
                        &row.method,
                        &row.status,
                        &row.tool,
                        row.time as i64,
                        &row.mime,
                        id,
                    ])
                    .map_err(|e| e.to_string())?;
                }
            }
            tx.commit().map_err(|e| e.to_string())?;
        }
    }
    conn.execute_batch(INDEX_SCHEMA).map_err(|e| e.to_string())?;
    if current_version < 4 {
        migrate_to_v4(conn)?;
    }
    crate::fts::ensure_v5_schema(conn)?;
    conn.pragma_update(None, "user_version", SCHEMA_VERSION)
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// Backfill `repeater_history` and `organizer_payloads` from legacy inline `meta` JSON when
/// migrating an older v0–v3 database to v4. Leaves `meta` intact until the next save writes
/// the stripped JSON, avoiding any risk of data loss during migration.
fn migrate_to_v4(conn: &Connection) -> Result<(), String> {
    let meta_opt: Option<String> = conn
        .query_row("SELECT value FROM meta WHERE key = ?1", params![PROJECT_KEY], |r| r.get(0))
        .optional()
        .map_err(|e| e.to_string())?;
    let Some(meta_json) = meta_opt else {
        return Ok(());
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&meta_json) else {
        return Ok(());
    };

    let rep_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM repeater_history", [], |r| r.get(0))
        .map_err(|e| e.to_string())?;
    let mut rep_rows = Vec::new();
    if rep_count == 0 {
        if let Some(tabs) = val.get("repeater_tabs").and_then(|v| v.as_array()) {
            for tab in tabs {
                let tab_id = tab.get("id").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                let Some(hist) = tab.get("history").and_then(|v| v.as_array()) else {
                    continue;
                };
                let start = hist.len().saturating_sub(MAX_REPEATER_HISTORY_PER_TAB);
                for (seq, ex) in hist[start..].iter().enumerate() {
                    let method = ex.get("method").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let url = ex.get("url").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let request = cap_utf8(
                        ex.get("request").and_then(|v| v.as_str()).unwrap_or(""),
                        MAX_REPEATER_HISTORY_TEXT_BYTES,
                        "tab history",
                    );
                    let response = ex.get("response").and_then(|v| v.as_str()).map(|s| {
                        cap_utf8(s, MAX_REPEATER_HISTORY_TEXT_BYTES, "tab history")
                    });
                    let response_status = ex.get("response_status").and_then(|v| v.as_u64()).map(|n| n as u16);
                    let response_time_ms = ex.get("response_time_ms").and_then(|v| v.as_u64());
                    let response_bytes = ex.get("response_bytes").and_then(|v| v.as_u64()).map(|n| n as usize);
                    let status_text = ex.get("status_text").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let time_ms = ex.get("time_ms").and_then(|v| v.as_u64()).unwrap_or(0);
                    rep_rows.push(StoredRepeaterExchange {
                        tab_id,
                        seq,
                        method,
                        url,
                        request,
                        response,
                        response_status,
                        response_time_ms,
                        response_bytes,
                        status_text,
                        time_ms,
                    });
                }
            }
        }
    }

    let org_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM organizer_payloads", [], |r| r.get(0))
        .map_err(|e| e.to_string())?;
    let mut org_rows = Vec::new();
    if org_count == 0 {
        if let Some(items) = val.get("organizer").and_then(|v| v.as_array()) {
            for (idx, item) in items.iter().enumerate() {
                let raw_id = item.get("id").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                let item_id = if raw_id > 0 { raw_id } else { idx + 1 };
                let req = item.get("request").and_then(|v| v.as_str()).unwrap_or("");
                let resp = item.get("response").and_then(|v| v.as_str()).unwrap_or("");
                if req.is_empty() && resp.is_empty() {
                    continue;
                }
                org_rows.push(StoredOrganizerPayload {
                    item_id,
                    request: cap_utf8(req, MAX_ORGANIZER_PAYLOAD_BYTES, "organizer"),
                    response: cap_utf8(resp, MAX_ORGANIZER_PAYLOAD_BYTES, "organizer"),
                });
            }
        }
    }

    if !rep_rows.is_empty() || !org_rows.is_empty() {
        let tx = conn.unchecked_transaction().map_err(|e| e.to_string())?;
        if !rep_rows.is_empty() {
            write_repeater_history_tx(&tx, &rep_rows).map_err(|e| e.to_string())?;
        }
        if !org_rows.is_empty() {
            write_organizer_payloads_tx(&tx, &org_rows).map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Open (or create) a database for the store: the tables, and a write-ahead journal so the
/// window and the searches can read while the recorders write. A new file is made owner-only
/// first, since it will hold captured traffic (cookies, tokens); SQLite's journal files take
/// the same permissions.
fn open_db(path: &Path) -> Result<Connection, String> {
    let (conn, _) = open_db_with_backfill(path)?;
    Ok(conn)
}

fn open_db_with_backfill(path: &Path) -> Result<(Connection, bool), String> {
    if !path.exists() {
        crate::paths::write_private(path, b"").map_err(|e| e.to_string())?;
    }
    let conn = Connection::open(path).map_err(|e| e.to_string())?;
    conn.pragma_update(None, "journal_mode", "WAL").map_err(|e| e.to_string())?;
    conn.pragma_update(None, "synchronous", "NORMAL").map_err(|e| e.to_string())?;
    conn.busy_timeout(SQLITE_BUSY_TIMEOUT).map_err(|e| e.to_string())?;
    let current_version: u32 = conn
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .map_err(|e| e.to_string())?;
    if current_version > SCHEMA_VERSION {
        return Err(format!(
            "database schema version {current_version} is newer than this version of ForgeProxy supports (max {SCHEMA_VERSION})"
        ));
    }
    conn.execute_batch(BASE_SCHEMA).map_err(|e| e.to_string())?;
    if current_version < SCHEMA_VERSION {
        migrate_to_v2(&conn, current_version)?;
    } else {
        conn.execute_batch(INDEX_SCHEMA).map_err(|e| e.to_string())?;
        crate::fts::ensure_v5_schema(&conn)?;
    }
    let needs_backfill = crate::fts::init_backfill(&conn)?;
    Ok((conn, needs_backfill))
}

/// Open an existing project database read-only with a busy timeout so concurrent writes do not
/// immediately trigger `SQLITE_BUSY` and cause silent partial reads.
fn open_readonly(path: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(SQLITE_BUSY_TIMEOUT)?;
    Ok(conn)
}

/// Remove orphaned `temporary-*.forge` databases (along with their `-wal`, `-shm`, and `.lock`
/// side files) left behind in the app's temporary folder by crashed sessions. Any database
/// currently locked by a live ForgeProxy process is left untouched.
pub fn sweep_orphaned_temporary_stores() -> usize {
    sweep_orphaned_temporary_stores_in(&temporary_dir())
}

/// Testable implementation of [`sweep_orphaned_temporary_stores`].
pub fn sweep_orphaned_temporary_stores_in(dir: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut candidates = std::collections::HashSet::new();
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_file() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !name.starts_with("temporary-") {
            continue;
        }
        let base = if name.ends_with(".forge") {
            Some(name)
        } else if let Some(prefix) = name.strip_suffix("-wal") {
            prefix.ends_with(".forge").then(|| prefix.to_string())
        } else if let Some(prefix) = name.strip_suffix("-shm") {
            prefix.ends_with(".forge").then(|| prefix.to_string())
        } else if let Some(prefix) = name.strip_suffix(".lock") {
            prefix.ends_with(".forge").then(|| prefix.to_string())
        } else {
            None
        };
        if let Some(base) = base {
            candidates.insert(dir.join(base));
        }
    }
    let mut removed = 0;
    for db_path in candidates {
        let Ok(lock) = ProjectLock::acquire(&db_path) else {
            continue;
        };
        remove_database(&db_path);
        drop(lock);
        removed += 1;
    }
    removed
}

/// Where temporary projects keep their traffic: the app's data folder (the system's
/// temporary folder under test).
fn temporary_dir() -> PathBuf {
    if cfg!(test) {
        std::env::temp_dir().join("forgeproxy-test-stores")
    } else {
        crate::paths::data_dir().join("tmp")
    }
}

fn temporary_path() -> PathBuf {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static N: AtomicUsize = AtomicUsize::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
    temporary_dir().join(format!("temporary-{}-{nanos:08x}-{n}.forge", std::process::id()))
}

impl Store {
    fn new_empty() -> Store {
        let db = Arc::new(Mutex::new(Db::none()));
        let pending = Arc::new(Mutex::new(HashMap::new()));
        let writer = WriterHandle::spawn(db.clone(), pending.clone());
        Store(Arc::new(Inner {
            writer,
            backfill: Mutex::new(None),
            backfill_progress: Arc::new(Mutex::new(None)),
            rows: Mutex::new(VecDeque::new()),
            db,
            cache: Mutex::new(Cache::default()),
            pending,
            pending_seq: AtomicU64::new(0),
            revision: AtomicU64::new(0),
            epoch: AtomicU64::new(0),
            intruder_revision: AtomicU64::new(0),
            on_change: std::sync::RwLock::new(None),
        }))
    }

    fn stop_backfill(&self) {
        if let Some(mut handle) = self.0.backfill.lock().unwrap_or_else(|e| e.into_inner()).take() {
            handle.stop();
        }
        *self.0.backfill_progress.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    fn start_backfill(&self) {
        let (cursor, total, done) = {
            let db = self.db();
            let Some(conn) = &db.conn else {
                return;
            };
            let Some(cursor) = crate::fts::backfill_cursor(conn) else {
                return;
            };
            let total: usize = conn
                .query_row("SELECT COUNT(*) FROM entries", [], |r| r.get::<_, i64>(0))
                .unwrap_or(0)
                .max(0) as usize;
            let done: usize = conn
                .query_row(
                    "SELECT COUNT(*) FROM entries WHERE id <= ?1",
                    params![cursor as i64],
                    |r| r.get::<_, i64>(0),
                )
                .unwrap_or(0)
                .max(0) as usize;
            (cursor, total, done)
        };
        *self.0.backfill_progress.lock().unwrap_or_else(|e| e.into_inner()) = Some((done, total));
        let cancel = Arc::new(AtomicBool::new(false));
        let thread_cancel = cancel.clone();
        let store = self.clone();
        let thread = std::thread::Builder::new()
            .name("forgeproxy-fts-backfill".into())
            .spawn(move || {
                let mut cur = cursor;
                let mut completed = done;
                loop {
                    if thread_cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    let outcome = {
                        let db = store.db();
                        let Some(conn) = &db.conn else {
                            break;
                        };
                        crate::fts::backfill_chunk(conn, cur, crate::fts::FTS_BACKFILL_CHUNK_SIZE)
                    };
                    match outcome {
                        Ok(out) => {
                            cur = out.last_id;
                            completed = (completed + out.processed).min(total.max(completed + out.processed));
                            if out.finished {
                                *store.0.backfill_progress.lock().unwrap_or_else(|e| e.into_inner()) = None;
                                store.bump_revision();
                                break;
                            }
                            *store.0.backfill_progress.lock().unwrap_or_else(|e| e.into_inner()) =
                                Some((completed, total));
                        }
                        Err(_) => {
                            break;
                        }
                    }
                    std::thread::sleep(Duration::from_millis(2));
                }
            })
            .ok();
        *self.0.backfill.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(BackfillHandle { cancel, thread });
    }

    /// Return `(indexed, total)` while chunked FTS5 backfill is in progress, or `None` when idle.
    pub fn fts_backfill_progress(&self) -> Option<(usize, usize)> {
        *self.0.backfill_progress.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A store for a temporary project: a new database in the app's data folder, deleted when
    /// the project is closed. When none can be made the store keeps bodies in memory, and
    /// [`Store::take_error`] says why.
    pub fn temporary() -> Store {
        let store = Self::new_empty();
        store.reset_temporary();
        store
    }

    /// A store on the project file at `path` (see [`Store::open`]).
    pub fn at(path: &Path) -> Result<Store, String> {
        let store = Self::new_empty();
        store.open(path)?;
        Ok(store)
    }

    /// Wait until every queued insert, eviction, and annotation update has been committed to
    /// SQLite by the background writer thread.
    pub fn flush(&self) {
        self.0.writer.flush();
    }

    /// Monotonic counter bumped whenever rows are added, evicted, replaced, or annotated.
    pub fn revision(&self) -> u64 {
        self.0.revision.load(Ordering::Acquire)
    }

    /// Monotonic counter bumped whenever the logical store is replaced or cleared.
    pub fn epoch(&self) -> u64 {
        self.0.epoch.load(Ordering::Acquire)
    }

    /// Register (or clear) a callback invoked whenever rows or Intruder results change.
    pub fn set_on_change(&self, cb: Option<Arc<dyn Fn() + Send + Sync>>) {
        *self.0.on_change.write().unwrap_or_else(|e| e.into_inner()) = cb;
    }

    fn notify_change(&self) {
        let cb = self
            .0
            .on_change
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(cb) = cb {
            cb();
        }
    }

    fn bump_revision(&self) {
        self.0.revision.fetch_add(1, Ordering::Release);
        self.notify_change();
    }

    /// Start over on a new, empty temporary database (a new temporary project).
    pub fn reset_temporary(&self) {
        self.stop_backfill();
        let mut rows = self.rows();
        self.flush();
        let mut db = self.db();
        db.close();
        let path = temporary_path();
        let opened = crate::paths::create_private_dir(&temporary_dir())
            .map_err(|e| e.to_string())
            .and_then(|()| {
                let lock = ProjectLock::acquire(&path)?;
                let conn = open_db(&path)?;
                Ok((conn, lock))
            });
        match opened {
            Ok((conn, lock)) => {
                db.conn = Some(conn);
                db.lock = Some(lock);
                db.path = Some(path);
                db.temporary = true;
            }
            Err(e) => db.error = Some(format!("Couldn't create a database for the temporary project ({e}); traffic is kept in memory")),
        }
        rows.clear();
        self.0.pending.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.0.cache.lock().unwrap_or_else(|e| e.into_inner()).forget_all();
        self.0.epoch.fetch_add(1, Ordering::Release);
        self.0.intruder_revision.fetch_add(1, Ordering::Release);
        self.bump_revision();
    }

    /// The rows, in recording order. Hold the guard briefly: recorders wait on it.
    pub fn rows(&self) -> MutexGuard<'_, VecDeque<Arc<EntryRow>>> {
        self.0.rows.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn db(&self) -> MutexGuard<'_, Db> {
        self.0.db.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn len(&self) -> usize {
        self.rows().len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows().is_empty()
    }

    /// The row of entry `id`, if it is still in the store.
    pub fn row(&self, id: usize) -> Option<Arc<EntryRow>> {
        let rows = self.rows();
        match rows.binary_search_by_key(&id, |r| r.id) {
            Ok(i) => Some(rows[i].clone()),
            Err(_) => rows.iter().find(|r| r.id == id).cloned(),
        }
    }

    /// Add an entry: its row stays in memory, its request and response are written to disk
    /// asynchronously by the batched background writer.
    pub fn push(&self, entry: HttpEntry) {
        let mut rows = self.rows();
        self.push_locked(&mut rows, entry);
    }

    fn push_locked(&self, rows: &mut VecDeque<Arc<EntryRow>>, entry: HttpEntry) {
        let seq = self.0.pending_seq.fetch_add(1, Ordering::Relaxed);
        let arc_entry = Arc::new(entry);
        rows.push_back(Arc::new(arc_entry.row.clone()));
        self.0
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(arc_entry.id, (seq, arc_entry.clone()));
        // the newest entry is the one most likely to be opened next
        self.0.cache.lock().unwrap_or_else(|e| e.into_inner()).put(arc_entry.clone());
        self.0.writer.send(WriteOp::Insert(seq, arc_entry));
        self.bump_revision();
    }

    /// Atomically assign the next monotonic id under the insert lock and insert `entry` with
    /// ring-buffer eviction, so concurrent recorders can never insert out of id order.
    pub(crate) fn record_bounded(
        &self,
        next_id: &Mutex<usize>,
        mut entry: HttpEntry,
        limit: usize,
        drop_oldest: bool,
    ) -> Option<usize> {
        let limit = limit.max(1);
        let mut rows = self.rows();
        if rows.len() >= limit && !drop_oldest {
            return None;
        }
        let id = {
            let mut next = next_id.lock().unwrap_or_else(|e| e.into_inner());
            *next += 1;
            *next
        };
        entry.row.id = id;
        self.evict_locked(&mut rows, limit);
        self.push_locked(&mut rows, entry);
        Some(id)
    }

    fn evict_locked(&self, rows: &mut VecDeque<Arc<EntryRow>>, limit: usize) {
        if rows.len() < limit {
            return;
        }
        let over = rows.len() + 1 - limit;
        let mut gone = Vec::with_capacity(over);
        for _ in 0..over {
            if let Some(r) = rows.pop_front() {
                gone.push(r.id);
            }
        }
        if !gone.is_empty() {
            let mut pend = self.0.pending.lock().unwrap_or_else(|e| e.into_inner());
            for id in &gone {
                pend.remove(id);
            }
            drop(pend);
            self.0.cache.lock().unwrap_or_else(|e| e.into_inner()).forget(&gone);
            self.0.writer.send(WriteOp::Delete(gone));
        }
    }

    /// Update an entry's metadata row in memory, in the open cache, and on disk. Returns
    /// `true` when the entry was found and updated.
    pub fn update_row(&self, id: usize, f: impl FnOnce(&mut EntryRow)) -> bool {
        let mut rows = self.rows();
        let idx = match rows.binary_search_by_key(&id, |r| r.id) {
            Ok(i) => i,
            Err(_) => match rows.iter().position(|r| r.id == id) {
                Some(i) => i,
                None => return false,
            },
        };
        let mut updated = (*rows[idx]).clone();
        f(&mut updated);
        rows[idx] = Arc::new(updated.clone());
        {
            let mut pend = self.0.pending.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((_, slot)) = pend.get_mut(&id) {
                *slot = Arc::new(HttpEntry {
                    row: updated.clone(),
                    request: slot.request.clone(),
                    response: slot.response.clone(),
                });
            }
        }
        self.0.writer.send(WriteOp::UpdateRow(updated.clone()));
        drop(rows);
        self.0.cache.lock().unwrap_or_else(|e| e.into_inner()).update_row(&updated);
        self.bump_revision();
        true
    }

    /// Set or clear an entry's highlight colour index (`theme::HIGHLIGHTS`).
    pub fn set_highlight(&self, id: usize, highlight: Option<usize>) -> bool {
        self.update_row(id, |r| r.highlight = highlight)
    }

    /// Set an entry's comment.
    pub fn set_comment(&self, id: usize, comment: String) -> bool {
        self.update_row(id, |r| r.comment = comment)
    }

    /// Set an entry's tags.
    pub fn set_tags(&self, id: usize, tags: Vec<String>) -> bool {
        self.update_row(id, |r| r.tags = tags)
    }

    /// Update an entry's Site Map eligibility flag and persist the updated row to SQLite.
    pub fn set_site_map_eligible(&self, id: usize, eligible: Option<bool>) -> bool {
        self.update_row(id, |r| r.site_map_eligible = eligible)
    }

    /// Add an entry to a store that keeps at most `limit`. Once full, either the oldest entries
    /// go (`drop_oldest`) or nothing is added and `false` comes back.
    pub fn push_bounded(&self, entry: HttpEntry, limit: usize, drop_oldest: bool) -> bool {
        let limit = limit.max(1);
        let mut rows = self.rows();
        if rows.len() >= limit && !drop_oldest {
            return false;
        }
        self.evict_locked(&mut rows, limit);
        self.push_locked(&mut rows, entry);
        true
    }

    /// Empty the store (the database stays where it is).
    #[cfg(any(test, feature = "test-support"))]
    pub fn clear(&self) {
        self.stop_backfill();
        let mut rows = self.rows();
        let ids: Vec<usize> = rows.iter().map(|r| r.id).collect();
        rows.clear();
        self.flush();
        let mut db = self.db();
        db.fallback.clear();
        db.intruder_fallback.clear();
        let mut clear_err = None;
        if let Some(conn) = &db.conn {
            if let Err(e) = conn.execute("DELETE FROM entries", []) {
                clear_err = Some(format!("Couldn't clear the project database: {e}"));
            }
            let _ = crate::fts::clear_fts(conn);
            let _ = crate::fts::set_meta(conn, crate::fts::FTS_BACKFILL_DONE_KEY, "1");
            let _ = crate::fts::delete_meta(conn, crate::fts::FTS_BACKFILL_CURSOR_KEY);
            let _ = conn.execute("DELETE FROM intruder_results", []);
        }
        if let Some(err) = clear_err {
            db.error = Some(err);
        }
        drop(db);
        self.0.pending.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.0.cache.lock().unwrap_or_else(|e| e.into_inner()).forget(&ids);
        self.0.epoch.fetch_add(1, Ordering::Release);
        self.bump_revision();
        self.0.intruder_revision.fetch_add(1, Ordering::Release);
    }

    /// Entry `id` whole: its row, and its request and response read from disk (or the cache).
    pub fn load(&self, id: usize) -> Option<Arc<HttpEntry>> {
        if let Some(e) = self.0.cache.lock().unwrap_or_else(|e| e.into_inner()).get(id) {
            return Some(e);
        }
        if let Some((_, e)) = self.0.pending.lock().unwrap_or_else(|e| e.into_inner()).get(&id) {
            let e = e.clone();
            self.0.cache.lock().unwrap_or_else(|e| e.into_inner()).put(e.clone());
            return Some(e);
        }
        let row = self.row(id)?;
        let bodies = {
            let db = self.db();
            match db.fallback.get(&id) {
                Some((req, resp)) => Some((req.clone(), resp.clone())),
                None => db.conn.as_ref().and_then(|conn| {
                    conn.prepare_cached("SELECT request, response FROM entries WHERE id = ?1")
                        .and_then(|mut st| {
                            st.query_row(params![id as i64], |r| Ok((Message::from(r.get_ref(0)?.as_blob()?), Message::from(r.get_ref(1)?.as_blob()?))))
                                .optional()
                        })
                        .ok()
                        .flatten()
                }),
            }
        };
        let (request, response) = bodies.unwrap_or_default();
        let entry = Arc::new(HttpEntry { row: (*row).clone(), request, response });
        self.0.cache.lock().unwrap_or_else(|e| e.into_inner()).put(entry.clone());
        Some(entry)
    }

    /// Every entry still in the store, oldest first, read one at a time: what an export or an
    /// audit of the whole history goes through, so all of it is never in memory at once.
    /// Reads on a connection of its own, so the recorders are not held up meanwhile.
    pub fn for_each(&self, f: impl FnMut(HttpEntry)) {
        self.for_each_where(|_| true, f)
    }

    /// [`Store::for_each`], for the entries whose row passes `keep` only (their bodies alone
    /// are read).
    pub fn for_each_where(&self, keep: impl Fn(&EntryRow) -> bool, f: impl FnMut(HttpEntry)) {
        let never = AtomicBool::new(false);
        self.for_each_where_cancellable(keep, &never, f);
    }

    /// [`Store::for_each_where`], stopping early whenever `cancel` becomes `true`.
    pub fn for_each_where_cancellable(
        &self,
        keep: impl Fn(&EntryRow) -> bool,
        cancel: &AtomicBool,
        mut f: impl FnMut(HttpEntry),
    ) {
        if cancel.load(Ordering::Relaxed) {
            return;
        }
        self.flush();
        let rows: Vec<Arc<EntryRow>> = self.rows().iter().filter(|r| keep(r)).cloned().collect();
        let (path, fallback) = {
            let db = self.db();
            (db.path.clone(), db.fallback.clone())
        };
        let reader = path.and_then(|p| open_readonly(&p).ok());
        let mut stmt = reader.as_ref().and_then(|c| c.prepare("SELECT request, response FROM entries WHERE id = ?1").ok());
        for row in rows {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            let bodies = match fallback.get(&row.id) {
                Some(b) => Some(b.clone()),
                None => stmt.as_mut().and_then(|st| {
                    st.query_row(params![row.id as i64], |r| Ok((Message::from(r.get_ref(0)?.as_blob()?), Message::from(r.get_ref(1)?.as_blob()?))))
                        .optional()
                        .ok()
                        .flatten()
                }),
            };
            let (request, response) = bodies.unwrap_or_default();
            f(HttpEntry { row: (*row).clone(), request, response });
        }
    }

    /// Every entry, whole. For the small stores of tests and one-off tools: an app session
    /// goes through [`Store::for_each`] or [`Store::load`] instead.
    #[cfg(any(test, feature = "test-support"))]
    pub fn entries(&self) -> Vec<HttpEntry> {
        let mut out = Vec::new();
        self.for_each(|e| out.push(e));
        out
    }

    /// The ids of entries after `after_id` whose request or response `matches`, read from disk
    /// one message at a time on a connection of its own (so it can run off the window's thread
    /// while recording goes on). Messages are handed over as their bytes.
    pub fn search_messages(&self, after_id: usize, matches: impl Fn(&[u8]) -> bool) -> Vec<usize> {
        let never = AtomicBool::new(false);
        self.search_messages_cancellable(after_id, &never, matches)
    }

    /// [`Store::search_messages`], stopping early whenever `cancel` becomes `true`.
    pub fn search_messages_cancellable(
        &self,
        after_id: usize,
        cancel: &AtomicBool,
        matches: impl Fn(&[u8]) -> bool,
    ) -> Vec<usize> {
        if cancel.load(Ordering::Relaxed) {
            return Vec::new();
        }
        self.flush();
        let (path, fallback) = {
            let db = self.db();
            (db.path.clone(), db.fallback.iter().filter(|(id, _)| **id > after_id).map(|(id, b)| (*id, b.clone())).collect::<Vec<_>>())
        };
        let mut hits = Vec::new();
        for (id, (req, resp)) in fallback {
            if cancel.load(Ordering::Relaxed) {
                return Vec::new();
            }
            if matches(req.bytes()) || matches(resp.bytes()) {
                hits.push(id);
            }
        }
        if let Some(conn) = path.and_then(|p| open_readonly(&p).ok()) {
            let found = (|| -> rusqlite::Result<Vec<usize>> {
                let mut st = conn.prepare("SELECT id, request, response FROM entries WHERE id > ?1 ORDER BY id")?;
                let mut rows = st.query(params![after_id as i64])?;
                let mut out = Vec::new();
                while let Some(r) = rows.next()? {
                    if cancel.load(Ordering::Relaxed) {
                        return Ok(Vec::new());
                    }
                    if matches(r.get_ref(1)?.as_blob()?) || matches(r.get_ref(2)?.as_blob()?) {
                        out.push(r.get::<_, i64>(0)? as usize);
                    }
                }
                Ok(out)
            })();
            if cancel.load(Ordering::Relaxed) {
                return Vec::new();
            }
            hits.extend(found.unwrap_or_default());
        }
        hits.sort_unstable();
        hits
    }

    /// Execute a compiled [`crate::query::CompiledQuery`] using the 3-tier strategy:
    /// - Tier 0: in-memory `EntryRow` fast path when row-only (zero SQLite I/O).
    /// - Tier 1: parameterized SQL + FTS5 candidate query on a dedicated read-only connection.
    /// - Tier 2: exact post-filter on candidate rows only (regex past 64 KiB, delimiter tokens,
    ///   header key=value line checks, and mid-backfill tail entries).
    pub fn query_entries(&self, query: &crate::query::CompiledQuery) -> Vec<usize> {
        let never = AtomicBool::new(false);
        self.query_entries_cancellable(query, &never)
    }

    /// [`Store::query_entries`], aborting early and returning an empty list when `cancel` flips `true`.
    pub fn query_entries_cancellable(
        &self,
        query: &crate::query::CompiledQuery,
        cancel: &AtomicBool,
    ) -> Vec<usize> {
        if cancel.load(Ordering::Relaxed) {
            return Vec::new();
        }

        // Tier 0: in-memory fast path for row-only queries.
        if query.is_row_only() {
            let rows = self.rows();
            let mut out = Vec::new();
            for row in rows.iter() {
                if cancel.load(Ordering::Relaxed) {
                    return Vec::new();
                }
                if query.matches_row(row) {
                    out.push(row.id);
                }
            }
            return out;
        }

        self.flush();
        if cancel.load(Ordering::Relaxed) {
            return Vec::new();
        }

        let (path, fallback) = {
            let db = self.db();
            let fb: Vec<(usize, Message, Message)> = db
                .fallback
                .iter()
                .map(|(id, (req, resp))| (*id, req.clone(), resp.clone()))
                .collect();
            (db.path.clone(), fb)
        };

        let mut hits = Vec::new();
        if !fallback.is_empty() {
            for (id, request, response) in fallback {
                if cancel.load(Ordering::Relaxed) {
                    return Vec::new();
                }
                let Some(row) = self.row(id) else {
                    continue;
                };
                let entry = HttpEntry {
                    row: (*row).clone(),
                    request,
                    response,
                };
                if query.matches_entry(&entry) {
                    hits.push(id);
                }
            }
        }

        if let Some(conn) = path.and_then(|p| open_readonly(&p).ok()) {
            let cursor = crate::fts::backfill_cursor(&conn);
            let plan = query.to_sql_plan(cursor);
            let sql_res = if !plan.needs_post_filter {
                (|| -> rusqlite::Result<Vec<usize>> {
                    let mut st = conn.prepare(&format!(
                        "SELECT id FROM entries WHERE {} ORDER BY id",
                        plan.where_sql
                    ))?;
                    let mut rows = st.query(rusqlite::params_from_iter(plan.params.iter()))?;
                    let mut out = Vec::new();
                    while let Some(r) = rows.next()? {
                        if cancel.load(Ordering::Relaxed) {
                            return Ok(Vec::new());
                        }
                        out.push(r.get::<_, i64>(0)? as usize);
                    }
                    Ok(out)
                })()
            } else {
                (|| -> rusqlite::Result<Vec<usize>> {
                    let mut st = conn.prepare(&format!(
                        "SELECT id, row, request, response FROM entries WHERE {} ORDER BY id",
                        plan.where_sql
                    ))?;
                    let mut rows = st.query(rusqlite::params_from_iter(plan.params.iter()))?;
                    let mut out = Vec::new();
                    while let Some(r) = rows.next()? {
                        if cancel.load(Ordering::Relaxed) {
                            return Ok(Vec::new());
                        }
                        let id = r.get::<_, i64>(0)? as usize;
                        let row_json = r.get_ref(1)?.as_str()?;
                        let row: EntryRow = match serde_json::from_str(row_json) {
                            Ok(parsed) => parsed,
                            Err(_) => continue,
                        };
                        let request = Message::from(r.get_ref(2)?.as_blob()?);
                        let response = Message::from(r.get_ref(3)?.as_blob()?);
                        let entry = HttpEntry { row, request, response };
                        if query.matches_entry(&entry) {
                            out.push(id);
                        }
                    }
                    Ok(out)
                })()
            };
            if cancel.load(Ordering::Relaxed) {
                return Vec::new();
            }
            if let Ok(sql_hits) = sql_res {
                hits.extend(sql_hits);
            }
        }

        hits.sort_unstable();
        hits.dedup();
        hits
    }

    /// Point the store at the project file `path` (format 2): its rows are read into memory,
    /// its bodies stay on disk. What the store held before is let go of (deleted, when it was
    /// a temporary project's). Nothing changes when the file cannot be opened.
    pub fn open(&self, path: &Path) -> Result<(), String> {
        self.stop_backfill();
        let mut kept = self.rows();
        self.flush();
        let mut db = self.db();
        let already_open = db.path.as_deref().is_some_and(|p| same_path(p, path));
        let new_lock = if already_open && db.lock.is_some() {
            None
        } else {
            Some(ProjectLock::acquire(path)?)
        };
        let (conn, needs_backfill) =
            open_db_with_backfill(path).map_err(|e| format!("Couldn't open {}: {e}", path.display()))?;
        let rows = load_rows(&conn).map_err(|e| format!("Couldn't read the traffic in {}: {e}", path.display()))?;
        let kept_lock = if already_open { db.lock.take() } else { None };
        db.close();
        db.conn = Some(conn);
        db.lock = new_lock.or(kept_lock);
        db.path = Some(path.to_path_buf());
        *kept = VecDeque::from(rows);
        drop(db);
        drop(kept);
        self.0.pending.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.0.cache.lock().unwrap_or_else(|e| e.into_inner()).forget_all();
        self.0.epoch.fetch_add(1, Ordering::Release);
        self.0.intruder_revision.fetch_add(1, Ordering::Release);
        if needs_backfill {
            self.start_backfill();
        }
        self.bump_revision();
        Ok(())
    }

    /// Copy everything to a new project file at `path` and carry on there: "Save project as".
    /// The copy is made beside `path` and moved over it once whole, so a failed save leaves
    /// whatever was there. Holds `rows` and `db` across the flush, snapshot, and swap so
    /// concurrent recorders wait for the switch rather than writing into the old database.
    pub fn save_as(&self, path: &Path) -> Result<(), String> {
        let rows = self.rows();
        self.flush();
        let mut db = self.db();
        let already_open = db.path.as_deref().is_some_and(|p| same_path(p, path));
        let target_lock = if already_open && db.lock.is_some() {
            None
        } else {
            Some(ProjectLock::acquire(path)?)
        };
        let saving = with_suffix(path, ".saving");
        remove_database(&saving);
        let copied = (|| -> Result<(), String> {
            crate::paths::write_private(&saving, b"").map_err(|e| e.to_string())?;
            match &db.conn {
                Some(conn) => {
                    conn.execute("VACUUM INTO ?1", params![saving.to_string_lossy()])
                        .map_err(|e| e.to_string())?;
                    if !db.fallback.is_empty() || !db.intruder_fallback.is_empty() {
                        let out = open_db(&saving)?;
                        let tx = out.unchecked_transaction().map_err(|e| e.to_string())?;
                        for row in rows.iter() {
                            if let Some((req, resp)) = db.fallback.get(&row.id) {
                                let entry = HttpEntry {
                                    row: (**row).clone(),
                                    request: req.clone(),
                                    response: resp.clone(),
                                };
                                insert_entry(&tx, &entry).map_err(|e| e.to_string())?;
                            }
                        }
                        for row in db.intruder_fallback.values() {
                            insert_intruder_result_conn(&tx, row).map_err(|e| e.to_string())?;
                        }
                        tx.commit().map_err(|e| e.to_string())?;
                        out.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
                            .map_err(|e| e.to_string())?;
                    }
                }
                // no database (bodies in memory): write one out from what is held
                None => {
                    let out = open_db(&saving)?;
                    let tx = out.unchecked_transaction().map_err(|e| e.to_string())?;
                    for row in rows.iter() {
                        let (request, response) =
                            db.fallback.get(&row.id).cloned().unwrap_or_default();
                        let entry = HttpEntry {
                            row: (**row).clone(),
                            request,
                            response,
                        };
                        insert_entry(&tx, &entry).map_err(|e| e.to_string())?;
                    }
                    for row in db.intruder_fallback.values() {
                        insert_intruder_result_conn(&tx, row).map_err(|e| e.to_string())?;
                    }
                    tx.commit().map_err(|e| e.to_string())?;
                    out.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
                        .map_err(|e| e.to_string())?;
                }
            }
            Ok(())
        })();
        if let Err(e) = copied {
            remove_database(&saving);
            return Err(format!("Couldn't save to {}: {e}", path.display()));
        }
        if already_open {
            // Release the open handle before renaming over the same path (required on Windows).
            db.conn = None;
            if let Err(e) = replace_database(&saving, path) {
                if let Ok(reopened) = open_db(path) {
                    db.conn = Some(reopened);
                }
                return Err(e);
            }
        } else {
            replace_database(&saving, path)?;
        }
        let new_conn = open_db(path).map_err(|e| format!("Couldn't open {}: {e}", path.display()))?;
        let kept_lock = if already_open { db.lock.take() } else { None };
        db.close();
        db.conn = Some(new_conn);
        db.lock = target_lock.or(kept_lock);
        db.path = Some(path.to_path_buf());
        drop(db);
        drop(rows);
        self.0.cache.lock().unwrap_or_else(|e| e.into_inner()).forget_all();
        self.bump_revision();
        Ok(())
    }

    /// Save the project's own state beside its traffic: `meta` is the project as JSON, and
    /// `websocket_messages` the captured messages (id, JSON). Only into the file at `expected`:
    /// a save that was on its way while another project was opened is dropped.
    pub fn write_project(&self, expected: &Path, meta: &str, websocket_messages: &[(usize, String)]) -> Result<(), String> {
        self.write_project_with_payloads(expected, meta, websocket_messages, None, None)
    }

    /// Save the project's metadata, WebSocket messages, and optionally replace offloaded
    /// `repeater_history` and `organizer_payloads` tables inside the same SQLite transaction.
    pub fn write_project_with_payloads(
        &self,
        expected: &Path,
        meta: &str,
        websocket_messages: &[(usize, String)],
        repeater_history: Option<&[StoredRepeaterExchange]>,
        organizer_payloads: Option<&[StoredOrganizerPayload]>,
    ) -> Result<(), String> {
        self.flush();
        let db = self.db();
        if db.path.as_deref() != Some(expected) {
            return Ok(());
        }
        let Some(conn) = &db.conn else {
            return Err(format!("{} is not open", expected.display()));
        };
        write_project_full_into(conn, meta, websocket_messages, repeater_history, organizer_payloads)
            .map_err(|e| format!("Couldn't save {}: {e}", expected.display()))?;
        // projects hold captured traffic (cookies, tokens): a file someone opened up is
        // tightened again whenever it is saved
        for p in side_files(expected) {
            crate::paths::make_private(&p).map_err(|e| format!("Couldn't restrict {}: {e}", p.display()))?;
        }
        Ok(())
    }

    /// Lazily load historical exchanges for one Repeater tab from SQLite.
    pub fn load_repeater_history(&self, tab_id: usize) -> Vec<StoredRepeaterExchange> {
        let db = self.db();
        let Some(conn) = &db.conn else {
            return Vec::new();
        };
        load_repeater_history_for_tab(conn, tab_id).unwrap_or_default()
    }

    /// Load all persisted Repeater tab history exchanges from SQLite.
    pub fn load_all_repeater_history(&self) -> Vec<StoredRepeaterExchange> {
        let db = self.db();
        let Some(conn) = &db.conn else {
            return Vec::new();
        };
        load_all_repeater_history_conn(conn).unwrap_or_default()
    }

    /// Lazily load one Organizer item's request/response payload from SQLite.
    pub fn load_organizer_payload(&self, item_id: usize) -> Option<StoredOrganizerPayload> {
        let db = self.db();
        let Some(conn) = &db.conn else {
            return None;
        };
        load_organizer_payload_by_id(conn, item_id).ok().flatten()
    }

    /// Load all persisted Organizer payloads from SQLite.
    pub fn load_all_organizer_payloads(&self) -> Vec<StoredOrganizerPayload> {
        let db = self.db();
        let Some(conn) = &db.conn else {
            return Vec::new();
        };
        load_all_organizer_payloads_conn(conn).unwrap_or_default()
    }

    /// The last thing that went wrong writing to the database, once.
    pub fn take_error(&self) -> Option<String> {
        self.db().error.take()
    }

    /// Where the database is, if there is one.
    pub fn path(&self) -> Option<PathBuf> {
        self.db().path.clone()
    }

    /// Persist a completed external tool run in the project database, capping its serialized
    /// output segments at [`MAX_TOOL_RUN_OUTPUT_BYTES`] and pruning oldest rows past
    /// [`MAX_TOOL_RUNS_STORED`].
    pub fn insert_tool_run(&self, run: &StoredToolRun) -> Result<(), String> {
        let mut db = self.db();
        let Some(conn) = &db.conn else {
            return Ok(());
        };
        if let Err(e) = insert_tool_run_conn(conn, run) {
            let msg = format!("Couldn't save tool run #{} to the project database: {e}", run.id);
            db.error = Some(msg.clone());
            return Err(msg);
        }
        Ok(())
    }

    /// Load all persisted external tool runs from the project database, oldest first.
    pub fn list_tool_runs(&self) -> Result<Vec<StoredToolRun>, String> {
        let db = self.db();
        let Some(conn) = &db.conn else {
            return Ok(Vec::new());
        };
        list_tool_runs_conn(conn)
            .map_err(|e| format!("Couldn't read tool runs from the project database: {e}"))
    }

    /// Remove all persisted external tool runs from the project database.
    pub fn clear_tool_runs(&self) -> Result<(), String> {
        let mut db = self.db();
        let Some(conn) = &db.conn else {
            return Ok(());
        };
        if let Err(e) = conn.execute("DELETE FROM tool_runs", []) {
            let msg = format!("Couldn't clear tool runs from the project database: {e}");
            db.error = Some(msg.clone());
            return Err(msg);
        }
        Ok(())
    }

    /// Queue one Intruder result row for batched SQLite persistence.
    pub fn insert_intruder_result(&self, row: StoredIntruderResult) {
        self.0.writer.send(WriteOp::InsertIntruderResult(row));
        self.0.intruder_revision.fetch_add(1, Ordering::Release);
        self.notify_change();
    }

    /// Clear persisted Intruder results for one `attack_id` (or all attacks when `None`).
    pub fn clear_intruder_results(&self, attack_id: Option<u64>) {
        self.0.writer.send(WriteOp::ClearIntruderResults(attack_id));
        self.flush();
        self.0.intruder_revision.fetch_add(1, Ordering::Release);
        self.notify_change();
    }

    /// Monotonic counter bumped whenever Intruder results are inserted or cleared.
    pub fn intruder_revision(&self) -> u64 {
        self.0.intruder_revision.load(Ordering::Acquire)
    }

    /// Return `(total_rows, error_rows)` stored for `attack_id`.
    pub fn intruder_result_counts(&self, attack_id: u64) -> (usize, usize) {
        self.flush();
        let db = self.db();
        if let Some(conn) = &db.conn {
            let q = conn.query_row(
                "SELECT COUNT(*), COALESCE(SUM(CASE WHEN error != '' THEN 1 ELSE 0 END), 0) \
                 FROM intruder_results WHERE attack_id = ?1",
                params![attack_id as i64],
                |r| Ok((r.get::<_, i64>(0)?.max(0) as usize, r.get::<_, i64>(1)?.max(0) as usize)),
            );
            if let Ok(counts) = q {
                return counts;
            }
        }
        let mut total = 0usize;
        let mut errs = 0usize;
        for ((aid, _), row) in &db.intruder_fallback {
            if *aid == attack_id {
                total += 1;
                if !row.error.is_empty() {
                    errs += 1;
                }
            }
        }
        (total, errs)
    }

    /// Load all persisted Intruder results for `attack_id` ordered by request index.
    pub fn load_intruder_results(&self, attack_id: u64) -> Vec<StoredIntruderResult> {
        let mut out = Vec::new();
        let _ = self.for_each_intruder_result(
            attack_id,
            &IntruderStoreFilter::default(),
            IntruderStoreSort::Request,
            true,
            |row| out.push(row),
        );
        out
    }

    /// Query a bounded page `(filtered_total, rows)` of SQLite-backed Intruder results.
    ///
    /// When `filter` has no complex search/status predicate and `sort` maps to a SQL column,
    /// executes `LIMIT/OFFSET` directly inside SQLite so memory stays `O(limit)` even for
    /// 500,000-row attacks.
    pub fn query_intruder_results_page(
        &self,
        attack_id: u64,
        filter: &IntruderStoreFilter,
        sort: IntruderStoreSort,
        ascending: bool,
        offset: usize,
        limit: usize,
    ) -> Result<(usize, Vec<StoredIntruderResult>), String> {
        self.flush();
        let dir = if ascending { "ASC" } else { "DESC" };
        let sql_order = match sort {
            IntruderStoreSort::Request => Some(format!("request_idx {dir}")),
            IntruderStoreSort::Payload => Some(format!("payload {dir}, request_idx ASC")),
            IntruderStoreSort::StatusCode => Some(format!("COALESCE(status_code, 0) {dir}, request_idx ASC")),
            IntruderStoreSort::Length => Some(format!("length {dir}, request_idx ASC")),
            IntruderStoreSort::ElapsedMs => Some(format!("elapsed_ms {dir}, request_idx ASC")),
            IntruderStoreSort::DiffersBaseline => Some(format!("differs_from_baseline {dir}, request_idx ASC")),
            IntruderStoreSort::Error => Some(format!("error {dir}, request_idx ASC")),
            IntruderStoreSort::GrepMatches | IntruderStoreSort::Extract(_) => None,
        };
        let simple_filter = filter.search.trim().is_empty() && filter.status_filter.trim().is_empty();

        let db = self.db();
        if let Some(conn) = &db.conn {
            if let (true, Some(order_clause)) = (simple_filter, sql_order.as_deref()) {
                let mut where_sql = String::from("WHERE attack_id = ?1");
                if filter.differs_only {
                    where_sql.push_str(" AND differs_from_baseline != 0");
                }
                if filter.matched_only {
                    where_sql.push_str(" AND grep_matches_json != '[]'");
                }
                let total: usize = conn
                    .query_row(
                        &format!("SELECT COUNT(*) FROM intruder_results {where_sql}"),
                        params![attack_id as i64],
                        |r| Ok(r.get::<_, i64>(0)?.max(0) as usize),
                    )
                    .map_err(|e| format!("Couldn't count Intruder results: {e}"))?;
                if limit == 0 || offset >= total {
                    return Ok((total, Vec::new()));
                }
                let mut st = conn
                    .prepare(&format!(
                        "SELECT attack_id, request_idx, payload, status, status_code, length, elapsed_ms, \
                         differs_from_baseline, grep_matches_json, extracts_json, error, history_id \
                         FROM intruder_results {where_sql} ORDER BY {order_clause} LIMIT ?2 OFFSET ?3"
                    ))
                    .map_err(|e| format!("Couldn't query Intruder results: {e}"))?;
                let rows = st
                    .query_map(
                        params![attack_id as i64, limit as i64, offset as i64],
                        read_intruder_result_row,
                    )
                    .map_err(|e| format!("Couldn't query Intruder results: {e}"))?
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .map_err(|e| format!("Couldn't read Intruder results: {e}"))?;
                return Ok((total, rows));
            }
            // Filtered or JSON-column-sorted query: stream matching rows without buffering HTTP bodies.
            let mut where_sql = String::from("WHERE attack_id = ?1");
            if filter.differs_only {
                where_sql.push_str(" AND differs_from_baseline != 0");
            }
            if filter.matched_only {
                where_sql.push_str(" AND grep_matches_json != '[]'");
            }
            let order_by = sql_order.as_deref().unwrap_or("request_idx ASC");
            let mut st = conn
                .prepare(&format!(
                    "SELECT attack_id, request_idx, payload, status, status_code, length, elapsed_ms, \
                     differs_from_baseline, grep_matches_json, extracts_json, error, history_id \
                     FROM intruder_results {where_sql} ORDER BY {order_by}"
                ))
                .map_err(|e| format!("Couldn't query Intruder results: {e}"))?;
            let mut rows = st.query(params![attack_id as i64]).map_err(|e| e.to_string())?;
            if sql_order.is_some() {
                // Already sorted by SQL: stream-filter in O(limit) RAM!
                let mut total = 0usize;
                let mut page = Vec::with_capacity(limit.min(256));
                while let Some(r) = rows.next().map_err(|e| e.to_string())? {
                    let row = read_intruder_result_row(r).map_err(|e| e.to_string())?;
                    if filter.matches(&row) {
                        if total >= offset && page.len() < limit {
                            page.push(row);
                        }
                        total += 1;
                    }
                }
                return Ok((total, page));
            }
            let mut matched = Vec::new();
            while let Some(r) = rows.next().map_err(|e| e.to_string())? {
                let row = read_intruder_result_row(r).map_err(|e| e.to_string())?;
                if filter.matches(&row) {
                    matched.push(row);
                }
            }
            matched.sort_by(|a, b| cmp_stored_intruder(a, b, sort, ascending));
            let total = matched.len();
            let page = matched.into_iter().skip(offset).take(limit).collect();
            return Ok((total, page));
        }

        // DB-less in-memory fallback.
        let mut matched: Vec<StoredIntruderResult> = db
            .intruder_fallback
            .iter()
            .filter(|((aid, _), _)| *aid == attack_id)
            .map(|(_, r)| r.clone())
            .filter(|r| filter.matches(r))
            .collect();
        matched.sort_by(|a, b| cmp_stored_intruder(a, b, sort, ascending));
        let total = matched.len();
        let page = matched.into_iter().skip(offset).take(limit).collect();
        Ok((total, page))
    }

    /// Stream every Intruder result matching `filter` in `sort` order without materializing
    /// HTTP bodies or full result tables in RAM (for CSV/HAR export and CLI output).
    pub fn for_each_intruder_result(
        &self,
        attack_id: u64,
        filter: &IntruderStoreFilter,
        sort: IntruderStoreSort,
        ascending: bool,
        mut f: impl FnMut(StoredIntruderResult),
    ) -> Result<(), String> {
        self.flush();
        let dir = if ascending { "ASC" } else { "DESC" };
        let sql_order = match sort {
            IntruderStoreSort::Request => Some(format!("request_idx {dir}")),
            IntruderStoreSort::Payload => Some(format!("payload {dir}, request_idx ASC")),
            IntruderStoreSort::StatusCode => Some(format!("COALESCE(status_code, 0) {dir}, request_idx ASC")),
            IntruderStoreSort::Length => Some(format!("length {dir}, request_idx ASC")),
            IntruderStoreSort::ElapsedMs => Some(format!("elapsed_ms {dir}, request_idx ASC")),
            IntruderStoreSort::DiffersBaseline => Some(format!("differs_from_baseline {dir}, request_idx ASC")),
            IntruderStoreSort::Error => Some(format!("error {dir}, request_idx ASC")),
            IntruderStoreSort::GrepMatches | IntruderStoreSort::Extract(_) => None,
        };
        let db = self.db();
        if let Some(conn) = &db.conn {
            let mut where_sql = String::from("WHERE attack_id = ?1");
            if filter.differs_only {
                where_sql.push_str(" AND differs_from_baseline != 0");
            }
            if filter.matched_only {
                where_sql.push_str(" AND grep_matches_json != '[]'");
            }
            let order_by = sql_order.as_deref().unwrap_or("request_idx ASC");
            let mut st = conn
                .prepare(&format!(
                    "SELECT attack_id, request_idx, payload, status, status_code, length, elapsed_ms, \
                     differs_from_baseline, grep_matches_json, extracts_json, error, history_id \
                     FROM intruder_results {where_sql} ORDER BY {order_by}"
                ))
                .map_err(|e| format!("Couldn't stream Intruder results: {e}"))?;
            let mut rows = st.query(params![attack_id as i64]).map_err(|e| e.to_string())?;
            if sql_order.is_some() {
                while let Some(r) = rows.next().map_err(|e| e.to_string())? {
                    let row = read_intruder_result_row(r).map_err(|e| e.to_string())?;
                    if filter.matches(&row) {
                        f(row);
                    }
                }
                return Ok(());
            }
            let mut matched = Vec::new();
            while let Some(r) = rows.next().map_err(|e| e.to_string())? {
                let row = read_intruder_result_row(r).map_err(|e| e.to_string())?;
                if filter.matches(&row) {
                    matched.push(row);
                }
            }
            matched.sort_by(|a, b| cmp_stored_intruder(a, b, sort, ascending));
            for row in matched {
                f(row);
            }
            return Ok(());
        }
        let mut matched: Vec<StoredIntruderResult> = db
            .intruder_fallback
            .iter()
            .filter(|((aid, _), _)| *aid == attack_id)
            .map(|(_, r)| r.clone())
            .filter(|r| filter.matches(r))
            .collect();
        matched.sort_by(|a, b| cmp_stored_intruder(a, b, sort, ascending));
        for row in matched {
            f(row);
        }
        Ok(())
    }
}

/// Cap `output_segments_json` to at most `max_bytes`. When `raw` is a JSON array of segment
/// objects (`[{"stream": ..., "text": ...}]`), oldest segments are dropped first (and, if a
/// single segment still exceeds the budget, its tail text is trimmed) so the result remains valid
/// JSON. Otherwise, `raw` is truncated on a UTF-8 boundary.
fn cap_output_segments_json(raw: &str, max_bytes: usize) -> String {
    if raw.len() <= max_bytes {
        return raw.to_string();
    }
    if let Ok(mut arr) = serde_json::from_str::<Vec<serde_json::Value>>(raw) {
        while serde_json::to_string(&arr).map_or(usize::MAX, |s| s.len()) > max_bytes {
            if arr.len() > 1 {
                arr.remove(0);
                continue;
            }
            let Some(text) = arr
                .first()
                .and_then(|v| v.get("text"))
                .and_then(|v| v.as_str())
                .map(str::to_string)
            else {
                arr.clear();
                break;
            };
            // Binary-search the earliest byte offset whose tail keeps the serialized JSON <= max_bytes.
            let mut lo = 0usize;
            let mut hi = text.len();
            let mut best = None;
            while lo <= hi {
                let mut mid = lo + (hi - lo) / 2;
                while mid < text.len() && !text.is_char_boundary(mid) {
                    mid += 1;
                }
                if let Some(obj) = arr.first_mut().and_then(|v| v.as_object_mut()) {
                    obj.insert("text".to_string(), serde_json::Value::String(text[mid..].to_string()));
                }
                let len = serde_json::to_string(&arr).map_or(usize::MAX, |s| s.len());
                if len <= max_bytes {
                    best = Some(mid);
                    if mid == 0 {
                        break;
                    }
                    hi = mid.saturating_sub(1);
                } else {
                    lo = mid.saturating_add(1);
                }
            }
            match best {
                Some(cut) => {
                    if let Some(obj) = arr.first_mut().and_then(|v| v.as_object_mut()) {
                        obj.insert("text".to_string(), serde_json::Value::String(text[cut..].to_string()));
                    }
                }
                None => arr.clear(),
            }
            break;
        }
        if let Ok(s) = serde_json::to_string(&arr) {
            if s.len() <= max_bytes {
                return s;
            }
        }
        return if max_bytes >= 2 { "[]".to_string() } else { String::new() };
    }
    let mut cut = max_bytes.min(raw.len());
    while cut > 0 && !raw.is_char_boundary(cut) {
        cut -= 1;
    }
    raw[..cut].to_string()
}

fn insert_tool_run_conn(conn: &Connection, run: &StoredToolRun) -> rusqlite::Result<()> {
    let capped = cap_output_segments_json(&run.output_segments_json, MAX_TOOL_RUN_OUTPUT_BYTES);
    conn.prepare_cached(
        "INSERT OR REPLACE INTO tool_runs \
         (id, started_at, label, tool_name, target_url, command_line, status, exit_code, elapsed_ms, imported_count, output_segments_json) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
    )?
    .execute(params![
        run.id as i64,
        run.started_at as i64,
        &run.label,
        &run.tool_name,
        &run.target_url,
        &run.command_line,
        &run.status,
        run.exit_code,
        run.elapsed_ms as i64,
        run.imported_count as i64,
        &capped,
    ])?;
    conn.prepare_cached(
        "DELETE FROM tool_runs WHERE id NOT IN \
         (SELECT id FROM tool_runs ORDER BY started_at DESC, id DESC LIMIT ?1)",
    )?
    .execute(params![MAX_TOOL_RUNS_STORED as i64])?;
    Ok(())
}

fn list_tool_runs_conn(conn: &Connection) -> rusqlite::Result<Vec<StoredToolRun>> {
    let mut st = conn.prepare(
        "SELECT id, started_at, label, tool_name, target_url, command_line, status, exit_code, elapsed_ms, imported_count, output_segments_json \
         FROM tool_runs ORDER BY started_at ASC, id ASC",
    )?;
    let rows = st.query_map([], |r| {
        Ok(StoredToolRun {
            id: r.get::<_, i64>(0)?.max(0) as u64,
            started_at: r.get::<_, i64>(1)?.max(0) as u64,
            label: r.get(2)?,
            tool_name: r.get(3)?,
            target_url: r.get(4)?,
            command_line: r.get(5)?,
            status: r.get(6)?,
            exit_code: r.get(7)?,
            elapsed_ms: r.get::<_, i64>(8)?.max(0) as u64,
            imported_count: r.get::<_, i64>(9)?.max(0) as usize,
            output_segments_json: r.get(10)?,
        })
    })?;
    rows.collect()
}

fn load_rows(conn: &Connection) -> rusqlite::Result<Vec<Arc<EntryRow>>> {
    let mut st = conn.prepare("SELECT row FROM entries ORDER BY id")?;
    let mut rows = st.query([])?;
    let mut out = Vec::new();
    while let Some(r) = rows.next()? {
        let text = r.get_ref(0)?.as_str()?;
        let row: EntryRow = serde_json::from_str(text).map_err(|e| rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e)))?;
        out.push(Arc::new(row));
    }
    Ok(out)
}

fn table_exists(conn: &Connection, name: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        params![name],
        |r| r.get::<_, bool>(0),
    )
}

fn write_repeater_history_tx(tx: &rusqlite::Transaction<'_>, rows: &[StoredRepeaterExchange]) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM repeater_history", [])?;
    if rows.is_empty() {
        return Ok(());
    }
    let mut per_tab: HashMap<usize, Vec<&StoredRepeaterExchange>> = HashMap::new();
    for r in rows {
        per_tab.entry(r.tab_id).or_default().push(r);
    }
    let mut st = tx.prepare_cached(
        "INSERT OR REPLACE INTO repeater_history \
         (tab_id, seq, method, url, request, response, response_status, response_time_ms, response_bytes, status_text, time_ms) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
    )?;
    for (tab_id, mut list) in per_tab {
        list.sort_by_key(|r| r.seq);
        let start = list.len().saturating_sub(MAX_REPEATER_HISTORY_PER_TAB);
        for (seq, r) in list[start..].iter().enumerate() {
            let req = cap_utf8(&r.request, MAX_REPEATER_HISTORY_TEXT_BYTES, "tab history");
            let resp = r.response.as_deref().map(|s| cap_utf8(s, MAX_REPEATER_HISTORY_TEXT_BYTES, "tab history"));
            st.execute(params![
                tab_id as i64,
                seq as i64,
                &r.method,
                &r.url,
                req,
                resp,
                r.response_status.map(|n| n as i64),
                r.response_time_ms.map(|n| n as i64),
                r.response_bytes.map(|n| n as i64),
                &r.status_text,
                r.time_ms as i64,
            ])?;
        }
    }
    Ok(())
}

fn write_organizer_payloads_tx(tx: &rusqlite::Transaction<'_>, rows: &[StoredOrganizerPayload]) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM organizer_payloads", [])?;
    if rows.is_empty() {
        return Ok(());
    }
    let mut st = tx.prepare_cached(
        "INSERT OR REPLACE INTO organizer_payloads (item_id, request, response) VALUES (?1, ?2, ?3)",
    )?;
    for r in rows {
        if r.request.is_empty() && r.response.is_empty() {
            continue;
        }
        let req = cap_utf8(&r.request, MAX_ORGANIZER_PAYLOAD_BYTES, "organizer");
        let resp = cap_utf8(&r.response, MAX_ORGANIZER_PAYLOAD_BYTES, "organizer");
        st.execute(params![r.item_id as i64, req, resp])?;
    }
    Ok(())
}

fn row_to_repeater_exchange(r: &rusqlite::Row<'_>) -> rusqlite::Result<StoredRepeaterExchange> {
    Ok(StoredRepeaterExchange {
        tab_id: r.get::<_, i64>(0)?.max(0) as usize,
        seq: r.get::<_, i64>(1)?.max(0) as usize,
        method: r.get(2)?,
        url: r.get(3)?,
        request: r.get(4)?,
        response: r.get(5)?,
        response_status: r.get::<_, Option<i64>>(6)?.map(|n| n as u16),
        response_time_ms: r.get::<_, Option<i64>>(7)?.map(|n| n.max(0) as u64),
        response_bytes: r.get::<_, Option<i64>>(8)?.map(|n| n.max(0) as usize),
        status_text: r.get(9)?,
        time_ms: r.get::<_, i64>(10)?.max(0) as u64,
    })
}

fn load_repeater_history_for_tab(conn: &Connection, tab_id: usize) -> rusqlite::Result<Vec<StoredRepeaterExchange>> {
    if !table_exists(conn, "repeater_history")? {
        return Ok(Vec::new());
    }
    let mut st = conn.prepare(
        "SELECT tab_id, seq, method, url, request, response, response_status, response_time_ms, response_bytes, status_text, time_ms \
         FROM repeater_history WHERE tab_id = ?1 ORDER BY seq",
    )?;
    let rows = st
        .query_map(params![tab_id as i64], row_to_repeater_exchange)?
        .collect::<rusqlite::Result<Vec<_>>>();
    rows
}

fn load_all_repeater_history_conn(conn: &Connection) -> rusqlite::Result<Vec<StoredRepeaterExchange>> {
    if !table_exists(conn, "repeater_history")? {
        return Ok(Vec::new());
    }
    let mut st = conn.prepare(
        "SELECT tab_id, seq, method, url, request, response, response_status, response_time_ms, response_bytes, status_text, time_ms \
         FROM repeater_history ORDER BY tab_id, seq",
    )?;
    let rows = st
        .query_map([], row_to_repeater_exchange)?
        .collect::<rusqlite::Result<Vec<_>>>();
    rows
}

fn load_organizer_payload_by_id(conn: &Connection, item_id: usize) -> rusqlite::Result<Option<StoredOrganizerPayload>> {
    if !table_exists(conn, "organizer_payloads")? {
        return Ok(None);
    }
    conn.query_row(
        "SELECT item_id, request, response FROM organizer_payloads WHERE item_id = ?1",
        params![item_id as i64],
        |r| {
            Ok(StoredOrganizerPayload {
                item_id: r.get::<_, i64>(0)?.max(0) as usize,
                request: r.get(1)?,
                response: r.get(2)?,
            })
        },
    )
    .optional()
}

fn load_all_organizer_payloads_conn(conn: &Connection) -> rusqlite::Result<Vec<StoredOrganizerPayload>> {
    if !table_exists(conn, "organizer_payloads")? {
        return Ok(Vec::new());
    }
    let mut st = conn.prepare("SELECT item_id, request, response FROM organizer_payloads ORDER BY item_id")?;
    let rows = st
        .query_map([], |r| {
            Ok(StoredOrganizerPayload {
                item_id: r.get::<_, i64>(0)?.max(0) as usize,
                request: r.get(1)?,
                response: r.get(2)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>();
    rows
}

#[cfg(test)]
fn write_project_into(conn: &Connection, meta: &str, websocket_messages: &[(usize, String)]) -> rusqlite::Result<()> {
    write_project_full_into(conn, meta, websocket_messages, None, None)
}

fn write_project_full_into(
    conn: &Connection,
    meta: &str,
    websocket_messages: &[(usize, String)],
    repeater_history: Option<&[StoredRepeaterExchange]>,
    organizer_payloads: Option<&[StoredOrganizerPayload]>,
) -> rusqlite::Result<()> {
    let tx = conn.unchecked_transaction()?;
    tx.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)", params![PROJECT_KEY, meta])?;
    if websocket_messages.is_empty() {
        tx.execute("DELETE FROM websocket_messages", [])?;
    } else {
        let (existing_min, existing_max): (i64, i64) = tx.query_row(
            "SELECT COALESCE(MIN(id), 0), COALESCE(MAX(id), 0) FROM websocket_messages",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let new_min = websocket_messages.iter().map(|(id, _)| *id as i64).min().unwrap_or(0);
        let new_max = websocket_messages.iter().map(|(id, _)| *id as i64).max().unwrap_or(0);

        if existing_max == 0 {
            let mut st = tx.prepare_cached("INSERT OR IGNORE INTO websocket_messages (id, message) VALUES (?1, ?2)")?;
            for (id, json) in websocket_messages {
                st.execute(params![*id as i64, json])?;
            }
        } else {
            // Trim only out-of-range rows if history was truncated or reset.
            if existing_min < new_min {
                tx.execute("DELETE FROM websocket_messages WHERE id < ?1", params![new_min])?;
            }
            if existing_max > new_max {
                tx.execute("DELETE FROM websocket_messages WHERE id > ?1", params![new_max])?;
            }
            // Fast path for append-only traffic: insert only ids strictly greater than what is already stored.
            let mut st = tx.prepare_cached("INSERT OR IGNORE INTO websocket_messages (id, message) VALUES (?1, ?2)")?;
            for (id, json) in websocket_messages {
                if (*id as i64) > existing_max {
                    st.execute(params![*id as i64, json])?;
                }
            }
            // Reconcile only if an unexpected mid-range gap exists.
            let stored_count: i64 = tx.query_row("SELECT COUNT(*) FROM websocket_messages", [], |r| r.get(0))?;
            if stored_count as usize != websocket_messages.len() {
                tx.execute("DELETE FROM websocket_messages", [])?;
                for (id, json) in websocket_messages {
                    st.execute(params![*id as i64, json])?;
                }
            }
        }
    }
    if let Some(rows) = repeater_history {
        write_repeater_history_tx(&tx, rows)?;
    }
    if let Some(rows) = organizer_payloads {
        write_organizer_payloads_tx(&tx, rows)?;
    }
    tx.commit()
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

/// Delete a database and its journal files.
fn remove_database(path: &Path) {
    for p in side_files(path) {
        let _ = std::fs::remove_file(p);
    }
}

/// Move a finished database over `to`. Rename first so a failed rename (for example a
/// sharing violation while a reader is open) leaves `to`'s uncheckpointed journal intact,
/// then remove any stale journal files left beside the replaced file.
fn replace_database(from: &Path, to: &Path) -> Result<(), String> {
    crate::paths::refuse_symlink(to).map_err(|e| e.to_string())?;
    std::fs::rename(from, to).map_err(|e| {
        remove_database(from);
        format!("Couldn't write {}: {e}", to.display())
    })?;
    for p in &side_files(to)[1..] {
        let _ = std::fs::remove_file(p);
    }
    Ok(())
}

/// Is the file at `path` a database (a format-2 project), by its first bytes?
pub fn is_database(path: &Path) -> bool {
    use std::io::Read;
    let mut head = [0u8; 16];
    std::fs::File::open(path).and_then(|mut f| f.read_exact(&mut head)).is_ok() && head == MAGIC
}

/// What a project file holds besides its traffic: the project's JSON and its WebSocket
/// messages, read without loading a single request or response.
pub fn read_project(path: &Path) -> Result<StoredProject, String> {
    let conn = open_readonly(path)
        .map_err(|e| format!("Couldn't read {}: {e}", path.display()))?;
    let read = || -> rusqlite::Result<StoredProject> {
        let meta = conn.query_row("SELECT value FROM meta WHERE key = ?1", params![PROJECT_KEY], |r| r.get::<_, String>(0)).optional()?;
        let mut st = conn.prepare("SELECT message FROM websocket_messages ORDER BY id")?;
        let websocket_messages = st.query_map([], |r| r.get::<_, String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
        let max_entry_id = conn.query_row("SELECT COALESCE(MAX(id), 0) FROM entries", [], |r| r.get::<_, i64>(0))? as usize;
        let repeater_history = load_all_repeater_history_conn(&conn)?;
        let organizer_payloads = load_all_organizer_payloads_conn(&conn)?;
        Ok(StoredProject { meta, websocket_messages, max_entry_id, repeater_history, organizer_payloads })
    };
    read().map_err(|e| format!("{} is not a ForgeProxy project: {e}", path.display()))
}

/// A project file being written without a store behind it, as an unattended run or a
/// migration does: entries are added one at a time inside one transaction, then the project's
/// own state, and only then does the file take its place. Dropped unfinished, it leaves
/// whatever was at its path as it was.
pub struct ProjectWriter {
    conn: Option<Connection>,
    /// Exclusive advisory lock on `path` (declared after `conn` so SQLite closes first).
    lock: Option<ProjectLock>,
    /// Where the file is being written: beside `path` when it is made anew.
    target: PathBuf,
    path: PathBuf,
}

impl ProjectWriter {
    /// Start writing the project file at `path`. With `fresh`, or when what is there is not a
    /// format-2 project, the file is made anew; otherwise entries are added to the project
    /// already there.
    pub fn create(path: &Path, fresh: bool) -> Result<ProjectWriter, String> {
        let lock = ProjectLock::acquire(path)?;
        let target = if fresh || !is_database(path) { with_suffix(path, ".writing") } else { path.to_path_buf() };
        if target != path {
            remove_database(&target);
        }
        let mut w = ProjectWriter { conn: None, lock: Some(lock), target, path: path.to_path_buf() };
        let conn = open_db(&w.target).map_err(|e| w.fail(e))?;
        conn.execute_batch("BEGIN").map_err(|e| w.fail(e))?;
        w.conn = Some(conn);
        Ok(w)
    }

    fn fail(&self, e: impl std::fmt::Display) -> String {
        format!("Couldn't write {}: {e}", self.path.display())
    }

    pub fn add(&mut self, e: &HttpEntry) -> Result<(), String> {
        let Some(conn) = self.conn.as_ref() else {
            return Err(self.fail("writer already finished"));
        };
        insert_entry(conn, e).map_err(|err| self.fail(err))
    }

    pub fn add_tool_run(&mut self, run: &StoredToolRun) -> Result<(), String> {
        let Some(conn) = self.conn.as_ref() else {
            return Err(self.fail("writer already finished"));
        };
        insert_tool_run_conn(conn, run).map_err(|err| self.fail(err))
    }

    /// Save the project's JSON and WebSocket messages, and put the file in place.
    pub fn finish(self, meta: &str, websocket_messages: &[(usize, String)]) -> Result<(), String> {
        self.finish_with_payloads(meta, websocket_messages, None, None)
    }

    /// Save the project's JSON, WebSocket messages, and offloaded Repeater/Organizer payloads,
    /// and put the file in place.
    pub fn finish_with_payloads(
        mut self,
        meta: &str,
        websocket_messages: &[(usize, String)],
        repeater_history: Option<&[StoredRepeaterExchange]>,
        organizer_payloads: Option<&[StoredOrganizerPayload]>,
    ) -> Result<(), String> {
        let Some(conn) = self.conn.take() else {
            return Err(self.fail("writer already finished"));
        };
        let written = (|| -> rusqlite::Result<()> {
            conn.execute_batch("COMMIT")?;
            write_project_full_into(&conn, meta, websocket_messages, repeater_history, organizer_payloads)?;
            // fold the write-ahead log back in, so the file is whole on its own when it moves
            conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
            Ok(())
        })();
        drop(conn);
        if let Err(e) = written {
            let msg = self.fail(e);
            self.discard();
            return Err(msg);
        }
        if self.target != self.path {
            replace_database(&self.target, &self.path)?;
        }
        // nothing left for `drop` to clean up
        self.target = self.path.clone();
        self.lock = None;
        Ok(())
    }

    fn discard(&mut self) {
        self.conn = None;
        if self.target != self.path {
            remove_database(&self.target);
        }
        self.lock = None;
    }
}

impl Drop for ProjectWriter {
    fn drop(&mut self) {
        // unfinished: the transaction goes with the connection, and a new file with it
        self.discard();
    }
}

impl Cache {
    fn forget_all(&mut self) {
        self.entries.clear();
        self.bytes = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: usize, request: impl Into<Message>, response: impl Into<Message>) -> HttpEntry {
        HttpEntry {
            row: EntryRow { id, tool: "Proxy".into(), method: "GET".into(), host: "h.test".into(), path: format!("/{id}"), ..Default::default() },
            request: request.into(),
            response: response.into(),
        }
    }

    #[test]
    fn bodies_live_on_disk_and_come_back_exactly() {
        let store = Store::temporary();
        let path = store.path().expect("a database on disk");
        let binary: Vec<u8> = (0..=255u8).collect();
        store.push(entry(1, "GET /1 HTTP/1.1\n\n", binary.clone()));
        store.push(entry(2, "GET /2 HTTP/1.1\n\n", "HTTP/1.1 200 OK\n\nhi"));
        // drop the cache, so the bodies really are read back from the file
        store.0.cache.lock().unwrap().forget_all();
        let one = store.load(1).expect("entry 1");
        assert_eq!(one.response.bytes(), &binary[..], "binary bodies come back byte for byte");
        assert_eq!(one.path, "/1");
        assert_eq!(store.load(2).unwrap().response.text(), "HTTP/1.1 200 OK\n\nhi");
        assert!(store.load(3).is_none());
        store.flush();
        let on_disk: i64 = Connection::open(&path).unwrap().query_row("SELECT COUNT(*) FROM entries", [], |r| r.get(0)).unwrap();
        assert_eq!(on_disk, 2);
        drop(store);
        assert!(!path.exists(), "a temporary project's database goes when the project does");
    }

    #[test]
    fn a_full_store_drops_its_oldest_from_disk_too_or_refuses() {
        let store = Store::temporary();
        for id in 1..=3 {
            assert!(store.push_bounded(entry(id, "q", "r"), 2, true));
        }
        assert_eq!(store.rows().iter().map(|r| r.id).collect::<Vec<_>>(), vec![2, 3]);
        assert!(store.load(1).is_none());
        store.flush();
        let left: i64 = Connection::open(store.path().unwrap()).unwrap().query_row("SELECT COUNT(*) FROM entries", [], |r| r.get(0)).unwrap();
        assert_eq!(left, 2, "the dropped entry's bodies are gone from the file");
        assert!(!store.push_bounded(entry(4, "q", "r"), 2, false), "a store that keeps its oldest takes no more");
        assert_eq!(store.len(), 2);
    }

    #[test]
    fn the_cache_is_held_to_its_size() {
        let store = Store::temporary();
        let big = vec![b'x'; CACHE_BYTES / 2 + 1];
        for id in 1..=4 {
            store.push(entry(id, "q", big.clone()));
        }
        let cache = store.0.cache.lock().unwrap();
        assert!(cache.bytes <= CACHE_BYTES, "{} bytes cached", cache.bytes);
        assert_eq!(cache.entries.back().map(|e| e.id), Some(4), "the newest stays");
        drop(cache);
        assert_eq!(store.load(1).unwrap().response.bytes().len(), big.len(), "what left the cache is read from disk");
    }

    #[test]
    fn annotations_persist_on_disk_and_bump_revision() {
        let store = Store::temporary();
        let saved = std::env::temp_dir().join(format!("forgeproxy-ann-{}.forge", std::process::id()));
        store.push(entry(1, "GET /1 HTTP/1.1\n\n", "HTTP/1.1 200 OK\n\nok"));
        let rev0 = store.revision();
        assert!(store.set_highlight(1, Some(0)));
        assert!(store.set_comment(1, "check auth bypass".into()));
        assert!(store.set_tags(1, EntryRow::parse_tags("auth, idor, AUTH, ")));
        assert!(store.revision() > rev0, "annotations bump revision for table cache invalidation");

        // Cached entry reflects updates immediately
        let cached = store.load(1).unwrap();
        assert_eq!(cached.highlight, Some(0));
        assert_eq!(cached.comment, "check auth bypass");
        assert_eq!(cached.tags, vec!["auth", "idor"]);

        // Survives save_as + reopen from disk
        store.save_as(&saved).unwrap();
        drop(store);
        let reopened = Store::at(&saved).unwrap();
        let row = reopened.row(1).unwrap();
        assert_eq!(row.highlight, Some(0));
        assert_eq!(row.comment, "check auth bypass");
        assert_eq!(row.tags, vec!["auth", "idor"]);
        assert_eq!(row.note_summary(), "check auth bypass [auth, idor]");

        drop(reopened);
        remove_database(&saved);
    }

    #[test]
    fn searches_and_walks_read_from_disk() {
        let store = Store::temporary();
        store.push(entry(1, "GET /a HTTP/1.1\nCookie: sid=one\n\n", "ok"));
        store.push(entry(2, "GET /b HTTP/1.1\n\n", vec![0xff, b'n', b'e', b'e', b'd', b'l', b'e']));
        store.push(entry(3, "GET /c HTTP/1.1\n\n", "nothing"));
        let has = |needle: &'static [u8]| move |b: &[u8]| b.windows(needle.len()).any(|w| w == needle);
        assert_eq!(store.search_messages(0, has(b"sid=one")), vec![1]);
        assert_eq!(store.search_messages(0, has(b"needle")), vec![2], "binary messages are searched too");
        assert_eq!(store.search_messages(2, has(b"needle")), Vec::<usize>::new(), "only after the id asked for");
        let mut seen = Vec::new();
        store.for_each(|e| seen.push((e.id, e.response.bytes().len())));
        assert_eq!(seen, vec![(1, 2), (2, 7), (3, 7)]);
        let mut picked = Vec::new();
        store.for_each_where(|r| r.id != 2, |e| picked.push(e.id));
        assert_eq!(picked, vec![1, 3], "only the rows asked for are read");
        store.clear();
        assert!(store.is_empty() && store.load(1).is_none() && store.search_messages(0, has(b"sid")).is_empty());
    }

    #[test]
    fn without_a_database_bodies_stay_in_memory() {
        let store = Store::temporary();
        store.db().close();
        store.push(entry(7, "GET / HTTP/1.1\n\n", "kept"));
        store.0.cache.lock().unwrap().forget_all();
        assert_eq!(store.load(7).unwrap().response.text(), "kept");
        assert_eq!(store.entries().len(), 1);
    }

    fn entry_with(id: usize, path: &str) -> HttpEntry {
        HttpEntry {
            row: EntryRow {
                id,
                tool: "Proxy".into(),
                method: "GET".into(),
                host: "shop.test".into(),
                path: path.into(),
                status: "200 OK".into(),
                length: 0,
                mime: String::new(),
                url: format!("http://shop.test{path}"),
                truncated: false,
                time: 0,
                elapsed_ms: 0,
                graphql: String::new(),
                ..Default::default()
            },
            request: Default::default(),
            response: Default::default(),
        }
    }

    #[test]
    fn the_store_evicts_the_oldest_once_it_is_full() {
        let rec = Recorder::new(3);
        for i in 1..=5 {
            assert!(rec.record(|id| entry_with(id, &format!("/p{i}"))).is_some(), "entry {i} was recorded");
        }
        let kept = rec.history.entries();
        assert_eq!(kept.len(), 3, "only the limit is held");
        let paths: Vec<String> = kept.iter().map(|e| e.path.clone()).collect();
        assert_eq!(paths, ["/p3", "/p4", "/p5"], "and it is the newest that are held");
        assert!(!rec.paused(), "evicting does not stop the capture");
    }

    #[test]
    fn the_store_can_hold_the_capture_instead_of_evicting() {
        let rec = Recorder::new_pausing(3);
        for i in 1..=3 {
            assert!(rec.record(|id| entry_with(id, &format!("/p{i}"))).is_some(), "entry {i}");
        }
        assert!(rec.record(|id| entry_with(id, "/over")).is_none(), "the one past the limit is not recorded");
        assert!(rec.paused(), "and the capture switch is set, which is what the Logger shows");
        let kept = rec.history.entries();
        assert_eq!(kept.len(), 3);
        let paths: Vec<String> = kept.iter().map(|e| e.path.clone()).collect();
        assert_eq!(paths, ["/p1", "/p2", "/p3"], "the oldest are the ones kept");
    }

    #[test]
    fn raising_the_limit_reaches_a_recorder_already_in_use() {
        let rec = Recorder::new(2);
        for i in 1..=4 {
            let _ = rec.record(|id| entry_with(id, &format!("/p{i}")));
        }
        assert_eq!(rec.history.entries().len(), 2);
        rec.limit.store(5, std::sync::atomic::Ordering::Relaxed);
        for i in 5..=7 {
            let _ = rec.record(|id| entry_with(id, &format!("/p{i}")));
        }
        assert_eq!(rec.history.entries().len(), 5, "the new limit took effect on the same recorder");
    }

    fn sample_tool_run(id: u64, started_at: u64, segments_json: String) -> StoredToolRun {
        StoredToolRun {
            id,
            started_at,
            label: format!("tool-{id}"),
            tool_name: "nuclei".into(),
            target_url: format!("https://app.test/{id}"),
            command_line: format!("nuclei -u https://app.test/{id}"),
            status: "succeeded".into(),
            exit_code: Some(0),
            elapsed_ms: 420 + id,
            imported_count: 2,
            output_segments_json: segments_json,
        }
    }

    #[test]
    fn tool_runs_round_trip_survive_save_as_and_clear() {
        let store = Store::temporary();
        let saved = std::env::temp_dir().join(format!(
            "forgeproxy-tool-runs-rt-{}.forge",
            std::process::id()
        ));
        let r1 = sample_tool_run(
            1,
            1_700_000_001,
            r#"[{"stream":"Stdout","text":"hello\n"}]"#.into(),
        );
        let r2 = sample_tool_run(
            2,
            1_700_000_002,
            r#"[{"stream":"Stderr","text":"warn\n"}]"#.into(),
        );
        store.insert_tool_run(&r1).unwrap();
        store.insert_tool_run(&r2).unwrap();
        assert_eq!(store.list_tool_runs().unwrap(), vec![r1.clone(), r2.clone()]);

        store.save_as(&saved).unwrap();
        drop(store);
        let reopened = Store::at(&saved).unwrap();
        assert_eq!(reopened.list_tool_runs().unwrap(), vec![r1, r2]);

        reopened.clear_tool_runs().unwrap();
        assert!(reopened.list_tool_runs().unwrap().is_empty());

        drop(reopened);
        remove_database(&saved);
    }

    #[test]
    fn tool_run_output_segments_are_capped_at_64kib_and_stay_valid_json() {
        let store = Store::temporary();
        let big_chunk = "A".repeat(40 * 1024);
        let tail_chunk = "Z".repeat(40 * 1024);
        let multi = serde_json::json!([
            {"stream": "Stdout", "text": big_chunk},
            {"stream": "Stdout", "text": tail_chunk},
        ])
        .to_string();
        assert!(multi.len() > MAX_TOOL_RUN_OUTPUT_BYTES);
        store
            .insert_tool_run(&sample_tool_run(1, 100, multi))
            .unwrap();

        let single = serde_json::json!([
            {"stream": "Stdout", "text": format!("{}{}", "B".repeat(70 * 1024), "END_MARKER")}
        ])
        .to_string();
        assert!(single.len() > MAX_TOOL_RUN_OUTPUT_BYTES);
        store
            .insert_tool_run(&sample_tool_run(2, 200, single))
            .unwrap();

        let loaded = store.list_tool_runs().unwrap();
        assert_eq!(loaded.len(), 2);
        for run in &loaded {
            assert!(
                run.output_segments_json.len() <= MAX_TOOL_RUN_OUTPUT_BYTES,
                "run {} exceeded 64 KiB cap: {} bytes",
                run.id,
                run.output_segments_json.len()
            );
            let parsed: Vec<serde_json::Value> =
                serde_json::from_str(&run.output_segments_json).expect("capped segments stay valid JSON");
            assert!(!parsed.is_empty());
        }
        assert!(
            loaded[0].output_segments_json.contains("ZZZZ"),
            "newest segment is preserved when dropping oldest segments"
        );
        assert!(
            loaded[1].output_segments_json.contains("END_MARKER"),
            "tail of oversized single segment is preserved"
        );
    }

    #[test]
    fn tool_runs_prune_oldest_past_200_rows() {
        let store = Store::temporary();
        let total = (MAX_TOOL_RUNS_STORED + 15) as u64;
        for id in 1..=total {
            store
                .insert_tool_run(&sample_tool_run(id, 10_000 + id, "[]".into()))
                .unwrap();
        }
        let loaded = store.list_tool_runs().unwrap();
        assert_eq!(loaded.len(), MAX_TOOL_RUNS_STORED);
        assert_eq!(loaded.first().map(|r| r.id), Some(16));
        assert_eq!(loaded.last().map(|r| r.id), Some(total));
    }

    #[test]
    fn concurrent_open_refuses_when_locked_and_recovers_after_drop() {
        let dir = std::env::temp_dir().join(format!("forgeproxy-lock-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("shared.forge");

        let first = Store::at(&path).expect("first open acquires lock");
        first.push(entry(1, "GET /1 HTTP/1.1\n\n", "ok"));

        // A second Store instance fails fast instead of clobbering rows.
        let err = Store::at(&path).err().expect("second Store::at must be refused");
        assert!(err.contains("already open in another ForgeProxy instance"), "{err}");

        // ProjectWriter (CLI --project) also fails fast while locked.
        let writer_err = ProjectWriter::create(&path, false)
            .err()
            .expect("ProjectWriter::create must be refused while locked");
        assert!(writer_err.contains("already open in another ForgeProxy instance"), "{writer_err}");

        // Another Store's save_as cannot clobber a locked target.
        let other = Store::temporary();
        other.push(entry(9, "GET /other HTTP/1.1\n\n", "other"));
        let save_err = other.save_as(&path).expect_err("save_as onto locked target must fail");
        assert!(save_err.contains("already open in another ForgeProxy instance"), "{save_err}");
        assert_eq!(other.len(), 1, "failed save_as leaves source store intact");

        // Reopening the same file on the same Store reuses its own lock.
        first.open(&path).expect("same Store can reopen its own file");
        assert_eq!(first.len(), 1);

        // Dropping the first Store releases the lock and cleans up the sidecar .lock file.
        drop(first);
        assert!(!lock_file_path(&path).exists(), "sidecar lock file is cleaned up on close");

        let second = Store::at(&path).expect("open succeeds after first instance closes");
        assert_eq!(second.len(), 1);
        drop(second);
        drop(other);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_as_preserves_concurrent_writes_and_fallback_entries() {
        let dir = std::env::temp_dir().join(format!("forgeproxy-saveas-race-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("saved.forge");

        let store = Store::temporary();
        // Seed initial entries plus a simulated fallback entry while db.conn is Some.
        for id in 1..=10 {
            store.push(entry(id, format!("GET /{id} HTTP/1.1\n\n"), format!("resp-{id}")));
        }
        {
            let mut rows = store.rows();
            let mut db = store.db();
            let fb = entry(11, "GET /fallback HTTP/1.1\n\n", "fallback-body");
            rows.push_back(Arc::new(fb.row.clone()));
            db.fallback.insert(11, (fb.request, fb.response));
        }

        // Concurrent writer threads continuously push entries while save_as runs.
        let writer_store = store.clone();
        let handle = std::thread::spawn(move || {
            for id in 12..=80 {
                writer_store.push(entry(id, format!("GET /{id} HTTP/1.1\n\n"), format!("resp-{id}")));
                if id % 10 == 0 {
                    std::thread::yield_now();
                }
            }
        });
        std::thread::yield_now();
        store.save_as(&dest).expect("save_as succeeds under concurrent writes");
        handle.join().expect("writer thread finished");

        assert_eq!(store.len(), 80, "all entries remain in memory");
        drop(store);

        let reopened = Store::at(&dest).expect("saved file reopens");
        let ids: Vec<usize> = reopened.rows().iter().map(|r| r.id).collect();
        let expected: Vec<usize> = (1..=80).collect();
        assert_eq!(ids, expected, "every concurrent write and fallback entry persisted to disk");
        assert_eq!(reopened.load(11).unwrap().response.text(), "fallback-body");
        assert_eq!(reopened.load(80).unwrap().response.text(), "resp-80");

        drop(reopened);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sweep_orphaned_temporary_stores_removes_unlocked_and_keeps_live_and_user_files() {
        let dir = std::env::temp_dir().join(format!("forgeproxy-sweep-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // 1. Orphaned temporary DB with -wal, -shm, and stale .lock (not locked by any process).
        let orphan = dir.join("temporary-999999-deadbeef-0.forge");
        std::fs::write(&orphan, b"orphan-db").unwrap();
        std::fs::write(with_suffix(&orphan, "-wal"), b"orphan-wal").unwrap();
        std::fs::write(with_suffix(&orphan, "-shm"), b"orphan-shm").unwrap();
        std::fs::write(lock_file_path(&orphan), b"").unwrap();

        // 2. Live temporary DB held locked by a running instance.
        let live = dir.join("temporary-111111-cafebabe-1.forge");
        let live_lock = ProjectLock::acquire(&live).expect("acquire live temp lock");
        std::fs::write(&live, b"live-db").unwrap();
        std::fs::write(with_suffix(&live, "-wal"), b"live-wal").unwrap();

        // 3. Unrelated user file in the same directory.
        let user_file = dir.join("my-engagement.forge");
        std::fs::write(&user_file, b"user-db").unwrap();

        let removed = sweep_orphaned_temporary_stores_in(&dir);
        assert_eq!(removed, 1, "exactly one orphaned temp store removed");
        assert!(!orphan.exists());
        assert!(!with_suffix(&orphan, "-wal").exists());
        assert!(!with_suffix(&orphan, "-shm").exists());
        assert!(!lock_file_path(&orphan).exists());

        assert!(live.exists(), "live locked temp DB is preserved");
        assert!(with_suffix(&live, "-wal").exists(), "live WAL is preserved");
        assert!(user_file.exists(), "non-temporary files are untouched");

        drop(live_lock);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pragma_user_version_is_initialized_upgraded_and_future_rejected() {
        let dir = std::env::temp_dir().join(format!("forgeproxy-userver-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Newly created Store initializes PRAGMA user_version = SCHEMA_VERSION.
        let fresh = dir.join("fresh.forge");
        let store = Store::at(&fresh).expect("fresh store opens");
        drop(store);
        let conn = open_readonly(&fresh).expect("readonly opens");
        let ver: u32 = conn.pragma_query_value(None, "user_version", |r| r.get(0)).unwrap();
        assert_eq!(ver, SCHEMA_VERSION);
        drop(conn);

        // Legacy database with user_version = 0 is upgraded to SCHEMA_VERSION on open.
        let legacy = dir.join("legacy.forge");
        {
            let c = Connection::open(&legacy).unwrap();
            c.execute_batch(BASE_SCHEMA).unwrap();
            let v0: u32 = c.pragma_query_value(None, "user_version", |r| r.get(0)).unwrap();
            assert_eq!(v0, 0);
        }
        let upgraded = Store::at(&legacy).expect("legacy store opens");
        drop(upgraded);
        let c = open_readonly(&legacy).unwrap();
        let v1: u32 = c.pragma_query_value(None, "user_version", |r| r.get(0)).unwrap();
        assert_eq!(v1, SCHEMA_VERSION);
        drop(c);

        // Future database with user_version > SCHEMA_VERSION is rejected.
        let future = dir.join("future.forge");
        {
            let c = Connection::open(&future).unwrap();
            c.execute_batch(BASE_SCHEMA).unwrap();
            c.pragma_update(None, "user_version", SCHEMA_VERSION + 1).unwrap();
        }
        let err = Store::at(&future).err().expect("future schema version must be rejected");
        assert!(err.contains("schema version"), "{err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v1_database_migrates_in_place_to_v2_and_backfills_indexed_columns() {
        let dir = std::env::temp_dir().join(format!("forgeproxy-v1-to-v2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("v1.forge");

        // Build an authentic v1 database (4-column entries table, user_version = 1).
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                 CREATE TABLE entries (
                     id INTEGER PRIMARY KEY,
                     row TEXT NOT NULL,
                     request BLOB NOT NULL,
                     response BLOB NOT NULL
                 );
                 CREATE TABLE websocket_messages (id INTEGER PRIMARY KEY, message TEXT NOT NULL);
                 CREATE TABLE tool_runs (
                     id INTEGER PRIMARY KEY,
                     started_at INTEGER NOT NULL,
                     label TEXT NOT NULL,
                     tool_name TEXT NOT NULL,
                     target_url TEXT NOT NULL,
                     command_line TEXT NOT NULL,
                     status TEXT NOT NULL,
                     exit_code INTEGER,
                     elapsed_ms INTEGER NOT NULL,
                     imported_count INTEGER NOT NULL,
                     output_segments_json TEXT NOT NULL
                 );",
            )
            .unwrap();
            conn.pragma_update(None, "user_version", 1u32).unwrap();
            let r1 = EntryRow {
                id: 1,
                tool: "Proxy".into(),
                method: "POST".into(),
                host: "api.shop.test".into(),
                path: "/v1/orders".into(),
                status: "201 Created".into(),
                mime: "application/json".into(),
                time: 1_700_000_123,
                ..Default::default()
            };
            let r2 = EntryRow {
                id: 2,
                tool: "Repeater".into(),
                method: "GET".into(),
                host: "admin.shop.test".into(),
                path: "/health".into(),
                status: "200 OK".into(),
                mime: "text/plain".into(),
                time: 1_700_000_456,
                ..Default::default()
            };
            for r in [&r1, &r2] {
                conn.execute(
                    "INSERT INTO entries (id, row, request, response) VALUES (?1, ?2, ?3, ?4)",
                    params![r.id as i64, serde_json::to_string(r).unwrap(), b"req".as_slice(), b"resp".as_slice()],
                )
                .unwrap();
            }
        }

        // Opening with Store::at migrates v1 -> v2 in place.
        let store = Store::at(&path).expect("v1 store migrates cleanly");
        assert_eq!(store.len(), 2);
        drop(store);

        let conn = open_readonly(&path).unwrap();
        let ver: u32 = conn.pragma_query_value(None, "user_version", |r| r.get(0)).unwrap();
        assert_eq!(ver, SCHEMA_VERSION);

        let cols: (String, String, String, String, i64, String) = conn
            .query_row(
                "SELECT host, method, status, tool, time, mime FROM entries WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .unwrap();
        assert_eq!(
            cols,
            (
                "api.shop.test".into(),
                "POST".into(),
                "201 Created".into(),
                "Proxy".into(),
                1_700_000_123,
                "application/json".into(),
            )
        );

        let indexes: HashSet<String> = {
            let mut st = conn
                .prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'entries'")
                .unwrap();
            st.query_map([], |r| r.get::<_, String>(0))
                .unwrap()
                .collect::<rusqlite::Result<HashSet<_>>>()
                .unwrap()
        };
        for expected in [
            "idx_entries_host",
            "idx_entries_method",
            "idx_entries_status",
            "idx_entries_tool",
            "idx_entries_time",
            "idx_entries_mime",
        ] {
            assert!(indexes.contains(expected), "missing index {expected}");
        }

        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_recorder_assigns_monotonic_ids_under_insert_lock_and_flushes_on_drop() {
        let dir = std::env::temp_dir().join(format!("forgeproxy-id-order-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ordered.forge");

        let store = Store::at(&path).unwrap();
        let rec = Recorder {
            history: store.clone(),
            next_id: Arc::new(Mutex::new(0)),
            paused: Arc::new(AtomicBool::new(false)),
            limit: Arc::new(std::sync::atomic::AtomicUsize::new(1000)),
            pause_when_full: Arc::new(AtomicBool::new(false)),
        };

        // Spawn 8 concurrent recorders with staggered formatting work inside the closure.
        // Keep next_id allocation ordered with insertion so incremental cursor scans never skip rows.
        let mut handles = Vec::new();
        for t in 0..8usize {
            let r = rec.clone();
            handles.push(std::thread::spawn(move || {
                for i in 0..15usize {
                    let recorded = r.record(|id| {
                        if (t + i) % 2 == 0 {
                            std::thread::yield_now();
                        }
                        entry(id, format!("GET /t{t}/i{i} HTTP/1.1\n\n"), format!("needle-{t}-{i}"))
                    });
                    assert!(recorded.is_some());
                }
            }));
        }

        // Concurrently run an incremental cursor scan (the exact algorithm sync_site_map uses).
        let mut cursor = 0usize;
        let mut seen_by_cursor = Vec::new();
        for _ in 0..30 {
            let hist = store.rows();
            let last_id = hist.back().map_or(0, |r| r.id);
            if last_id > cursor {
                let start = hist.partition_point(|r| r.id <= cursor);
                for r in hist.range(start..) {
                    seen_by_cursor.push(r.id);
                }
                cursor = last_id;
            }
            drop(hist);
            std::thread::yield_now();
        }

        for h in handles {
            h.join().unwrap();
        }
        // Final cursor sweep after writers finish.
        {
            let hist = store.rows();
            let last_id = hist.back().map_or(0, |r| r.id);
            if last_id > cursor {
                let start = hist.partition_point(|r| r.id <= cursor);
                for r in hist.range(start..) {
                    seen_by_cursor.push(r.id);
                }
            }
        }

        let expected: Vec<usize> = (1..=120).collect();
        let in_store: Vec<usize> = store.rows().iter().map(|r| r.id).collect();
        assert_eq!(in_store, expected, "store rows are strictly monotonic with no gaps");
        assert_eq!(seen_by_cursor, expected, "incremental cursor scan never skips an entry");

        // Drop without an explicit flush(): WriterHandle::drop must flush all buffered entries.
        drop(rec);
        drop(store);
        let reopened = Store::at(&path).unwrap();
        assert_eq!(reopened.len(), 120, "all batched writes flushed cleanly on Drop");
        drop(reopened);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn websocket_messages_insert_incrementally_without_rewriting_existing_rows() {
        let dir = std::env::temp_dir().join(format!("forgeproxy-ws-inc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ws.forge");

        let conn = open_db(&path).unwrap();
        let initial: Vec<(usize, String)> = (1..=5).map(|i| (i, format!(r#"{{"id":{i}}}"#))).collect();
        write_project_into(&conn, r#"{"version":2}"#, &initial).unwrap();

        let changes_before = conn.total_changes();
        let mut appended = initial.clone();
        appended.push((6, r#"{"id":6}"#.into()));
        appended.push((7, r#"{"id":7}"#.into()));
        write_project_into(&conn, r#"{"version":2}"#, &appended).unwrap();
        let delta = conn.total_changes() - changes_before;
        // 1 meta upsert + 2 new WS inserts = 3 (no DELETE of the 5 existing rows, no re-inserts).
        assert_eq!(delta, 3, "only meta + newly appended WS messages should be written");

        // Saving again with no new WS messages only updates meta (1 change).
        let changes_noop = conn.total_changes();
        write_project_into(&conn, r#"{"version":2}"#, &appended).unwrap();
        assert_eq!(conn.total_changes() - changes_noop, 1);

        // Front-trimming deletes only the pruned prefix, not the kept rows.
        let trimmed = appended[2..].to_vec(); // ids 3..=7
        let changes_trim = conn.total_changes();
        write_project_into(&conn, r#"{"version":2}"#, &trimmed).unwrap();
        // 1 meta upsert + 2 deleted rows (ids 1, 2) = 3
        assert_eq!(conn.total_changes() - changes_trim, 3);

        let stored_ids: Vec<i64> = {
            let mut st = conn.prepare("SELECT id FROM websocket_messages ORDER BY id").unwrap();
            st.query_map([], |r| r.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap()
        };
        assert_eq!(stored_ids, vec![3, 4, 5, 6, 7]);

        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn search_messages_cancellable_aborts_early_when_cancelled() {
        let store = Store::temporary();
        for id in 1..=20 {
            store.push(entry(id, format!("GET /{id} HTTP/1.1\n\n"), "match-me"));
        }
        let cancel = AtomicBool::new(false);
        let inspected = std::sync::atomic::AtomicUsize::new(0);
        let hits = store.search_messages_cancellable(0, &cancel, |bytes| {
            let n = inspected.fetch_add(1, Ordering::Relaxed) + 1;
            if n >= 3 {
                cancel.store(true, Ordering::Relaxed);
            }
            bytes == b"match-me"
        });
        assert!(hits.is_empty(), "cancelled search discards partial results");
        assert!(
            inspected.load(Ordering::Relaxed) < 10,
            "cancelled search stopped early instead of scanning all 20 entries"
        );
    }

    #[test]
    fn intruder_results_stream_filter_sort_paginate_and_survive_save_as() {
        let store = Store::temporary();
        for i in 1..=25usize {
            let is_err = i % 5 == 0;
            let status_code = if is_err { None } else if i % 2 == 0 { Some(200) } else { Some(404) };
            store.insert_intruder_result(StoredIntruderResult {
                attack_id: 7,
                request: i,
                payload: format!("word-{i:02}"),
                status: match status_code {
                    Some(200) => "200 OK".into(),
                    Some(404) => "404 Not Found".into(),
                    _ => String::new(),
                },
                status_code,
                length: i * 10,
                elapsed_ms: (30 - i) as u64,
                differs_from_baseline: i % 3 == 0,
                grep_matches: if i % 4 == 0 { vec!["hit".into()] } else { Vec::new() },
                extracts: vec![format!("ex-{i:02}")],
                error: if is_err { "timeout".into() } else { String::new() },
                history_id: i,
            });
        }

        assert_eq!(store.intruder_result_counts(7), (25, 5));

        // Paged SQL query with sort by length descending.
        let (total, page) = store
            .query_intruder_results_page(7, &IntruderStoreFilter::default(), IntruderStoreSort::Length, false, 2, 3)
            .unwrap();
        assert_eq!(total, 25);
        assert_eq!(page.len(), 3);
        assert_eq!(page.iter().map(|r| r.request).collect::<Vec<_>>(), vec![23, 22, 21]);

        // Filtered query: 2xx + differs_only + search.
        let filt = IntruderStoreFilter {
            search: "word-".into(),
            differs_only: true,
            matched_only: false,
            status_filter: "2xx".into(),
        };
        let (f_total, f_rows) = store
            .query_intruder_results_page(7, &filt, IntruderStoreSort::Request, true, 0, 50)
            .unwrap();
        // Multiples of 6 not divisible by 5 (since i%5==0 are errors): 6, 12, 18, 24.
        assert_eq!(f_total, 4);
        assert_eq!(f_rows.iter().map(|r| r.request).collect::<Vec<_>>(), vec![6, 12, 18, 24]);

        // save_as preserves intruder_results on disk.
        let dir = std::env::temp_dir().join(format!("fp_int_store_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let saved = dir.join("saved.forge");
        store.save_as(&saved).unwrap();
        drop(store);

        let reopened = Store::at(&saved).unwrap();
        assert_eq!(reopened.intruder_result_counts(7), (25, 5));
        reopened.clear_intruder_results(Some(7));
        assert_eq!(reopened.intruder_result_counts(7), (0, 0));
        drop(reopened);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn record_bg_full_message_preserves_binary_request_bytes() {
        let store = Store::temporary();
        let rec = Recorder::for_store(store.clone(), Arc::new(Mutex::new(0)), 100);
        let raw_req = b"POST /bin HTTP/1.1\r\nHost: b.test\r\nContent-Length: 4\r\n\r\n\x00\xff\x89\x50".to_vec();
        let res = http::SendResult {
            status: "200 OK".into(),
            version: "HTTP/1.1".into(),
            headers: "Content-Length: 2\n".into(),
            body: "ok".into(),
            raw_body: None,
            elapsed: Duration::from_millis(5),
            length: 2,
            mime: "text/plain".into(),
            error: None,
        };
        let id = record_bg_full_message(&rec, "Repeater", "POST", "http://b.test/bin", raw_req.clone().into(), Duration::from_millis(5), &res);
        assert_eq!(id, 1);
        store.flush();
        let loaded = store.load(1).unwrap();
        assert_eq!(loaded.request.bytes(), raw_req.as_slice());
    }

    #[test]
    fn migrate_v2_inline_payloads_to_v4_tables_and_enforce_bounds() {
        let dir = std::env::temp_dir().join(format!("fp_v4_mig_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("legacy_v2.forge");

        // Create a realistic v2 database with inline Repeater history and Organizer bodies.
        let oversized = "A".repeat(MAX_REPEATER_HISTORY_TEXT_BYTES + 128);
        let legacy_meta = serde_json::json!({
            "version": 2,
            "name": "legacy",
            "repeater_tabs": [{
                "id": 7,
                "history": [
                    {
                        "method": "GET",
                        "url": "https://example.test/1",
                        "request": "GET /1 HTTP/1.1\r\nHost: example.test\r\n\r\n",
                        "response": oversized,
                        "response_status": 200,
                        "response_time_ms": 12,
                        "response_bytes": 100,
                        "status_text": "200 OK",
                        "time_ms": 1000
                    }
                ]
            }],
            "organizer": [{
                "id": 3,
                "request": "POST /org HTTP/1.1\r\n\r\nhello",
                "response": "HTTP/1.1 201 Created\r\n\r\nworld"
            }]
        });
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                 CREATE TABLE entries (
                     id INTEGER PRIMARY KEY, row TEXT NOT NULL, request BLOB NOT NULL, response BLOB NOT NULL,
                     host TEXT NOT NULL DEFAULT '', method TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT '',
                     tool TEXT NOT NULL DEFAULT '', time INTEGER NOT NULL DEFAULT 0, mime TEXT NOT NULL DEFAULT ''
                 );
                 CREATE TABLE websocket_messages (id INTEGER PRIMARY KEY, message TEXT NOT NULL);
                 CREATE TABLE tool_runs (
                     id INTEGER PRIMARY KEY, started_at INTEGER NOT NULL, label TEXT NOT NULL,
                     tool_name TEXT NOT NULL, target_url TEXT NOT NULL, command_line TEXT NOT NULL,
                     status TEXT NOT NULL, exit_code INTEGER, elapsed_ms INTEGER NOT NULL,
                     imported_count INTEGER NOT NULL, output_segments_json TEXT NOT NULL
                 );
                 CREATE TABLE intruder_results (
                     attack_id INTEGER NOT NULL, request_idx INTEGER NOT NULL, payload TEXT NOT NULL,
                     status TEXT NOT NULL, status_code INTEGER, length INTEGER NOT NULL, elapsed_ms INTEGER NOT NULL,
                     differs_from_baseline INTEGER NOT NULL DEFAULT 0, grep_matches_json TEXT NOT NULL DEFAULT '[]',
                     extracts_json TEXT NOT NULL DEFAULT '[]', error TEXT NOT NULL DEFAULT '',
                     history_id INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (attack_id, request_idx)
                 );",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO meta (key, value) VALUES (?1, ?2)",
                params![PROJECT_KEY, legacy_meta.to_string()],
            )
            .unwrap();
            conn.pragma_update(None, "user_version", 2u32).unwrap();
        }

        // Read-only read_project handles missing v4 tables cleanly.
        let ro = read_project(&db_path).unwrap();
        assert!(ro.meta.is_some());
        assert!(ro.repeater_history.is_empty());
        assert!(ro.organizer_payloads.is_empty());

        // Opening read-write migrates schema to v4 and backfills both tables with bounded sizes.
        let store = Store::at(&db_path).unwrap();
        let rep = store.load_repeater_history(7);
        assert_eq!(rep.len(), 1);
        assert_eq!(rep[0].url, "https://example.test/1");
        let resp = rep[0].response.as_deref().unwrap();
        assert!(resp.contains("[truncated in tab history:"));

        let org = store.load_organizer_payload(3).unwrap();
        assert!(org.request.contains("POST /org"));
        assert!(org.response.contains("201 Created"));
        drop(store);

        let conn = Connection::open(&db_path).unwrap();
        let ver: u32 = conn.pragma_query_value(None, "user_version", |r| r.get(0)).unwrap();
        assert_eq!(ver, SCHEMA_VERSION);
        drop(conn);

        // Verify per-tab history count cap on write_project_with_payloads.
        let store = Store::at(&db_path).unwrap();
        let many: Vec<StoredRepeaterExchange> = (0..MAX_REPEATER_HISTORY_PER_TAB + 10)
            .map(|i| StoredRepeaterExchange {
                tab_id: 9,
                seq: i,
                method: "GET".into(),
                url: format!("https://example.test/{i}"),
                request: "GET / HTTP/1.1".into(),
                response: None,
                response_status: None,
                response_time_ms: None,
                response_bytes: None,
                status_text: String::new(),
                time_ms: i as u64,
            })
            .collect();
        store
            .write_project_with_payloads(&db_path, r#"{"version":2}"#, &[], Some(&many), Some(&[]))
            .unwrap();
        let kept = store.load_repeater_history(9);
        assert_eq!(kept.len(), MAX_REPEATER_HISTORY_PER_TAB);
        assert_eq!(kept.first().unwrap().url, "https://example.test/10");
        drop(store);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pending_cleared_after_pre_commit_update_row() {
        let store = Store::temporary();
        store.push(entry(1, "GET /scan HTTP/1.1\n\n", "body"));
        assert!(store.set_site_map_eligible(1, Some(true)));
        store.flush();
        assert!(
            store.0.pending.lock().unwrap().is_empty(),
            "update_row before commit must not pin entries in Store::pending"
        );
        assert_eq!(store.row(1).unwrap().site_map_eligible, Some(true));
        store.0.cache.lock().unwrap().forget_all();
        let loaded = store.load(1).unwrap();
        assert_eq!(loaded.site_map_eligible, Some(true));
        assert_eq!(loaded.response.text(), "body");
    }

    #[test]
    fn save_as_preserves_intruder_fallback_rows() {
        let dir = std::env::temp_dir().join(format!(
            "forgeproxy-intruder-fallback-saveas-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let saved = dir.join("saved.forge");

        let store = Store::temporary();
        store.db().close();
        store.push(entry(1, "GET /a HTTP/1.1\n\n", "ok"));
        store.insert_intruder_result(StoredIntruderResult {
            attack_id: 42,
            request: 1,
            payload: "admin".into(),
            status: "200 OK".into(),
            status_code: Some(200),
            length: 12,
            elapsed_ms: 5,
            history_id: 1,
            error: String::new(),
            grep_matches: vec!["ok".into()],
            extracts: vec!["val".into()],
            differs_from_baseline: true,
        });
        store.flush();
        store.save_as(&saved).unwrap();
        drop(store);

        let reopened = Store::at(&saved).unwrap();
        let results = reopened.load_intruder_results(42);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].payload, "admin");
        assert_eq!(results[0].grep_matches, vec!["ok"]);
        assert_eq!(results[0].extracts, vec!["val"]);
        drop(reopened);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn replace_database_preserves_existing_wal_on_rename_failure() {
        let dir = std::env::temp_dir().join(format!(
            "forgeproxy-replace-wal-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let to = dir.join("existing.forge");
        let from = dir.join("missing.saving");
        std::fs::write(&to, b"db").unwrap();
        let wal = side_files(&to)[1].clone();
        std::fs::write(&wal, b"uncheckpointed-wal").unwrap();

        assert!(replace_database(&from, &to).is_err());
        assert!(wal.exists(), "WAL file must remain intact when rename fails");
        assert_eq!(std::fs::read(&wal).unwrap(), b"uncheckpointed-wal");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_and_reset_temporary_bump_epoch_and_intruder_revision() {
        let dir = std::env::temp_dir().join(format!(
            "forgeproxy-epoch-rev-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("proj.forge");
        {
            let s = Store::at(&db).unwrap();
            s.push(entry(1, "GET / HTTP/1.1\n\n", "hi"));
            s.flush();
        }

        let store = Store::temporary();
        let e0 = store.epoch();
        let i0 = store.intruder_revision();
        store.open(&db).unwrap();
        assert!(store.epoch() > e0, "open must bump store epoch");
        assert!(
            store.intruder_revision() > i0,
            "open must bump intruder_revision"
        );
        let e1 = store.epoch();
        let i1 = store.intruder_revision();
        store.reset_temporary();
        assert!(store.epoch() > e1, "reset_temporary must bump store epoch");
        assert!(
            store.intruder_revision() > i1,
            "reset_temporary must bump intruder_revision"
        );

        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
