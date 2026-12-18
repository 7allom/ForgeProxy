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
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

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

    /// Record one request and whatever came back, if anything. The entry is built with the id
    /// it is given, so a paused store spends none, and the oldest entry is dropped once the
    /// store is full. Returns the id the entry was recorded under, or `None` when it was not
    /// recorded at all.
    pub fn record(&self, entry: impl FnOnce(usize) -> HttpEntry) -> Option<usize> {
        if self.paused() {
            return None;
        }
        let id = {
            let mut next = self.next_id.lock().unwrap_or_else(|e| e.into_inner());
            *next += 1;
            *next
        };
        // built before the store is locked: formatting a large response must not hold up the
        // window's snapshot of the history, nor every other tool recording at the same time
        let built = entry(id);
        let limit = self
            .limit
            .load(std::sync::atomic::Ordering::Relaxed)
            .max(1);
        let keep_oldest = self
            .pause_when_full
            .load(std::sync::atomic::Ordering::Relaxed);
        if !self.history.push_bounded(built, limit, !keep_oldest) {
            // the store is full and the oldest entries are the ones worth keeping: stop
            // recording instead, and say so by setting the capture switch the Logger shows
            self.paused
                .store(true, std::sync::atomic::Ordering::Relaxed);
            return None;
        }
        Some(id)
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
    let (host, path) = http::split_url(url);
    let graphql = crate::graphql::operation_label(&request);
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
            ..Default::default()
        },
        request: request.into(),
        response: r.recorded_response(),
    })
    .unwrap_or(0)
}

/// How many bytes of opened requests and responses the cache keeps (the newest one opened is
/// kept whatever its size).
const CACHE_BYTES: usize = 8 * 1024 * 1024;

/// Current SQLite schema version recorded in `PRAGMA user_version`.
///
/// Bumped whenever the on-disk schema changes so future migrations can run incrementally.
pub const SCHEMA_VERSION: u32 = 1;

/// How long SQLite connections wait for a concurrent writer before returning `SQLITE_BUSY`.
const SQLITE_BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// A project file (format 2) is this database: `meta` holds the project itself as JSON under
/// [`PROJECT_KEY`], `entries` the traffic (each row as JSON beside its request and response),
/// and `websocket_messages` the captured WebSocket messages as JSON.
const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS entries (
        id INTEGER PRIMARY KEY,
        row TEXT NOT NULL,
        request BLOB NOT NULL,
        response BLOB NOT NULL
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
";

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

/// The `meta` key the project's own state is kept under.
const PROJECT_KEY: &str = "project";

/// The first bytes of every SQLite database: how a format-2 project file is told from the
/// JSON of format 1.
pub const MAGIC: &[u8] = b"SQLite format 3\0";

/// What a project file holds besides its traffic, as [`read_project`] gives it back.
pub struct StoredProject {
    /// The project as JSON, or `None` in a database that has none yet.
    pub meta: Option<String>,
    /// The WebSocket messages, each as JSON, oldest first.
    pub websocket_messages: Vec<String>,
    /// The highest entry id in the file (0 when it holds none).
    pub max_entry_id: usize,
}

#[derive(Clone)]
pub struct Store(Arc<Inner>);

struct Inner {
    /// In recording order, which is id order but for two recorders racing.
    rows: Mutex<Vec<Arc<EntryRow>>>,
    db: Mutex<Db>,
    cache: Mutex<Cache>,
    /// Bumped whenever rows are added, evicted, replaced, or annotated, so table caches
    /// notice in-place annotation edits as well as new traffic.
    revision: AtomicU64,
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
        Db { conn: None, lock: None, path: None, temporary: false, fallback: HashMap::new(), error: None }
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
            let written = (|| -> rusqlite::Result<()> {
                let json = serde_json::to_string(row).map_err(|err| rusqlite::Error::ToSqlConversionFailure(Box::new(err)))?;
                conn.prepare_cached("UPDATE entries SET row = ?1 WHERE id = ?2")?
                    .execute(params![json, row.id as i64])?;
                Ok(())
            })();
            if let Err(err) = written {
                self.error = Some(format!("Couldn't update entry #{} in the project database: {err}", row.id));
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
    conn.prepare_cached("INSERT OR REPLACE INTO entries (id, row, request, response) VALUES (?1, ?2, ?3, ?4)")?
        .execute(params![e.id as i64, row, e.request.bytes(), e.response.bytes()])?;
    Ok(())
}

/// Open (or create) a database for the store: the tables, and a write-ahead journal so the
/// window and the searches can read while the recorders write. A new file is made owner-only
/// first, since it will hold captured traffic (cookies, tokens); SQLite's journal files take
/// the same permissions.
fn open_db(path: &Path) -> Result<Connection, String> {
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
    conn.execute_batch(SCHEMA).map_err(|e| e.to_string())?;
    if current_version == 0 {
        conn.pragma_update(None, "user_version", SCHEMA_VERSION)
            .map_err(|e| e.to_string())?;
    }
    Ok(conn)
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
    /// A store for a temporary project: a new database in the app's data folder, deleted when
    /// the project is closed. When none can be made the store keeps bodies in memory, and
    /// [`Store::take_error`] says why.
    pub fn temporary() -> Store {
        let store = Store(Arc::new(Inner {
            rows: Mutex::new(Vec::new()),
            db: Mutex::new(Db::none()),
            cache: Mutex::new(Cache::default()),
            revision: AtomicU64::new(0),
        }));
        store.reset_temporary();
        store
    }

    /// A store on the project file at `path` (see [`Store::open`]).
    pub fn at(path: &Path) -> Result<Store, String> {
        let store = Store(Arc::new(Inner {
            rows: Mutex::new(Vec::new()),
            db: Mutex::new(Db::none()),
            cache: Mutex::new(Cache::default()),
            revision: AtomicU64::new(0),
        }));
        store.open(path)?;
        Ok(store)
    }

    /// Monotonic counter bumped whenever rows are added, evicted, replaced, or annotated.
    pub fn revision(&self) -> u64 {
        self.0.revision.load(Ordering::Acquire)
    }

    fn bump_revision(&self) {
        self.0.revision.fetch_add(1, Ordering::Release);
    }

    /// Start over on a new, empty temporary database (a new temporary project).
    pub fn reset_temporary(&self) {
        let mut rows = self.rows();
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
        self.0.cache.lock().unwrap_or_else(|e| e.into_inner()).forget_all();
        self.bump_revision();
    }

    /// The rows, in recording order. Hold the guard briefly: recorders wait on it.
    pub fn rows(&self) -> MutexGuard<'_, Vec<Arc<EntryRow>>> {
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
        // ids almost always increase along the store, so bisection finds the row; two
        // recorders racing can leave a pair out of order, which the plain search still finds
        match rows.binary_search_by_key(&id, |r| r.id) {
            Ok(i) => Some(rows[i].clone()),
            Err(_) => rows.iter().find(|r| r.id == id).cloned(),
        }
    }

    /// Add an entry: its row stays in memory, its request and response go to disk.
    pub fn push(&self, entry: HttpEntry) {
        let mut rows = self.rows();
        self.push_locked(&mut rows, entry);
    }

    fn push_locked(&self, rows: &mut Vec<Arc<EntryRow>>, entry: HttpEntry) {
        self.db().insert(&entry);
        rows.push(Arc::new(entry.row.clone()));
        // the newest entry is the one most likely to be opened next
        self.0.cache.lock().unwrap_or_else(|e| e.into_inner()).put(Arc::new(entry));
        self.bump_revision();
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
        self.db().update_row(&updated);
        rows[idx] = Arc::new(updated.clone());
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

    /// Add an entry to a store that keeps at most `limit`. Once full, either the oldest entries
    /// go (`drop_oldest`) or nothing is added and `false` comes back.
    pub fn push_bounded(&self, entry: HttpEntry, limit: usize, drop_oldest: bool) -> bool {
        let limit = limit.max(1);
        let mut rows = self.rows();
        if rows.len() >= limit {
            if !drop_oldest {
                return false;
            }
            // a ring buffer by index: the oldest entries go first, and only once the store is
            // full, so an ordinary session never copies the whole of it
            let over = rows.len() + 1 - limit;
            let gone: Vec<usize> = rows.drain(..over).map(|r| r.id).collect();
            self.db().delete(&gone);
            self.0.cache.lock().unwrap_or_else(|e| e.into_inner()).forget(&gone);
        }
        self.push_locked(&mut rows, entry);
        true
    }

    /// Empty the store (the database stays where it is).
    #[cfg(any(test, feature = "test-support"))]
    pub fn clear(&self) {
        let mut rows = self.rows();
        let ids: Vec<usize> = rows.iter().map(|r| r.id).collect();
        rows.clear();
        let mut db = self.db();
        db.fallback.clear();
        if let Some(conn) = &db.conn {
            if let Err(e) = conn.execute("DELETE FROM entries", []) {
                db.error = Some(format!("Couldn't clear the project database: {e}"));
            }
        }
        drop(db);
        self.0.cache.lock().unwrap_or_else(|e| e.into_inner()).forget(&ids);
        self.bump_revision();
    }

    /// Entry `id` whole: its row, and its request and response read from disk (or the cache).
    pub fn load(&self, id: usize) -> Option<Arc<HttpEntry>> {
        if let Some(e) = self.0.cache.lock().unwrap_or_else(|e| e.into_inner()).get(id) {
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
    pub fn for_each_where(&self, keep: impl Fn(&EntryRow) -> bool, mut f: impl FnMut(HttpEntry)) {
        let rows: Vec<Arc<EntryRow>> = self.rows().iter().filter(|r| keep(r)).cloned().collect();
        let (path, fallback) = {
            let db = self.db();
            (db.path.clone(), db.fallback.clone())
        };
        let reader = path.and_then(|p| open_readonly(&p).ok());
        let mut stmt = reader.as_ref().and_then(|c| c.prepare("SELECT request, response FROM entries WHERE id = ?1").ok());
        for row in rows {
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
        let (path, fallback) = {
            let db = self.db();
            (db.path.clone(), db.fallback.iter().filter(|(id, _)| **id > after_id).map(|(id, b)| (*id, b.clone())).collect::<Vec<_>>())
        };
        let mut hits: Vec<usize> = fallback.into_iter().filter(|(_, (req, resp))| matches(req.bytes()) || matches(resp.bytes())).map(|(id, _)| id).collect();
        if let Some(conn) = path.and_then(|p| open_readonly(&p).ok()) {
            let found = (|| -> rusqlite::Result<Vec<usize>> {
                let mut st = conn.prepare("SELECT id, request, response FROM entries WHERE id > ?1 ORDER BY id")?;
                let mut rows = st.query(params![after_id as i64])?;
                let mut out = Vec::new();
                while let Some(r) = rows.next()? {
                    if matches(r.get_ref(1)?.as_blob()?) || matches(r.get_ref(2)?.as_blob()?) {
                        out.push(r.get::<_, i64>(0)? as usize);
                    }
                }
                Ok(out)
            })();
            hits.extend(found.unwrap_or_default());
        }
        hits.sort_unstable();
        hits
    }

    /// Point the store at the project file `path` (format 2): its rows are read into memory,
    /// its bodies stay on disk. What the store held before is let go of (deleted, when it was
    /// a temporary project's). Nothing changes when the file cannot be opened.
    pub fn open(&self, path: &Path) -> Result<(), String> {
        let mut kept = self.rows();
        let mut db = self.db();
        let already_open = db.path.as_deref().is_some_and(|p| same_path(p, path));
        let new_lock = if already_open && db.lock.is_some() {
            None
        } else {
            Some(ProjectLock::acquire(path)?)
        };
        let conn = open_db(path).map_err(|e| format!("Couldn't open {}: {e}", path.display()))?;
        let rows = load_rows(&conn).map_err(|e| format!("Couldn't read the traffic in {}: {e}", path.display()))?;
        let kept_lock = if already_open { db.lock.take() } else { None };
        db.close();
        db.conn = Some(conn);
        db.lock = new_lock.or(kept_lock);
        db.path = Some(path.to_path_buf());
        *kept = rows;
        drop(db);
        drop(kept);
        self.0.cache.lock().unwrap_or_else(|e| e.into_inner()).forget_all();
        self.bump_revision();
        Ok(())
    }

    /// Copy everything to a new project file at `path` and carry on there: "Save project as".
    /// The copy is made beside `path` and moved over it once whole, so a failed save leaves
    /// whatever was there. Holds `rows` and `db` across the snapshot and swap so concurrent
    /// recorders wait for the switch rather than writing into the old database and losing rows.
    pub fn save_as(&self, path: &Path) -> Result<(), String> {
        let rows = self.rows();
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
                    if !db.fallback.is_empty() {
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
        let db = self.db();
        if db.path.as_deref() != Some(expected) {
            return Ok(());
        }
        let Some(conn) = &db.conn else {
            return Err(format!("{} is not open", expected.display()));
        };
        write_project_into(conn, meta, websocket_messages).map_err(|e| format!("Couldn't save {}: {e}", expected.display()))?;
        // projects hold captured traffic (cookies, tokens): a file someone opened up is
        // tightened again whenever it is saved
        for p in side_files(expected) {
            crate::paths::make_private(&p).map_err(|e| format!("Couldn't restrict {}: {e}", p.display()))?;
        }
        Ok(())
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

fn write_project_into(conn: &Connection, meta: &str, websocket_messages: &[(usize, String)]) -> rusqlite::Result<()> {
    let tx = conn.unchecked_transaction()?;
    tx.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)", params![PROJECT_KEY, meta])?;
    tx.execute("DELETE FROM websocket_messages", [])?;
    {
        let mut st = tx.prepare_cached("INSERT OR REPLACE INTO websocket_messages (id, message) VALUES (?1, ?2)")?;
        for (id, json) in websocket_messages {
            st.execute(params![*id as i64, json])?;
        }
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

/// Move a finished database over `to`. The journal files of whatever was at `to` go first: a
/// stale write-ahead log beside the new file would be read as part of it.
fn replace_database(from: &Path, to: &Path) -> Result<(), String> {
    crate::paths::refuse_symlink(to).map_err(|e| e.to_string())?;
    for p in &side_files(to)[1..] {
        let _ = std::fs::remove_file(p);
    }
    std::fs::rename(from, to).map_err(|e| {
        remove_database(from);
        format!("Couldn't write {}: {e}", to.display())
    })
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
        Ok(StoredProject { meta, websocket_messages, max_entry_id })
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
    pub fn finish(mut self, meta: &str, websocket_messages: &[(usize, String)]) -> Result<(), String> {
        let Some(conn) = self.conn.take() else {
            return Err(self.fail("writer already finished"));
        };
        let written = (|| -> rusqlite::Result<()> {
            conn.execute_batch("COMMIT")?;
            write_project_into(&conn, meta, websocket_messages)?;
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
            rows.push(Arc::new(fb.row.clone()));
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
            c.execute_batch(SCHEMA).unwrap();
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
            c.execute_batch(SCHEMA).unwrap();
            c.pragma_update(None, "user_version", SCHEMA_VERSION + 1).unwrap();
        }
        let err = Store::at(&future).err().expect("future schema version must be rejected");
        assert!(err.contains("schema version"), "{err}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
