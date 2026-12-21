//! Project files: everything worth keeping between sessions.
//!
//! A project file (format 2) is a SQLite database (see [`crate::store`]): the traffic is in
//! it entry by entry, read only when it is opened, and the rest of the project -- this
//! module's [`ProjectFile`] -- is one JSON document beside it. Format 1 was that JSON document
//! alone, traffic included; such a file is turned into format 2 in place when it is opened
//! ([`migrate`]).
//!
//! "Load from configuration file" reads a project but only applies the settings (scope and
//! match-and-replace rules).

use crate::http::HttpEntry;
use crate::organizer::OrgItem;
use crate::rewrite::Rule;
use crate::scope::{ScopeRule, TargetScope};
use crate::settings::Task;
use serde::{Deserialize, Serialize};

/// Serializable Decoder pipeline stage saved in `.forge` projects.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecoderBlock {
    pub text: String,
    pub hex: bool,
    #[serde(default)]
    pub label: Option<String>,
}

fn default_seq_target_samples() -> usize {
    1000
}

fn default_disc_base_url() -> String {
    "https://example.com/".into()
}

fn default_disc_extensions() -> String {
    ", .json, .txt".into()
}

fn default_disc_max_depth() -> usize {
    2
}

fn default_disc_max_requests() -> usize {
    2_000
}

fn default_disc_concurrency() -> usize {
    8
}

fn default_ws_rep_url() -> String {
    "ws://127.0.0.1:8080/ws".into()
}

fn default_ws_iter_delay_ms() -> u64 {
    50
}

fn default_true() -> bool {
    true
}

thread_local! {
    static STREAMING_META: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

struct StreamingMetaGuard(bool);

impl StreamingMetaGuard {
    fn enter() -> Self {
        let prev = STREAMING_META.with(|c| {
            let old = c.get();
            c.set(true);
            old
        });
        Self(prev)
    }
}

impl Drop for StreamingMetaGuard {
    fn drop(&mut self) {
        STREAMING_META.with(|c| c.set(self.0));
    }
}

fn serialize_meta_version<S: serde::Serializer>(version: &u32, s: S) -> Result<S::Ok, S::Error> {
    let v = if STREAMING_META.with(|c| c.get()) { FORMAT } else { *version };
    s.serialize_u32(v)
}

#[derive(Serialize)]
struct RepeaterTabMeta<'a> {
    id: usize,
    title: &'a str,
    method: &'a str,
    url: &'a str,
    request: &'a str,
    response: &'a Option<String>,
    response_status: Option<u16>,
    response_time_ms: Option<u128>,
    response_bytes: Option<usize>,
    view_mode: crate::view_mode::MessageViewMode,
    status_text: &'a str,
    group: &'a Option<String>,
    http_version: crate::repeater::HttpVersion,
    update_content_length: bool,
    identity: &'a Option<String>,
    history: &'static [(); 0],
    history_pos: Option<usize>,
}

fn serialize_meta_repeater_tabs<S: serde::Serializer>(
    tabs: &[crate::repeater::RepeaterTab],
    s: S,
) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeSeq;
    if !STREAMING_META.with(|c| c.get()) {
        return serde::Serialize::serialize(tabs, s);
    }
    let mut seq = s.serialize_seq(Some(tabs.len()))?;
    for t in tabs {
        seq.serialize_element(&RepeaterTabMeta {
            id: t.id,
            title: &t.title,
            method: &t.method,
            url: &t.url,
            request: &t.request,
            response: &t.response,
            response_status: t.response_status,
            response_time_ms: t.response_time_ms,
            response_bytes: t.response_bytes,
            view_mode: t.view_mode,
            status_text: &t.status_text,
            group: &t.group,
            http_version: t.http_version,
            update_content_length: t.update_content_length,
            identity: &t.identity,
            history: &[],
            history_pos: t.history_pos,
        })?;
    }
    seq.end()
}

#[derive(Serialize)]
struct OrgItemMeta<'a> {
    id: usize,
    collection: usize,
    method: &'a str,
    host: &'a str,
    path: &'a str,
    note: &'a str,
    highlight: Option<usize>,
    status: crate::organizer::OrgStatus,
    request: &'static str,
    response: &'static str,
    url: &'a str,
}

fn serialize_meta_organizer<S: serde::Serializer>(items: &[OrgItem], s: S) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeSeq;
    if !STREAMING_META.with(|c| c.get()) {
        return serde::Serialize::serialize(items, s);
    }
    let mut seq = s.serialize_seq(Some(items.len()))?;
    for (idx, item) in items.iter().enumerate() {
        seq.serialize_element(&OrgItemMeta {
            id: if item.id > 0 { item.id } else { idx + 1 },
            collection: item.collection,
            method: &item.method,
            host: &item.host,
            path: &item.path,
            note: &item.note,
            highlight: item.highlight,
            status: item.status,
            request: "",
            response: "",
            url: &item.url,
        })?;
    }
    seq.end()
}

fn serialize_meta_seq_samples<S: serde::Serializer>(samples: &[String], s: S) -> Result<S::Ok, S::Error> {
    if !STREAMING_META.with(|c| c.get()) || samples.len() <= crate::sequencer::MAX_TOKENS {
        return serde::Serialize::serialize(samples, s);
    }
    let start = samples.len() - crate::sequencer::MAX_TOKENS;
    serde::Serialize::serialize(&samples[start..], s)
}

#[derive(Serialize, Deserialize, Default)]
pub struct ProjectFile {
    #[serde(serialize_with = "serialize_meta_version")]
    pub version: u32,
    pub name: String,
    #[serde(default)]
    pub target_scope: TargetScope,
    // scope as saved by older versions: read (and migrated), no longer written
    #[serde(default, skip_serializing)]
    pub scope_include: Vec<ScopeRule>,
    #[serde(default, skip_serializing)]
    pub scope_exclude: Vec<ScopeRule>,
    #[serde(default, skip_serializing)]
    pub scope_advanced: bool,
    pub match_replace: Vec<Rule>,
    /// Traffic carried in the JSON itself: what a format-1 file held, and what an unattended
    /// run adds to a project. Never written into the JSON: a project's traffic is kept in the
    /// database beside it.
    #[serde(default, skip_serializing)]
    pub history: Vec<std::sync::Arc<HttpEntry>>,
    /// The id the last recorded entry was given, so numbering carries on after it when the
    /// project is opened again (entries dropped from a full store take their ids with them).
    #[serde(default)]
    pub next_entry_id: usize,
    pub tasks: Vec<Task>,
    #[serde(serialize_with = "serialize_meta_organizer")]
    pub organizer: Vec<OrgItem>,
    /// The Organizer's collections. Absent from files saved before collections existed,
    /// whose items all read back in the inbox.
    #[serde(default = "crate::organizer::default_collections")]
    pub org_collections: Vec<crate::organizer::OrgCollection>,
    pub repeater_url: String,
    pub repeater_request: String,
    pub intruder_target: String,
    pub intruder_template: String,
    pub intruder_payloads: String,
    pub intruder_payloads_b: String,
    /// Where each Intruder input iteration set's values come from. Absent from older files,
    /// whose sets are the lists above.
    #[serde(default)]
    pub intruder_source_a: crate::intruder::InputSource,
    #[serde(default)]
    pub intruder_source_b: crate::intruder::InputSource,
    /// Per-value processing rules for payload sets 1 and 2, plus extra sets 3..N (A12).
    #[serde(default)]
    pub intruder_rules_a: Vec<crate::intruder::ProcessingRule>,
    #[serde(default)]
    pub intruder_rules_b: Vec<crate::intruder::ProcessingRule>,
    #[serde(default)]
    pub intruder_extra_sets: Vec<crate::intruder::PayloadSetConfig>,
    /// Per-attack grep-match and regex-extract rules and baseline diff toggle (A11).
    #[serde(default)]
    pub intruder_grep_match: Vec<crate::intruder::GrepMatchRule>,
    #[serde(default)]
    pub intruder_grep_extract: Vec<crate::intruder::GrepExtractRule>,
    #[serde(default)]
    pub intruder_compare_baseline: bool,
    #[serde(default)]
    pub intruder_attack: crate::intruder::AttackType,
    #[serde(default)]
    pub intruder_payload_encoding: crate::intruder::PayloadEncoding,
    /// The relay this project uses. `None` in a file that never carried the field, which
    /// takes the default from Settings; `Some("")` in one where the relay was cleared on
    /// purpose, which is left cleared.
    #[serde(default)]
    pub interactor_server: Option<String>,
    /// The token a protected relay asks for, the session registered with it, the payloads
    /// handed out and what has come back. Absent from files saved before any of this, which
    /// open with no session and nothing collected.
    #[serde(default)]
    pub interactor_token: String,
    #[serde(default)]
    pub interactor_session: Option<crate::interactor::OastSession>,
    /// Settings > Authentication > Scanner form login credentials for the authenticated crawl,
    /// kept per project with the other secrets. Empty (and absent from older files) means the
    /// crawl does not log in.
    #[serde(default)]
    pub scan_login_user: String,
    #[serde(default)]
    pub scan_login_password: String,
    #[serde(default)]
    pub scan_login_url: String,
    #[serde(default)]
    pub scan_login_in_indicator: String,
    #[serde(default)]
    pub scan_login_out_indicator: String,
    #[serde(default)]
    pub interactor_payloads: Vec<String>,
    #[serde(default)]
    pub interactor_interactions: Vec<crate::interactor::InteractorInteraction>,
    /// "Default Proxy interception state": applied when the project is opened.
    #[serde(default)]
    pub intercept_at_startup: bool,
    /// Proxy > Intercept "Only in scope".
    #[serde(default)]
    pub intercept_only_in_scope: bool,
    /// Settings > Proxy > TLS pass-through host patterns.
    #[serde(default)]
    pub tls_passthrough: Vec<String>,
    /// Request interception rule: file extensions that aren't held. Missing in older
    /// project files, which get the default list.
    #[serde(default = "crate::rules::default_skip_extensions")]
    pub skip_extensions: Vec<String>,
    /// Repeater tabs. Missing in older files, which have one request in `repeater_*`.
    #[serde(default, serialize_with = "serialize_meta_repeater_tabs")]
    pub repeater_tabs: Vec<crate::repeater::RepeaterTab>,
    #[serde(default)]
    pub repeater_active: usize,
    /// Per-project overrides of user settings (theme, timeouts, upstream proxy, TLS). Absent
    /// in older files, which inherit all global settings.
    #[serde(default)]
    pub overrides: crate::settings::Overrides,
    /// Issues a program reported through the Automation tab. They belong to no scan task, so
    /// they are kept here rather than inside one. Absent in older files.
    #[serde(default)]
    pub imported_findings: Vec<crate::scan::Finding>,
    /// Named scan profiles saved in this project (intensity, crawl limits, per-check toggles).
    #[serde(default = "crate::scan::ScanProfile::builtins")]
    pub scan_profiles: Vec<crate::scan::ScanProfile>,
    /// Index of the currently selected scan profile.
    #[serde(default)]
    pub active_scan_profile: usize,
    /// Project-scoped session handling (cookie jar, login macros, session rules, user identities).
    #[serde(default)]
    pub session: crate::session::SessionManager,
    /// Sequencer configuration, collected samples, and last analysis snapshot.
    #[serde(default)]
    pub seq_template: String,
    #[serde(default)]
    pub seq_origin: String,
    #[serde(default)]
    pub seq_location: crate::sequencer::TokenLocation,
    #[serde(default)]
    pub seq_format: crate::sequencer::TokenFormat,
    #[serde(default = "default_seq_target_samples")]
    pub seq_target_samples: usize,
    #[serde(default, serialize_with = "serialize_meta_seq_samples")]
    pub seq_samples: Vec<String>,
    #[serde(default)]
    pub seq_paste: String,
    #[serde(default)]
    pub seq_analysis: Option<crate::sequencer::SequencerAnalysis>,
    /// Comparer items and selected comparison pair.
    #[serde(default)]
    pub comparer_items: Vec<crate::comparer::ComparerItem>,
    #[serde(default)]
    pub comparer_sel_a: Option<usize>,
    #[serde(default)]
    pub comparer_sel_b: Option<usize>,
    #[serde(default)]
    pub comparer_next_id: usize,
    /// Decoder pipeline blocks, exact raw byte stages, and JWT workbench state.
    #[serde(default)]
    pub dec_blocks: Vec<DecoderBlock>,
    #[serde(default)]
    pub dec_raw: Vec<Vec<u8>>,
    #[serde(default)]
    pub dec_hex_input: String,
    #[serde(default)]
    pub dec_view: u8,
    #[serde(default)]
    pub dec_hmac_key: String,
    #[serde(default)]
    pub jwt_input: String,
    /// Target > Discovery configuration and discovered hits.
    #[serde(default = "default_disc_base_url")]
    pub disc_base_url: String,
    #[serde(default)]
    pub disc_source: crate::intruder::InputSource,
    #[serde(default)]
    pub disc_list: String,
    #[serde(default = "default_true")]
    pub disc_include_sitemap: bool,
    #[serde(default = "default_disc_extensions")]
    pub disc_extensions: String,
    #[serde(default = "default_disc_max_depth")]
    pub disc_max_depth: usize,
    #[serde(default = "default_disc_max_requests")]
    pub disc_max_requests: usize,
    #[serde(default = "default_disc_concurrency")]
    pub disc_concurrency: usize,
    #[serde(default)]
    pub disc_delay_ms: u64,
    #[serde(default)]
    pub disc_respect_scope: bool,
    #[serde(default)]
    pub disc_hits: Vec<crate::discovery::DiscoveryHit>,
    /// WebSocket Replay & WS Iterator state.
    #[serde(default)]
    pub rep_ws_mode: bool,
    #[serde(default = "default_ws_rep_url")]
    pub ws_rep_url: String,
    #[serde(default)]
    pub ws_rep_headers: String,
    #[serde(default)]
    pub ws_rep_messages: Vec<crate::websocket::WsReplayMsg>,
    #[serde(default)]
    pub ws_rep_draft: String,
    #[serde(default)]
    pub ws_rep_binary: bool,
    #[serde(default)]
    pub ws_iter_source: crate::intruder::InputSource,
    #[serde(default)]
    pub ws_iter_list: String,
    #[serde(default = "default_ws_iter_delay_ms")]
    pub ws_iter_delay_ms: u64,
    /// Saved per-project search filter presets (Project → Global → Built-in precedence).
    #[serde(default)]
    pub filter_presets: Vec<crate::query::FilterPreset>,
    /// WebSocket messages captured by the proxy. Absent from projects saved before they were
    /// captured, which open with none. Kept in a table of their own in a format-2 file.
    #[serde(default, skip_serializing)]
    pub websocket_messages: Vec<std::sync::Arc<crate::websocket::WsMessage>>,
    /// Completed external tool runs to persist into the `tool_runs` SQLite table on write.
    /// Never written into the JSON meta blob.
    #[serde(default, skip_serializing)]
    pub tool_runs: Vec<crate::store::StoredToolRun>,
}

/// The format a project is written in: a SQLite database with the project's JSON in it.
pub const FORMAT: u32 = 5;

/// How often the open project's state is saved on its own. Its traffic needs no saving: each
/// entry is written to the project file as it is recorded.
pub const AUTOSAVE_EVERY: std::time::Duration = std::time::Duration::from_secs(30);

/// Autosave's bookkeeping: when it last looked, a fingerprint of what it last wrote, and
/// serialization primitives so overlapping background autosave threads cannot commit out of order.
pub struct Autosave {
    pub last: std::time::Instant,
    pub written: std::sync::Arc<std::sync::atomic::AtomicU64>,
    pub write_lock: std::sync::Arc<std::sync::Mutex<()>>,
    pub seq: std::sync::Arc<std::sync::atomic::AtomicU64>,
    pub committed_seq: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl Default for Autosave {
    fn default() -> Self {
        Autosave {
            last: std::time::Instant::now(),
            written: Default::default(),
            write_lock: Default::default(),
            seq: Default::default(),
            committed_seq: Default::default(),
        }
    }
}

/// Write `file` into the project at `path` unless it is what was written last; `written` keeps
/// the fingerprint of the last write. Returns whether anything was written.
pub fn autosave_now(file: &ProjectFile, store: &crate::store::Store, path: &str, written: &std::sync::atomic::AtomicU64) -> Result<bool, String> {
    use std::hash::{Hash, Hasher};
    let parts = meta_parts(file)?;
    let mut h = std::collections::hash_map::DefaultHasher::new();
    (path, &parts.meta, &parts.ws, &parts.repeater_history, &parts.organizer_payloads).hash(&mut h);
    let fingerprint = h.finish();
    if written.load(std::sync::atomic::Ordering::Relaxed) == fingerprint {
        return Ok(false);
    }
    store.write_project_with_payloads(
        std::path::Path::new(path),
        &parts.meta,
        &parts.ws,
        Some(&parts.repeater_history),
        Some(&parts.organizer_payloads),
    )?;
    written.store(fingerprint, std::sync::atomic::Ordering::Relaxed);
    Ok(true)
}

/// Serialized autosave entry point for background worker threads. Drops stale snapshots whose
/// generation `gen` is older than a snapshot already committed.
pub fn autosave_serialized(
    file: &ProjectFile,
    store: &crate::store::Store,
    path: &str,
    written: &std::sync::atomic::AtomicU64,
    write_lock: &std::sync::Mutex<()>,
    committed_seq: &std::sync::atomic::AtomicU64,
    gen: u64,
) -> Result<bool, String> {
    let _guard = write_lock.lock().unwrap_or_else(|e| e.into_inner());
    if gen < committed_seq.load(std::sync::atomic::Ordering::Acquire) {
        return Ok(false);
    }
    let wrote = autosave_now(file, store, path, written)?;
    committed_seq.fetch_max(gen, std::sync::atomic::Ordering::Release);
    Ok(wrote)
}

/// Save `file` into the project file `store` has open at `path`, beside the traffic in it.
pub fn save_into(file: &ProjectFile, store: &crate::store::Store, path: &str) -> Result<(), String> {
    let parts = meta_parts(file)?;
    store.write_project_with_payloads(
        std::path::Path::new(path),
        &parts.meta,
        &parts.ws,
        Some(&parts.repeater_history),
        Some(&parts.organizer_payloads),
    )
}

struct ProjectParts {
    meta: String,
    ws: Vec<(usize, String)>,
    repeater_history: Vec<crate::store::StoredRepeaterExchange>,
    organizer_payloads: Vec<crate::store::StoredOrganizerPayload>,
}

/// The project's JSON (without its traffic, WebSocket messages, Repeater history, or Organizer
/// payloads, which have tables of their own in SQLite schema v4).
fn meta_parts(file: &ProjectFile) -> Result<ProjectParts, String> {
    let mut repeater_history = Vec::new();
    for tab in &file.repeater_tabs {
        let start = tab.history.len().saturating_sub(crate::store::MAX_REPEATER_HISTORY_PER_TAB);
        for (seq, ex) in tab.history[start..].iter().enumerate() {
            repeater_history.push(crate::store::StoredRepeaterExchange {
                tab_id: tab.id,
                seq,
                method: ex.method.clone(),
                url: ex.url.clone(),
                request: crate::store::cap_utf8(&ex.request, crate::store::MAX_REPEATER_HISTORY_TEXT_BYTES, "tab history"),
                response: ex.response.as_deref().map(|s| {
                    crate::store::cap_utf8(s, crate::store::MAX_REPEATER_HISTORY_TEXT_BYTES, "tab history")
                }),
                response_status: ex.response_status,
                response_time_ms: ex.response_time_ms.map(|n| n.min(u64::MAX as u128) as u64),
                response_bytes: ex.response_bytes,
                status_text: ex.status_text.clone(),
                time_ms: ex.time_ms,
            });
        }
    }

    let mut organizer_payloads = Vec::new();
    for (idx, item) in file.organizer.iter().enumerate() {
        let item_id = if item.id > 0 { item.id } else { idx + 1 };
        if item.request.is_empty() && item.response.is_empty() {
            continue;
        }
        organizer_payloads.push(crate::store::StoredOrganizerPayload {
            item_id,
            request: crate::store::cap_utf8(&item.request, crate::store::MAX_ORGANIZER_PAYLOAD_BYTES, "organizer"),
            response: crate::store::cap_utf8(&item.response, crate::store::MAX_ORGANIZER_PAYLOAD_BYTES, "organizer"),
        });
    }

    let meta = {
        let _guard = StreamingMetaGuard::enter();
        serde_json::to_string(file).map_err(|e| e.to_string())?
    };
    let ws = file
        .websocket_messages
        .iter()
        .map(|m| serde_json::to_string(&**m).map(|j| (m.id, j)))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    Ok(ProjectParts { meta, ws, repeater_history, organizer_payloads })
}

pub fn make_parent(p: &std::path::Path) -> Result<(), String> {
    match p.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => std::fs::create_dir_all(parent).map_err(|e| e.to_string()),
        _ => Ok(()),
    }
}

/// Write a project file straight out, without an app behind it: what an unattended run does to
/// the project it was given. The entries in `file.history` are added to the traffic of a
/// format-2 project already at `path`; anything else there (a format-1 file, whose traffic
/// `read` gave back in `file.history`) is replaced by a new file holding `file`.
pub fn write(file: &ProjectFile, path: &str) -> Result<(), String> {
    write_with(file, path, false)
}

/// A new project file at `path` holding `file` alone, whatever was there before.
pub fn create(file: &ProjectFile, path: &str) -> Result<(), String> {
    write_with(file, path, true)
}

fn write_with(file: &ProjectFile, path: &str, fresh: bool) -> Result<(), String> {
    let p = std::path::Path::new(path);
    make_parent(p)?;
    let parts = meta_parts(file)?;
    let mut w = crate::store::ProjectWriter::create(p, fresh)?;
    for e in &file.history {
        w.add(e)?;
    }
    for run in &file.tool_runs {
        w.add_tool_run(run)?;
    }
    w.finish_with_payloads(
        &parts.meta,
        &parts.ws,
        Some(&parts.repeater_history),
        Some(&parts.organizer_payloads),
    )
}

/// The largest format-1 (JSON) file read (4 GiB): a sanity bound on what is surely not a
/// project, far above anything a save produced, so a project that could be saved can always
/// be opened.
const MAX_PROJECT_BYTES: u64 = 4 * 1024 * 1024 * 1024;

#[derive(serde::Deserialize)]
struct VersionHeader {
    version: u32,
}

fn check_version(version: u32, path: &std::path::Path) -> Result<(), String> {
    if version > FORMAT {
        return Err(format!(
            "Cannot open {}: project format version {version} is newer than this version of ForgeProxy supports (format {FORMAT}). Please upgrade ForgeProxy.",
            path.display()
        ));
    }
    if version < FORMAT {
        return Err(format!(
            "Cannot open {}: project format version {version} is older than this version of ForgeProxy requires (format {FORMAT}).",
            path.display()
        ));
    }
    Ok(())
}

/// Read a project file: everything but its traffic from a format-2 file (`next_entry_id` says
/// where its numbering stands), and everything, traffic included, from a format-1 one.
pub fn read(path: &str) -> Result<ProjectFile, String> {
    let p = std::path::Path::new(path);
    if crate::store::is_database(p) {
        return read_database(p);
    }
    let meta = std::fs::metadata(path).map_err(|e| format!("Couldn't read {path}: {e}"))?;
    if meta.len() > MAX_PROJECT_BYTES {
        return Err(format!("Refusing to read {path}: file exceeds {} MiB limit", MAX_PROJECT_BYTES >> 20));
    }
    // parsed as it is read, so the file's text is never held in memory beside what it becomes
    let file = std::fs::File::open(path).map_err(|e| format!("Couldn't read {path}: {e}"))?;
    let mut f: ProjectFile = serde_json::from_reader(std::io::BufReader::new(file)).map_err(|e| format!("Not a project file: {e}"))?;
    check_version(f.version, p)?;
    f.next_entry_id = f.next_entry_id.max(f.history.iter().map(|e| e.id).max().unwrap_or(0));
    Ok(f)
}

/// [`read`], with a format-2 file's traffic loaded into `history` too: for tests that check
/// what a run wrote.
#[cfg(any(test, feature = "test-support"))]
pub fn read_all(path: &str) -> Result<ProjectFile, String> {
    let mut f = read(path)?;
    if crate::store::is_database(std::path::Path::new(path)) {
        f.history = crate::store::Store::at(std::path::Path::new(path))?.entries().into_iter().map(std::sync::Arc::new).collect();
    }
    Ok(f)
}

fn read_database(p: &std::path::Path) -> Result<ProjectFile, String> {
    let stored = crate::store::read_project(p)?;
    if let Some(json) = &stored.meta {
        let hdr: VersionHeader = serde_json::from_str(json).map_err(|e| format!("Not a project file: {e}"))?;
        check_version(hdr.version, p)?;
    }
    let mut f: ProjectFile = match &stored.meta {
        Some(json) => serde_json::from_str(json).map_err(|e| format!("Not a project file: {e}"))?,
        None => ProjectFile::fresh(&p.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()),
    };
    check_version(f.version, p)?;
    f.websocket_messages = stored
        .websocket_messages
        .iter()
        .map(|j| serde_json::from_str(j).map(std::sync::Arc::new))
        .collect::<Result<_, _>>()
        .map_err(|e| format!("Not a project file: {e}"))?;
    // Hydrate offloaded Repeater history from SQLite v4 table without overwriting legacy inline data.
    if !stored.repeater_history.is_empty() {
        let mut by_tab: std::collections::HashMap<usize, Vec<crate::repeater::RepeaterExchange>> =
            std::collections::HashMap::new();
        for row in stored.repeater_history {
            by_tab.entry(row.tab_id).or_default().push(crate::repeater::RepeaterExchange {
                method: row.method,
                url: row.url,
                request: row.request,
                response: row.response,
                response_status: row.response_status,
                response_time_ms: row.response_time_ms.map(|n| n as u128),
                response_bytes: row.response_bytes,
                status_text: row.status_text,
                time_ms: row.time_ms,
            });
        }
        for tab in &mut f.repeater_tabs {
            if tab.history.is_empty() {
                if let Some(hist) = by_tab.remove(&tab.id) {
                    tab.history = hist;
                    if let Some(pos) = tab.history_pos {
                        tab.history_pos = (!tab.history.is_empty()).then(|| pos.min(tab.history.len() - 1));
                    }
                }
            }
        }
    }
    // Hydrate offloaded Organizer payloads from SQLite v4 table without overwriting legacy inline data.
    if !stored.organizer_payloads.is_empty() {
        let by_id: std::collections::HashMap<usize, crate::store::StoredOrganizerPayload> = stored
            .organizer_payloads
            .into_iter()
            .map(|p| (p.item_id, p))
            .collect();
        for (idx, item) in f.organizer.iter_mut().enumerate() {
            if item.request.is_empty() && item.response.is_empty() {
                let key = if item.id > 0 { item.id } else { idx + 1 };
                if let Some(payload) = by_id.get(&key) {
                    item.request = payload.request.clone();
                    item.response = payload.response.clone();
                }
            }
        }
    }
    f.next_entry_id = f.next_entry_id.max(stored.max_entry_id);
    Ok(f)
}

/// Turn a format-1 project (one JSON document) into a format-2 one, in place. The JSON is read
/// as a stream and each entry goes into the new database as soon as it is parsed, so a large
/// project is never all in memory; the new file replaces the old one only once it is whole,
/// and if anything fails the old one is left as it was.
pub fn migrate(path: &str) -> Result<(), String> {
    use serde::de::DeserializeSeed;
    let p = std::path::Path::new(path);
    let meta = std::fs::metadata(p).map_err(|e| format!("Couldn't read {path}: {e}"))?;
    if meta.len() > MAX_PROJECT_BYTES {
        return Err(format!("Refusing to read {path}: file exceeds {} MiB limit", MAX_PROJECT_BYTES >> 20));
    }
    let input = std::fs::File::open(p).map_err(|e| format!("Couldn't read {path}: {e}"))?;
    let mut writer = crate::store::ProjectWriter::create(p, true)?;
    let mut max_id = 0;
    let mut sink = |mut e: HttpEntry| -> Result<(), String> {
        // projects saved before operations were kept hold the requests but not the operations
        if e.graphql.is_empty() {
            e.graphql = crate::graphql::operation_label(&e.request.text());
        }
        max_id = max_id.max(e.id);
        writer.add(&e)
    };
    let mut de = serde_json::Deserializer::from_reader(std::io::BufReader::new(input));
    let rest = V1Project { sink: &mut sink }.deserialize(&mut de).and_then(|v| de.end().map(|()| v)).map_err(|e| format!("Not a project file: {e}"))?;
    let mut file: ProjectFile = serde_json::from_value(serde_json::Value::Object(rest)).map_err(|e| format!("Not a project file: {e}"))?;
    check_version(file.version, p)?;
    file.next_entry_id = file.next_entry_id.max(max_id);
    let parts = meta_parts(&file)?;
    writer.finish_with_payloads(
        &parts.meta,
        &parts.ws,
        Some(&parts.repeater_history),
        Some(&parts.organizer_payloads),
    )
}

/// A format-1 project as it is parsed: the `history` array is handed to `sink` entry by entry,
/// and everything else comes back as JSON to make the rest of the [`ProjectFile`] from.
struct V1Project<'a> {
    sink: &'a mut dyn FnMut(HttpEntry) -> Result<(), String>,
}

impl<'de> serde::de::DeserializeSeed<'de> for V1Project<'_> {
    type Value = serde_json::Map<String, serde_json::Value>;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> serde::de::Visitor<'de> for V1Project<'_> {
    type Value = serde_json::Map<String, serde_json::Value>;
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a project")
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut rest = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if key == "history" {
                map.next_value_seed(V1History { sink: &mut *self.sink })?;
            } else {
                rest.insert(key, map.next_value()?);
            }
        }
        Ok(rest)
    }
}

struct V1History<'a> {
    sink: &'a mut dyn FnMut(HttpEntry) -> Result<(), String>,
}

impl<'de> serde::de::DeserializeSeed<'de> for V1History<'_> {
    type Value = ();
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de> serde::de::Visitor<'de> for V1History<'_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a list of history entries")
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while let Some(e) = seq.next_element::<HttpEntry>()? {
            (self.sink)(e).map_err(serde::de::Error::custom)?;
        }
        Ok(())
    }
}

impl ProjectFile {
    /// A project with nothing in it yet, as the app writes a new one: the current version, and
    /// the lists that have a default of their own set to it rather than left empty.
    ///
    /// For a `--project` path that is not there when an unattended run starts, so what the run
    /// reports has somewhere to be kept.
    pub fn fresh(name: &str) -> Self {
        ProjectFile {
            version: FORMAT,
            name: name.to_string(),
            org_collections: crate::organizer::default_collections(),
            skip_extensions: crate::rules::default_skip_extensions(),
            seq_target_samples: default_seq_target_samples(),
            disc_base_url: default_disc_base_url(),
            disc_include_sitemap: true,
            disc_extensions: default_disc_extensions(),
            disc_max_depth: default_disc_max_depth(),
            disc_max_requests: default_disc_max_requests(),
            disc_concurrency: default_disc_concurrency(),
            ws_rep_url: default_ws_rep_url(),
            ws_iter_delay_ms: default_ws_iter_delay_ms(),
            ..Default::default()
        }
    }

    /// The file's scope, from `target_scope` or, in files from older versions, the
    /// separate scope fields.
    pub fn scope(&self) -> TargetScope {
        let old = !self.scope_include.is_empty() || !self.scope_exclude.is_empty() || self.scope_advanced;
        if self.target_scope == TargetScope::default() && old {
            TargetScope { include: self.scope_include.clone(), exclude: self.scope_exclude.clone(), advanced: self.scope_advanced }
        } else {
            self.target_scope.clone()
        }
    }
}

/// Extension of project files.
pub const EXTENSION: &str = "forge";

/// File name for a project called `name` ("My shop" -> "My_shop.forge").
pub fn default_file_name(name: &str) -> String {
    let safe: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).collect();
    let safe = if safe.is_empty() { "project".to_string() } else { safe };
    format!("{safe}.{EXTENSION}")
}

/// Default location for a new project file.
pub fn default_path(name: &str) -> String {
    crate::paths::documents_dir().join(default_file_name(name)).display().to_string()
}

/// `path` with the `.forge` extension added when it has none (save dialogs may return the
/// name exactly as typed).
pub fn with_extension(path: std::path::PathBuf) -> std::path::PathBuf {
    if path.extension().is_some() { path } else { path.with_extension(EXTENSION) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn future_project_version_is_rejected_for_sqlite_and_json_formats() {
        let dir = std::env::temp_dir().join(format!("forgeproxy-ver-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // 1. Format-2 SQLite project with version > FORMAT.
        let db_path = dir.join("future_v2.forge");
        let mut meta = serde_json::to_value(ProjectFile::fresh("future")).unwrap();
        meta["version"] = serde_json::json!(FORMAT + 1);
        let w = crate::store::ProjectWriter::create(&db_path, true).unwrap();
        w.finish(&meta.to_string(), &[]).unwrap();

        let err = read(&db_path.display().to_string())
            .err()
            .expect("future format-2 project must be rejected");
        assert!(
            err.contains(&format!("version {}", FORMAT + 1)) && err.contains(&format!("format {FORMAT}")),
            "{err}"
        );

        // 2. Format-1 JSON project with version > FORMAT (read and migrate both reject, leaving file intact).
        let json_path = dir.join("future_v1.forge");
        let raw = meta.to_string();
        std::fs::write(&json_path, &raw).unwrap();

        let err_read = read(&json_path.display().to_string())
            .err()
            .expect("future JSON project read must be rejected");
        assert!(err_read.contains(&format!("version {}", FORMAT + 1)), "{err_read}");

        let err_mig = migrate(&json_path.display().to_string())
            .expect_err("future JSON project migrate must be rejected");
        assert!(err_mig.contains(&format!("version {}", FORMAT + 1)), "{err_mig}");
        assert_eq!(std::fs::read_to_string(&json_path).unwrap(), raw, "file is left untouched");

        // 3. Older format-2 SQLite project with version < FORMAT is rejected cleanly on check_version.
        let old_db_path = dir.join("legacy_v2.forge");
        let mut old_meta = serde_json::to_value(ProjectFile::fresh("legacy")).unwrap();
        old_meta["version"] = serde_json::json!(2);
        let w_old = crate::store::ProjectWriter::create(&old_db_path, true).unwrap();
        w_old.finish(&old_meta.to_string(), &[]).unwrap();
        let err_old = read(&old_db_path.display().to_string())
            .err()
            .expect("older format-2 project must be rejected");
        assert!(
            err_old.contains("version 2") && err_old.contains(&format!("format {FORMAT}")),
            "{err_old}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn repeater_history_and_organizer_payloads_offload_out_of_meta_json() {
        let dir = std::env::temp_dir().join(format!("forgeproxy-offload-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("offloaded.forge");

        let mut f = ProjectFile::fresh("offload");
        let mut tab = crate::repeater::RepeaterTab::new(
            1,
            "Tab 1".into(),
            "GET",
            "https://example.test/a",
            "GET /a HTTP/1.1\r\nHost: example.test\r\n\r\n",
        );
        tab.record_exchange(crate::repeater::RepeaterExchange {
            method: "GET".into(),
            url: "https://example.test/a".into(),
            request: "GET /a HTTP/1.1\r\nHost: example.test\r\n\r\n".into(),
            response: Some("HTTP/1.1 200 OK\r\n\r\noffloaded-rep-body".into()),
            response_status: Some(200),
            response_time_ms: Some(15),
            response_bytes: Some(18),
            status_text: "200 OK".into(),
            time_ms: 1234,
        });
        f.repeater_tabs = vec![tab];
        f.organizer.push(OrgItem {
            id: 5,
            collection: crate::organizer::INBOX,
            method: "POST".into(),
            host: "example.test".into(),
            path: "/submit".into(),
            note: "check".into(),
            highlight: None,
            status: crate::organizer::OrgStatus::New,
            request: "POST /submit HTTP/1.1\r\n\r\noffloaded-org-req".into(),
            response: "HTTP/1.1 200 OK\r\n\r\noffloaded-org-resp".into(),
            url: "https://example.test/submit".into(),
        });

        write(&f, &db_path.display().to_string()).unwrap();

        // Raw meta JSON must not contain the offloaded payload bodies.
        let raw = crate::store::read_project(&db_path).unwrap();
        let meta_str = raw.meta.as_deref().unwrap();
        assert!(!meta_str.contains("offloaded-rep-body"), "repeater history leaked into meta JSON");
        assert!(!meta_str.contains("offloaded-org-req"), "organizer request leaked into meta JSON");
        assert!(!meta_str.contains("offloaded-org-resp"), "organizer response leaked into meta JSON");

        // read() hydrates them back from SQLite v4 tables.
        let loaded = read(&db_path.display().to_string()).unwrap();
        assert_eq!(loaded.repeater_tabs[0].history.len(), 1);
        assert!(loaded.repeater_tabs[0].history[0]
            .response
            .as_deref()
            .unwrap()
            .contains("offloaded-rep-body"));
        assert!(loaded.organizer[0].request.contains("offloaded-org-req"));
        assert!(loaded.organizer[0].response.contains("offloaded-org-resp"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn meta_parts_streams_without_cloning_offloaded_fields_and_preserves_normal_serde() {
        let mut f = ProjectFile::fresh("stream-test");
        f.version = 1;
        f.organizer.push(OrgItem {
            id: 0,
            collection: crate::organizer::INBOX,
            method: "GET".into(),
            host: "example.test".into(),
            path: "/".into(),
            note: "n".into(),
            highlight: None,
            status: crate::organizer::OrgStatus::New,
            request: "REQ-SECRET".into(),
            response: "RESP-SECRET".into(),
            url: "https://example.test/".into(),
        });
        f.seq_samples = (0..crate::sequencer::MAX_TOKENS + 5)
            .map(|i| format!("tok-{i}"))
            .collect();

        let parts = meta_parts(&f).unwrap();
        let meta_val: serde_json::Value = serde_json::from_str(&parts.meta).unwrap();
        assert_eq!(meta_val["version"], FORMAT);
        assert_eq!(meta_val["organizer"][0]["id"], 1);
        assert_eq!(meta_val["organizer"][0]["request"], "");
        assert_eq!(meta_val["organizer"][0]["response"], "");
        let samples = meta_val["seq_samples"].as_array().unwrap();
        assert_eq!(samples.len(), crate::sequencer::MAX_TOKENS);
        assert_eq!(samples[0], "tok-5");

        // Outside meta_parts, serde_json::to_value preserves full fields.
        let normal = serde_json::to_value(&f).unwrap();
        assert_eq!(normal["organizer"][0]["request"], "REQ-SECRET");
        assert_eq!(normal["organizer"][0]["id"], 0);
        assert_eq!(normal["seq_samples"].as_array().unwrap().len(), crate::sequencer::MAX_TOKENS + 5);
    }

    #[test]
    fn autosave_serialized_skips_stale_generations() {
        let dir = std::env::temp_dir().join(format!("forgeproxy-autosave-seq-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("seq.forge");
        let path_str = db_path.display().to_string();

        let store = crate::store::Store::at(&db_path).unwrap();
        let written = std::sync::atomic::AtomicU64::new(0);
        let lock = std::sync::Mutex::new(());
        let committed = std::sync::atomic::AtomicU64::new(0);

        let f_new = ProjectFile::fresh("newest");
        let f_old = ProjectFile::fresh("stale");

        assert!(autosave_serialized(&f_new, &store, &path_str, &written, &lock, &committed, 2).unwrap());
        assert!(!autosave_serialized(&f_old, &store, &path_str, &written, &lock, &committed, 1).unwrap());
        drop(store);

        let loaded = read(&path_str).unwrap();
        assert_eq!(loaded.name, "newest");

        let _ = std::fs::remove_dir_all(&dir);
    }
}

