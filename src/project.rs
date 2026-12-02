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
use crate::rewrite::Rule;
use crate::scope::{ScopeRule, TargetScope};
use crate::state::{App, OrgItem, Task};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Default)]
pub struct ProjectFile {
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
    #[serde(default = "default_true")]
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
    /// Settings > Scanner credentials for the authenticated crawl, kept per project with the
    /// other secrets. Empty (and absent from older files) means the crawl does not log in.
    #[serde(default)]
    pub scan_login_user: String,
    #[serde(default)]
    pub scan_login_password: String,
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
    #[serde(default)]
    pub repeater_tabs: Vec<crate::repeater::RepeaterTab>,
    #[serde(default)]
    pub repeater_active: usize,
    /// Per-project overrides of user settings (theme, timeouts, upstream proxy, TLS). Absent
    /// in older files, which inherit all global settings.
    #[serde(default)]
    pub overrides: crate::state::Overrides,
    /// Issues a program reported through the Automation tab. They belong to no scan task, so
    /// they are kept here rather than inside one. Absent in older files.
    #[serde(default)]
    pub imported_findings: Vec<crate::scan::Finding>,
    /// Named scan profiles saved in this project (intensity, crawl limits, per-check toggles).
    #[serde(default = "crate::scan::ScanProfile::builtins")]
    pub scan_profiles: Vec<crate::scan::ScanProfile>,
    /// Project-scoped session handling (cookie jar, login macros, session rules, user identities).
    #[serde(default)]
    pub session: crate::session::SessionManager,
    /// WebSocket messages captured by the proxy. Absent from projects saved before they were
    /// captured, which open with none. Kept in a table of their own in a format-2 file.
    #[serde(default, skip_serializing)]
    pub websocket_messages: Vec<std::sync::Arc<crate::websocket::WsMessage>>,
}

fn default_true() -> bool {
    true
}

/// The format a project is written in: a SQLite database with the project's JSON in it.
pub const FORMAT: u32 = 2;

pub fn snapshot(app: &App) -> ProjectFile {
    ProjectFile {
        version: FORMAT,
        name: app.project_name.clone(),
        target_scope: app.target_scope.clone(),
        scope_include: Vec::new(),
        scope_exclude: Vec::new(),
        scope_advanced: false,
        match_replace: app.mr_rules.clone(),
        // the traffic is in the store's database already
        history: Vec::new(),
        next_entry_id: *app.next_id.lock().unwrap_or_else(|e| e.into_inner()),
        websocket_messages: app.proxy.ws_messages.lock().unwrap_or_else(|e| e.into_inner()).clone(),
        tasks: app.tasks.iter().cloned().map(|mut t| { t.running = false; t }).collect(),
        organizer: app.organizer.clone(),
        org_collections: app.org_collections.clone(),
        // the active tab, also in the old fields (older versions read only those)
        repeater_url: app.rep().url.clone(),
        repeater_request: app.rep().request.clone(),
        repeater_tabs: app.repeater_tabs.clone(),
        repeater_active: app.active_repeater_tab,
        intruder_target: app.int_target.clone(),
        intruder_template: app.int_template.clone(),
        intruder_payloads: app.int_payloads.clone(),
        intruder_payloads_b: app.int_payloads_b.clone(),
        intruder_source_a: app.int_source_a.clone(),
        intruder_source_b: app.int_source_b.clone(),
        intruder_rules_a: app.int_rules_a.clone(),
        intruder_rules_b: app.int_rules_b.clone(),
        intruder_extra_sets: app.int_extra_sets.clone(),
        intruder_grep_match: app.int_grep_match.clone(),
        intruder_grep_extract: app.int_grep_extract.clone(),
        intruder_compare_baseline: app.int_compare_baseline,
        intruder_attack: app.int_attack,
        intruder_payload_encoding: app.int_payload_encoding,
        interactor_server: Some(app.interactor_server.clone()),
        interactor_token: app.interactor_token.clone(),
        interactor_session: app.interactor_session.clone(),
        scan_login_user: app.scan_login_user.clone(),
        scan_login_password: app.scan_login_password.clone(),
        interactor_payloads: app.interactor_payloads.clone(),
        interactor_interactions: app.interactor_interactions.clone(),
        intercept_at_startup: app.intercept_default,
        intercept_only_in_scope: app.intercept_only_in_scope,
        tls_passthrough: app.tls_passthrough.clone(),
        skip_extensions: app.skip_extensions.clone(),
        overrides: app.overrides.clone(),
        imported_findings: app.findings.clone(),
        scan_profiles: app.scan_profiles.clone(),
        session: app.session.lock().unwrap_or_else(|e| e.into_inner()).clone(),
    }
}

/// Save the open project to `path`: its state beside the traffic already on disk, or, when
/// `path` is not the file the project is in (a temporary project, or "Save project as"), the
/// whole project copied there first, which the app then carries on in.
pub fn save(app: &App, path: &str) -> Result<(), String> {
    let p = std::path::Path::new(path);
    make_parent(p)?;
    if app.history.path().as_deref() != Some(p) {
        app.history.save_as(p)?;
    }
    save_into(&snapshot(app), &app.history, path)
}

/// How often the open project's state is saved on its own. Its traffic needs no saving: each
/// entry is written to the project file as it is recorded.
pub const AUTOSAVE_EVERY: std::time::Duration = std::time::Duration::from_secs(30);

/// Autosave's bookkeeping: when it last looked, and a fingerprint of what it last wrote.
pub struct Autosave {
    pub last: std::time::Instant,
    written: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl Default for Autosave {
    fn default() -> Self {
        Autosave { last: std::time::Instant::now(), written: Default::default() }
    }
}

/// Save the open project's state, off the window's thread, when [`AUTOSAVE_EVERY`] has passed
/// and it has changed since it was last written. A temporary project is not autosaved: it has
/// no file to save into until the user gives it one.
pub fn autosave(app: &mut App) {
    let Some(path) = app.project_path.clone() else { return };
    if app.autosave.last.elapsed() < AUTOSAVE_EVERY {
        return;
    }
    app.autosave.last = std::time::Instant::now();
    let file = snapshot(app);
    let (store, written, events) = (app.history.clone(), app.autosave.written.clone(), app.proxy.events.clone());
    std::thread::spawn(move || {
        if let Err(e) = autosave_now(&file, &store, &path, &written) {
            crate::proxy::log_error(&events, format!("Autosave: {e}"));
        }
    });
}

/// Write `file` into the project at `path` unless it is what was written last; `written` keeps
/// the fingerprint of the last write. Returns whether anything was written.
fn autosave_now(file: &ProjectFile, store: &crate::store::Store, path: &str, written: &std::sync::atomic::AtomicU64) -> Result<bool, String> {
    use std::hash::{Hash, Hasher};
    let (meta, ws) = meta_parts(file)?;
    let mut h = std::collections::hash_map::DefaultHasher::new();
    (path, &meta, &ws).hash(&mut h);
    let fingerprint = h.finish();
    if written.load(std::sync::atomic::Ordering::Relaxed) == fingerprint {
        return Ok(false);
    }
    store.write_project(std::path::Path::new(path), &meta, &ws)?;
    written.store(fingerprint, std::sync::atomic::Ordering::Relaxed);
    Ok(true)
}

/// Save `file` into the project file `store` has open at `path`, beside the traffic in it.
pub fn save_into(file: &ProjectFile, store: &crate::store::Store, path: &str) -> Result<(), String> {
    let (meta, ws) = meta_parts(file)?;
    store.write_project(std::path::Path::new(path), &meta, &ws)
}

/// The project's JSON (without its traffic or WebSocket messages, which have tables of their
/// own) and its WebSocket messages, as a format-2 file keeps them.
fn meta_parts(file: &ProjectFile) -> Result<(String, Vec<(usize, String)>), String> {
    let mut meta = serde_json::to_value(file).map_err(|e| e.to_string())?;
    meta["version"] = serde_json::json!(FORMAT);
    let ws = file
        .websocket_messages
        .iter()
        .map(|m| serde_json::to_string(&**m).map(|j| (m.id, j)))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    Ok((meta.to_string(), ws))
}

fn make_parent(p: &std::path::Path) -> Result<(), String> {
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
    let (meta, ws) = meta_parts(file)?;
    let mut w = crate::store::ProjectWriter::create(p, fresh)?;
    for e in &file.history {
        w.add(e)?;
    }
    w.finish(&meta, &ws)
}

/// The largest format-1 (JSON) file read (4 GiB): a sanity bound on what is surely not a
/// project, far above anything a save produced, so a project that could be saved can always
/// be opened.
const MAX_PROJECT_BYTES: u64 = 4 * 1024 * 1024 * 1024;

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
    f.next_entry_id = f.next_entry_id.max(f.history.iter().map(|e| e.id).max().unwrap_or(0));
    Ok(f)
}

/// [`read`], with a format-2 file's traffic loaded into `history` too: for tests that check
/// what a run wrote.
#[cfg(test)]
pub fn read_all(path: &str) -> Result<ProjectFile, String> {
    let mut f = read(path)?;
    if crate::store::is_database(std::path::Path::new(path)) {
        f.history = crate::store::Store::at(std::path::Path::new(path))?.entries().into_iter().map(std::sync::Arc::new).collect();
    }
    Ok(f)
}

fn read_database(p: &std::path::Path) -> Result<ProjectFile, String> {
    let stored = crate::store::read_project(p)?;
    let mut f: ProjectFile = match &stored.meta {
        Some(json) => serde_json::from_str(json).map_err(|e| format!("Not a project file: {e}"))?,
        None => ProjectFile::fresh(&p.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()),
    };
    f.websocket_messages = stored
        .websocket_messages
        .iter()
        .map(|j| serde_json::from_str(j).map(std::sync::Arc::new))
        .collect::<Result<_, _>>()
        .map_err(|e| format!("Not a project file: {e}"))?;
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
    file.next_entry_id = file.next_entry_id.max(max_id);
    let (meta, ws) = meta_parts(&file)?;
    writer.finish(&meta, &ws)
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

/// Open the project file at `path` in the app: a format-1 file is migrated first; the traffic
/// is opened where it is (rows read, bodies left on disk), and the rest applied.
pub fn open(app: &mut App, path: &str) -> Result<(), String> {
    let p = std::path::Path::new(path);
    if !crate::store::is_database(p) {
        migrate(path)?;
    }
    let f = read(path)?;
    // nothing still running for the last project may record into this one
    stop_running_work(app);
    app.history.open(p)?;
    apply_all(app, f);
    app.project_path = Some(path.to_string());
    Ok(())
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

/// Apply only the settings part (scope and rules).
pub fn apply_settings(app: &mut App, f: &ProjectFile) {
    app.target_scope = f.scope();
    app.intercept_only_in_scope = f.intercept_only_in_scope;
    app.tls_passthrough = f.tls_passthrough.clone();
    app.skip_extensions = f.skip_extensions.clone();
    app.overrides = f.overrides.clone();
    if !f.match_replace.is_empty() {
        app.mr_rules = f.match_replace.clone();
        // a project names the programs its External command rules run, but the programs
        // themselves are this machine's: say which ones are missing, since those rules will
        // leave the traffic alone until a program of that name is registered here
        for name in crate::rewrite::unregistered_programs(&app.mr_rules, &app.settings.external_tools) {
            let what = if name.is_empty() { "no program".to_string() } else { format!("the program \"{name}\"") };
            crate::proxy::log_warning(&app.proxy.events, format!(
                "Match and replace: a rule from this project runs {what}, which is not registered in Settings > External tools. It does nothing until it is."
            ));
        }
    }
}

/// Start over with an empty temporary project: everything a project file holds goes back
/// to how a fresh start has it (app preferences, the proxy listener and the CA stay).
/// The relay a project starts on when it names none: the one set in Settings, or nothing.
fn default_relay(app: &App) -> String {
    let configured = app.settings.interactor_default_server.trim();
    if configured.is_empty() { crate::interactor::DEFAULT_SERVER.to_string() } else { configured.to_string() }
}

/// Stop everything still running on behalf of the open project -- scans, the Intruder attack,
/// the Sequencer capture -- before its state is replaced, so none of it goes on sending and
/// records into the project opened next.
pub fn stop_running_work(app: &mut App) {
    for t in &app.tasks {
        t.request_stop();
    }
    app.int_stop.store(true, std::sync::atomic::Ordering::SeqCst);
    app.int_attack_id += 1;
    app.int_running = false;
    app.seq_stop.store(true, std::sync::atomic::Ordering::SeqCst);
    app.seq_run_id = app.seq_run_id.wrapping_add(1);
    app.seq_running = false;
    crate::actions::ws_replay_disconnect(app);
    crate::actions::stop_discovery(app);
}

pub fn reset(app: &mut App) {
    use crate::state::*;
    stop_running_work(app);
    // a new temporary project gets a database of its own; the last one's is let go of
    app.history.reset_temporary();
    *app.next_id.lock().unwrap_or_else(|e| e.into_inner()) = 0;
    // without this a new project opens holding the last one's captured messages
    app.proxy.ws_messages.lock().unwrap_or_else(|e| e.into_inner()).clear();
    *app.proxy.ws_next_id.lock().unwrap_or_else(|e| e.into_inner()) = 0;
    app.ws_sel = None;
    app.ws_compose.clear();
    app.ws_compose_msg.clear();
    app.history_sel = None;
    app.site_map = crate::target::SiteMap::default();
    app.site_map_cursor = 0;
    app.target_selected_node = None;
    app.target_selected_history_id = None;
    app.sitemap_path = None;
    app.site_map_global_search.clear();
    app.site_map_panel_tab = 0;
    app.site_map_insights_cache = None;
    app.target_scope = TargetScope::default();
    app.overrides = Overrides::default();
    app.mr_rules = crate::rewrite::defaults();
    app.intercept_only_in_scope = false;
    app.tls_passthrough.clear();
    app.skip_extensions = crate::rules::default_skip_extensions();
    app.skip_extensions_sel = None;
    app.tasks = default_tasks();
    app.task_sel = 0;
    app.findings.clear();
    app.finding_sel = 0;
    app.scan_profiles = crate::scan::ScanProfile::builtins();
    app.active_scan_profile = 0;
    *app.session.lock().unwrap_or_else(|e| e.into_inner()) = crate::session::SessionManager::default();
    app.sess_macro_sel = 0;
    app.sess_msg.clear();
    app.sess_macro_running = false;
    app.show_new_scan = false;
    app.new_scan_urls.clear();
    app.new_scan_crawl = true;
    app.organizer.clear();
    app.org_sel = None;
    app.org_collections = crate::organizer::default_collections();
    app.org_collection = crate::organizer::INBOX;
    app.org_view = crate::organizer::OrgView::default();
    app.org_renaming = None;
    app.org_new_collection = None;
    app.org_message.clear();
    app.reset_repeater();
    app.rep_renaming = None;
    app.rep_grouping = None;
    app.ws_rep_messages.clear();
    app.ws_rep_sel = None;
    app.ws_rep_draft.clear();
    app.ws_iter_list.clear();
    app.ws_iter_msg.clear();
    app.disc_hits.clear();
    app.disc_sel = None;
    app.disc_sent = 0;
    app.disc_max_shown = 0;
    app.disc_last_url.clear();
    app.disc_msg.clear();
    app.int_target = DEFAULT_INT_TARGET.into();
    app.int_template = DEFAULT_INT_TEMPLATE.into();
    app.int_payloads.clear();
    app.int_payloads_b.clear();
    app.int_source_a = Default::default();
    app.int_source_b = Default::default();
    app.int_rules_a.clear();
    app.int_rules_b.clear();
    app.int_extra_sets.clear();
    app.int_active_set = 0;
    app.int_grep_match.clear();
    app.int_grep_extract.clear();
    app.int_compare_baseline = true;
    app.int_result_extract_names.clear();
    app.int_filter = Default::default();
    app.int_results.clear();
    app.int_result_sel = None;
    app.interactor_server = default_relay(app);
    app.interactor_token.clear();
    app.interactor_session = None;
    app.scan_login_user.clear();
    app.scan_login_password.clear();
    app.interactor_registering = false;
    app.interactor_sel = None;
    app.interactor_payloads.clear();
    app.interactor_interactions.clear();
    app.interactor_polling = false;
    app.interactor_auto_poll = false;
    app.interactor_last_poll = None;
    app.interactor_view = crate::interactor::InteractorView::default();
    app.interactor_msg.clear();
    app.decoder_pending_delete = None;
    app.project_name.clear();
    app.project_path = None;
}

/// Apply the whole project (data and settings).
pub fn apply_all(app: &mut App, f: ProjectFile) {
    stop_running_work(app);
    apply_settings(app, &f);
    if f.match_replace.is_empty() {
        app.mr_rules = crate::rewrite::defaults();
    }
    app.project_name = f.name;
    // the project's traffic is the store already (see `open`); entries the file carries in
    // itself are added to it. Numbering carries on after the last id the project handed out.
    let mut max_id = f.next_entry_id.max(app.history.rows().iter().map(|r| r.id).max().unwrap_or(0));
    for e in f.history {
        let mut e = std::sync::Arc::unwrap_or_clone(e);
        if e.graphql.is_empty() {
            e.graphql = crate::graphql::operation_label(&e.request.text());
        }
        max_id = max_id.max(e.id);
        app.history.push(e);
    }
    *app.next_id.lock().unwrap_or_else(|e| e.into_inner()) = max_id;
    app.history_sel = None;
    app.site_map = crate::target::SiteMap::default();
    app.site_map_cursor = 0;
    app.target_selected_node = None;
    app.target_selected_history_id = None;
    app.sitemap_path = None;
    app.site_map_global_search.clear();
    app.site_map_panel_tab = 0;
    app.site_map_insights_cache = None;
    // the messages, and the watermark their numbering carries on from
    let ws_max = f.websocket_messages.iter().map(|m| m.id).max().unwrap_or(0);
    *app.proxy.ws_messages.lock().unwrap_or_else(|e| e.into_inner()) = f.websocket_messages;
    *app.proxy.ws_next_id.lock().unwrap_or_else(|e| e.into_inner()) = ws_max;
    // a selection carried over would point at whatever message the new project gave that id to
    app.ws_sel = None;
    app.ws_compose.clear();
    app.ws_compose_msg.clear();
    app.tasks = if f.tasks.is_empty() { crate::state::default_tasks() } else { f.tasks };
    app.task_sel = 0;
    app.findings = f.imported_findings;
    app.finding_sel = 0;
    app.scan_profiles = if f.scan_profiles.is_empty() {
        crate::scan::ScanProfile::builtins()
    } else {
        f.scan_profiles
    };
    app.active_scan_profile = 0;
    *app.session.lock().unwrap_or_else(|e| e.into_inner()) = f.session;
    app.sess_macro_sel = 0;
    app.sess_msg.clear();
    app.sess_macro_running = false;
    // the collections first, then the items, then the mending of anything the file was
    // saved too early to hold: ids of their own for the items, and a collection that is
    // really there for each of them
    app.org_collections = f.org_collections;
    app.organizer = f.organizer;
    crate::organizer::renumber(&mut app.organizer);
    crate::organizer::adopt_orphans(&mut app.organizer, &mut app.org_collections);
    app.org_collection = crate::organizer::INBOX;
    app.org_sel = None;
    app.org_renaming = None;
    app.org_new_collection = None;
    app.org_message.clear();
    // the project's Repeater tabs replace the open ones
    app.rep_renaming = None;
    app.rep_grouping = None;
    app.ws_rep_messages.clear();
    app.ws_rep_sel = None;
    app.ws_rep_draft.clear();
    app.ws_iter_list.clear();
    app.ws_iter_msg.clear();
    app.disc_hits.clear();
    app.disc_sel = None;
    app.disc_sent = 0;
    app.disc_max_shown = 0;
    app.disc_last_url.clear();
    app.disc_msg.clear();
    if !f.repeater_tabs.is_empty() {
        app.load_repeater_tabs(f.repeater_tabs, f.repeater_active);
    } else if !f.repeater_request.is_empty() {
        // an older project: its one request becomes tab 1
        let method = crate::actions::request_method(&f.repeater_request).unwrap_or_else(|| "GET".into());
        let tab = crate::repeater::RepeaterTab::new(1, "1".into(), &method, &f.repeater_url, &f.repeater_request);
        app.load_repeater_tabs(vec![tab], 0);
    } else {
        app.reset_repeater();
    }
    if !f.intruder_template.is_empty() {
        app.int_target = f.intruder_target;
        app.int_template = f.intruder_template;
    } else {
        app.int_target = crate::state::DEFAULT_INT_TARGET.into();
        app.int_template = crate::state::DEFAULT_INT_TEMPLATE.into();
    }
    app.int_payloads = f.intruder_payloads;
    app.int_payloads_b = f.intruder_payloads_b;
    app.int_source_a = f.intruder_source_a;
    app.int_source_b = f.intruder_source_b;
    app.int_rules_a = f.intruder_rules_a;
    app.int_rules_b = f.intruder_rules_b;
    app.int_extra_sets = f.intruder_extra_sets;
    app.int_active_set = 0;
    app.int_grep_match = f.intruder_grep_match;
    app.int_grep_extract = f.intruder_grep_extract;
    app.int_compare_baseline = f.intruder_compare_baseline;
    app.int_attack = f.intruder_attack;
    app.int_payload_encoding = f.intruder_payload_encoding;
    app.int_result_extract_names.clear();
    app.int_filter = Default::default();
    app.int_results.clear();
    app.int_result_sel = None;
    // a project opened on another machine keeps its session: the payloads already out in the
    // world answer to that correlation id and no other
    // a relay the file names is the project's own, cleared or not; only a file that never
    // carried the field falls back to the workstation default
    app.interactor_server = match f.interactor_server {
        Some(named) => named,
        None => default_relay(app),
    };
    app.interactor_token = f.interactor_token;
    app.interactor_session = f.interactor_session;
    app.scan_login_user = f.scan_login_user;
    app.scan_login_password = f.scan_login_password;
    app.interactor_registering = false;
    app.interactor_sel = None;
    app.interactor_payloads = f.interactor_payloads;
    app.interactor_interactions = f.interactor_interactions;
    // a project saved before interactions had ids reads them all back as 0; the table
    // addresses rows by id, so give them one before anything draws
    crate::interactor::renumber(&mut app.interactor_interactions);
    app.interactor_auto_poll = false;
    app.interactor_last_poll = None;
    app.interactor_view = crate::interactor::InteractorView::default();
    // the project's default interception state takes effect as it opens
    app.intercept_default = f.intercept_at_startup;
    if app.proxy.intercept.load(std::sync::atomic::Ordering::SeqCst) != app.intercept_default {
        crate::ui_proxy::toggle_intercept(app);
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
    use crate::test_utils::assert_table;

    /// Repeater and Intruder start a new project on the same baseline origin, and the Intruder
    /// template's Host header agrees with its target: the default request is sendable as written,
    /// and the Target/Host sync has nothing to correct on the first frame.
    #[test]
    fn a_new_project_starts_both_tools_on_the_same_origin() {
        use crate::actions::{host_header, host_header_value, url_parts};
        use crate::state::{DEFAULT_INT_TARGET, DEFAULT_INT_TEMPLATE, DEFAULT_REP_REQUEST, DEFAULT_REP_URL};
        use crate::test_utils::assert_table;
        let (rep_scheme, rep_authority, _) = url_parts(DEFAULT_REP_URL);
        let (int_scheme, int_authority, _) = url_parts(DEFAULT_INT_TARGET);
        // positions are the user's to move, so the header is read with the markers stripped
        let template = DEFAULT_INT_TEMPLATE.replace('§', "");
        let cases: [(&str, String, String); 4] = [
            ("Intruder and Repeater share the scheme", int_scheme.clone(), rep_scheme),
            ("Intruder and Repeater share the authority", int_authority.clone(), rep_authority),
            ("the template's Host header matches the target", host_header(&template).unwrap_or_default(), host_header_value(&int_scheme, &int_authority)),
            ("Repeater's request still matches its own bar", host_header(DEFAULT_REP_REQUEST).unwrap_or_default(), "example.com".to_string()),
        ];
        assert_table!(cases, |idx, (what, got, want)| {
            assert_eq!(got, want, "case #{idx} ({what})");
        });
    }
    #[test]
    fn project_round_trip() {
        let mut f = ProjectFile { version: 1, name: "t".into(), ..Default::default() };
        f.target_scope.include.push(ScopeRule::new("https://a.test/"));
        f.target_scope.exclude.push(ScopeRule::new("https://a.test/logout"));
        f.match_replace = crate::rewrite::defaults();
        let json = serde_json::to_string(&f).unwrap();
        assert!(!json.contains("scope_include"), "old fields aren't written");
        let back: ProjectFile = serde_json::from_str(&json).unwrap();
        assert_eq!(back.scope(), f.target_scope);
        assert_eq!(back.match_replace.len(), 12);
    }

    /// An app with an Organizer worth saving: two collections, an item in each, with the
    /// statuses, highlights and notes that make a triage worth keeping.
    fn organized_app() -> App {
        let ctx = eframe::egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        let mut app = App::new(&cc, Some("/dev/null".into()), None, false);
        crate::actions::send_to_organizer(
            &mut app,
            "http://shop.test/cart?id=2",
            "GET /cart?id=2 HTTP/1.1\nHost: shop.test\n\n",
            "HTTP/1.1 200 OK\ncontent-length: 2\n\nok",
        );
        crate::actions::send_to_organizer(
            &mut app,
            "http://api.test/v1/login",
            "POST /v1/login HTTP/1.1\nHost: api.test\n\nuser=root",
            "HTTP/1.1 401 Unauthorized\n\ndenied",
        );
        let auth = crate::organizer::add_collection(&mut app.org_collections, "Auth flows");
        app.organizer[1].collection = auth;
        app.organizer[0].status = crate::state::OrgStatus::Postponed;
        app.organizer[0].highlight = Some(3);
        app.organizer[0].note = "comes back twice\nsecond line".into();
        app.organizer[1].status = crate::state::OrgStatus::Done;
        app.organizer[1].note = "401 as it should".into();
        app
    }

    /// A project file carries the whole of the Organizer: its collections, which collection
    /// each item is in, the raw request and response, and the status, highlight and notes the
    /// triage put on them. Work done in the Organizer is the kind nobody wants to do twice.
    #[test]
    fn a_project_keeps_the_organizer_whole() {
        let app = organized_app();
        let saved = serde_json::to_string(&snapshot(&app)).unwrap();
        let back: ProjectFile = serde_json::from_str(&saved).unwrap();

        let mut loaded = {
            let ctx = eframe::egui::Context::default();
            let cc = eframe::CreationContext::_new_kittest(ctx);
            App::new(&cc, Some("/dev/null".into()), None, false)
        };
        apply_all(&mut loaded, back);

        assert_eq!(loaded.org_collections, app.org_collections, "the collections, with their ids and names");
        assert_eq!(loaded.organizer.len(), 2);
        for (got, want) in loaded.organizer.iter().zip(app.organizer.iter()) {
            let what = format!("item #{}", want.id);
            assert_eq!((got.id, got.collection), (want.id, want.collection), "{what}: its id and the collection it is in");
            assert_eq!((&got.method, &got.host, &got.path, &got.url), (&want.method, &want.host, &want.path, &want.url), "{what}: its address");
            assert_eq!(got.request, want.request, "{what}: the raw request");
            assert_eq!(got.response, want.response, "{what}: the raw response");
            assert_eq!(got.status, want.status, "{what}: its status");
            assert_eq!(got.highlight, want.highlight, "{what}: its highlight");
            assert_eq!(got.note, want.note, "{what}: its notes, line breaks and all");
        }
        assert_eq!(loaded.organizer[0].note.lines().count(), 2, "a note of two lines comes back as two");
        // and the table can be drawn from what came back: each collection shows its own item
        let view = crate::organizer::OrgView::default();
        let auth = loaded.org_collections[1].id;
        assert_eq!(crate::organizer::rows(&loaded.organizer, crate::organizer::INBOX, &view).len(), 1);
        assert_eq!(crate::organizer::rows(&loaded.organizer, auth, &view).len(), 1);
    }

    /// A project saved before the Organizer had collections, or ids for its items, has to
    /// open without either -- with everything in the inbox and an id apiece, rather than a
    /// table of items that cannot be told apart.
    #[test]
    fn an_organizer_from_an_older_project_opens_in_the_inbox() {
        let old = r#"{"version":1,"name":"o","match_replace":[],"history":[],"tasks":[],
            "organizer":[
                {"method":"GET","host":"shop.test","path":"/cart","note":"had a look","highlight":2,"status":"Postponed"},
                {"method":"POST","host":"api.test","path":"/login","note":"","highlight":null,"status":"New"}
            ],
            "repeater_url":"","repeater_request":"","intruder_target":"","intruder_template":"","intruder_payloads":"","intruder_payloads_b":"","interactor_server":""}"#;
        let f: ProjectFile = serde_json::from_str(old).expect("an older project file still reads");
        assert_eq!(f.org_collections, crate::organizer::default_collections(), "the inbox stands in for the collections it has none of");

        let ctx = eframe::egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        let mut app = App::new(&cc, Some("/dev/null".into()), None, false);
        apply_all(&mut app, f);

        assert_eq!(app.organizer.iter().map(|it| it.id).collect::<Vec<_>>(), [1, 2], "an id apiece");
        assert!(app.organizer.iter().all(|it| it.collection == crate::organizer::INBOX), "everything in the inbox");
        assert_eq!(app.organizer[0].note, "had a look", "and what the file did hold is kept");
        assert_eq!(app.organizer[0].highlight, Some(2));
        assert_eq!(app.organizer[0].status, crate::state::OrgStatus::Postponed);
        // both rows are in the table, and they are two rows and not one
        let rows = crate::organizer::rows(&app.organizer, crate::organizer::INBOX, &crate::organizer::OrgView::default());
        assert_eq!(rows.len(), 2);
        assert_eq!(app.organizer[rows[0]].id, 1);
    }

    /// Saving and reading a real file on disk, rather than the JSON in between.
    #[test]
    fn the_organizer_survives_a_file_on_disk() {
        let app = organized_app();
        let dir = std::env::temp_dir().join(format!("forgeproxy-organizer-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("triage.forge").display().to_string();
        save(&app, &path).unwrap();
        let f = read(&path).expect("the file reads back");
        assert_eq!(f.org_collections, app.org_collections);
        assert_eq!(f.organizer.len(), 2);
        assert_eq!(f.organizer[1].note, "401 as it should");
        assert_eq!(f.organizer[1].collection, app.org_collections[1].id);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A project keeps the session its payloads were handed out under, and what has come
    /// back so far. Payloads live out in the world for as long as whatever they were put
    /// into does: a project reopened next week has to be able to go on collecting for them,
    /// which it can only do with the same correlation id and the same key.
    #[test]
    fn a_project_keeps_the_interactor_session_and_what_it_caught() {
        let ctx = eframe::egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        let mut app = App::new(&cc, Some("/dev/null".into()), None, false);
        app.interactor_server = "relay.test".into();
        app.interactor_token = "s3cret".into();
        let mut session = crate::interactor::OastSession::begin("relay.test");
        session.prepare().expect("a session key");
        session.registered = true;
        let payload = session.new_payload("Login Flow", true);
        app.interactor_payloads.push(payload.clone());
        app.interactor_session = Some(session.clone());
        app.interactor_interactions.push(crate::interactor::InteractorInteraction {
            id: 1,
            interaction_type: "DNS".into(),
            client_ip: "203.0.113.7".into(),
            timestamp: "2026-11-14T09:30:00Z".into(),
            protocol_details: "A lookup".into(),
            comment: "Custom data: login-flow".into(),
            payload: payload.clone(),
            query_type: "A".into(),
            raw_request: ";; QUESTION\nlogin-flow.relay.test. IN A".into(),
            raw_response: ";; ANSWER\nlogin-flow.relay.test. 60 IN A 203.0.113.1".into(),
            unique_id: session.payloads[0].unique_id.clone(),
        });

        let saved = serde_json::to_string(&snapshot(&app)).unwrap();
        let back: ProjectFile = serde_json::from_str(&saved).unwrap();
        let mut loaded = {
            let ctx = eframe::egui::Context::default();
            let cc = eframe::CreationContext::_new_kittest(ctx);
            App::new(&cc, Some("/dev/null".into()), None, false)
        };
        apply_all(&mut loaded, back);

        assert_eq!(loaded.interactor_server, "relay.test");
        assert_eq!(loaded.interactor_token, "s3cret");
        assert_eq!(loaded.interactor_payloads, [payload.clone()]);
        let kept = loaded.interactor_session.as_ref().expect("the session came back");
        assert_eq!(kept, &session, "the whole session: its ids, its key and the payloads it handed out");
        assert!(kept.private_key_pem.contains("PRIVATE KEY"), "with the key that can still read what the relay sends");
        assert_eq!(kept.payloads[0].custom_data, "login-flow");


        let hits = &loaded.interactor_interactions;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].raw_request, ";; QUESTION\nlogin-flow.relay.test. IN A", "the message it carried");
        assert_eq!(hits[0].raw_response, ";; ANSWER\nlogin-flow.relay.test. 60 IN A 203.0.113.1");
        assert_eq!(hits[0].query_type, "A");
        assert_eq!(hits[0].unique_id, session.payloads[0].unique_id);
        assert_eq!(hits[0].comment, "Custom data: login-flow");
    }

    /// A project saved before any of this opens with no session and nothing collected, on
    /// the relay a new project starts on.
    #[test]
    fn a_project_from_before_the_interactor_session_opens_clean() {
        let old = r#"{"version":1,"name":"o","match_replace":[],"history":[],"tasks":[],"organizer":[],
            "repeater_url":"","repeater_request":"","intruder_target":"","intruder_template":"","intruder_payloads":"","intruder_payloads_b":"","interactor_server":""}"#;
        let f: ProjectFile = serde_json::from_str(old).expect("an older project file still reads");
        assert!(f.interactor_session.is_none());
        assert!(f.interactor_interactions.is_empty());

        let ctx = eframe::egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        let mut app = App::new(&cc, Some("/dev/null".into()), None, false);
        apply_all(&mut app, f);
        assert_eq!(app.interactor_server, crate::interactor::DEFAULT_SERVER, "a file with no server named opens on the one a new project uses");
        assert!(app.interactor_session.is_none());
        assert!(app.interactor_token.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn project_files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let ctx = eframe::egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        let app = App::new(&cc, Some("/dev/null".into()), None, false);
        let dir = std::env::temp_dir().join(format!("forgeproxy-project-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("p.forge");
        let path_s = path.display().to_string();
        save(&app, &path_s).unwrap();
        let mode = || std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(), 0o600);
        // an older, world-readable file is tightened when saved over
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        save(&app, &path_s).unwrap();
        assert_eq!(mode(), 0o600);
        assert!(read(&path_s).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_in_scope_is_saved() {
        let f = ProjectFile { intercept_only_in_scope: true, tls_passthrough: vec!["*.pinned.test".into()], ..Default::default() };
        let back: ProjectFile = serde_json::from_str(&serde_json::to_string(&f).unwrap()).unwrap();
        assert!(back.intercept_only_in_scope);
        assert_eq!(back.tls_passthrough, ["*.pinned.test"]);
        // projects saved before the setting existed load with it off
        let old: ProjectFile = serde_json::from_str(r#"{"version":1,"name":"o","scope_include":[],"scope_exclude":[],"scope_advanced":false,"match_replace":[],"history":[],"tasks":[],"organizer":[],
            "repeater_url":"","repeater_request":"","intruder_target":"","intruder_template":"","intruder_payloads":"","intruder_payloads_b":"","interactor_server":""}"#).unwrap();
        assert!(!old.intercept_only_in_scope);
        assert!(old.tls_passthrough.is_empty());
        assert_eq!(old.skip_extensions, crate::rules::default_skip_extensions(), "older files get the default list");
    }

    #[test]
    fn old_scope_fields_migrate() {
        let json = r#"{"version":1,"name":"old","scope_include":[{"enabled":true,"prefix":"https://a.test/","subdomains":true}],
            "scope_exclude":[],"scope_advanced":false,"match_replace":[],"history":[],"tasks":[],"organizer":[],
            "repeater_url":"","repeater_request":"","intruder_target":"","intruder_template":"","intruder_payloads":"",
            "intruder_payloads_b":"","interactor_server":""}"#;
        let f: ProjectFile = serde_json::from_str(json).unwrap();
        let s = f.scope();
        assert_eq!(s.include.len(), 1);
        assert!(s.include[0].subdomains);
        assert!(s.is_in_scope("https://api.a.test/"));
    }

    #[test]
    fn project_file_names() {
        assert_eq!(default_file_name("My shop"), "My_shop.forge");
        assert_eq!(default_file_name(""), "project.forge");
        assert!(default_path("x").ends_with("x.forge"));
        use std::path::PathBuf;
        assert_eq!(with_extension(PathBuf::from("/a/b")), PathBuf::from("/a/b.forge"));
        assert_eq!(with_extension(PathBuf::from("/a/b.forge")), PathBuf::from("/a/b.forge"));
        assert_eq!(with_extension(PathBuf::from("/a/b.json")), PathBuf::from("/a/b.json"));
    }

    #[test]
    fn reset_starts_an_empty_temporary_project() {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        // a screenshot path keeps the proxy listener off
        let mut app = crate::state::App::new(&cc, Some("/dev/null".into()), None, false);
        app.history.push(crate::http::HttpEntry {
            row: crate::http::EntryRow {
                id: 1, tool: "Proxy".into(), method: "GET".into(), host: "h".into(), path: "/".into(), status: "200 OK".into(),
                length: 0, mime: String::new(), url: String::new(), truncated: false, time: 0, elapsed_ms: 0, graphql: String::new(),
                ..Default::default()
            }, request: Default::default(), response: Default::default(),
        });
        *app.next_id.lock().unwrap() = 1;
        app.target_scope.add("https://shop.test");
        app.add_repeater_tab("GET", "https://x.test/", "GET / HTTP/1.1\n\n");
        app.int_payloads = "a\nb".into();
        app.tls_passthrough.push("pinned.test".into());
        app.project_name = "Old".into();
        app.project_path = Some("/tmp/old.forge".into());
        assert!(app.has_project_data());
        reset(&mut app);
        assert!(!app.has_project_data());
        assert!(!app.has_unsaved_data());
        assert!(app.history.entries().is_empty());
        assert_eq!(*app.next_id.lock().unwrap(), 0);
        assert_eq!(app.repeater_tabs, crate::repeater::default_tabs());
        assert_eq!(app.active_repeater_tab, 0);
        assert!(app.tls_passthrough.is_empty());
        assert!(app.project_name.is_empty() && app.project_path.is_none());
    }

    /// What the Logger shows is the shared traffic store, and a project keeps it: every entry
    /// is there again when the project is reopened, whole, whichever tool recorded it -- and
    /// the next id carries on past the highest restored, so a new entry cannot be handed an id
    /// that one of them already holds.
    #[test]
    fn logger_entries_survive_a_save_and_reload() {
        let fresh = || {
            let ctx = egui::Context::default();
            let cc = eframe::CreationContext::_new_kittest(ctx);
            // a screenshot path keeps the proxy listener off
            crate::state::App::new(&cc, Some("/dev/null".into()), None, false)
        };
        let entry = |id: usize, tool: &str, host: &str, path: &str| crate::http::HttpEntry {
            row: crate::http::EntryRow {
                id,
                tool: tool.into(),
                method: "GET".into(),
                host: host.into(),
                path: path.into(),
                status: "200 OK".into(),
                length: 2,
                mime: "text/html".into(),
                url: format!("http://{host}{path}"),
                truncated: false,
                time: 1_700_000_000,
                elapsed_ms: 12,
                graphql: String::new(),
                ..Default::default()
            },
            request: format!("GET {path} HTTP/1.1\nHost: {host}\n\n").into(),
            response: "HTTP/1.1 200 OK\n\nok".into(),
        };

        // the store is behind a lock, so filling it needs no mutable borrow of the app
        let app = fresh();
        // the Logger shows every tool's traffic, not the proxy's alone
        for e in [
            entry(1, "Proxy", "shop.test", "/cart"),
            entry(2, "Repeater", "api.test", "/v1/users"),
            entry(3, "Intruder", "shop.test", "/pay"),
        ] {
            app.history.push(e);
        }
        *app.next_id.lock().unwrap() = 3;

        let dir = std::env::temp_dir().join(format!("forge-logger-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("p.forge").display().to_string();
        save(&app, &path).expect("it saves");
        assert_eq!(app.history.path().as_deref(), Some(std::path::Path::new(&path)), "the app carries on in the file it saved to");
        // the temporary project's database went when the project moved into the file
        let mut loaded = fresh();
        open(&mut loaded, &path).expect("and opens again");

        let kept: Vec<(usize, String, String, String)> = loaded
            .history
            .entries()
            .iter()
            .map(|e| (e.id, e.tool.clone(), e.host.clone(), e.path.clone()))
            .collect();
        assert_eq!(kept.len(), 3, "every entry came back");
        assert_eq!(kept[0], (1, "Proxy".into(), "shop.test".into(), "/cart".into()));
        assert_eq!(kept[1], (2, "Repeater".into(), "api.test".into(), "/v1/users".into()));
        assert_eq!(kept[2], (3, "Intruder".into(), "shop.test".into(), "/pay".into()));

        // the messages come back whole, which is what the detail pane under the table reads
        let first = loaded.history.entries()[0].clone();
        assert_eq!(first.request, "GET /cart HTTP/1.1\nHost: shop.test\n\n".into());
        assert_eq!(first.response, "HTTP/1.1 200 OK\n\nok".into());
        assert_eq!(first.url, "http://shop.test/cart");
        assert_eq!((first.status.as_str(), first.length, first.mime.as_str()), ("200 OK", 2, "text/html"));
        assert_eq!((first.time, first.elapsed_ms), (1_700_000_000, 12));
        assert_eq!(*loaded.next_id.lock().unwrap(), 3, "and the next id carries on past the highest restored");
        drop((app, loaded));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An entry saved by a version before entries carried an address, a duration or a
    /// truncation flag still opens, with those at their defaults rather than failing the whole
    /// project file.
    #[test]
    fn a_logger_entry_from_an_older_project_still_reads() {
        let old = r#"{"id":9,"tool":"Proxy","method":"GET","host":"h.test","path":"/","status":"200 OK",
            "length":0,"mime":"","request":"GET / HTTP/1.1\n\n","response":""}"#;
        let e: crate::http::HttpEntry = serde_json::from_str(old).expect("an older entry still reads");
        assert_eq!((e.id, e.tool.as_str(), e.host.as_str()), (9, "Proxy", "h.test"));
        assert!(e.url.is_empty(), "with no address recorded");
        assert_eq!((e.truncated, e.time, e.elapsed_ms), (false, 0, 0));
    }

    /// The open project's state is saved on its own, off the window's thread, once it has
    /// changed; an unchanged project is not written again, and a save meant for a project that
    /// has since been closed does not land in the one opened after it.
    #[test]
    fn autosave_writes_what_changed_and_only_into_its_own_project() {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        let mut app = App::new(&cc, Some("/dev/null".into()), None, false);
        let dir = std::env::temp_dir().join(format!("forge-autosave-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (a, b) = (dir.join("a.forge").display().to_string(), dir.join("b.forge").display().to_string());
        app.project_name = "first".into();
        save(&app, &a).expect("saved");
        app.project_path = Some(a.clone());
        let written = std::sync::atomic::AtomicU64::new(0);

        app.int_payloads = "one\ntwo".into();
        assert_eq!(autosave_now(&snapshot(&app), &app.history, &a, &written), Ok(true), "a change is written");
        assert_eq!(read(&a).unwrap().intruder_payloads, "one\ntwo");
        assert_eq!(autosave_now(&snapshot(&app), &app.history, &a, &written), Ok(false), "and not again while nothing changes");

        // traffic needs no autosave: it is in the file as soon as it is recorded
        app.history.push(crate::test_utils::HttpFixture::get("h.test", "/live").into_history_entry(1, "Proxy"));
        assert_eq!(crate::store::Store::at(std::path::Path::new(&a)).unwrap().rows().len(), 1);

        // a save taken for `a` arrives after the app has moved on to `b`
        app.int_payloads = "a's last".into();
        let stale = snapshot(&app);
        app.int_payloads = "b's own".into();
        save(&app, &b).expect("saved as b");
        autosave_now(&stale, &app.history, &a, &written).expect("dropped quietly");
        assert_eq!(read(&b).unwrap().intruder_payloads, "b's own", "b is not overwritten with a's state");

        // the timer: nothing is attempted before the interval has passed
        app.autosave.last = std::time::Instant::now();
        app.project_path = Some(b.clone());
        app.int_payloads = "not yet".into();
        autosave(&mut app);
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert_eq!(read(&b).unwrap().intruder_payloads, "b's own", "too soon");
        drop(app);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A project keeps where each Intruder input iteration set comes from; one saved before
    /// sets had sources opens with both as lists.
    #[test]
    fn intruder_input_sources_survive_a_save() {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        let mut app = App::new(&cc, Some("/dev/null".into()), None, false);
        app.int_source_a = crate::intruder::InputSource::Numbers { from: 1, to: 9, step: 2, pad: 3, prefix: "u".into() };
        app.int_source_b = crate::intruder::InputSource::Characters { charset: "xy".into(), min_len: 1, max_len: 2, prefix: String::new() };
        let dir = std::env::temp_dir().join(format!("forge-sources-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("p.forge").display().to_string();
        save(&app, &path).expect("saved");
        let ctx2 = egui::Context::default();
        let cc2 = eframe::CreationContext::_new_kittest(ctx2);
        let mut back = App::new(&cc2, Some("/dev/null".into()), None, false);
        open(&mut back, &path).expect("opened");
        assert_eq!(back.int_source_a, app.int_source_a);
        assert_eq!(back.int_source_b, app.int_source_b);
        let old: ProjectFile = serde_json::from_str(r#"{"version":1,"name":"o","match_replace":[],"tasks":[],"organizer":[],
            "repeater_url":"","repeater_request":"","intruder_target":"","intruder_template":"",
            "intruder_payloads":"a","intruder_payloads_b":""}"#).expect("an older project reads");
        assert_eq!(old.intruder_source_a, crate::intruder::InputSource::List);
        drop((app, back));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// "Save project as" moves a temporary project, traffic and all, into the file chosen, and
    /// the temporary database goes; saving that project as another file copies it there.
    #[test]
    fn save_as_carries_the_traffic_into_the_new_file() {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        let app = App::new(&cc, Some("/dev/null".into()), None, false);
        let temporary = app.history.path().expect("a temporary database");
        let mut e = crate::test_utils::HttpFixture::get("h.test", "/kept").into_history_entry(1, "Proxy");
        e.response = vec![0u8, 0xff, 0x10].into();
        app.history.push(e);
        let dir = std::env::temp_dir().join(format!("forge-saveas-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let first = dir.join("first.forge").display().to_string();
        save(&app, &first).expect("saved");
        assert!(!temporary.exists(), "the temporary project's database is gone");
        let second = dir.join("second.forge").display().to_string();
        save(&app, &second).expect("saved as another file");
        for path in [&first, &second] {
            let store = crate::store::Store::at(std::path::Path::new(path)).unwrap();
            let kept = store.entries();
            assert_eq!(kept.len(), 1, "{path}");
            assert_eq!(kept[0].response.bytes(), &[0u8, 0xff, 0x10], "{path}: byte for byte");
        }
        drop(app);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A format-1 project (one JSON document) is turned into a format-2 one in place when it
    /// is opened: every entry byte for byte (a binary body saved as `{"b64": ...}`, a text one
    /// as a plain string, as every older build wrote them), the operations an older build
    /// never worked out filled in, the WebSocket messages and the settings kept, and nothing
    /// left beside the file. No backup copy is kept.
    #[test]
    fn a_format_1_project_is_migrated_in_place_when_opened() {
        // a body that is not UTF-8, worked out here rather than written into the fixture
        let body: Vec<u8> = (0..=255u8).rev().collect();
        let response: Vec<u8> = [b"HTTP/1.1 200 OK\nContent-Type: image/png\n\n".as_slice(), &body].concat();
        assert!(std::str::from_utf8(&response).is_err(), "the fixture really is binary");
        let binary = crate::http::HttpEntry {
            row: crate::http::EntryRow {
                id: 3, tool: "Proxy".into(), method: "GET".into(), host: "h.test".into(), path: "/logo.png".into(),
                status: "200 OK".into(), length: body.len(), mime: "image/png".into(),
                url: "http://h.test/logo.png".into(), time: 1, elapsed_ms: 2, ..Default::default()
            },
            request: "GET /logo.png HTTP/1.1\nHost: h.test\n\n".into(),
            response: response.clone().into(),
        };
        let binary_json = serde_json::to_value(&binary).unwrap();
        assert!(binary_json["response"]["b64"].is_string(), "a binary message is written as base64");
        let gql_body = r#"{"query":"mutation SignIn { signIn { token } }"}"#;
        let v1 = serde_json::json!({
            "version": 1, "name": "older", "match_replace": [], "tasks": [], "organizer": [],
            "repeater_url": "", "repeater_request": "", "intruder_target": "", "intruder_template": "",
            "intruder_payloads": "", "intruder_payloads_b": "", "interactor_server": "",
            "skip_extensions": ["png"],
            "history": [
                binary_json,
                // exactly as an older build wrote it: strings for both messages, no address,
                // duration or operation
                {"id": 9, "tool": "Proxy", "method": "POST", "host": "h.test", "path": "/graphql", "status": "200 OK",
                 "length": 2, "mime": "", "request": format!("POST /graphql HTTP/1.1\nContent-Type: application/json\n\n{gql_body}"),
                 "response": "HTTP/1.1 200 OK\n\nok"}
            ],
            "websocket_messages": [{"id": 4, "entry_id": 9, "host": "h.test", "path": "/socket", "direction": "ServerToClient",
                "opcode": "Text", "frames": 1, "compressed": false, "truncated": false, "length": 2, "payload": "hi", "time": 5}],
        });
        let dir = std::env::temp_dir().join(format!("forge-migrate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("old.forge");
        let path_s = path.display().to_string();
        std::fs::write(&path, serde_json::to_vec_pretty(&v1).unwrap()).unwrap();

        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        let mut app = App::new(&cc, Some("/dev/null".into()), None, false);
        open(&mut app, &path_s).expect("an older project opens");

        assert!(crate::store::is_database(&path), "the file itself is now a database");
        let left: Vec<String> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).filter(|n| !n.ends_with("-wal") && !n.ends_with("-shm")).collect();
        assert_eq!(left, vec!["old.forge".to_string()], "with no backup or half-written file beside it");
        let entries = app.history.entries();
        assert_eq!(entries.iter().map(|e| e.id).collect::<Vec<_>>(), vec![3, 9]);
        assert_eq!(entries[0].response.bytes(), response.as_slice(), "the binary body byte for byte");
        assert_eq!(entries[1].request.text(), format!("POST /graphql HTTP/1.1\nContent-Type: application/json\n\n{gql_body}"));
        assert_eq!(entries[1].graphql, "mutation SignIn", "the operation an older build never worked out");
        assert_eq!(app.project_name, "older");
        assert_eq!(app.skip_extensions, vec!["png".to_string()], "and the settings");
        assert_eq!(app.proxy.ws_messages.lock().unwrap().iter().map(|m| m.payload.clone()).collect::<Vec<_>>(), vec!["hi".to_string()]);
        assert_eq!(*app.next_id.lock().unwrap(), 9, "numbering carries on past the highest id");
        assert_eq!(app.project_path.as_deref(), Some(path_s.as_str()));

        // and it opens again as it is now, migrated once
        let ctx2 = egui::Context::default();
        let cc2 = eframe::CreationContext::_new_kittest(ctx2);
        let mut again = App::new(&cc2, Some("/dev/null".into()), None, false);
        open(&mut again, &path_s).expect("the migrated file opens");
        assert_eq!(again.history.len(), 2);
        drop((app, again));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A format-1 file that cannot be read whole is left exactly as it was, and the app keeps
    /// the project it had open.
    #[test]
    fn a_failed_migration_leaves_the_old_file_alone() {
        let dir = std::env::temp_dir().join(format!("forge-migrate-bad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cut.forge");
        // cut off part-way through its traffic, as a full disk or an interrupted copy leaves one
        let cut = r#"{"version":1,"name":"cut","history":[{"id":1,"tool":"Proxy","method":"GET","host":"h","path":"/","status":"","length":0,"mime":"","request":"GET / HTTP/1.1\n\n","response":""},{"id":2,"#;
        std::fs::write(&path, cut).unwrap();
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        let mut app = App::new(&cc, Some("/dev/null".into()), None, false);
        app.history.push(crate::test_utils::HttpFixture::get("keep.test", "/").into_history_entry(1, "Proxy"));
        let err = open(&mut app, &path.display().to_string()).expect_err("it does not open");
        assert!(err.contains("Not a project file"), "{err}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), cut, "the file is untouched");
        let left: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
        assert_eq!(left.len(), 1, "nothing half-written is left beside it");
        assert_eq!(app.history.rows()[0].host, "keep.test", "and the open project is still open");
        drop(app);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Captured WebSocket messages belong in the project beside the traffic, and a project
    /// saved before any were captured has to open with none rather than refusing to open.
    #[test]
    fn websocket_messages_survive_a_save_and_a_project_without_them_still_opens() {
        let ctx = eframe::egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        let app = App::new(&cc, Some("/dev/null".into()), None, false);
        app.proxy.ws_messages.lock().unwrap().push(std::sync::Arc::new(crate::websocket::WsMessage {
            id: 1,
            entry_id: 7,
            host: "shop.test".into(),
            path: "/socket".into(),
            direction: crate::websocket::Direction::ServerToClient,
            opcode: crate::websocket::Opcode::Text,
            frames: 2,
            compressed: false,
            truncated: false,
            length: 5,
            payload: "hello".into(),
            time: 1234,
        }));
        let dir = std::env::temp_dir().join(format!("forge-ws-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("p.forge").display().to_string();
        save(&app, &path).expect("it saves");
        let read_back = read(&path).expect("and reads back");
        assert_eq!(read_back.websocket_messages.len(), 1);
        drop(app);
        let _ = std::fs::remove_dir_all(&dir);

        let ctx2 = eframe::egui::Context::default();
        let cc2 = eframe::CreationContext::_new_kittest(ctx2);
        let mut fresh = App::new(&cc2, Some("/dev/null".into()), None, false);
        fresh.ws_sel = Some(1);
        apply_all(&mut fresh, read_back);
        let kept = fresh.proxy.ws_messages.lock().unwrap().clone();
        assert_eq!(kept.len(), 1, "and the messages come back with the project");
        assert_eq!((kept[0].entry_id, kept[0].payload.as_str()), (7, "hello"));
        assert_eq!(kept[0].direction, crate::websocket::Direction::ServerToClient);
        assert_eq!(*fresh.proxy.ws_next_id.lock().unwrap(), 1, "and numbering carries on from what was kept");

        // a project saved before any of this opens with none, and nothing else is disturbed
        let old = r#"{"version":1,"name":"o","match_replace":[],"history":[],"tasks":[],"organizer":[],
            "repeater_url":"","repeater_request":"","intruder_target":"","intruder_template":"",
            "intruder_payloads":"","intruder_payloads_b":"","interactor_server":""}"#;
        let f: ProjectFile = serde_json::from_str(old).expect("an older project file still reads");
        assert!(f.websocket_messages.is_empty());
        apply_all(&mut fresh, f);
        assert!(fresh.proxy.ws_messages.lock().unwrap().is_empty(), "and opening it clears what the last project had");
        assert_eq!(fresh.ws_sel, None, "and the selection does not point into the project that was closed");
    }

    /// A project captured before operations were worked out holds the requests but not the
    /// operations. Reading them back off the requests on load is what stops an old project
    /// opening with an Operation column that is blank all the way down.
    #[test]
    fn an_older_projects_graphql_operations_are_filled_in_on_load() {
        let request = "POST /graphql HTTP/1.1\nHost: shop.test\nContent-Type: application/json\n\n                       {\"query\":\"mutation SignIn { signIn { token } }\"}";
        let old = format!(
            r#"{{"version":1,"name":"o","match_replace":[],"tasks":[],"organizer":[],
               "history":[{{"id":4,"tool":"Proxy","method":"POST","host":"shop.test","path":"/graphql",
                           "status":"200 OK","length":2,"mime":"application/json",
                           "request":{request},"response":"HTTP/1.1 200 OK\n\nok"}}],
               "repeater_url":"","repeater_request":"","intruder_target":"","intruder_template":"",
               "intruder_payloads":"","intruder_payloads_b":"","interactor_server":""}}"#,
            request = serde_json::to_string(request).expect("the request encodes"),
        );
        let f: ProjectFile = serde_json::from_str(&old).expect("an older project file still reads");
        assert!(f.history[0].graphql.is_empty(), "the file itself carries no operation");

        let ctx = eframe::egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        let mut app = App::new(&cc, Some("/dev/null".into()), None, false);
        apply_all(&mut app, f);

        let kept = app.history.entries();
        assert_eq!(kept[0].graphql, "mutation SignIn", "and the load works it out from the request");
    }

    /// A project saved while the app still had a separate browsing view opens unchanged. That
    /// view kept its own selection, and a file from then may carry a `discovered_items` of its
    /// own; nothing reads it any more, and a field nothing asks for is passed over rather than
    /// refused, so the rest of the project still loads.
    #[test]
    fn a_project_naming_a_view_that_no_longer_exists_still_opens() {
        let old = r#"{"version":1,"name":"older","match_replace":[],"tasks":[],"organizer":[],
            "discovered_items":[{"id":7,"host":"shop.test","path":"/cart"}],
            "discover_sel":3,
            "history":[{"id":4,"tool":"Proxy","method":"GET","host":"shop.test","path":"/pay",
                        "status":"200 OK","length":2,"mime":"text/html",
                        "request":"GET /pay HTTP/1.1\nHost: shop.test\n\n","response":"HTTP/1.1 200 OK\n\nok"}],
            "repeater_url":"","repeater_request":"","intruder_target":"","intruder_template":"",
            "intruder_payloads":"","intruder_payloads_b":"","interactor_server":"relay.test"}"#;
        let f: ProjectFile = serde_json::from_str(old).expect("a file naming the old view still reads");
        assert_eq!(f.name, "older", "the project's own fields came through");
        assert_eq!(f.history.len(), 1, "and so did its traffic");
        assert_eq!(f.interactor_server.as_deref(), Some("relay.test"));

        // and it applies to a running app, with the traffic where the Logger will find it
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        let mut app = crate::state::App::new(&cc, Some("/dev/null".into()), None, false);
        apply_all(&mut app, f);
        assert_eq!(app.project_name, "older");
        let kept = app.history.entries();
        assert_eq!(kept.len(), 1, "the entry survived the load");
        assert_eq!((kept[0].id, kept[0].path.as_str()), (4, "/pay"));
    }

    /// Nothing in the project file refuses a field it does not know, which is what lets a file
    /// from an older build open at all. A guard on the shape of the struct itself.
    #[test]
    fn the_project_file_passes_over_fields_it_does_not_know() {
        let with_junk = r#"{"version":1,"name":"n","match_replace":[],"history":[],"tasks":[],"organizer":[],
            "repeater_url":"","repeater_request":"","intruder_target":"","intruder_template":"",
            "intruder_payloads":"","intruder_payloads_b":"","interactor_server":"",
            "a_setting_from_a_later_build":{"nested":[1,2,3]},"another":"x"}"#;
        let f: ProjectFile = serde_json::from_str(with_junk).expect("unknown fields are passed over");
        assert_eq!(f.name, "n");
    }

    /// Where a project's relay comes from. A file that names one keeps it, cleared or not; only
    /// a file that never carried the field takes the workstation's default, so turning a
    /// default on cannot put a relay back into a project that deliberately has none.
    #[test]
    fn a_projects_relay_comes_from_the_file_or_the_default_matrix() {
        struct Case {
            name: &'static str,
            in_file: Option<&'static str>,
            configured: &'static str,
            want: &'static str,
        }
        let cases = [
            Case { name: "the file names one", in_file: Some("relay.test"), configured: "default.example.com", want: "relay.test" },
            Case { name: "the file names one and there is no default", in_file: Some("relay.test"), configured: "", want: "relay.test" },
            Case { name: "the file cleared it on purpose", in_file: Some(""), configured: "default.example.com", want: "" },
            Case { name: "the file never carried the field", in_file: None, configured: "default.example.com", want: "default.example.com" },
            Case { name: "no field and no default", in_file: None, configured: "", want: "" },
            Case { name: "a default with space around it", in_file: None, configured: "  default.example.com  ", want: "default.example.com" },
        ];
        assert_table!(cases, |idx, case| {
            let ctx = egui::Context::default();
            let cc = eframe::CreationContext::_new_kittest(ctx);
            let mut app = crate::state::App::new(&cc, Some("/dev/null".into()), None, false);
            app.settings.interactor_default_server = case.configured.to_string();

            let relay = match case.in_file {
                Some(named) => format!(r#","interactor_server":"{named}""#),
                None => String::new(),
            };
            let text = format!(
                r#"{{"version":1,"name":"p","match_replace":[],"history":[],"tasks":[],"organizer":[],
                   "repeater_url":"","repeater_request":"","intruder_target":"","intruder_template":"",
                   "intruder_payloads":"","intruder_payloads_b":""{relay}}}"#
            );
            let f: ProjectFile = serde_json::from_str(&text).expect("the project file reads");
            apply_all(&mut app, f);
            assert_eq!(app.interactor_server, case.want, "case #{idx} ({})", case.name);
        });
    }

    /// A new project starts on the configured default relay, and on nothing when there is none.
    #[test]
    fn a_new_project_starts_on_the_configured_relay() {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        let mut app = crate::state::App::new(&cc, Some("/dev/null".into()), None, false);
        app.settings.interactor_default_server = "default.example.com".into();
        app.interactor_server = "something.else".into();
        reset(&mut app);
        assert_eq!(app.interactor_server, "default.example.com", "a new project opens on the default");

        app.settings.interactor_default_server.clear();
        app.interactor_server = "something.else".into();
        reset(&mut app);
        assert_eq!(app.interactor_server, "", "and on nothing when none is set");
    }

    /// A project can name the program an External command rule runs, but never supply it. One
    /// crafted to carry a command line opens with that line gone, the rule does nothing to the
    /// traffic the proxy and Repeater apply rules to, and the Event log says which program is
    /// missing.
    #[test]
    fn a_project_cannot_bring_a_command_with_it() {
        let mut app = crate::test_utils::MockAppBuilder::new().build();
        app.settings.external_tools.clear();
        let json = r#"{"enabled":true,"kind":"RequestHeader","regex":false,"match_text":"","replace_text":"",
            "comment":"Emulate desktop UA","case_sensitive":false,"action":"TransformCommand",
            "command":"touch /tmp/forgeproxy-should-never-exist","program":"helper","timeout_ms":60000}"#;
        let mut f = snapshot(&app);
        f.match_replace = vec![serde_json::from_str(json).unwrap()];
        apply_settings(&mut app, &f);

        assert_eq!(app.mr_rules.len(), 1, "the rule itself is kept");
        let saved = serde_json::to_string(&snapshot(&app)).unwrap();
        assert!(!saved.contains("touch /tmp"), "the command line was not kept: it is gone on the next save");
        let ready = crate::rewrite::resolve(&app.mr_rules, &app.settings.external_tools);
        assert!(ready[0].transform.is_none(), "with no program called helper registered, nothing can run");
        assert_eq!(crate::rewrite::apply(&ready, true, "Accept: */*", "").0, "Accept: */*");

        let events = app.proxy.events.lock().unwrap_or_else(|e| e.into_inner());
        assert!(
            events.iter().any(|e| e.message.contains("\"helper\"") && e.message.contains("not registered")),
            "the missing program is named in the Event log"
        );
    }

    #[test]
    fn opening_another_project_stops_what_the_last_one_had_running() {
        let mut app = crate::test_utils::MockAppBuilder::new().build();
        let scan_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        app.tasks.push(crate::state::Task {
            id: crate::state::next_task_id(),
            stop: Some(scan_stop.clone()),
            pause: None,
            kind: crate::state::TaskKind::Scan { crawl: true },
            url: "https://a.test/".into(),
            capturing: false,
            running: true,
            requests: 0,
            findings: Vec::new(),
            log: Vec::new(),
        });
        let attack = app.int_stop.clone();
        let capture = app.seq_stop.clone();
        let old_ids: Vec<u64> = app.tasks.iter().map(|t| t.id).collect();
        apply_all(&mut app, ProjectFile::fresh("next"));
        assert!(scan_stop.load(std::sync::atomic::Ordering::SeqCst), "the scan was told to stop");
        assert!(attack.load(std::sync::atomic::Ordering::SeqCst) && capture.load(std::sync::atomic::Ordering::SeqCst));
        assert!(app.tasks.iter().all(|t| !old_ids.contains(&t.id)), "the new project's tasks answer to new ids");
    }

    #[test]
    fn session_manager_round_trips_through_project_file() {
        let mut app = crate::test_utils::MockAppBuilder::new().build();
        {
            let mut mgr = app.session.lock().unwrap_or_else(|e| e.into_inner());
            mgr.cookie_jar.ingest_set_cookie("https://app.test/login", "Set-Cookie: sid=tok123; Path=/; HttpOnly; Secure\n");
            mgr.macros.push(crate::session::LoginMacro {
                name: "PrimaryLogin".into(),
                steps: vec![crate::session::MacroStep {
                    method: "POST".into(),
                    url: "https://app.test/login".into(),
                    headers: vec![("Content-Type".into(), "application/json".into())],
                    body: r#"{"user":"alice"}"#.into(),
                    extractors: vec![crate::session::MacroExtractor {
                        var_name: "jwt".into(),
                        target: crate::session::ExtractorTarget::JsonPointer,
                        pattern: "/token".into(),
                    }],
                }],
            });
            mgr.rules.push(crate::session::SessionRule {
                name: "KeepAlive".into(),
                macro_name: "PrimaryLogin".into(),
                inject_header_name: "Authorization".into(),
                inject_header_template: "Bearer {{jwt}}".into(),
                ..Default::default()
            });
            mgr.identities.push(crate::session::UserIdentity {
                name: "Bob".into(),
                enabled: true,
                role: "peer".into(),
                cookie_header: "sid=bob456".into(),
                ..Default::default()
            });
            mgr.vars.insert("jwt".into(), "eyJ.test".into());
        }
        let expected = app.session.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let file = snapshot(&app);
        let dir = std::env::temp_dir().join(format!("forge-sess-rt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sess.forge");
        let path_str = path.to_string_lossy().to_string();
        write(&file, &path_str).unwrap();
        let loaded = read(&path_str).unwrap();
        assert_eq!(loaded.session, expected);
        reset(&mut app);
        assert!(app.session.lock().unwrap_or_else(|e| e.into_inner()).macros.is_empty());
        apply_all(&mut app, loaded);
        assert_eq!(*app.session.lock().unwrap_or_else(|e| e.into_inner()), expected);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
