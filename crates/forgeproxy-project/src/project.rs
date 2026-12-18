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
    #[serde(default)]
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
    /// Project-scoped session handling (cookie jar, login macros, session rules, user identities).
    #[serde(default)]
    pub session: crate::session::SessionManager,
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
pub const FORMAT: u32 = 2;

/// How often the open project's state is saved on its own. Its traffic needs no saving: each
/// entry is written to the project file as it is recorded.
pub const AUTOSAVE_EVERY: std::time::Duration = std::time::Duration::from_secs(30);

/// Autosave's bookkeeping: when it last looked, and a fingerprint of what it last wrote.
pub struct Autosave {
    pub last: std::time::Instant,
    pub written: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl Default for Autosave {
    fn default() -> Self {
        Autosave { last: std::time::Instant::now(), written: Default::default() }
    }
}

/// Write `file` into the project at `path` unless it is what was written last; `written` keeps
/// the fingerprint of the last write. Returns whether anything was written.
pub fn autosave_now(file: &ProjectFile, store: &crate::store::Store, path: &str, written: &std::sync::atomic::AtomicU64) -> Result<bool, String> {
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
    let (meta, ws) = meta_parts(file)?;
    let mut w = crate::store::ProjectWriter::create(p, fresh)?;
    for e in &file.history {
        w.add(e)?;
    }
    for run in &file.tool_runs {
        w.add_tool_run(run)?;
    }
    w.finish(&meta, &ws)
}

/// The largest format-1 (JSON) file read (4 GiB): a sanity bound on what is surely not a
/// project, far above anything a save produced, so a project that could be saved can always
/// be opened.
const MAX_PROJECT_BYTES: u64 = 4 * 1024 * 1024 * 1024;

fn check_version(version: u32, path: &std::path::Path) -> Result<(), String> {
    if version > FORMAT {
        return Err(format!(
            "Cannot open {}: project format version {version} is newer than this version of ForgeProxy supports (format {FORMAT}). Please upgrade ForgeProxy.",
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

        let _ = std::fs::remove_dir_all(&dir);
    }
}

