//! Application state: the tab set, data types, and the App struct used by every screen.

use crate::store::History;
use crate::intruder::AttackType;
use crate::rewrite;
use crate::rules;
use crate::scan::Finding;
use crate::theme::{self, ThemeMode, Palette};
use eframe::egui;
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};

/// Maximum Intruder result rows retained in RAM before seamlessly switching the results table to
/// SQLite-paged queries (`Store::query_intruder_results_page`).
pub const MAX_IN_MEMORY_INT_RESULTS: usize = 2_000;

pub type FileSignature = (String, Option<(u64, Option<std::time::SystemTime>)>);

/// Cached result of `actions::attack_problem` so Intruder's Configure view and the command
/// palette do not re-read wordlist files from disk or execute Rhai generator scripts at 60 Hz.
#[derive(Clone, Debug, Default)]
pub struct AttackProblemCache {
    pub input_sig: u64,
    pub file_sigs: Vec<FileSignature>,
    pub checked_at: Option<std::time::Instant>,
    pub result: Option<String>,
    pub evaluations: u64,
}

/// Small cached page of SQLite-backed Intruder rows for the visible scroll viewport.
#[derive(Clone, Debug, Default)]
pub struct IntruderPageCache {
    pub rev: u64,
    pub attack_id: u64,
    pub filter: crate::intruder::IntruderFilter,
    pub sort_col: Option<crate::intruder::IntruderSortColumn>,
    pub sort_desc: bool,
    pub offset: usize,
    pub limit: usize,
    pub total: usize,
    pub rows: Vec<IntResult>,
}

impl IntruderPageCache {
    pub fn clear(&mut self) {
        self.rev = u64::MAX;
        self.attack_id = 0;
        self.offset = 0;
        self.limit = 0;
        self.total = 0;
        self.rows.clear();
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Tab {
    Dashboard, Target, Proxy, Intruder, Repeater, Interactor, Sequencer,
    Decoder, Comparer, Organizer, Automation,
}
impl Copy for Tab {}

impl Tab {
    pub const ALL: [Tab; 11] = [
        Tab::Dashboard, Tab::Target, Tab::Proxy, Tab::Intruder, Tab::Repeater, Tab::Interactor,
        Tab::Sequencer, Tab::Decoder, Tab::Comparer, Tab::Organizer, Tab::Automation,
    ];
    pub fn label(&self) -> &'static str {
        match self {
            Tab::Dashboard => "Dashboard", Tab::Target => "Target", Tab::Proxy => "Proxy",
            Tab::Intruder => "Intruder", Tab::Repeater => "Repeater", Tab::Interactor => "Interactor",
            Tab::Sequencer => "Sequencer", Tab::Decoder => "Decoder", Tab::Comparer => "Comparer",
            Tab::Organizer => "Organizer", Tab::Automation => "Automation",
        }
    }

    /// How the navigation rail groups the tools. `Dashboard` is pinned on its own above these,
    /// so it is deliberately absent here; every other tab appears exactly once, which
    /// [`Tab::ALL`] and this list are checked against in the tests.
    pub const GROUPS: [(&'static str, &'static [Tab]); 3] = [
        ("TRAFFIC", &[Tab::Proxy, Tab::Target]),
        ("TESTING", &[Tab::Repeater, Tab::Intruder, Tab::Interactor, Tab::Sequencer]),
        ("TOOLS", &[Tab::Decoder, Tab::Comparer, Tab::Organizer, Tab::Automation]),
    ];

    /// The drawn glyph the rail identifies this tool by, which is all there is to go on once
    /// the rail is collapsed to icons.
    pub fn icon(&self) -> theme::ToolIcon {
        use theme::ToolIcon as I;
        match self {
            Tab::Dashboard => I::Dashboard,
            Tab::Target => I::Target,
            Tab::Proxy => I::Proxy,
            Tab::Intruder => I::Intruder,
            Tab::Repeater => I::Repeater,
            Tab::Interactor => I::Interactor,
            Tab::Sequencer => I::Sequencer,
            Tab::Decoder => I::Decoder,
            Tab::Comparer => I::Comparer,
            Tab::Organizer => I::Organizer,
            Tab::Automation => I::Automation,
        }
    }

    /// The sub-views this tool is divided into, in the order the segmented bar shows them, or
    /// an empty slice for a tool that has only one view.
    ///
    /// Four of the twelve tools have a second level, and each keeps its own index in `App`
    /// (`target_sub`, `proxy_sub`, `seq_sub`, `dec_view`). A tool with nothing here draws no
    /// bar at all, so its body starts at the top of the card and keeps that height.
    ///
    /// The Dashboard is not one of them. Its `task_sub` switches the views of a single scan
    /// card *inside* the body, several levels down, and belongs to that card rather than to
    /// the tool -- so the Dashboard's card header carries no bar either.
    pub fn sub_views(&self) -> &'static [&'static str] {
        match self {
            Tab::Dashboard => &["Overview", "Findings", "Tasks"],
            Tab::Target => &["Site map", "Scope", "Definitions", "Discovery"],
            Tab::Proxy => &["Intercept", "HTTP history", "WebSockets", "Match and replace", "Proxy settings"],
            Tab::Sequencer => &["Capture", "Manual load", "Analysis"],
            Tab::Decoder => &["Transform", "JWT Inspector"],
            _ => &[],
        }
    }
}

pub use crate::intruder::IntResult;
pub use crate::organizer::{OrgItem, OrgStatus};
pub use crate::settings::{
    DEFAULT_HTTP_TIMEOUT, DEFAULT_INT_TARGET, DEFAULT_INT_TEMPLATE, DEFAULT_INTERACTOR_POLL_SECS,
    DEFAULT_PROXY_READ_TIMEOUT, Overrides, SETTINGS_DEBOUNCE, Task, TaskKind, UserSettings,
    default_tasks, next_task_id,
};

#[derive(Clone)]
pub struct DecBlock {
    pub text: String,
    pub hex: bool,
    pub label: Option<String>,
}

/// Transient state for JWT signature verification, JSON editing, and re-signing.
/// Never persisted to `.forge` project files so shared secrets stay in memory only.
#[derive(Debug, Clone)]
pub struct JwtEditorState {
    pub secret: String,
    pub header_draft: String,
    pub payload_draft: String,
    /// Snapshot of the token string the JSON drafts were last synced from.
    pub draft_source: String,
    pub alg: crate::jwt::JwtAlg,
    /// Previous signing algorithm restored when toggling `alg: "none"` off.
    pub prev_alg: crate::jwt::JwtAlg,
    pub error: Option<String>,
}

impl Default for JwtEditorState {
    fn default() -> Self {
        Self {
            secret: String::new(),
            header_draft: String::new(),
            payload_draft: String::new(),
            draft_source: String::new(),
            alg: crate::jwt::JwtAlg::Hs256,
            prev_alg: crate::jwt::JwtAlg::Hs256,
            error: None,
        }
    }
}

/// Modal state opened from Repeater when a request or response contains a JWT.
#[derive(Debug, Clone)]
pub struct JwtModalState {
    pub title: String,
    pub token: String,
    pub editor: JwtEditorState,
    /// When `Some(tab_id)`, the modal offers "Apply to Request" for that Repeater tab.
    pub target_request_tab: Option<usize>,
}

/// Messages from background worker threads.
/// Pending prompt shown when a Scanner or Intruder task pauses on
/// `SessionRefreshError::InteractiveRequired`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReauthPrompt {
    pub reason: String,
    pub scan_task_id: Option<u64>,
    pub intruder_attack_id: Option<u64>,
}

pub enum Job {
    /// A Repeater response, for the tab with this id (which may have been closed since).
    Repeater {
        tab: usize,
        gen: u64,
        sent_method: String,
        sent_url: String,
        sent_request: String,
        result: crate::http::SendResult,
        elapsed_ms: u128,
    },
    /// One finished Intruder request; `attack` is the attack it belongs to.
    Intruder { attack: u64, result: IntResult },
    IntruderDone { attack: u64 },
    /// Progress of the task with this `Task::id` (which may belong to a project closed since).
    ScanProgress { task: u64, requests: usize, line: String },
    ScanDone { task: u64, findings: Vec<Finding> },
    SeqToken(u64, String),
    SeqMiss(u64, String),
    SeqDone(u64),
    InteractorPoll(Result<crate::interactor::PollRun, String>),
    /// A session registered in the background, ready for the interactions to come back to.
    InteractorSession(Result<crate::interactor::OastSession, String>),
    /// Result message and step trace from running a login macro asynchronously in Settings > Authentication.
    SessionMacroDone {
        msg: String,
        trace: Option<crate::session::MacroRunTrace>,
    },
    /// Result of an interactive "Sign in with Browser" capture.
    BrowserSignInDone(Result<crate::cdp::InteractiveAuthCapture, String>),
    /// A background Scanner or Intruder task paused because headless browser replay needs human auth.
    InteractiveReauthRequired {
        reason: String,
        scan_task_id: Option<u64>,
        intruder_attack_id: Option<u64>,
    },
    PlatformAuthTestDone(String),
    ScanLoginTestDone(String),
    /// Event from a standalone WebSocket Replay client connection (C12).
    WsReplay { conn_id: u64, event: crate::websocket::WsReplayEvent },
    /// Progress and completion of a WebSocket Iterator run (C12).
    WsIteratorProgress { run_id: u64, sent: usize },
    WsIteratorDone { run_id: u64 },
    /// Route-inventory content discovery events (C7).
    DiscoveryHit { run_id: u64, hit: crate::discovery::DiscoveryHit },
    DiscoveryProgress { run_id: u64, sent: usize, max: usize, last_url: String },
    DiscoveryDone { run_id: u64, error: Option<String> },
}

/// Source filter for the unified Findings workspace (`Dashboard > Findings` and `Findings` drawer).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum FindingSourceFilter {
    #[default]
    All,
    Imported,
    Task(u64),
}

/// Sort column for the unified Findings table.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum FindingSortCol {
    Name,
    HostPath,
    Point,
    #[default]
    Severity,
    Confidence,
    Status,
    Source,
}

/// Editable draft backing the "Add manual finding" modal dialog.
#[derive(Clone, Debug)]
pub struct ManualFindingDraft {
    pub name: String,
    pub cwe_input: String,
    pub severity: crate::scan::Severity,
    pub confidence: crate::scan::Confidence,
    pub scheme: String,
    pub host: String,
    pub method: String,
    pub path: String,
    pub point: String,
    pub detail: String,
    pub remediation: String,
    pub notes: String,
    pub request: String,
    pub response: String,
    pub entry_id: Option<usize>,
    pub error: String,
}

impl ManualFindingDraft {
    /// Blank manual finding draft with sensible defaults.
    pub fn blank() -> Self {
        Self {
            name: String::new(),
            cwe_input: String::new(),
            severity: crate::scan::Severity::Medium,
            confidence: crate::scan::Confidence::Firm,
            scheme: "https".into(),
            host: String::new(),
            method: "GET".into(),
            path: "/".into(),
            point: String::new(),
            detail: String::new(),
            remediation: String::new(),
            notes: String::new(),
            request: String::new(),
            response: String::new(),
            entry_id: None,
            error: String::new(),
        }
    }

    /// Draft pre-populated from a Proxy, Site Map, or Repeater HTTP exchange.
    pub fn from_exchange(
        url: &str,
        method: &str,
        request: &str,
        response: &str,
        entry_id: Option<usize>,
    ) -> Self {
        let (scheme, host, path) = crate::http::url_parts(url);
        let resolved_method = {
            let trimmed = method.trim();
            if !trimmed.is_empty() {
                trimmed.to_ascii_uppercase()
            } else {
                request
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().next())
                    .filter(|m| !m.is_empty() && m.bytes().all(|b| b.is_ascii_alphabetic()))
                    .map(|m| m.to_ascii_uppercase())
                    .unwrap_or_else(|| "GET".into())
            }
        };
        Self {
            scheme: if scheme.is_empty() { "https".into() } else { scheme },
            host,
            method: resolved_method,
            path,
            request: request.to_string(),
            response: response.to_string(),
            entry_id,
            ..Self::blank()
        }
    }
}

/// Tabs of the bottom drawer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DrawerTab {
    EventLog,
    Findings,
    Runs,
}

/// Pages of the Settings window.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SettingsPage {
    Proxy,
    Scanner,
    Tools,
    Network,
    Authentication,
    Display,
    Hotkeys,
}

pub use crate::upstream::{ProtocolSettings, UpstreamProxyConfig, UpstreamProxyType};

/// Dialogs reachable from the Project menu.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ProjectDialog {
    New,
    Open,
    SaveAs,
    LoadConfig,
}

/// What a new project starts with in Repeater and Intruder.
pub use crate::http::DEFAULT_REP_URL;

/// Runtime flags for one additional proxy listener in `settings.extra_listeners`.
#[derive(Clone, Debug)]
pub struct ExtraListenerRuntime {
    pub id: u64,
    pub running: Arc<std::sync::atomic::AtomicBool>,
    pub stop: Arc<std::sync::atomic::AtomicBool>,
    pub error: String,
}

impl ExtraListenerRuntime {
    pub fn new(id: u64) -> Self {
        ExtraListenerRuntime {
            id,
            running: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            stop: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            error: String::new(),
        }
    }
}

/// Channel sender for background worker [`Job`]s that immediately wakes the UI thread
/// via its repaint callback whenever a message is delivered.
#[derive(Clone)]
pub struct JobSender {
    tx: Sender<Job>,
    wake: Arc<dyn Fn() + Send + Sync>,
}

impl JobSender {
    pub fn new(tx: Sender<Job>, wake: Arc<dyn Fn() + Send + Sync>) -> Self {
        Self { tx, wake }
    }

    #[allow(clippy::result_large_err)]
    pub fn send(&self, job: Job) -> Result<(), std::sync::mpsc::SendError<Job>> {
        let res = self.tx.send(job);
        if res.is_ok() {
            (self.wake)();
        }
        res
    }
}

/// Monotonic per-tool run counters preserved across project resets so late [`Job`]s
/// from a previous project are structurally guaranteed to be ignored.
#[derive(Clone, Copy, Debug, Default)]
pub struct WorkspaceRunIds {
    pub int_attack_id: u64,
    pub seq_run_id: u64,
    pub ws_rep_conn_id: u64,
    pub ws_iter_run_id: u64,
    pub disc_run_id: u64,
}

/// Session-wide application state that outlives any individual `.forge` project:
/// user preferences, shared proxy/store handles, CA state, shell chrome, and CLI overrides.
pub struct GlobalAppState {
    /// The user settings as they stood on the previous frame, to notice a change against.
    /// A change restarts the clock below, so a run of edits is written once, when it stops.
    pub settings_last_seen: UserSettings,
    /// When the user settings last changed, while they are still waiting to be written.
    pub settings_dirty_at: Option<std::time::Instant>,
    /// Set once when the settings could not be written, so the event log is told once rather
    /// than on every attempt for the rest of the run.
    pub settings_write_failed: bool,
    /// Theme, editor font size and timeouts, kept in settings.json across restarts. These are
    /// the global values; a project may override some of them (see `overrides` and `eff`).
    pub settings: UserSettings,
    /// Monotonic revision bumped whenever settings, overrides, or proxy config inputs change.
    pub config_rev: u64,
    /// `config_rev` for which `eff_cache` was last computed.
    pub eff_cache_rev: u64,
    /// Cached effective `UserSettings` (global `settings` + CLI theme + project `overrides`).
    pub eff_cache: UserSettings,
    /// `config_rev` last pushed into `proxy.config`.
    pub proxy_synced_rev: u64,
    /// `config_rev` last inspected by `flush_user_settings`.
    pub settings_saved_rev: u64,
    /// Bumped on every project reset/open to invalidate egui temp caches (`TrafficRows`, `DecRaw`).
    pub project_epoch: u64,

    pub tab: Tab,
    pub history: History,
    pub next_id: Arc<Mutex<usize>>,
    /// Logger's capture switch: while it is set, no tool records what it sends. Shared with
    /// the proxy's threads and with every background sender, so one toggle covers them all.
    pub capture_paused: Arc<std::sync::atomic::AtomicBool>,
    /// How many entries the store keeps, shared with every sender already running.
    pub entry_limit: Arc<std::sync::atomic::AtomicUsize>,
    /// Hold the capture once the store is full rather than dropping the oldest.
    pub pause_when_full: Arc<std::sync::atomic::AtomicBool>,
    pub tx: JobSender,
    pub rx: Receiver<Job>,
    /// Producer-driven UI wake callback (`ctx.request_repaint()`).
    pub repaint: Arc<dyn Fn() + Send + Sync>,

    // project dialogs & exit prompts (shell-scoped)
    pub project_dialog: Option<ProjectDialog>,
    pub project_file: String, // path field of the open dialog
    /// "Save Project Before Exiting?" is showing.
    pub show_exit_save_dialog: bool,
    /// Project > New project...: the "New project" choice (save to a file, or temporary).
    pub show_new_project_dialog: bool,
    /// Close without asking (chosen "Discard & Exit", saved, or screenshot mode).
    pub force_exit: bool,
    /// "Save Project" was chosen in the exit dialog: close once the save has worked.
    pub exit_after_save: bool,
    pub project_msg: String,
    /// Pending transient notifications drained into the toast overlay each frame.
    pub pending_toasts: Vec<(crate::theme::NoticeKind, String)>,

    // proxy listener & CA infrastructure
    pub proxy: crate::proxy::Shared,
    pub proxy_host: String,
    pub proxy_port: String,
    pub proxy_msg: String,
    pub extra_listeners: Vec<ExtraListenerRuntime>,
    /// Root CA (loaded or created at startup); None if that failed (see `ca_error`).
    pub ca: Option<Arc<crate::ca::CertificateAuthority>>,
    pub ca_error: Option<String>,
    /// Per-host TLS server configs signed by `ca` (rebuilt whenever the CA changes).
    pub tls_cache: Option<Arc<crate::ca::TlsConfigCache>>,
    /// Settings > Proxy: folder the CA certificate is exported to, and the last result.
    pub ca_export_dir: String,
    pub ca_msg: String,
    pub ca_confirm_regenerate: bool,
    pub event_log: crate::proxy::Events,

    // global tool execution defaults (persisted in UserSettings)
    /// Repeater: decompress gzip/deflate responses.
    pub rep_unpack: bool,
    pub rep_follow: bool,
    pub int_concurrency: usize,
    pub int_delay_ms: u64,
    /// "Update Host header to match target": send the target's host instead of the template's.
    pub int_update_host: bool,
    /// Sequencer live capture: requests sent at once.
    pub sequencer_threads: usize,

    // shell chrome, modals & global tool/script catalogs
    /// Inspector panel (Repeater, Intercept, HTTP history): shown, and how wide.
    pub inspector: crate::ui_inspector::InspectorState,
    pub show_settings: bool,
    pub settings_page: SettingsPage,
    /// Card the Settings window scrolls to once (deep links from the command palette).
    pub settings_focus: Option<&'static str>,
    /// Which registered program or pipeline the Automation tab has open for editing.
    pub automation_sel: crate::ui_automation::AutomationSel,
    /// What the Automation sidebar's search box holds: it narrows both of the lists under it
    /// and is a view of the session, not something registered, so it is never saved.
    pub automation_filter: String,
    /// A bundle chosen for import, waiting at the preview dialog for the user to look it over.
    /// `None` when no import is being considered.
    pub automation_import: Option<crate::ui_automation::ImportPreview>,
    /// Active Automation sub-view (`0` = External tools, `1` = Scripts).
    pub automation_subtab: u8,
    /// Currently selected script index in `settings.scripts`.
    pub script_sel: Option<usize>,
    /// Status banner message in the Script Manager (import/export/delete feedback).
    pub script_msg: String,
    /// Monotonic counter bumped whenever `settings.scripts` is edited so cached traffic
    /// filters rebuild immediately.
    pub script_revision: u64,
    /// Selected issue definition in Target > Definitions (static CWE catalog).
    pub issue_sel: usize,
    /// Settings > Authentication > Platform auth test widget state.
    pub pa_test_url: String,
    pub pa_test_msg: String,
    pub pa_test_running: bool,
    /// The shortcut editor is listening for the keys to give this action. While it is, the
    /// dispatch stands down: otherwise the keys being offered are swallowed by whatever they
    /// are currently bound to, and a shortcut already in use could never be moved.
    pub hotkey_capturing: Option<String>,
    pub show_palette: bool,
    pub palette_query: String,
    /// Highlighted row in the command palette.
    pub palette_sel: usize,
    /// Bottom drawer above the status bar: which tab is open, if any.
    pub drawer: Option<DrawerTab>,
    /// The navigation rail collapsed to icons by hand, with the `<<` button at its foot.
    pub rail_collapsed: bool,
    /// Whether the rail is showing as an overlay, which is the only way to reach it on a
    /// window too narrow to give it a column of its own. Closes on any navigation.
    pub rail_overlay: bool,
    /// "Find in message" was asked for: the pane in use opens its find bar this frame.
    pub find_in_message: bool,

    // one-off CLI startup overrides: honored for this session without overwriting settings.json
    pub cli_proxy_host: Option<String>,
    pub cli_proxy_port: Option<String>,
    pub cli_theme: Option<ThemeMode>,

    // screenshot driver
    pub shot_path: Option<String>,
    pub frame: u64,
    pub shot_requested: bool,
}

/// Project-scoped workspace state.
///
/// Every field here belongs strictly to the currently open project. `project_app::reset()`
/// and `project_app::apply_all()` replace this struct wholesale via
/// [`ProjectWorkspaceState::fresh`], making cross-project state isolation structurally
/// exhaustive at compile time.
pub struct ProjectWorkspaceState {
    /// Per-project overrides of `settings`, saved in the project file.
    pub overrides: Overrides,
    pub project_name: String,
    pub project_path: Option<String>, // None = temporary project
    /// When the open project's state was last offered to autosave, and what it was then.
    pub autosave: crate::project::Autosave,

    // proxy (project-scoped)
    pub held_edit: String,
    /// The held request whose text `held_edit` holds (None: nothing loaded).
    pub held_loaded: Option<u64>,
    pub mr_sel: Option<usize>,
    pub proxy_sub: u8,
    /// Proxy > WebSockets: the captured message the payload pane is showing, by its id.
    pub ws_sel: Option<usize>,
    /// Proxy > WebSockets: the message being composed, and whether it goes as text or as bytes.
    pub ws_compose: String,
    pub ws_compose_binary: bool,
    /// What the composer has to say about the last attempt, shown beside it.
    pub ws_compose_msg: String,
    pub mr_rules: Vec<rewrite::Rule>,
    /// Proxy interception state a project starts with (saved in the project file).
    pub intercept_default: bool,
    /// Proxy > Intercept "Only in scope": hold only requests inside Target > Scope.
    pub intercept_only_in_scope: bool,
    /// Hosts whose HTTPS is never decrypted (certificate pinning etc.): "host" or "*.domain".
    pub tls_passthrough: Vec<String>,
    /// Request interception rule: requests for files with these extensions aren't held.
    pub skip_extensions: Vec<String>,
    /// Settings > Proxy > Skipped file extensions: the new-extension field and selected row.
    pub skip_extensions_new: String,
    pub skip_extensions_sel: Option<usize>,
    /// Settings > Proxy > TLS pass-through: the pattern being typed, and the selected row.
    pub tls_passthrough_new: String,
    pub tls_passthrough_sel: Option<usize>,

    // target
    pub target_sub: u8,
    pub target_scope: crate::scope::TargetScope,
    /// The site map tree, rebuilt lazily from history (see [`crate::actions::sync_site_map`]).
    pub site_map: crate::target::SiteMap,
    /// How many history entries have already been filed into `site_map`.
    pub site_map_cursor: usize,
    /// Last history entry id observed by passive Proxy session sync.
    pub proxy_sync_cursor: usize,
    /// Per-origin baseline response samples already filed in `site_map`.
    pub site_map_baselines: std::collections::HashMap<String, Vec<crate::actions::ResponseSample>>,
    /// Site map filter bar: show only what the target scope covers.
    pub site_map_scope_only: bool,
    /// Site map filter bar: plain-text search over node names and URLs.
    pub site_map_search: String,
    /// The site map's filter expression (see `filter.rs`), over the requests listed beside the tree.
    pub site_map_expression: String,
    pub site_map_expression_search: crate::history::BackgroundHits,
    /// Unified Site map filter bar mode: true edits `site_map_expression`, false edits search.
    pub site_map_expr_mode: bool,
    /// When `site_map_expr_mode` is false, search request/response headers & bodies across all traffic.
    pub site_map_search_messages: bool,
    /// Global text search across ALL captured requests and responses (C8).
    pub site_map_global_search: String,
    pub site_map_global_hits: crate::history::BackgroundHits,
    /// Right-pane view in Target > Site map: 0 = Requests, 1 = Branch insights (C8).
    pub site_map_panel_tab: u8,
    /// Cached per-branch insights keyed by `(branch_url, history_rev, findings_rev)`.
    pub site_map_insights_cache: Option<(String, u64, u64, crate::target::BranchInsights)>,
    /// The site map node (its `full_url`) whose requests are shown, if any.
    pub target_selected_node: Option<String>,
    /// The history id open in the site map's request/response viewer, if any.
    pub target_selected_history_id: Option<usize>,
    /// Selected scope rule: (in the exclude list, index).
    pub scope_sel: Option<(bool, usize)>,
    // Target > Discovery (C7)
    pub disc_base_url: String,
    pub disc_source: crate::intruder::InputSource,
    pub disc_list: String,
    pub disc_include_sitemap: bool,
    pub disc_extensions: String,
    pub disc_max_depth: usize,
    pub disc_max_requests: usize,
    pub disc_concurrency: usize,
    pub disc_delay_ms: u64,
    pub disc_respect_scope: bool,
    pub disc_running: bool,
    pub disc_run_id: u64,
    pub disc_stop: Arc<std::sync::atomic::AtomicBool>,
    pub disc_sent: usize,
    pub disc_max_shown: usize,
    pub disc_last_url: String,
    pub disc_msg: String,
    pub disc_hits: Vec<crate::discovery::DiscoveryHit>,
    pub disc_sel: Option<usize>,

    // repeater: never empty; `active_repeater_tab` always indexes it (see crate::repeater)
    pub repeater_tabs: Vec<crate::repeater::RepeaterTab>,
    pub active_repeater_tab: usize,
    /// The last tab id handed out (ids are never reused).
    pub next_repeater_id: usize,
    /// The tab being renamed in the tab strip, and the name typed so far.
    pub rep_renaming: Option<(usize, String)>,
    /// The tab being assigned to a new group in the tab strip, and the group name typed so far.
    pub rep_grouping: Option<(usize, String)>,
    /// False = HTTP Repeater tabs; True = WebSocket Replay & WS Iterator (C12).
    pub rep_ws_mode: bool,
    pub ws_rep_url: String,
    pub ws_rep_headers: String,
    pub ws_rep_connected: bool,
    pub ws_rep_connecting: bool,
    pub ws_rep_status: String,
    pub ws_rep_conn_id: u64,
    pub ws_rep_handle: Option<crate::websocket::WsClientHandle>,
    pub ws_rep_messages: Vec<crate::websocket::WsReplayMsg>,
    pub ws_rep_sel: Option<usize>,
    pub ws_rep_draft: String,
    pub ws_rep_binary: bool,
    pub ws_iter_source: crate::intruder::InputSource,
    pub ws_iter_list: String,
    pub ws_iter_delay_ms: u64,
    pub ws_iter_running: bool,
    pub ws_iter_run_id: u64,
    pub ws_iter_stop: Arc<std::sync::atomic::AtomicBool>,
    pub ws_iter_sent: usize,
    pub ws_iter_total: usize,
    pub ws_iter_msg: String,

    // intruder
    pub int_target: String,
    pub int_template: String,
    pub int_payloads: String,
    pub int_payloads_b: String,
    pub int_source_a: crate::intruder::InputSource,
    pub int_source_b: crate::intruder::InputSource,
    pub int_rules_a: Vec<crate::intruder::ProcessingRule>,
    pub int_rules_b: Vec<crate::intruder::ProcessingRule>,
    pub int_extra_sets: Vec<crate::intruder::PayloadSetConfig>,
    pub int_active_set: usize,
    pub int_new_rule_kind: usize,
    pub int_new_rule_arg1: String,
    pub int_new_rule_arg2: String,
    pub int_grep_match: Vec<crate::intruder::GrepMatchRule>,
    pub int_new_grep_label: String,
    pub int_new_grep_pattern: String,
    pub int_new_grep_regex: bool,
    pub int_new_grep_case: bool,
    pub int_grep_extract: Vec<crate::intruder::GrepExtractRule>,
    pub int_new_extract_name: String,
    pub int_new_extract_pattern: String,
    pub int_compare_baseline: bool,
    pub int_result_extract_names: Vec<String>,
    pub int_filter: crate::intruder::IntruderFilter,
    pub int_attack: AttackType,
    pub int_results: Vec<IntResult>,
    pub int_running: bool,
    pub int_total: usize,
    pub int_done: usize,
    pub int_errors: usize,
    pub int_store_backed: bool,
    pub int_page_cache: IntruderPageCache,
    pub int_problem_cache: Mutex<AttackProblemCache>,
    pub int_attack_id: u64,
    pub int_stop: Arc<std::sync::atomic::AtomicBool>,
    pub int_pause: Arc<std::sync::atomic::AtomicBool>,
    pub show_attack: bool,
    pub int_payload_encoding: crate::intruder::PayloadEncoding,
    pub int_msg: String,
    pub int_sel: Option<(usize, usize)>,
    pub int_result_sel: Option<usize>,
    pub int_sort: crate::intruder::IntruderSort,

    // sequencer
    pub seq_sub: u8,
    pub seq_template: String,
    pub seq_origin: String,
    pub seq_location: crate::sequencer::TokenLocation,
    pub seq_format: crate::sequencer::TokenFormat,
    pub seq_target_samples: usize,
    pub seq_samples: Vec<String>,
    pub seq_running: bool,
    pub seq_run_id: u64,
    pub seq_stop: Arc<std::sync::atomic::AtomicBool>,
    pub seq_paste: String,
    pub seq_message: String,
    pub seq_analysis: Option<crate::sequencer::SequencerAnalysis>,

    // decoder & JWT
    pub dec_blocks: Vec<DecBlock>,
    pub dec_raw: Vec<Vec<u8>>,
    pub dec_error: Option<(usize, String)>,
    pub dec_hex_input: String,
    pub dec_hex_error: Option<String>,
    pub dec_view: u8,
    pub decoder_pending_delete: Option<usize>,
    pub dec_hmac_key: String,
    pub jwt_input: String,
    pub jwt_editor: JwtEditorState,
    pub jwt_modal: Option<JwtModalState>,

    // comparer
    pub comparer_items: Vec<crate::comparer::ComparerItem>,
    pub comparer_sel_a: Option<usize>,
    pub comparer_sel_b: Option<usize>,
    pub comparer_active_pane: u8,
    pub comparer_active_diff: Option<crate::comparer::DiffView>,
    pub comparer_next_id: usize,
    pub comparer_paste: String,

    // organizer
    pub organizer: Vec<OrgItem>,
    pub org_sel: Option<usize>,
    pub org_collections: Vec<crate::organizer::OrgCollection>,
    pub org_collection: usize,
    pub org_view: crate::organizer::OrgView,
    pub org_renaming: Option<(usize, String)>,
    pub org_new_collection: Option<String>,
    pub org_message: String,

    // automation (project-scoped run state & forms)
    pub automation_target: String,
    pub automation_source: Option<usize>,
    pub automation_console: crate::ui_automation::ConsoleTab,
    pub automation_console_state: crate::ui_automation::ConsoleState,
    pub automation_run_sel: Option<u64>,
    pub quick_launch: Option<crate::ui_automation::QuickLaunchState>,
    pub automation_msg: String,
    pub script_test_exchange: Option<usize>,
    pub script_test_outcome: Option<crate::script::ScriptTestOutcome>,
    /// Every external tool run for this project, newest last, bounded.
    pub runs: crate::tooling::RunLog,

    // dashboard, scanner, findings & session
    pub dash_sub: u8,
    pub tasks: Vec<Task>,
    pub task_sel: usize,
    pub task_sub: u8,
    pub findings: Vec<Finding>,
    pub finding_sel: Option<crate::scan::FindingKey>,
    pub finding_multi_sel: std::collections::HashSet<crate::scan::FindingKey>,
    pub manual_finding: Option<ManualFindingDraft>,
    pub finding_sort_col: FindingSortCol,
    pub finding_sort_asc: bool,
    pub findings_rev: u64,
    pub finding_source_filter: FindingSourceFilter,
    pub finding_search: String,
    pub show_new_scan: bool,
    pub new_scan_urls: String,
    pub new_scan_crawl: bool,
    pub new_scan_browser_crawl: bool,
    pub report_msg: String,
    pub report_filter: crate::export::ReportFilter,
    pub scan_profiles: Vec<crate::scan::ScanProfile>,
    pub active_scan_profile: usize,
    pub new_profile_name: String,
    pub scan_check_filter: String,
    pub session: crate::session::SharedSession,
    pub sess_macro_sel: usize,
    pub sess_new_macro_name: String,
    pub sess_msg: String,
    pub sess_macro_running: bool,
    pub sess_macro_trace: Option<crate::session::MacroRunTrace>,
    pub auth_capture_modal: Option<crate::ui_auth_modals::AuthCaptureDraft>,
    pub macro_builder_modal: Option<crate::ui_auth_modals::MacroBuilderDraft>,
    pub oauth2_preset_modal: Option<crate::ui_auth_modals::OAuth2PresetDraft>,
    pub browser_signin_modal: Option<crate::ui_auth_modals::BrowserSignInDraft>,
    pub browser_signin_handle: Option<crate::cdp::InteractiveSignInHandle>,
    pub reauth_prompt: Option<ReauthPrompt>,
    pub scan_login_user: String,
    pub scan_login_password: String,
    pub scan_login_url: String,
    pub scan_login_in_indicator: String,
    pub scan_login_out_indicator: String,
    pub scan_login_test_url: String,
    pub scan_login_test_msg: String,
    pub scan_login_test_running: bool,

    // interactor
    pub interactor_server: String,
    pub interactor_token: String,
    pub show_interactor_self_host: bool,
    pub interactor_self_host_domain: String,
    pub interactor_self_host_token: String,
    pub interactor_session: Option<crate::interactor::OastSession>,
    pub interactor_registering: bool,
    pub interactor_sel: Option<usize>,
    pub interactor_view: crate::interactor::InteractorView,
    pub interactor_auto_poll: bool,
    pub interactor_last_poll: Option<std::time::Instant>,
    pub interactor_payloads: Vec<String>,
    pub interactor_interactions: Vec<crate::interactor::InteractorInteraction>,
    pub interactor_polling: bool,
    pub interactor_msg: String,
    pub interactor_custom: String,
    pub interactor_with_server: bool,

    // history / traffic filter bar
    pub history_sel: Option<usize>,
    pub history_multi_sel: std::collections::BTreeSet<usize>,
    pub history_scroll_to: Option<usize>,
    pub history_filter: crate::history::HistoryFilter,
    pub history_expr_mode: bool,
    pub history_tool_filter: Option<String>,
    pub message_search: crate::history::MessageSearch,
    pub expression_search: crate::history::BackgroundHits,
    pub sitemap_path: Option<String>,
}

impl ProjectWorkspaceState {
    /// Construct a completely clean project workspace, preserving only monotonic run IDs
    /// so late worker messages from a previous project are discarded.
    pub fn fresh(
        interactor_server: String,
        int_payload_encoding: crate::intruder::PayloadEncoding,
        repaint: Arc<dyn Fn() + Send + Sync>,
        run_ids: WorkspaceRunIds,
    ) -> Self {
        Self {
            overrides: Overrides::default(),
            project_name: String::new(),
            project_path: None,
            autosave: Default::default(),
            held_edit: String::new(),
            held_loaded: None,
            mr_sel: None,
            proxy_sub: 1,
            ws_sel: None,
            ws_compose: String::new(),
            ws_compose_binary: false,
            ws_compose_msg: String::new(),
            mr_rules: rewrite::defaults(),
            intercept_default: rules::INTERCEPT_AT_STARTUP,
            intercept_only_in_scope: false,
            tls_passthrough: Vec::new(),
            skip_extensions: rules::default_skip_extensions(),
            skip_extensions_new: String::new(),
            skip_extensions_sel: None,
            tls_passthrough_new: String::new(),
            tls_passthrough_sel: None,
            target_sub: 0,
            target_scope: crate::scope::TargetScope::default(),
            site_map: crate::target::SiteMap::default(),
            site_map_cursor: 0,
            proxy_sync_cursor: 0,
            site_map_baselines: std::collections::HashMap::new(),
            site_map_scope_only: false,
            site_map_search: String::new(),
            site_map_expression: String::new(),
            site_map_expression_search: Default::default(),
            site_map_expr_mode: false,
            site_map_search_messages: false,
            site_map_global_search: String::new(),
            site_map_global_hits: Default::default(),
            site_map_panel_tab: 0,
            site_map_insights_cache: None,
            target_selected_node: None,
            target_selected_history_id: None,
            scope_sel: None,
            disc_base_url: "https://example.com/".into(),
            disc_source: Default::default(),
            disc_list: String::new(),
            disc_include_sitemap: true,
            disc_extensions: ", .json, .txt".into(),
            disc_max_depth: 2,
            disc_max_requests: 2_000,
            disc_concurrency: 8,
            disc_delay_ms: 0,
            disc_respect_scope: false,
            disc_running: false,
            disc_run_id: run_ids.disc_run_id,
            disc_stop: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            disc_sent: 0,
            disc_max_shown: 0,
            disc_last_url: String::new(),
            disc_msg: String::new(),
            disc_hits: Vec::new(),
            disc_sel: None,
            repeater_tabs: crate::repeater::default_tabs(),
            active_repeater_tab: 0,
            next_repeater_id: 1,
            rep_renaming: None,
            rep_grouping: None,
            rep_ws_mode: false,
            ws_rep_url: "ws://127.0.0.1:8080/ws".into(),
            ws_rep_headers: String::new(),
            ws_rep_connected: false,
            ws_rep_connecting: false,
            ws_rep_status: "Disconnected".into(),
            ws_rep_conn_id: run_ids.ws_rep_conn_id,
            ws_rep_handle: None,
            ws_rep_messages: Vec::new(),
            ws_rep_sel: None,
            ws_rep_draft: String::new(),
            ws_rep_binary: false,
            ws_iter_source: Default::default(),
            ws_iter_list: String::new(),
            ws_iter_delay_ms: 50,
            ws_iter_running: false,
            ws_iter_run_id: run_ids.ws_iter_run_id,
            ws_iter_stop: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            ws_iter_sent: 0,
            ws_iter_total: 0,
            ws_iter_msg: String::new(),
            int_target: DEFAULT_INT_TARGET.into(),
            int_template: DEFAULT_INT_TEMPLATE.into(),
            int_payloads: String::new(),
            int_payloads_b: String::new(),
            int_source_a: Default::default(),
            int_source_b: Default::default(),
            int_rules_a: Vec::new(),
            int_rules_b: Vec::new(),
            int_extra_sets: Vec::new(),
            int_active_set: 0,
            int_new_rule_kind: 0,
            int_new_rule_arg1: String::new(),
            int_new_rule_arg2: String::new(),
            int_grep_match: Vec::new(),
            int_new_grep_label: String::new(),
            int_new_grep_pattern: String::new(),
            int_new_grep_regex: false,
            int_new_grep_case: false,
            int_grep_extract: Vec::new(),
            int_new_extract_name: String::new(),
            int_new_extract_pattern: String::new(),
            int_compare_baseline: false,
            int_result_extract_names: Vec::new(),
            int_filter: Default::default(),
            int_attack: AttackType::Sniper,
            int_results: Vec::new(),
            int_running: false,
            int_total: 0,
            int_done: 0,
            int_errors: 0,
            int_store_backed: false,
            int_page_cache: IntruderPageCache::default(),
            int_problem_cache: Mutex::new(AttackProblemCache::default()),
            int_attack_id: run_ids.int_attack_id,
            int_stop: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            int_pause: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            show_attack: false,
            int_payload_encoding,
            int_msg: String::new(),
            int_sel: None,
            int_result_sel: None,
            int_sort: crate::intruder::IntruderSort::default(),
            seq_sub: 0,
            seq_template: String::new(),
            seq_origin: String::new(),
            seq_location: crate::sequencer::TokenLocation::default(),
            seq_format: crate::sequencer::TokenFormat::default(),
            seq_target_samples: 1000,
            seq_samples: Vec::new(),
            seq_running: false,
            seq_run_id: run_ids.seq_run_id,
            seq_stop: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            seq_paste: String::new(),
            seq_message: String::new(),
            seq_analysis: None,
            dec_blocks: vec![DecBlock { text: String::new(), hex: false, label: None }],
            dec_raw: vec![Vec::new()],
            dec_error: None,
            dec_hex_input: String::new(),
            dec_hex_error: None,
            dec_view: 0,
            decoder_pending_delete: None,
            dec_hmac_key: String::new(),
            jwt_input: String::new(),
            jwt_editor: JwtEditorState::default(),
            jwt_modal: None,
            comparer_items: Vec::new(),
            comparer_sel_a: None,
            comparer_sel_b: None,
            comparer_active_pane: 0,
            comparer_active_diff: None,
            comparer_next_id: 0,
            comparer_paste: String::new(),
            organizer: Vec::new(),
            org_sel: None,
            org_collections: crate::organizer::default_collections(),
            org_collection: crate::organizer::INBOX,
            org_view: crate::organizer::OrgView::default(),
            org_renaming: None,
            org_new_collection: None,
            org_message: String::new(),
            automation_target: String::new(),
            automation_source: None,
            automation_console: crate::ui_automation::ConsoleTab::Combined,
            automation_console_state: crate::ui_automation::ConsoleState::default(),
            automation_run_sel: None,
            quick_launch: None,
            automation_msg: String::new(),
            script_test_exchange: None,
            script_test_outcome: None,
            runs: crate::tooling::RunLog::new(Some(repaint)),
            dash_sub: 0,
            tasks: default_tasks(),
            task_sel: 0,
            task_sub: 0,
            findings: Vec::new(),
            finding_sel: None,
            finding_multi_sel: std::collections::HashSet::new(),
            manual_finding: None,
            finding_sort_col: FindingSortCol::Severity,
            finding_sort_asc: false,
            findings_rev: 0,
            finding_source_filter: FindingSourceFilter::All,
            finding_search: String::new(),
            show_new_scan: false,
            new_scan_urls: String::new(),
            new_scan_crawl: true,
            new_scan_browser_crawl: false,
            report_msg: String::new(),
            report_filter: crate::export::ReportFilter::deliverable(),
            scan_profiles: crate::scan::ScanProfile::builtins(),
            active_scan_profile: 0,
            new_profile_name: String::new(),
            scan_check_filter: String::new(),
            session: Arc::new(Mutex::new(crate::session::SessionManager::default())),
            sess_macro_sel: 0,
            sess_new_macro_name: String::new(),
            sess_msg: String::new(),
            sess_macro_running: false,
            sess_macro_trace: None,
            auth_capture_modal: None,
            macro_builder_modal: None,
            oauth2_preset_modal: None,
            browser_signin_modal: None,
            browser_signin_handle: None,
            reauth_prompt: None,
            scan_login_user: String::new(),
            scan_login_password: String::new(),
            scan_login_url: String::new(),
            scan_login_in_indicator: String::new(),
            scan_login_out_indicator: String::new(),
            scan_login_test_url: String::new(),
            scan_login_test_msg: String::new(),
            scan_login_test_running: false,
            interactor_server,
            interactor_token: String::new(),
            show_interactor_self_host: false,
            interactor_self_host_domain: String::new(),
            interactor_self_host_token: String::new(),
            interactor_session: None,
            interactor_registering: false,
            interactor_sel: None,
            interactor_view: crate::interactor::InteractorView::default(),
            interactor_auto_poll: false,
            interactor_last_poll: None,
            interactor_payloads: Vec::new(),
            interactor_interactions: Vec::new(),
            interactor_polling: false,
            interactor_msg: String::new(),
            interactor_custom: String::new(),
            interactor_with_server: true,
            history_sel: None,
            history_multi_sel: std::collections::BTreeSet::new(),
            history_scroll_to: None,
            history_filter: crate::history::HistoryFilter::default(),
            history_expr_mode: false,
            history_tool_filter: Some("Proxy".to_string()),
            message_search: Default::default(),
            expression_search: Default::default(),
            sitemap_path: None,
        }
    }

    /// Next monotonic run IDs to seed a replacement workspace after reset or project open.
    pub fn next_run_ids(&self) -> WorkspaceRunIds {
        WorkspaceRunIds {
            int_attack_id: self.int_attack_id.wrapping_add(1),
            seq_run_id: self.seq_run_id.wrapping_add(1),
            ws_rep_conn_id: self.ws_rep_conn_id.wrapping_add(1),
            ws_iter_run_id: self.ws_iter_run_id.wrapping_add(1),
            disc_run_id: self.disc_run_id.wrapping_add(1),
        }
    }
}

pub struct App {
    /// Session-wide state (user settings, shared proxy/store handles, CA, shell chrome).
    pub global: GlobalAppState,
    /// Project-scoped workspace state, replaced wholesale on project reset or open.
    pub project: ProjectWorkspaceState,
}

impl std::ops::Deref for App {
    type Target = ProjectWorkspaceState;
    fn deref(&self) -> &Self::Target {
        &self.project
    }
}

impl std::ops::DerefMut for App {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.project
    }
}

#[allow(dead_code)]
pub type AppState = App;

impl App {
    /// The app with nothing asked for on the command line. `main` goes through
    /// [`App::new_with`], so outside the tests that build an app of their own nothing calls
    /// this.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn new(cc: &eframe::CreationContext<'_>, shot_path: Option<String>, start_tab: Option<Tab>, light: bool) -> Self {
        Self::new_with(cc, shot_path, start_tab, light, &crate::settings::Startup::default())
    }

    /// As [`App::new`], with what the command line asked for at startup applied in time to
    /// matter: the listener address before the listener goes up, and the project before
    /// anything is drawn.
    pub fn new_with(
        cc: &eframe::CreationContext<'_>,
        shot_path: Option<String>,
        start_tab: Option<Tab>,
        light: bool,
        startup: &crate::settings::Startup,
    ) -> Self {
        theme::install_fonts(&cc.egui_ctx);
        // settings.json (not for unit tests or screenshot runs: those mustn't depend on, or
        // write to, the real config directory); --light overrides the theme for this session only
        let (settings, settings_warning) = UserSettings::initial(shot_path.is_none());
        let cli_theme = light.then_some(ThemeMode::LightWorkstation);
        theme::apply_theme(&cc.egui_ctx, cli_theme.unwrap_or(settings.theme));
        if shot_path.is_none() && !cfg!(test) {
            cc.egui_ctx.set_zoom_factor(settings.zoom_factor);
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let repaint: Arc<dyn Fn() + Send + Sync> = {
            let ctx = cc.egui_ctx.clone();
            Arc::new(move || ctx.request_repaint())
        };
        let tx = JobSender::new(tx, repaint.clone());
        let history = crate::store::Store::temporary();
        history.set_on_change(Some(repaint.clone()));
        let next_id = Arc::new(Mutex::new(0usize));
        let capture_paused = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let entry_limit = Arc::new(std::sync::atomic::AtomicUsize::new(settings.max_entries));
        let body_limit = settings.max_body_kib.saturating_mul(1024);
        let pause_when_full = Arc::new(std::sync::atomic::AtomicBool::new(settings.pause_when_full));
        let events: crate::proxy::Events = Arc::new(Mutex::new(Default::default()));
        let ws_messages: crate::websocket::MessageLog = Arc::new(Mutex::new(Vec::new()));
        let ws_next_id = Arc::new(Mutex::new(0usize));
        let start_proxy = shot_path.is_none();
        let initial_relay = {
            let configured = settings.interactor_default_server.trim();
            if configured.is_empty() {
                crate::interactor::DEFAULT_SERVER.to_string()
            } else {
                configured.to_string()
            }
        };
        let initial_encoding = settings.int_payload_encoding;
        let mut initial_eff = settings.clone();
        if let Some(t) = cli_theme {
            initial_eff.theme = t;
        }
        let mut app = Self {
            global: GlobalAppState {
                settings_last_seen: settings.clone(),
                settings_dirty_at: None,
                settings_write_failed: false,
                settings,
                config_rev: 1,
                eff_cache_rev: 1,
                eff_cache: initial_eff,
                proxy_synced_rev: 0,
                settings_saved_rev: 1,
                project_epoch: 0,
                tab: start_tab.unwrap_or(Tab::Dashboard),
                history: history.clone(),
                next_id: next_id.clone(),
                capture_paused: capture_paused.clone(),
                entry_limit: entry_limit.clone(),
                pause_when_full: pause_when_full.clone(),
                tx,
                rx,
                repaint: repaint.clone(),
                project_dialog: None,
                project_file: String::new(),
                show_exit_save_dialog: false,
                show_new_project_dialog: false,
                // screenshot runs close themselves when done
                force_exit: shot_path.is_some(),
                exit_after_save: false,
                project_msg: String::new(),
                pending_toasts: Vec::new(),
                proxy: crate::proxy::Shared {
                    history: history.clone(),
                    next_id: next_id.clone(),
                    ws_messages: ws_messages.clone(),
                    ws_next_id: ws_next_id.clone(),
                    ws_live: Arc::new(Mutex::new(Vec::new())),
                    capture_paused: capture_paused.clone(),
                    entry_limit: entry_limit.clone(),
                    pause_when_full: pause_when_full.clone(),
                    intercept: Arc::new(std::sync::atomic::AtomicBool::new(rules::INTERCEPT_AT_STARTUP)),
                    held: Arc::new(Mutex::new(Vec::new())),
                    events: events.clone(),
                    running: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                    stop: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                    config: Arc::new(std::sync::RwLock::new(Arc::new(crate::proxy::ProxyConfig {
                        body_limit,
                        rules: rewrite::defaults(),
                        read_timeout_secs: DEFAULT_PROXY_READ_TIMEOUT,
                        ..crate::proxy::ProxyConfig::default()
                    }))),
                    tls: Arc::new(Mutex::new(None)),
                    upstream_tls: crate::proxy::upstream_client_config(),
                    on_activity: Some(repaint.clone()),
                },
                proxy_host: rules::PROXY_HOST.into(),
                proxy_port: rules::PROXY_PORT.to_string(),
                proxy_msg: String::new(),
                extra_listeners: Vec::new(),
                ca: None,
                ca_error: None,
                tls_cache: None,
                ca_export_dir: crate::ca::default_export_dir().display().to_string(),
                ca_msg: String::new(),
                ca_confirm_regenerate: false,
                event_log: events,
                rep_unpack: true,
                rep_follow: rules::REPEATER_FOLLOW_REDIRECTS,
                int_concurrency: rules::POOL_CONCURRENT_LIMIT,
                int_delay_ms: 0,
                int_update_host: true,
                sequencer_threads: rules::SEQUENCER_THREADS,
                inspector: crate::ui_inspector::InspectorState::default(),
                show_settings: false,
                settings_page: SettingsPage::Proxy,
                settings_focus: None,
                automation_sel: crate::ui_automation::AutomationSel::None,
                automation_filter: String::new(),
                automation_import: None,
                automation_subtab: 0,
                script_sel: None,
                script_msg: String::new(),
                script_revision: 0,
                issue_sel: 0,
                pa_test_url: String::new(),
                pa_test_msg: String::new(),
                pa_test_running: false,
                hotkey_capturing: None,
                show_palette: false,
                palette_query: String::new(),
                palette_sel: 0,
                drawer: None,
                rail_collapsed: false,
                rail_overlay: false,
                find_in_message: false,
                cli_proxy_host: None,
                cli_proxy_port: None,
                cli_theme,
                shot_path,
                frame: 0,
                shot_requested: false,
            },
            project: ProjectWorkspaceState::fresh(
                initial_relay,
                initial_encoding,
                repaint,
                WorkspaceRunIds::default(),
            ),
        };
        if let Some(w) = settings_warning {
            crate::proxy::log_warning(&app.global.proxy.events, w);
        }
        // unit tests construct App too; they must not touch the real config directory
        #[cfg(not(test))]
        app.load_ca();
        // the persisted former-session settings become the live values before the listener starts
        app.apply_user_settings();
        // and the command line has the last word over them, also before it starts
        app.apply_startup(startup);
        app.sync_proxy_config();
        if start_proxy {
            crate::ui_proxy::start_listener_at_startup(&mut app);
        }
        app
    }

    /// Apply what the command line asked for, on top of the saved settings: the address to
    /// listen on, the address a pipeline would run on, and the project to open. A project that
    /// cannot be read is said so in the Event log and the app opens without it, rather than
    /// refusing to open at all.
    fn apply_startup(&mut self, s: &crate::settings::Startup) {
        if let Some(host) = s.bind.as_deref().map(str::trim).filter(|h| !h.is_empty()) {
            self.global.proxy_host = host.to_string();
            self.global.cli_proxy_host = Some(host.to_string());
        }
        if let Some(port) = s.port {
            let p = port.to_string();
            self.global.proxy_port = p.clone();
            self.global.cli_proxy_port = Some(p);
        }
        if let Some(url) = s.target.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
            self.project.automation_target = url.to_string();
        }
        if let Some(path) = &s.project {
            if let Err(e) = crate::project_app::open(self, path) {
                crate::proxy::log_error(&self.global.proxy.events, e);
            }
        }
    }

    fn resolve_effective_settings(&self) -> UserSettings {
        let mut s = self.global.settings.clone();
        if let Some(t) = self.global.cli_theme {
            s.theme = t;
        }
        let o = &self.project.overrides;
        if let Some(v) = o.theme { s.theme = v; }
        if let Some(v) = o.http_timeout_secs { s.http_timeout_secs = v.clamp(1, 120); }
        if let Some(v) = o.proxy_read_timeout_secs { s.proxy_read_timeout_secs = v.clamp(5, 3600); }
        if let Some(v) = &o.upstream_proxy { s.upstream_proxy = v.clone(); }
        if let Some(v) = &o.platform_auth { s.platform_auth = v.clone(); }
        if let Some(v) = &o.client_certs { s.client_certs = v.clone(); }
        if let Some(v) = o.verify_upstream_tls { s.protocol.verify_upstream_tls = v; }
        s
    }

    /// Mark settings, overrides, or proxy configuration inputs dirty so the revision-keyed
    /// effective-settings cache and proxy configuration snapshot refresh on demand.
    pub fn mark_config_dirty(&mut self) {
        self.global.config_rev = self.global.config_rev.wrapping_add(1);
        self.sync_eff_cache();
    }

    /// Recompute the cached effective [`UserSettings`] only when `config_rev` has advanced.
    pub fn sync_eff_cache(&mut self) {
        if self.global.eff_cache_rev != self.global.config_rev {
            self.global.eff_cache = self.resolve_effective_settings();
            self.global.eff_cache_rev = self.global.config_rev;
        }
    }

    /// Push a fresh immutable [`crate::proxy::ProxyConfig`] snapshot to the proxy only when
    /// `config_rev` has changed since the last push.
    pub fn sync_proxy_config(&mut self) {
        if self.global.proxy_synced_rev == self.global.config_rev {
            return;
        }
        self.sync_eff_cache();
        let body_limit = self.global.settings.max_body_kib.saturating_mul(1024);
        self.global
            .entry_limit
            .store(self.global.settings.max_entries.max(1), std::sync::atomic::Ordering::Relaxed);
        self.global
            .pause_when_full
            .store(self.global.settings.pause_when_full, std::sync::atomic::Ordering::Relaxed);
        let eff = &self.global.eff_cache;
        let cur_cfg = self.global.proxy.config();
        let cfg_dirty = cur_cfg.body_limit != body_limit
            || cur_cfg.intercept_only_in_scope != self.project.intercept_only_in_scope
            || cur_cfg.read_timeout_secs != eff.proxy_read_timeout_secs
            || cur_cfg.verify_upstream_tls != eff.protocol.verify_upstream_tls
            || cur_cfg.enable_http2 != eff.protocol.enable_http2
            || cur_cfg.rules != self.project.mr_rules
            || cur_cfg.scope != self.project.target_scope
            || cur_cfg.tls_passthrough != self.project.tls_passthrough
            || cur_cfg.skip_extensions != self.project.skip_extensions
            || cur_cfg.upstream_proxy != eff.upstream_proxy
            || cur_cfg.platform_auth != eff.platform_auth
            || cur_cfg.client_certs != eff.client_certs
            || cur_cfg.scripts != self.global.settings.scripts;
        if cfg_dirty {
            let mut next = (*cur_cfg).clone();
            next.body_limit = body_limit;
            next.intercept_only_in_scope = self.project.intercept_only_in_scope;
            next.read_timeout_secs = eff.proxy_read_timeout_secs;
            next.verify_upstream_tls = eff.protocol.verify_upstream_tls;
            next.enable_http2 = eff.protocol.enable_http2;
            next.rules = self.project.mr_rules.clone();
            next.scope = self.project.target_scope.clone();
            next.tls_passthrough = self.project.tls_passthrough.clone();
            next.skip_extensions = self.project.skip_extensions.clone();
            next.upstream_proxy = eff.upstream_proxy.clone();
            next.platform_auth = eff.platform_auth.clone();
            next.client_certs = eff.client_certs.clone();
            next.scripts = self.global.settings.scripts.clone();
            self.global.proxy.set_config(next);
        }
        self.global.proxy_synced_rev = self.global.config_rev;
    }

    /// Borrow the cached effective user settings for this project: global `settings` with any
    /// per-project `overrides` applied on top (clamped to valid ranges), without cloning.
    pub fn eff(&self) -> &UserSettings {
        &self.global.eff_cache
    }

    /// Set the effective theme: writes to the project override when one is active, else to the
    /// global setting. Used by the menu-bar quick toggle.
    pub fn set_theme(&mut self, look: ThemeMode) {
        self.global.cli_theme = None;
        match &mut self.project.overrides.theme {
            Some(t) => *t = look,
            None => self.global.settings.theme = look,
        }
        self.mark_config_dirty();
    }

    /// Increment the findings revision counter so derived UI caches (e.g. Site Map insights) invalidate.
    pub fn bump_findings_rev(&mut self) {
        self.findings_rev = self.findings_rev.wrapping_add(1);
    }

    /// Number of completed results in the current Intruder attack (accurate even when rows are
    /// paged from SQLite past [`MAX_IN_MEMORY_INT_RESULTS`]).
    pub fn intruder_done_count(&self) -> usize {
        if self.int_store_backed {
            self.int_done
        } else {
            self.int_results.len()
        }
    }

    /// Number of error results in the current Intruder attack.
    pub fn intruder_error_count(&self) -> usize {
        if self.int_store_backed {
            self.int_errors
        } else {
            self.int_results.iter().filter(|r| !r.error.is_empty()).count()
        }
    }

    /// True once an active SQLite-backed Intruder run has moved past [`MAX_IN_MEMORY_INT_RESULTS`]
    /// and renders rows from bounded SQLite pages instead of an in-memory `Vec`.
    pub fn intruder_using_sqlite_pages(&self) -> bool {
        self.int_store_backed && self.int_done > MAX_IN_MEMORY_INT_RESULTS
    }

    /// True while an Intruder attack is running and paused.
    pub fn intruder_paused(&self) -> bool {
        self.int_running && self.int_pause.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Copy the persisted former-session settings into the live `App`/proxy fields (on startup).
    pub(crate) fn apply_user_settings(&mut self) {
        let s = &self.global.settings;
        self.global.proxy_host = s.proxy_host.clone();
        self.global.proxy_port = s.proxy_port.clone();
        self.global.int_concurrency = s.int_concurrency;
        self.global.int_delay_ms = s.int_delay_ms;
        self.global.int_update_host = s.int_update_host;
        self.project.int_payload_encoding = s.int_payload_encoding;
        self.global.rep_follow = s.rep_follow;
        self.global.rep_unpack = s.rep_unpack;
        self.global.sequencer_threads = s.sequencer_threads;
        self.global.proxy.update_config(|c| {
            c.decrypt_https = s.decrypt_https;
            c.use_rules = s.intercept_rules;
            c.intercept_requests = s.intercept_requests;
            c.intercept_responses = s.intercept_responses;
            c.intercept_response_skip_media = s.intercept_response_skip_media;
            c.intercept_ws_c2s = s.intercept_ws_c2s;
            c.intercept_ws_s2c = s.intercept_ws_s2c;
            c.fix_length = s.fix_length;
        });
        if !s.interactor_default_server.trim().is_empty() {
            self.project.interactor_server = s.interactor_default_server.trim().to_string();
        }
        // an empty setting means nobody has chosen a folder yet, so the usual one stands
        if !s.ca_export_dir.trim().is_empty() {
            self.global.ca_export_dir = s.ca_export_dir.clone();
        }
        self.mark_config_dirty();
    }

    /// Copy the live former-session settings back into `settings` (before saving on exit).
    /// One-off CLI `--bind`/`--port` overrides are not persisted unless the user edits them.
    /// Returns `true` if any mirrored field differed from `self.global.settings`.
    pub(crate) fn collect_user_settings(&mut self) -> bool {
        let mut changed = false;
        let g = &mut self.global;
        if g.cli_proxy_host.as_deref() != Some(g.proxy_host.as_str()) {
            g.cli_proxy_host = None;
            if g.settings.proxy_host != g.proxy_host {
                g.settings.proxy_host = g.proxy_host.clone();
                changed = true;
            }
        }
        if g.cli_proxy_port.as_deref() != Some(g.proxy_port.as_str()) {
            g.cli_proxy_port = None;
            if g.settings.proxy_port != g.proxy_port {
                g.settings.proxy_port = g.proxy_port.clone();
                changed = true;
            }
        }
        macro_rules! sync_field {
            ($dst:expr, $src:expr) => {
                if $dst != $src {
                    $dst = $src;
                    changed = true;
                }
            };
        }
        sync_field!(g.settings.int_concurrency, g.int_concurrency);
        sync_field!(g.settings.int_delay_ms, g.int_delay_ms);
        sync_field!(g.settings.int_update_host, g.int_update_host);
        sync_field!(g.settings.int_payload_encoding, self.project.int_payload_encoding);
        sync_field!(g.settings.rep_follow, g.rep_follow);
        sync_field!(g.settings.rep_unpack, g.rep_unpack);
        sync_field!(g.settings.sequencer_threads, g.sequencer_threads);
        let pcfg = g.proxy.config();
        sync_field!(g.settings.decrypt_https, pcfg.decrypt_https);
        sync_field!(g.settings.intercept_rules, pcfg.use_rules);
        sync_field!(g.settings.intercept_requests, pcfg.intercept_requests);
        sync_field!(g.settings.intercept_responses, pcfg.intercept_responses);
        sync_field!(g.settings.intercept_response_skip_media, pcfg.intercept_response_skip_media);
        sync_field!(g.settings.intercept_ws_c2s, pcfg.intercept_ws_c2s);
        sync_field!(g.settings.intercept_ws_s2c, pcfg.intercept_ws_s2c);
        sync_field!(g.settings.fix_length, pcfg.fix_length);
        if g.settings.ca_export_dir != g.ca_export_dir {
            g.settings.ca_export_dir = g.ca_export_dir.clone();
            changed = true;
        }
        changed
    }

    /// Notice a change to the user settings and write them out once the change has settled.
    fn flush_user_settings(&mut self, ctx: &egui::Context) {
        // a test must not write to the person's real configuration directory, and a
        // screenshot run deliberately leaves no trace
        if cfg!(test) || self.global.shot_path.is_some() {
            return;
        }
        let mirrored_changed = self.collect_user_settings();
        if mirrored_changed || self.global.settings_saved_rev != self.global.config_rev {
            self.global.settings_saved_rev = self.global.config_rev;
            if self.global.settings != self.global.settings_last_seen {
                self.global.settings_last_seen = self.global.settings.clone();
                self.global.settings_dirty_at = Some(std::time::Instant::now());
            }
        }
        let Some(changed_at) = self.global.settings_dirty_at else {
            return;
        };
        let waited = changed_at.elapsed();
        if waited < SETTINGS_DEBOUNCE {
            // ask for the frame that will do the writing: an idle app is drawing nothing
            ctx.request_repaint_after(SETTINGS_DEBOUNCE - waited);
            return;
        }
        // cleared whatever happens next: a directory that cannot be written to must not be
        // retried every frame for the rest of the run
        self.global.settings_dirty_at = None;
        match self.global.settings.save(&crate::ca::config_dir()) {
            Ok(()) => self.global.settings_write_failed = false,
            Err(e) => {
                if !self.global.settings_write_failed {
                    self.global.settings_write_failed = true;
                    crate::proxy::log_error(&self.global.event_log, format!("Couldn't save settings: {e}"));
                }
            }
        }
    }

    pub fn p(&self) -> Palette { theme::palette(self.eff().theme) }

    /// The traffic store, as a background sender takes it: a clone it can keep for as long as
    /// it runs, through which everything it sends reaches Logger.
    pub fn recorder(&self) -> crate::store::Recorder {
        crate::store::Recorder {
            history: self.global.history.clone(),
            next_id: self.global.next_id.clone(),
            paused: self.global.capture_paused.clone(),
            limit: self.global.entry_limit.clone(),
            pause_when_full: self.global.pause_when_full.clone(),
        }
    }

    /// How the tools send requests now: timeout, upstream proxy, certificate checking.
    pub fn send_options(&self) -> crate::http::SendOptions {
        let s = self.eff();
        crate::http::SendOptions {
            timeout: std::time::Duration::from_secs(s.http_timeout_secs),
            net: crate::upstream::NetConfig {
                upstream: s.upstream_proxy.clone(),
                verify_tls: s.protocol.verify_upstream_tls,
                enable_http2: s.protocol.enable_http2,
                platform_auth: s.platform_auth.clone(),
                client_certs: s.client_certs.clone(),
            },
            max_body: (self.global.settings.max_body_kib as u64).saturating_mul(1024),
        }
    }

    /// Queue a transient toast notification to be rendered above the status bar.
    pub fn toast(&mut self, kind: crate::theme::NoticeKind, text: impl Into<String>) {
        self.global.pending_toasts.push((kind, text.into()));
    }

    /// True when any blocking modal dialog or overlay rail is open (excluding command palette
    /// and floating Settings, which still honour their own toggle shortcuts).
    pub fn has_blocking_modal(&self) -> bool {
        self.global.rail_overlay
            || self.project.show_new_scan
            || self.project.manual_finding.is_some()
            || self.global.automation_import.is_some()
            || self.project.quick_launch.is_some()
            || self.global.project_dialog.is_some()
            || self.global.show_exit_save_dialog
            || self.global.show_new_project_dialog
            || self.global.ca_confirm_regenerate
            || self.project.decoder_pending_delete.is_some()
            || self.project.jwt_modal.is_some()
            || self.project.auth_capture_modal.is_some()
            || self.project.macro_builder_modal.is_some()
            || self.project.oauth2_preset_modal.is_some()
            || self.project.browser_signin_modal.is_some()
            || self.project.reauth_prompt.is_some()
            || self.project.show_interactor_self_host
    }

    /// True when any modal dialog, floating settings window, command palette, or overlay rail is open.
    pub fn has_modal_or_overlay(&self) -> bool {
        self.global.show_palette || self.global.show_settings || self.has_blocking_modal()
    }

    /// Whether any traffic has been captured yet, so a passive audit of it has something to read.
    pub fn has_traffic(&self) -> bool {
        !self.global.history.is_empty()
    }

    /// request, Organizer items, scope rules or Intruder payloads (saved or not).
    pub fn has_project_data(&self) -> bool {
        !self.global.history.is_empty()
            || !self.global.proxy.ws_messages.lock().unwrap_or_else(|e| e.into_inner()).is_empty()
            || self.project.repeater_tabs.len() > 1
            || self.project.repeater_tabs.iter().any(|t| t.has_data())
            || !self.project.organizer.is_empty()
            || !self.project.comparer_items.is_empty()
            || !self.project.findings.is_empty()
            || self.project.tasks.iter().any(|t| !t.findings.is_empty())
            || self.project.target_scope != crate::scope::TargetScope::default()
            || !self.project.int_payloads.trim().is_empty()
            || !self.project.int_payloads_b.trim().is_empty()
            || self.project.int_source_a != Default::default()
            || self.project.int_source_b != Default::default()
            || !self.project.int_rules_a.is_empty()
            || !self.project.int_rules_b.is_empty()
            || !self.project.int_extra_sets.is_empty()
            || !self.project.int_grep_match.is_empty()
            || !self.project.int_grep_extract.is_empty()
            || !self.project.seq_samples.is_empty()
            || !self.project.seq_template.trim().is_empty()
            || !self.project.disc_hits.is_empty()
            || !self.project.ws_rep_messages.is_empty()
            || self.project.scan_profiles != crate::scan::ScanProfile::builtins()
            || !self.project.tls_passthrough.is_empty()
            || self.project.skip_extensions != rules::default_skip_extensions()
            || self.project.dec_blocks.len() > 1
            || self
                .project
                .dec_blocks
                .iter()
                .any(|b| !b.text.is_empty() || b.hex || b.label.is_some())
            || !self.project.jwt_input.trim().is_empty()
            || *self.project.session.lock().unwrap_or_else(|e| e.into_inner())
                != crate::session::SessionManager::default()
            || !self.project.interactor_interactions.is_empty()
            || !self.project.interactor_payloads.is_empty()
            || self.project.overrides != Overrides::default()
            || self.project.mr_rules != crate::rewrite::defaults()
    }

    /// A temporary (never saved) project holding something a project file would keep:
    /// captured history, a Repeater request, Organizer items, scope rules or Intruder
    /// payloads. Saved projects are written on exit anyway (`on_exit`).
    pub fn has_unsaved_data(&self) -> bool {
        self.project.project_path.is_none() && self.has_project_data()
    }

    /// Exit handling for this frame: a close request on a temporary project with data in it
    /// is cancelled and the save prompt shown instead; after "Save Project", close once the
    /// save worked (or drop back to the app if the save dialog was cancelled).
    pub fn handle_close(&mut self, ctx: &egui::Context) {
        if ctx.input(|i| i.viewport().close_requested()) && !self.global.force_exit && self.has_unsaved_data() {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.global.show_exit_save_dialog = true;
        }
        if self.global.exit_after_save && self.global.project_dialog.is_none() {
            self.global.exit_after_save = false;
            if self.project.project_path.is_some() {
                self.global.force_exit = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }
    }

    /// Load the root CA from the config directory, or create one there, and log the result.
    #[cfg_attr(test, allow(dead_code))] // App::new skips it in unit tests
    pub fn load_ca(&mut self) {
        let dir = crate::ca::config_dir();
        match crate::ca::CertificateAuthority::load_or_generate(&dir) {
            Ok((ca, created)) => {
                let what = if created { "created" } else { "loaded" };
                crate::proxy::log(&self.global.proxy.events, format!("Root CA certificate {what}: CN={} (SHA-256 {}…) in {}",
                    crate::ca::COMMON_NAME, &ca.fingerprint()[..23], dir.display()));
                if let Some(w) = crate::ca::key_permission_warning(&dir) {
                    crate::proxy::log_warning(&self.global.proxy.events, w);
                }
                self.set_ca(ca);
            }
            Err(e) => {
                crate::proxy::log_error(&self.global.proxy.events, format!("Root CA certificate unavailable: {e}"));
                self.global.ca = None;
                self.global.tls_cache = None;
                *self.global.proxy.tls.lock().unwrap_or_else(|e| e.into_inner()) = None;
                self.global.ca_error = Some(e.to_string());
            }
        }
    }

    /// Use `ca`, with a fresh leaf-certificate cache (certificates from an older CA would no
    /// longer be trusted).
    fn set_ca(&mut self, ca: crate::ca::CertificateAuthority) {
        let ca = Arc::new(ca);
        let cache = Arc::new(crate::ca::TlsConfigCache::new(ca.clone()));
        // the proxy threads see the new CA's certificates from the next CONNECT on
        *self.global.proxy.tls.lock().unwrap_or_else(|e| e.into_inner()) = Some(cache.clone());
        self.global.tls_cache = Some(cache);
        self.global.ca = Some(ca);
        self.global.ca_error = None;
    }

    /// Replace the root CA with a new one, on disk too.
    pub fn regenerate_ca(&mut self) {
        let dir = crate::ca::config_dir();
        let result = crate::ca::CertificateAuthority::generate().and_then(|ca| { ca.save(&dir)?; Ok(ca) });
        match result {
            Ok(ca) => {
                let msg = format!("Root CA certificate regenerated (SHA-256 {}…). Re-export it and replace the old one wherever it was trusted.", &ca.fingerprint()[..23]);
                crate::proxy::log(&self.global.proxy.events, msg.clone());
                self.set_ca(ca);
                self.global.ca_msg = msg;
            }
            Err(e) => {
                let msg = format!("Couldn't regenerate the root CA: {e}");
                crate::proxy::log_error(&self.global.proxy.events, msg.clone());
                self.global.ca_msg = msg;
            }
        }
    }

    /// Import an existing PEM CA certificate and private key pair into ForgeProxy's config directory.
    pub fn import_ca(&mut self, cert_path: &std::path::Path, key_path: &std::path::Path) {
        let dir = crate::ca::config_dir();
        match crate::ca::CertificateAuthority::import_from(cert_path, key_path, &dir) {
            Ok(ca) => {
                let msg = format!(
                    "Imported root CA certificate (SHA-256 {}…).",
                    &ca.fingerprint()[..23]
                );
                crate::proxy::log(&self.global.proxy.events, msg.clone());
                self.set_ca(ca);
                self.global.ca_msg = msg;
            }
            Err(e) => {
                let msg = format!("Couldn't import the root CA: {e}");
                crate::proxy::log_error(&self.global.proxy.events, msg.clone());
                self.global.ca_msg = msg;
            }
        }
    }

    /// Apply a session registered in the background (`Job::InteractorSession`). A session made
    /// meanwhile for another relay is left alone: the one that came back is for a server the
    /// user has since moved off.
    pub fn apply_interactor_session(&mut self, res: Result<crate::interactor::OastSession, String>) {
        self.interactor_registering = false;
        match res {
            Ok(session) => {
                let same_server = crate::interactor::candidate_servers(&self.interactor_server)
                    .iter()
                    .any(|c| crate::interactor::server_host(c) == crate::interactor::server_host(&session.server));
                let same_id = self.interactor_session.as_ref().is_none_or(|s| s.correlation_id == session.correlation_id);
                if same_server && same_id {
                    // the payloads handed out meanwhile belong to this session too
                    let handed_out = self.interactor_session.take().map(|s| s.payloads).unwrap_or_default();
                    let mut session = session;
                    for p in handed_out {
                        if !session.payloads.iter().any(|q| q.unique_id == p.unique_id) {
                            session.payloads.push(p);
                        }
                    }
                    self.interactor_session = Some(session);
                }
            }
            Err(err) => {
                crate::proxy::log_error(&self.global.event_log, format!("Interactor registration failed: {err}"));
                self.interactor_msg = format!("Registration failed: {err}");
                // a relay that cannot be registered with is not worth asking on a timer
                self.interactor_auto_poll = false;
            }
        }
    }

    /// Apply the result of a background Interactor poll (`Job::InteractorPoll`).
    pub fn apply_interactor_poll(&mut self, res: Result<crate::interactor::PollRun, String>) {
        self.interactor_polling = false;
        let res = res.map(|run| {
            if let Some(mut session) = run.session {
                let same_server = crate::interactor::candidate_servers(&self.interactor_server)
                    .iter()
                    .any(|c| crate::interactor::server_host(c) == crate::interactor::server_host(&session.server));
                if same_server {
                    // Preserve any payloads handed out while the background poll was in flight.
                    if let Some(existing) = self.interactor_session.as_ref() {
                        if existing.correlation_id == session.correlation_id {
                            for p in &existing.payloads {
                                if !session.payloads.iter().any(|q| q.unique_id == p.unique_id) {
                                    session.payloads.push(p.clone());
                                }
                            }
                        }
                    }
                    self.interactor_session = Some(session);
                }
            }
            if !run.note.is_empty() {
                crate::proxy::log_error(&self.global.event_log, format!("Interactor: {}", run.note));
            }
            run.hits
        });
        match res {
            Ok(hits) => {
                let mut added = 0usize;
                for mut hit in hits {
                    // what a relay reports has no id of its own, so an interaction already
                    // taken in is recognised by everything else it said
                    if !self.interactor_interactions.iter().any(|h| h.is_same_event(&hit)) {
                        hit.id = crate::interactor::next_interaction_id(&self.interactor_interactions);
                        self.interactor_interactions.push(hit);
                        added += 1;
                    }
                }
                if self.interactor_interactions.is_empty() {
                    self.interactor_msg = format!(
                        "No interactions received yet for {} payload(s).",
                        self.interactor_payloads.len()
                    );
                } else if added > 0 {
                    self.interactor_msg = format!(
                        "Received {added} new interaction(s) ({} total).",
                        self.interactor_interactions.len()
                    );
                } else {
                    self.interactor_msg = format!(
                        "No new interactions ({} total).",
                        self.interactor_interactions.len()
                    );
                }
            }
            Err(err) => {
                crate::proxy::log_error(&self.global.event_log, format!("Interactor poll failed: {err}"));
                self.interactor_msg = format!("Poll failed: {err}");
                // stop the timer rather than report the same failure every ten seconds
                self.interactor_auto_poll = false;
            }
        }
    }

    /// Execute a confirmed Decoder stage deletion (cascading to downstream stages, or resetting all when `idx == 0`).
    pub fn confirm_decoder_delete(&mut self, idx: usize) {
        if idx == 0 {
            self.dec_blocks = vec![DecBlock {
                text: String::new(),
                hex: false,
                label: None,
            }];
            self.dec_raw = vec![Vec::new()];
            self.dec_error = None;
            self.dec_hex_input.clear();
            self.dec_hex_error = None;
        } else if idx < self.dec_blocks.len() {
            self.dec_blocks.truncate(idx);
            self.dec_raw.truncate(idx);
            if self.dec_error.as_ref().is_some_and(|(at, _)| *at >= idx) {
                self.dec_error = None;
            }
        }
        self.decoder_pending_delete = None;
    }
}

impl Drop for App {
    fn drop(&mut self) {
        if let Some(handle) = self.project.browser_signin_handle.take() {
            handle.cancel();
        }
    }
}

impl eframe::App for App {
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if let Some(handle) = self.project.browser_signin_handle.take() {
            handle.cancel();
        }
        let _ = crate::tooling::cleanup_detached_temp_files();
        self.global.proxy.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        for l in &self.global.extra_listeners {
            l.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        if let Some(path) = self.project.project_path.clone() {
            let _ = crate::project_app::save(self, &path);
        }
        // user settings outlive the project (not from unit tests or screenshot runs)
        if self.global.shot_path.is_none() && !cfg!(test) {
            self.collect_user_settings();
            let _ = self.global.settings.save(&crate::ca::config_dir());
        }
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.handle_close(ctx);
        let mut intruder_dirty = false;
        while let Ok(job) = self.global.rx.try_recv() {
            match job {
                Job::Repeater { tab, gen, sent_method, sent_url, sent_request, result: r, elapsed_ms } => {
                    if let Some(i) = self.repeater_tab_index(tab) {
                        let t = &mut self.repeater_tabs[i];
                        if gen == 0 || gen == t.send_gen {
                            let status_text = r.error.clone().unwrap_or_else(|| r.status.clone());
                            let raw_resp = r.raw_response();
                            let resp_status = r.status.get(..3).and_then(|c| c.parse().ok()).filter(|_| r.error.is_none());
                            t.status_text = status_text.clone();
                            t.response = Some(raw_resp.clone());
                            t.response_status = resp_status;
                            t.response_time_ms = Some(elapsed_ms);
                            t.response_bytes = Some(r.length);
                            t.waiting = false;
                            t.record_exchange(crate::repeater::RepeaterExchange {
                                method: sent_method,
                                url: sent_url,
                                request: sent_request,
                                response: Some(raw_resp),
                                response_status: resp_status,
                                response_time_ms: Some(elapsed_ms),
                                response_bytes: Some(r.length),
                                status_text,
                                time_ms: crate::http::now_ms(),
                            });
                        }
                    }
                }
                Job::Intruder { attack, result } => {
                    if attack == self.int_attack_id {
                        self.int_done += 1;
                        if !result.error.is_empty() {
                            self.int_errors += 1;
                        }
                        if !self.int_store_backed || self.int_done <= MAX_IN_MEMORY_INT_RESULTS {
                            self.int_results.push(result);
                            intruder_dirty = true;
                        } else if !self.int_results.is_empty() {
                            self.int_results.clear();
                            self.int_results.shrink_to_fit();
                        }
                    }
                }
                Job::IntruderDone { attack } => {
                    if attack == self.int_attack_id {
                        self.int_running = false;
                        self.int_pause.store(false, std::sync::atomic::Ordering::SeqCst);
                    }
                }
                Job::ScanProgress { task, requests, line } => {
                    if line.contains("Interactive sign-in required:") {
                        self.project.reauth_prompt = Some(ReauthPrompt {
                            reason: line.clone(),
                            scan_task_id: Some(task),
                            intruder_attack_id: None,
                        });
                        self.toast(crate::theme::NoticeKind::Error, line.clone());
                    }
                    if let Some(t) = self.tasks.iter_mut().find(|t| t.id == task) {
                        t.requests = requests;
                        const MAX_TASK_LOG: usize = 5_000;
                        if t.log.len() >= MAX_TASK_LOG {
                            let drop_n = t.log.len() - MAX_TASK_LOG + 1;
                            t.log.drain(..drop_n);
                        }
                        t.log.push(line);
                    }
                }
                Job::InteractiveReauthRequired { reason, scan_task_id, intruder_attack_id } => {
                    self.project.reauth_prompt = Some(ReauthPrompt {
                        reason: reason.clone(),
                        scan_task_id,
                        intruder_attack_id,
                    });
                    self.toast(crate::theme::NoticeKind::Error, reason);
                }
                Job::SeqToken(run, t) => {
                    if run == self.seq_run_id {
                        self.seq_samples.push(t);
                    }
                }
                Job::SeqMiss(run, status) => {
                    if run == self.seq_run_id {
                        self.seq_message = format!("No token found in a response ({status}). Check the token location.");
                    }
                }
                Job::SeqDone(run) => {
                    if run == self.seq_run_id {
                        self.seq_running = false;
                        self.seq_analysis = crate::sequencer::analyze_tokens_with_format(&self.seq_samples, self.seq_format);
                    }
                }
                Job::ScanDone { task, findings } => {
                    // Carry forward prior analyst triage (status, notes, severity override) from
                    // earlier scan tasks and imported findings so re-scans never lose triage work.
                    let mut prior: Vec<Finding> = self.findings.clone();
                    for other in &self.tasks {
                        if other.id != task {
                            prior.extend(other.findings.iter().cloned());
                        }
                    }
                    let prior_map: std::collections::HashMap<_, &Finding> =
                        prior.iter().map(|f| (f.dedup_key(), f)).collect();
                    let findings: Vec<Finding> = findings
                        .into_iter()
                        .map(|mut f| {
                            if let Some(prev) = prior_map.get(&f.dedup_key()) {
                                if f.original_severity.is_none() {
                                    f.original_severity = prev
                                        .original_severity
                                        .filter(|&s| s != crate::scan::Severity::FalsePositive);
                                }
                                f.status = prev.status;
                                f.notes = prev.notes.clone();
                                f.severity_override = prev.severity_override;
                                if prev.is_false_positive() {
                                    f.severity = crate::scan::Severity::FalsePositive;
                                    f.status = crate::scan::FindingStatus::FalsePositive;
                                } else if let Some(ov) = prev.severity_override {
                                    f.severity = ov;
                                }
                            }
                            f
                        })
                        .collect();
                    if let Some(t) = self.tasks.iter_mut().find(|t| t.id == task) {
                        t.findings = findings;
                        t.running = false;
                        let stopped = t.stop.as_ref().is_some_and(|s| s.load(std::sync::atomic::Ordering::SeqCst));
                        t.stop = None;
                        t.pause = None;
                        t.log.push(format!("{}: {} issues found", if stopped { "Stopped" } else { "Finished" }, t.findings.len()));
                    }
                    self.bump_findings_rev();
                    // Rebuild the Site Map on the next sync so any active-scanner probes
                    // promoted to eligible by confirmed findings appear immediately.
                    self.project.site_map_cursor = 0;
                }
                Job::InteractorPoll(res) => {
                    self.apply_interactor_poll(res);
                }
                Job::InteractorSession(res) => {
                    self.apply_interactor_session(res);
                }
                Job::SessionMacroDone { msg, trace } => {
                    self.sess_msg = msg;
                    self.sess_macro_running = false;
                    self.sess_macro_trace = trace;
                }
                Job::BrowserSignInDone(res) => {
                    self.project.browser_signin_handle = None;
                    match res {
                        Ok(capture) => {
                            let cookies = capture.cookies.len();
                            let headers = capture.observed_headers.len();
                            let tokens = capture.storage_tokens.len();
                            if let Some(draft) = self.project.browser_signin_modal.as_mut() {
                                draft.set_capture(capture);
                            }
                            self.toast(
                                crate::theme::NoticeKind::Info,
                                format!("Captured {cookies} cookie(s), {headers} header(s), {tokens} storage token(s) — review before applying."),
                            );
                        }
                        Err(msg) => {
                            if let Some(draft) = self.project.browser_signin_modal.as_mut() {
                                draft.phase = crate::ui_auth_modals::BrowserSignInPhase::Prompt;
                                draft.error = msg.clone();
                            }
                            self.toast(crate::theme::NoticeKind::Info, msg);
                        }
                    }
                }
                Job::PlatformAuthTestDone(msg) => {
                    self.global.pa_test_msg = msg;
                    self.global.pa_test_running = false;
                }
                Job::ScanLoginTestDone(msg) => {
                    self.scan_login_test_msg = msg;
                    self.scan_login_test_running = false;
                }
                Job::WsReplay { conn_id, event } => {
                    if conn_id == self.ws_rep_conn_id {
                        match event {
                            crate::websocket::WsReplayEvent::Connected { status_line } => {
                                self.ws_rep_connecting = false;
                                self.ws_rep_connected = true;
                                self.ws_rep_status = status_line;
                            }
                            crate::websocket::WsReplayEvent::Message(msg) => {
                                const MAX_WS_REPLAY_MSGS: usize = 5_000;
                                if self.ws_rep_messages.len() >= MAX_WS_REPLAY_MSGS {
                                    let drop_n = self.ws_rep_messages.len() - MAX_WS_REPLAY_MSGS + 1;
                                    self.ws_rep_messages.drain(..drop_n);
                                }
                                self.ws_rep_messages.push(msg);
                            }
                            crate::websocket::WsReplayEvent::Closed(reason) => {
                                self.ws_rep_connecting = false;
                                self.ws_rep_connected = false;
                                self.ws_rep_handle = None;
                                self.ws_rep_status = reason;
                                self.ws_iter_stop.store(true, std::sync::atomic::Ordering::SeqCst);
                                self.ws_iter_running = false;
                            }
                        }
                    }
                }
                Job::WsIteratorProgress { run_id, sent } => {
                    if run_id == self.ws_iter_run_id {
                        self.ws_iter_sent = sent;
                    }
                }
                Job::WsIteratorDone { run_id } => {
                    if run_id == self.ws_iter_run_id {
                        self.ws_iter_running = false;
                    }
                }
                Job::DiscoveryHit { run_id, hit } => {
                    if run_id == self.disc_run_id {
                        self.disc_hits.push(hit);
                    }
                }
                Job::DiscoveryProgress { run_id, sent, max, last_url } => {
                    if run_id == self.disc_run_id {
                        self.disc_sent = sent;
                        self.disc_max_shown = max;
                        self.disc_last_url = last_url;
                    }
                }
                Job::DiscoveryDone { run_id, error } => {
                    if run_id == self.disc_run_id {
                        self.disc_running = false;
                        if let Some(e) = error {
                            self.disc_msg = e;
                        } else {
                            self.disc_msg = format!("Finished: {} endpoint(s) discovered.", self.disc_hits.len());
                        }
                    }
                }
            }
        }
        if intruder_dirty {
            self.int_results.sort_by_key(|r| r.request);
        }

        // Keep the effective-settings cache and immutable proxy config snapshot current
        // only when `config_rev` has advanced since the last sync.
        self.sync_eff_cache();
        self.sync_proxy_config();
        // findings a background run parsed reach the issue store here, on the one thread
        // that may touch it
        crate::actions::drain_tool_findings(self);
        crate::actions::sync_site_map(self);
        crate::actions::sync_proxy_session(self);
        // a write the traffic store could not make (disk full, say) is said once, in the log
        if let Some(e) = self.global.history.take_error() {
            crate::proxy::log_error(&self.global.proxy.events, e);
        }
        crate::project_app::autosave(self);
        if std::mem::take(&mut self.global.find_in_message) {
            crate::editor::request_find_in_active_pane(ctx);
        }
        crate::ui_core::frame(self, ctx);
        // Re-sync after UI mutations in this frame so proxy config and settings flush
        // pick up edits made by controls immediately without waiting for another frame.
        self.sync_proxy_config();
        self.flush_user_settings(ctx);

        if self.global.shot_path.is_some() {
            self.global.frame += 1;
            ctx.request_repaint();
            if self.global.frame == 120 && !self.global.shot_requested {
                self.global.shot_requested = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(egui::UserData::default()));
            }
            if self.global.shot_requested {
                let img = ctx.input(|i| i.events.iter().find_map(|e| match e {
                    egui::Event::Screenshot { image, .. } => Some(image.clone()),
                    _ => None,
                }));
                if let Some(image) = img {
                    if let Some(path) = self.global.shot_path.as_deref() {
                        save_png(&image, path);
                    }
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
        }
    }
}

fn save_png(image: &egui::ColorImage, path: &str) {
    let [w, h] = image.size;
    let mut buf = Vec::with_capacity(w * h * 4);
    for px in &image.pixels { buf.extend_from_slice(&[px.r(), px.g(), px.b(), px.a()]); }
    if let Some(rgba) = image::RgbaImage::from_raw(w as u32, h as u32, buf) { let _ = rgba.save(path); }
}

impl App {
    /// The tab being shown.
    pub fn rep(&self) -> &crate::repeater::RepeaterTab {
        let i = self
            .active_repeater_tab
            .min(self.repeater_tabs.len().saturating_sub(1));
        &self.repeater_tabs[i]
    }

    pub fn rep_mut(&mut self) -> &mut crate::repeater::RepeaterTab {
        let i = self
            .active_repeater_tab
            .min(self.repeater_tabs.len().saturating_sub(1));
        &mut self.repeater_tabs[i]
    }

    fn take_repeater_id(&mut self) -> usize {
        self.next_repeater_id += 1;
        self.next_repeater_id
    }

    /// Append a tab holding this request and switch to it; returns its index.
    pub fn add_repeater_tab(&mut self, method: &str, url: &str, request: &str) -> usize {
        let id = self.take_repeater_id();
        let title = crate::repeater::next_title(&self.repeater_tabs);
        self.repeater_tabs
            .push(crate::repeater::RepeaterTab::new(id, title, method, url, request));
        self.active_repeater_tab = self.repeater_tabs.len() - 1;
        self.active_repeater_tab
    }

    /// "+": append an empty tab and switch to it.
    pub fn add_blank_repeater_tab(&mut self) -> usize {
        let id = self.take_repeater_id();
        let title = crate::repeater::next_title(&self.repeater_tabs);
        self.repeater_tabs
            .push(crate::repeater::RepeaterTab::blank(id, title));
        self.active_repeater_tab = self.repeater_tabs.len() - 1;
        self.active_repeater_tab
    }

    /// A copy of tab `i` (request and response) right after it, switched to.
    pub fn duplicate_repeater_tab(&mut self, i: usize) {
        let Some(tab) = self.repeater_tabs.get(i).cloned() else {
            return;
        };
        let id = self.take_repeater_id();
        let title = crate::repeater::next_title(&self.repeater_tabs);
        self.repeater_tabs.insert(
            i + 1,
            crate::repeater::RepeaterTab {
                id,
                title,
                waiting: false,
                send_gen: 0,
                ..tab
            },
        );
        self.active_repeater_tab = i + 1;
    }

    /// Close tab `i`. The tab to its left (or the new first tab) is shown if it was the
    /// active one; closing the last tab leaves a single blank tab "1".
    pub fn close_repeater_tab(&mut self, i: usize) {
        if i >= self.repeater_tabs.len() {
            return;
        }
        self.repeater_tabs.remove(i);
        if self.repeater_tabs.is_empty() {
            let id = self.take_repeater_id();
            self.repeater_tabs
                .push(crate::repeater::RepeaterTab::blank(id, "1".into()));
            self.active_repeater_tab = 0;
            return;
        }
        if self.active_repeater_tab > i || self.active_repeater_tab >= self.repeater_tabs.len() {
            self.active_repeater_tab = self.active_repeater_tab.saturating_sub(1);
        }
    }

    /// Close every tab but `i`, which becomes the active one.
    pub fn close_other_repeater_tabs(&mut self, i: usize) {
        if let Some(keep) = self.repeater_tabs.get(i).cloned() {
            self.repeater_tabs = vec![keep];
            self.active_repeater_tab = 0;
        }
    }

    /// Rename tab `i` (an empty name keeps the old one).
    pub fn rename_repeater_tab(&mut self, i: usize, title: &str) {
        let title = title.trim();
        if let Some(tab) = self
            .repeater_tabs
            .get_mut(i)
            .filter(|_| !title.is_empty())
        {
            tab.title = title.to_string();
        }
    }

    /// Distinct non-empty tab group names in order of first appearance.
    pub fn repeater_groups(&self) -> Vec<String> {
        let mut out = Vec::new();
        for t in &self.repeater_tabs {
            if let Some(g) = t
                .group
                .as_deref()
                .map(str::trim)
                .filter(|g| !g.is_empty())
            {
                if !out.iter().any(|x| x == g) {
                    out.push(g.to_string());
                }
            }
        }
        out
    }

    /// Indices of all Repeater tabs belonging to `group` in tab order.
    pub fn repeater_tabs_in_group(&self, group: &str) -> Vec<usize> {
        self.repeater_tabs
            .iter()
            .enumerate()
            .filter_map(|(i, t)| (t.group.as_deref() == Some(group)).then_some(i))
            .collect()
    }

    /// Assign or remove a tab's group (blank names clear the group).
    pub fn set_repeater_tab_group(&mut self, i: usize, group: Option<String>) {
        if let Some(tab) = self.repeater_tabs.get_mut(i) {
            tab.group = group
                .map(|g| g.trim().to_string())
                .filter(|g| !g.is_empty());
        }
    }

    /// Deterministic index into `highlights::HIGHLIGHT_DEFS` for a group name.
    pub fn repeater_group_color_idx(group: &str) -> usize {
        let hash = group
            .bytes()
            .fold(0usize, |acc, b| acc.wrapping_mul(31).wrapping_add(b as usize));
        hash % crate::highlights::HIGHLIGHT_COUNT
    }

    /// Index of the tab with this id (it may have been closed since).
    pub fn repeater_tab_index(&self, id: usize) -> Option<usize> {
        self.repeater_tabs.iter().position(|t| t.id == id)
    }

    /// Send the responses of tabs `a` and `b` to the Comparer and open their word
    /// comparison. False when either has no response.
    pub fn compare_repeater_responses(&mut self, a: usize, b: usize) -> bool {
        let (Some(ta), Some(tb)) = (self.repeater_tabs.get(a), self.repeater_tabs.get(b)) else {
            return false;
        };
        let (Some(ra), Some(rb)) = (ta.response.clone(), tb.response.clone()) else {
            return false;
        };
        let (la, lb) = (
            format!("Repeater tab {} response", ta.title),
            format!("Repeater tab {} response", tb.title),
        );
        crate::ui_comparer::add_text(self, la, &ra);
        crate::ui_comparer::add_text(self, lb, &rb);
        crate::ui_comparer::compare_selected(self, crate::comparer::DiffMode::Words)
    }

    /// Start over with the project's default tabs.
    pub fn reset_repeater(&mut self) {
        self.repeater_tabs = crate::repeater::default_tabs();
        self.active_repeater_tab = 0;
        self.next_repeater_id = 1;
    }

    /// Use tabs loaded from a project (none: the defaults). Ids are made unique and the
    /// counter continues after the largest.
    pub fn load_repeater_tabs(
        &mut self,
        mut tabs: Vec<crate::repeater::RepeaterTab>,
        active: usize,
    ) {
        if tabs.is_empty() {
            self.reset_repeater();
            return;
        }
        let mut seen = std::collections::HashSet::new();
        let mut next = tabs.iter().map(|t| t.id).max().unwrap_or(0);
        for t in &mut tabs {
            t.waiting = false;
            t.send_gen = 0;
            if let Some(p) = t.history_pos {
                t.history_pos = (!t.history.is_empty()).then(|| p.min(t.history.len() - 1));
            }
            if !seen.insert(t.id) {
                next += 1;
                t.id = next;
                seen.insert(next);
            }
        }
        self.next_repeater_id = next;
        self.active_repeater_tab = active.min(tabs.len() - 1);
        self.repeater_tabs = tabs;
    }
}


#[cfg(test)]
mod tests;
