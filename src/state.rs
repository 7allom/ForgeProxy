//! Application state: the tab set, data types, and the App struct used by every screen.

use crate::http::History;
use crate::intruder::AttackType;
use crate::rewrite;
use crate::rules;
use crate::scan::Finding;
use crate::theme::{self, ThemeMode, Palette};
use eframe::egui;
use egui::Color32;
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Tab {
    Dashboard, Target, Proxy, Intruder, Repeater, Interactor, Sequencer,
    Decoder, Comparer, Logger, Organizer, Automation,
}
impl Copy for Tab {}

impl Tab {
    pub const ALL: [Tab; 12] = [
        Tab::Dashboard, Tab::Target, Tab::Proxy, Tab::Intruder, Tab::Repeater, Tab::Interactor,
        Tab::Sequencer, Tab::Decoder, Tab::Comparer, Tab::Logger, Tab::Organizer, Tab::Automation,
    ];
    pub fn label(&self) -> &'static str {
        match self {
            Tab::Dashboard => "Dashboard", Tab::Target => "Target", Tab::Proxy => "Proxy",
            Tab::Intruder => "Intruder", Tab::Repeater => "Repeater", Tab::Interactor => "Interactor",
            Tab::Sequencer => "Sequencer", Tab::Decoder => "Decoder", Tab::Comparer => "Comparer",
            Tab::Logger => "Logger", Tab::Organizer => "Organizer", Tab::Automation => "Automation",
        }
    }

    /// How the navigation rail groups the tools. `Dashboard` is pinned on its own above these,
    /// so it is deliberately absent here; every other tab appears exactly once, which
    /// [`Tab::ALL`] and this list are checked against in the tests.
    pub const GROUPS: [(&'static str, &'static [Tab]); 3] = [
        ("TRAFFIC", &[Tab::Proxy, Tab::Target, Tab::Logger]),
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
            Tab::Logger => I::Logger,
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
            Tab::Target => &["Site map", "Scope", "Issues", "Discovery"],
            Tab::Proxy => &["Intercept", "HTTP history", "WebSockets", "Match and replace", "Proxy settings"],
            Tab::Sequencer => &["Capture", "Manual load", "Analysis"],
            Tab::Decoder => &["Transform", "JWT Inspector"],
            _ => &[],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum OrgStatus { New, InProgress, Postponed, Done, Ignored }
impl OrgStatus {
    pub const ALL: [OrgStatus; 5] = [OrgStatus::New, OrgStatus::InProgress, OrgStatus::Postponed, OrgStatus::Done, OrgStatus::Ignored];
    pub fn label(&self) -> &'static str {
        match self { OrgStatus::New => "New", OrgStatus::InProgress => "In progress", OrgStatus::Postponed => "Postponed", OrgStatus::Done => "Done", OrgStatus::Ignored => "Ignored" }
    }
    pub fn color(&self, p: &Palette) -> Color32 {
        match self { OrgStatus::New => p.st_new, OrgStatus::InProgress => p.st_progress, OrgStatus::Postponed => p.st_postponed, OrgStatus::Done => p.st_done, OrgStatus::Ignored => p.st_ignored }
    }
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct OrgItem {
    /// Identifies the item for as long as the project lives, which is what the table's
    /// selection, its inline editors and its row actions all name. Ids are never reused, so
    /// sorting the table or removing a row cannot leave a selection meaning another item.
    /// Items saved before this all read back as 0 and are renumbered on load.
    #[serde(default)]
    pub id: usize,
    /// The collection the item is in, by id. Items saved before collections existed read
    /// back as [`crate::organizer::INBOX`], which is where everything arrives anyway.
    #[serde(default)]
    pub collection: usize,
    pub method: String,
    pub host: String,
    pub path: String,
    pub note: String,
    pub highlight: Option<usize>,
    pub status: OrgStatus,
    #[serde(default)]
    pub request: String,
    #[serde(default)]
    pub response: String,
    #[serde(default)]
    pub url: String,
}

#[derive(Clone)]
pub struct DecBlock {
    pub text: String,
    pub hex: bool,
    pub label: Option<String>,
    pub color: Color32,
}

#[derive(Clone, Copy, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum TaskKind { LiveCrawl, Scan { crawl: bool } }

/// A Dashboard task: the live passive crawl, or a scan started with "New scan".
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Task {
    /// Who the worker's messages are for. Handed out fresh for every task made in this session
    /// and not saved, so a scan from one project can never report into a task of another.
    #[serde(skip)]
    pub id: u64,
    /// Raised to stop the task's worker (the Stop button, closing the project). Absent for a
    /// task with nothing running behind it.
    #[serde(skip)]
    pub stop: Option<Arc<std::sync::atomic::AtomicBool>>,
    /// Raised to pause a running scan without stopping it; cleared to resume.
    #[serde(skip)]
    pub pause: Option<Arc<std::sync::atomic::AtomicBool>>,
    pub kind: TaskKind,
    pub url: String,
    pub capturing: bool,
    pub running: bool,
    pub requests: usize,
    pub findings: Vec<Finding>,
    pub log: Vec<String>,
}

/// A fresh `Task::id`.
pub fn next_task_id() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

impl Task {
    /// Stop whatever is running behind this task. It reports its last findings and ends.
    pub fn request_stop(&self) {
        if let Some(pause) = &self.pause {
            pause.store(false, std::sync::atomic::Ordering::SeqCst);
        }
        if let Some(stop) = &self.stop {
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// True while the task is paused.
    pub fn is_paused(&self) -> bool {
        self.pause.as_ref().is_some_and(|p| p.load(std::sync::atomic::Ordering::SeqCst))
    }

    /// Toggle pause/resume on a running scan.
    pub fn toggle_pause(&self) {
        if let Some(pause) = &self.pause {
            let cur = pause.load(std::sync::atomic::Ordering::SeqCst);
            pause.store(!cur, std::sync::atomic::Ordering::SeqCst);
        }
    }

    pub fn title(&self) -> String {
        match self.kind {
            TaskKind::LiveCrawl => "Live passive crawl from Proxy (all traffic)".into(),
            TaskKind::Scan { crawl: true } => format!("Crawl and audit of {}", crate::http::split_url(&self.url).0),
            TaskKind::Scan { crawl: false } => format!("Audit of {}", crate::http::split_url(&self.url).0),
        }
    }
}

/// One row of the Intruder attack results.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IntResult {
    pub request: usize,
    pub payload: String,
    pub status: String,
    pub length: usize,
    pub elapsed_ms: u64,
    pub differs_from_baseline: bool,
    pub grep_matches: Vec<String>,
    pub extracts: Vec<String>,
    pub error: String,
    /// The request/response as recorded in history, or 0 when it was not recorded because
    /// Logger's capture was paused.
    pub history_id: usize,
}

/// Messages from background worker threads.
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
    /// Result message from running a login macro asynchronously in Settings > Network.
    SessionMacroDone(String),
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

/// Tabs of the bottom drawer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DrawerTab {
    EventLog,
    AllIssues,
}

/// Pages of the Settings window.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SettingsPage {
    Proxy,
    Scanner,
    Intruder,
    Repeater,
    Sequencer,
    NetworkConnections,
    NetworkTls,
    Interactor,
    ExternalTools,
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

/// Default "HTTP client timeout" (Repeater, Intruder, Scanner, Sequencer), in seconds.
pub const DEFAULT_HTTP_TIMEOUT: u64 = 15;
/// Default proxy socket read timeout (browser and target connections), in seconds.
pub const DEFAULT_PROXY_READ_TIMEOUT: u64 = 120;
/// The user settings file, in the config directory next to the CA.
pub const SETTINGS_FILE: &str = "settings.json";

/// How often the Interactor tab polls, before anyone changes it.
pub const DEFAULT_INTERACTOR_POLL_SECS: u64 = 10;

/// How long after the last change the user settings are written out. Long enough that a drag
/// of a number field is one write rather than one per frame, short enough that the work is
/// already on disk by the time anyone reaches for the window's close button.
pub const SETTINGS_DEBOUNCE: std::time::Duration = std::time::Duration::from_millis(1500);

/// Settings kept across restarts in `settings.json` (every project uses them). Missing or
/// unknown fields fall back to the defaults; out-of-range values are clamped on load.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct UserSettings {
    pub theme: ThemeMode,
    #[serde(default = "default_zoom_factor")]
    pub zoom_factor: f32,
    pub editor_font_size: f32,
    pub http_timeout_secs: u64,
    pub proxy_read_timeout_secs: u64,
    /// Settings > Network > Connections: send outgoing traffic through another proxy.
    pub upstream_proxy: UpstreamProxyConfig,
    /// Settings > Network > Connections: per-host Basic/Bearer/Digest/NTLM credentials.
    #[serde(default)]
    pub platform_auth: Vec<crate::auth::PlatformAuthRule>,
    /// Settings > Network > TLS / Protocols: per-host client TLS certificates (mTLS).
    #[serde(default)]
    pub client_certs: Vec<crate::auth::ClientCertRule>,
    /// Settings > Network > TLS / Protocols.
    pub protocol: ProtocolSettings,
    // Former "session" settings: now saved globally so they persist across restarts. These
    // mirror live `App` fields, synced in on startup and out on exit (see `App`).
    pub proxy_host: String,
    pub proxy_port: String,
    /// Invisible/transparent mode on the primary proxy listener.
    #[serde(default)]
    pub proxy_invisible: bool,
    /// Additional proxy listeners (multiple ports/interfaces, invisible/transparent redirection).
    #[serde(default)]
    pub extra_listeners: Vec<crate::proxy::ListenerConfig>,
    pub intercept_rules: bool,
    pub intercept_requests: bool,
    pub intercept_responses: bool,
    pub intercept_response_skip_media: bool,
    pub intercept_ws_c2s: bool,
    pub intercept_ws_s2c: bool,
    pub fix_length: bool,
    pub int_concurrency: usize,
    pub int_delay_ms: u64,
    /// Settings > Resource pool: what the scanner and Intruder share. Further tries after a
    /// network failure; pausing on 429/503; the longest pause; and the scanner's least time
    /// between requests (Intruder has its own beside its concurrency).
    pub pool_retries: u32,
    pub pool_back_off: bool,
    pub pool_max_backoff_secs: u64,
    pub scan_delay_ms: u64,
    pub int_update_host: bool,
    /// How Intruder writes a payload into a marked position.
    #[serde(default)]
    pub int_payload_encoding: crate::intruder::PayloadEncoding,
    pub rep_follow: bool,
    pub rep_unpack: bool,
    pub sequencer_threads: usize,
    /// The relay a new project starts on, when the project file names none of its own.
    pub interactor_default_server: String,
    /// Seconds between polls while the Interactor tab's timer is on.
    pub interactor_poll_secs: u64,
    /// Settings > Scanner: how hard a new scan probes by default.
    #[serde(default)]
    pub scan_intensity: crate::checks::Intensity,
    /// Settings > Scanner: how far a crawl follows links, and the page cap.
    #[serde(default = "default_scan_depth")]
    pub scan_depth: usize,
    #[serde(default = "default_scan_max_pages")]
    pub scan_max_pages: usize,
    /// Which way a message pane opens before anyone has switched it.
    #[serde(default, deserialize_with = "crate::viewer::de_view_mode")]
    pub default_message_view: crate::viewer::MessageViewMode,
    /// The folder the Root CA was last exported to.
    pub ca_export_dir: String,
    /// Shortcuts the user has changed, as action id -> phrase ("Ctrl+Shift+R"). Anything in
    /// here that this build does not recognise is passed over, and the default stands.
    pub hotkeys: std::collections::BTreeMap<String, String>,
    /// Settings > Proxy > Storage and limits: how much traffic is kept, and what gives way
    /// when that is reached.
    pub max_entries: usize,
    /// How much of one body is read and kept, in KiB.
    pub max_body_kib: usize,
    /// How much of a message an editor lays out before showing it cut short, in KiB.
    pub display_limit_kib: usize,
    /// Hold the capture when the store is full, instead of dropping the oldest entries.
    pub pause_when_full: bool,
    /// The one program registry: the Automation tab edits it, and every "Send to" menu
    /// offers what is in it.
    pub external_tools: Vec<crate::tooling::ExternalTool>,
    /// Pipelines: registered programs run one after another, from the Automation tab.
    pub automation_plans: Vec<crate::tooling::AutomationPlan>,
    /// Embedded sandboxed Rhai scripts managed in Automation > Scripts.
    #[serde(default)]
    pub scripts: Vec<crate::script::UserScript>,
    /// Settings > Proxy > Browser: how the proxy browser is launched. Empty fields mean
    /// "work it out", which is what the app did before any of this was configurable.
    pub browser_binary: String,
    pub browser_profile_dir: String,
    pub browser_extra_args: String,
    pub browser_start_url: String,
}

fn default_zoom_factor() -> f32 {
    1.0
}

fn default_scan_depth() -> usize {
    crate::rules::CRAWL_MAX_LINK_DEPTH
}

fn default_scan_max_pages() -> usize {
    crate::rules::CRAWL_MAX_UNIQUE_LOCATIONS
}

impl Default for UserSettings {
    fn default() -> Self {
        UserSettings {
            // one source of truth for which theme a fresh install opens in
            theme: ThemeMode::default(),
            zoom_factor: default_zoom_factor(),
            editor_font_size: crate::editor::DEFAULT_FONT,
            http_timeout_secs: DEFAULT_HTTP_TIMEOUT,
            proxy_read_timeout_secs: DEFAULT_PROXY_READ_TIMEOUT,
            upstream_proxy: UpstreamProxyConfig::default(),
            platform_auth: Vec::new(),
            client_certs: Vec::new(),
            protocol: ProtocolSettings::default(),
            proxy_host: crate::rules::PROXY_HOST.into(),
            proxy_port: crate::rules::PROXY_PORT.to_string(),
            proxy_invisible: false,
            extra_listeners: Vec::new(),
            intercept_rules: true,
            intercept_requests: true,
            intercept_responses: false,
            intercept_response_skip_media: true,
            intercept_ws_c2s: false,
            intercept_ws_s2c: false,
            fix_length: true,
            int_concurrency: crate::rules::POOL_CONCURRENT_LIMIT,
            int_delay_ms: 0,
            pool_retries: crate::pool::PoolSettings::default().retries,
            pool_back_off: crate::pool::PoolSettings::default().back_off,
            pool_max_backoff_secs: crate::pool::PoolSettings::default().max_backoff_secs,
            scan_delay_ms: 0,
            int_update_host: true,
            int_payload_encoding: crate::intruder::PayloadEncoding::default(),
            rep_follow: crate::rules::REPEATER_FOLLOW_REDIRECTS,
            rep_unpack: true,
            sequencer_threads: crate::rules::SEQUENCER_THREADS,
            interactor_default_server: String::new(),
            interactor_poll_secs: DEFAULT_INTERACTOR_POLL_SECS,
            scan_intensity: crate::checks::Intensity::default(),
            scan_depth: default_scan_depth(),
            scan_max_pages: default_scan_max_pages(),
            default_message_view: crate::viewer::MessageViewMode::Raw,
            ca_export_dir: String::new(),
            hotkeys: std::collections::BTreeMap::new(),
            max_entries: crate::rules::MAX_RECORDED_REQUESTS,
            max_body_kib: crate::rules::DEFAULT_BODY_LIMIT_KIB,
            display_limit_kib: crate::rules::DEFAULT_DISPLAY_LIMIT_KIB,
            pause_when_full: false,
            external_tools: Vec::new(),
            automation_plans: Vec::new(),
            scripts: Vec::new(),
            browser_binary: String::new(),
            browser_profile_dir: String::new(),
            browser_extra_args: String::new(),
            browser_start_url: crate::browser::DEFAULT_START_URL.to_string(),
        }
    }
}

impl UserSettings {
    /// The resource pool for a run of `concurrency` requests at once, `delay_ms` apart, with
    /// the retries and backing off set here.
    pub fn pool(&self, concurrency: usize, delay_ms: u64) -> crate::pool::PoolSettings {
        crate::pool::PoolSettings {
            concurrency,
            delay_ms,
            retries: self.pool_retries,
            back_off: self.pool_back_off,
            max_backoff_secs: self.pool_max_backoff_secs,
        }
        .clamped()
    }

    pub const FONT_RANGE: std::ops::RangeInclusive<f32> = 9.0..=24.0;
    /// Fast enough to feel live, slow enough not to hammer a relay that rate-limits.
    pub const INTERACTOR_POLL_RANGE: std::ops::RangeInclusive<u64> = 2..=300;
    pub const HTTP_TIMEOUT_RANGE: std::ops::RangeInclusive<u64> = 1..=120;
    /// A crawl this deep already visits a great many pages; deeper rarely finds more.
    pub const SCAN_DEPTH_MAX: usize = 20;
    pub const SCAN_MAX_PAGES_MAX: usize = 100_000;
    pub const PROXY_TIMEOUT_RANGE: std::ops::RangeInclusive<u64> = 5..=3600;

    /// Values brought into their ranges (a hand-edited file can hold anything).
    fn clamped(mut self) -> Self {
        self.zoom_factor = if self.zoom_factor.is_finite() { self.zoom_factor.clamp(0.75, 2.0) } else { 1.0 };
        let f = Self::FONT_RANGE;
        self.editor_font_size = if self.editor_font_size.is_finite() { self.editor_font_size.clamp(*f.start(), *f.end()) } else { crate::editor::DEFAULT_FONT };
        let h = Self::HTTP_TIMEOUT_RANGE;
        self.http_timeout_secs = self.http_timeout_secs.clamp(*h.start(), *h.end());
        let p = Self::PROXY_TIMEOUT_RANGE;
        self.proxy_read_timeout_secs = self.proxy_read_timeout_secs.clamp(*p.start(), *p.end());
        self.int_concurrency = self.int_concurrency.clamp(1, 50);
        self.int_delay_ms = self.int_delay_ms.min(60_000);
        let pool = self.pool(1, self.scan_delay_ms);
        (self.pool_retries, self.pool_max_backoff_secs, self.scan_delay_ms) = (pool.retries, pool.max_backoff_secs, pool.delay_ms);
        self.sequencer_threads = self.sequencer_threads.clamp(1, 20);
        self.scan_depth = self.scan_depth.min(Self::SCAN_DEPTH_MAX);
        self.scan_max_pages = self.scan_max_pages.clamp(1, Self::SCAN_MAX_PAGES_MAX);
        let c = Self::INTERACTOR_POLL_RANGE;
        self.interactor_poll_secs = self.interactor_poll_secs.clamp(*c.start(), *c.end());
        let e = crate::rules::ENTRY_LIMIT_RANGE;
        self.max_entries = self.max_entries.clamp(*e.start(), *e.end());
        let b = crate::rules::BODY_LIMIT_KIB_RANGE;
        self.max_body_kib = self.max_body_kib.clamp(*b.start(), *b.end());
        let d = crate::rules::DISPLAY_LIMIT_KIB_RANGE;
        self.display_limit_kib = self.display_limit_kib.clamp(*d.start(), *d.end());
        let t = crate::tooling::TIMEOUT_RANGE;
        for tool in &mut self.external_tools {
            tool.timeout_secs = tool.timeout_secs.clamp(*t.start(), *t.end());
        }
        // every step knows the name of the program it runs, not only where it sat in the
        // registry when the file was written: a settings file from before names were kept
        // gains them here, and one whose registry was reordered by hand is put right
        let tools = self.external_tools.clone();
        crate::tooling::bind_steps(&tools, &mut self.automation_plans);
        self
    }

    /// Read `dir/settings.json`: the defaults when there's no file yet; Err (with a message
    /// for the Event log) when it can't be read or parsed, and the defaults are used.
    pub fn load(dir: &std::path::Path) -> Result<Self, String> {
        let path = dir.join(SETTINGS_FILE);
        match std::fs::read_to_string(&path) {
            Ok(text) => serde_json::from_str::<Self>(&text).map(Self::clamped)
                .map_err(|e| format!("Couldn't read {}: {e}. Using default settings.", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(format!("Couldn't read {}: {e}. Using default settings.", path.display())),
        }
    }

    /// The settings a run starts with: settings.json from the config directory, unless
    /// `load` is off (screenshot runs) or this is a unit test; plus a load warning, if any.
    fn initial(load: bool) -> (Self, Option<String>) {
        if !load || cfg!(test) {
            return (Self::default(), None);
        }
        match Self::load(&crate::ca::config_dir()) {
            Ok(s) => (s, None),
            Err(e) => (Self::default(), Some(e)),
        }
    }

    /// Write `dir/settings.json` (owner-only, like the CA key).
    pub fn save(&self, dir: &std::path::Path) -> std::io::Result<()> {
        crate::paths::create_private_dir(dir)?;
        let json = serde_json::to_string_pretty(self).map_err(std::io::Error::other)?;
        crate::paths::write_private(&dir.join(SETTINGS_FILE), json.as_bytes())
    }

    /// The network options a request uses, built from these settings alone.
    ///
    /// The drawn app reaches the same thing through [`App::send_options`], which also folds in
    /// a project's per-setting overrides; a run with no window behind it has only the global
    /// settings, so it builds the options straight from them.
    pub fn send_options(&self) -> crate::http::SendOptions {
        crate::http::SendOptions {
            timeout: std::time::Duration::from_secs(self.http_timeout_secs),
            net: crate::upstream::NetConfig {
                upstream: self.upstream_proxy.clone(),
                verify_tls: self.protocol.verify_upstream_tls,
                enable_http2: self.protocol.enable_http2,
                platform_auth: self.platform_auth.clone(),
                client_certs: self.client_certs.clone(),
            },
            max_body: (self.max_body_kib as u64).saturating_mul(1024),
        }
    }
}

/// Per-project overrides of user settings. When a field is `Some`, the project uses that value
/// instead of the global one in [`UserSettings`]; `None` means "inherit the global default".
/// Saved in the project file; only the settings for which a per-project override is meaningful
/// appear here.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Overrides {
    pub theme: Option<ThemeMode>,
    pub http_timeout_secs: Option<u64>,
    pub proxy_read_timeout_secs: Option<u64>,
    pub upstream_proxy: Option<UpstreamProxyConfig>,
    #[serde(default)]
    pub platform_auth: Option<Vec<crate::auth::PlatformAuthRule>>,
    #[serde(default)]
    pub client_certs: Option<Vec<crate::auth::ClientCertRule>>,
    pub verify_upstream_tls: Option<bool>,
}

/// What a new project starts with in Repeater and Intruder.
pub const DEFAULT_REP_URL: &str = "https://example.com/";
pub const DEFAULT_REP_REQUEST: &str = concat!("GET / HTTP/1.1\nHost: example.com\nUser-Agent: ForgeProxy/", env!("CARGO_PKG_VERSION"), "\nAccept: */*\nConnection: close\n\n");
pub const DEFAULT_INT_TARGET: &str = "https://example.com";
pub const DEFAULT_INT_TEMPLATE: &str = "POST /example?p1=§p1val§&p2=§p2val§ HTTP/1.0\nHost: example.com\nCookie: c=§cval§\nContent-Length: 17\n\np3=§p3val§&p4=§p4val§";

/// A new project's Dashboard tasks: the live passive crawl.
pub fn default_tasks() -> Vec<Task> {
    vec![Task { id: next_task_id(), stop: None, pause: None, kind: TaskKind::LiveCrawl, url: String::new(), capturing: true, running: true, requests: 0, findings: Vec::new(), log: Vec::new() }]
}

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

pub struct App {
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
    /// Per-project overrides of `settings`, saved in the project file.
    pub overrides: Overrides,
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
    pub tx: Sender<Job>,
    pub rx: Receiver<Job>,

    // project: starts as a temporary in-memory project; Project menu dialogs change it
    pub project_dialog: Option<ProjectDialog>,
    pub project_name: String,
    pub project_file: String, // path field of the open dialog
    pub project_path: Option<String>, // None = temporary project
    /// "Save Project Before Exiting?" is showing.
    pub show_exit_save_dialog: bool,
    /// Project > New project...: the "New project" choice (save to a file, or temporary).
    pub show_new_project_dialog: bool,
    /// Close without asking (chosen "Discard & Exit", saved, or screenshot mode).
    pub force_exit: bool,
    /// When the open project's state was last offered to autosave, and what it was then.
    pub autosave: crate::project::Autosave,
    /// "Save Project" was chosen in the exit dialog: close once the save has worked.
    pub exit_after_save: bool,
    pub project_msg: String,

    // proxy
    pub proxy: crate::proxy::Shared,
    pub proxy_host: String,
    pub proxy_port: String,
    pub proxy_msg: String,
    pub extra_listeners: Vec<ExtraListenerRuntime>,
    pub held_edit: String,
    /// The held request whose text `held_edit` holds (None: nothing loaded).
    pub held_loaded: Option<u64>,
    pub mr_sel: Option<usize>,
    pub proxy_sub: u8,
    /// Proxy > WebSockets: the captured message the payload pane is showing, by its id. By id
    /// and not by row, which filtering and sorting move about.
    pub ws_sel: Option<usize>,
    /// Proxy > WebSockets: the message being composed, and whether it goes as text or as bytes.
    pub ws_compose: String,
    pub ws_compose_binary: bool,
    /// What the composer has to say about the last attempt, shown beside it.
    pub ws_compose_msg: String,
    pub mr_rules: Vec<rewrite::Rule>,

    // target
    pub target_sub: u8,
    pub target_scope: crate::scope::TargetScope,
    /// The site map tree, rebuilt lazily from history (see [`crate::actions::sync_site_map`]).
    pub site_map: crate::target::SiteMap,
    /// How many history entries have already been filed into `site_map`.
    pub site_map_cursor: usize,
    /// Site map filter bar: show only what the target scope covers.
    pub site_map_scope_only: bool,
    /// Site map filter bar: plain-text search over node names and URLs.
    pub site_map_search: String,
    /// The site map's filter expression (see `filter.rs`), over the requests listed beside the
    /// tree; one that reads the messages is checked on a worker.
    pub site_map_expression: String,
    pub site_map_expression_search: crate::history::BackgroundHits,
    /// Global text search across ALL captured requests and responses (C8).
    pub site_map_global_search: String,
    pub site_map_global_hits: crate::history::BackgroundHits,
    /// Right-pane view in Target > Site map: 0 = Requests, 1 = Branch insights (C8).
    pub site_map_panel_tab: u8,
    /// Cached per-branch insights keyed by `(branch_url, history_rev, total_findings)`.
    pub site_map_insights_cache: Option<(String, u64, usize, crate::target::BranchInsights)>,
    /// The site map node (its `full_url`) whose requests are shown, if any.
    pub target_selected_node: Option<String>,
    /// The history id open in the site map's request/response viewer, if any.
    pub target_selected_history_id: Option<usize>,
    /// Selected scope rule: (in the exclude list, index).
    pub scope_sel: Option<(bool, usize)>,
    pub issue_sel: usize,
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
    /// The last tab id handed out (ids are never reused, so a late response can't land in
    /// a different tab).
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
    /// Where each input iteration set's values come from: the list above, or a generator.
    pub int_source_a: crate::intruder::InputSource,
    pub int_source_b: crate::intruder::InputSource,
    /// Per-value processing rules for set 1 and set 2 (A12).
    pub int_rules_a: Vec<crate::intruder::ProcessingRule>,
    pub int_rules_b: Vec<crate::intruder::ProcessingRule>,
    /// Additional input iteration sets (sets 3..N) for Pitchfork/Cluster bomb with 3+ positions (A12).
    pub int_extra_sets: Vec<crate::intruder::PayloadSetConfig>,
    /// Which payload set index (0-based) is currently open in the Intruder side panel.
    pub int_active_set: usize,
    /// Draft processing rule kind index and parameter inputs in the Intruder UI.
    pub int_new_rule_kind: usize,
    pub int_new_rule_arg1: String,
    pub int_new_rule_arg2: String,
    /// Per-attack grep-match rules (A11).
    pub int_grep_match: Vec<crate::intruder::GrepMatchRule>,
    pub int_new_grep_label: String,
    pub int_new_grep_pattern: String,
    pub int_new_grep_regex: bool,
    pub int_new_grep_case: bool,
    /// Per-attack regex extract rules (A11).
    pub int_grep_extract: Vec<crate::intruder::GrepExtractRule>,
    pub int_new_extract_name: String,
    pub int_new_extract_pattern: String,
    /// Send a baseline request before an attack and flag responses that differ (A11).
    pub int_compare_baseline: bool,
    /// Snapshot of extract rule names active for the currently displayed attack results.
    pub int_result_extract_names: Vec<String>,
    /// Filter applied to the attack results table (A11).
    pub int_filter: crate::intruder::IntruderFilter,
    pub int_attack: AttackType,
    pub int_results: Vec<IntResult>,
    pub int_running: bool,
    /// Requests the current attack will send (progress bar total).
    pub int_total: usize,
    /// Bumped by every new attack, so late results from an older one are ignored.
    pub int_attack_id: u64,
    pub int_stop: Arc<std::sync::atomic::AtomicBool>,
    pub show_attack: bool,
    /// "Update Host header to match target": send the target's host instead of the template's.
    pub int_update_host: bool,
    /// How a payload is written into a marked position: encoded (the default) or byte for byte.
    pub int_payload_encoding: crate::intruder::PayloadEncoding,
    pub int_msg: String,
    pub int_sel: Option<(usize, usize)>,
    /// The results-table row open in the detail viewer (its history id), if any.
    pub int_result_sel: Option<usize>,
    /// Which results column the table is sorted by, and which way round.
    pub int_sort: crate::intruder::IntruderSort,

    // sequencer
    /// Which sub-tab is showing: 0 Capture, 1 Manual load, 2 Analysis.
    pub seq_sub: u8,
    /// The raw request sent repeatedly to collect tokens, and its origin for sending.
    pub seq_template: String,
    pub seq_origin: String,
    pub seq_location: crate::sequencer::TokenLocation,
    pub seq_format: crate::sequencer::TokenFormat,
    pub seq_target_samples: usize,
    pub seq_samples: Vec<String>,
    pub seq_running: bool,
    /// Bumped on every new Sequencer capture so late tokens from an earlier run are ignored.
    pub seq_run_id: u64,
    pub seq_stop: Arc<std::sync::atomic::AtomicBool>,
    /// "Manual load": the pasted or loaded text waiting to be read as tokens.
    pub seq_paste: String,
    /// Status line under the capture controls (last miss, or an error).
    pub seq_message: String,
    pub seq_analysis: Option<crate::sequencer::SequencerAnalysis>,

    // decoder
    pub dec_blocks: Vec<DecBlock>,
    /// Raw bytes for each Decoder stage (`dec_raw[0]` is Box 1's raw bytes).
    pub dec_raw: Vec<Vec<u8>>,
    /// Editable hex buffer for Box 1 when Hex mode is selected.
    pub dec_hex_input: String,
    /// Validation warning when Box 1's hex buffer contains invalid or odd-length hex.
    pub dec_hex_error: Option<String>,
    /// Decoder view: 0 Transform, 1 JWT Inspector.
    pub dec_view: u8,
    /// Stage index awaiting confirmation in the Decoder delete/reset modal.
    pub decoder_pending_delete: Option<usize>,
    /// Secret key used by HMAC stages in the Decoder.
    pub dec_hmac_key: String,
    /// Inspector panel (Repeater, Intercept, HTTP history): shown, and how wide.
    pub inspector: crate::ui_inspector::InspectorState,
    /// Root CA (loaded or created at startup); None if that failed (see `ca_error`).
    pub ca: Option<Arc<crate::ca::CertificateAuthority>>,
    pub ca_error: Option<String>,
    /// Per-host TLS server configs signed by `ca` (rebuilt whenever the CA changes).
    pub tls_cache: Option<Arc<crate::ca::TlsConfigCache>>,
    /// Settings > Proxy: folder the CA certificate is exported to, and the last result.
    pub ca_export_dir: String,
    pub ca_msg: String,
    pub ca_confirm_regenerate: bool,
    /// Token shown in the JWT Inspector.
    pub jwt_input: String,

    // comparer
    pub comparer_items: Vec<crate::comparer::ComparerItem>,
    /// Selected item (index) in the Item 1 and Item 2 lists.
    pub comparer_sel_a: Option<usize>,
    pub comparer_sel_b: Option<usize>,
    /// Active Comparer table pane: 0 = Item 1, 1 = Item 2.
    pub comparer_active_pane: u8,
    /// The open comparison window.
    pub comparer_active_diff: Option<crate::comparer::DiffView>,
    pub comparer_next_id: usize,
    /// Text typed or pasted into the Comparer to add as an item.
    pub comparer_paste: String,

    // organizer
    pub organizer: Vec<OrgItem>,
    /// The selected item, by [`OrgItem::id`] -- not by row, which sorting and filtering move
    /// about, and not by index, which a removal shifts.
    pub org_sel: Option<usize>,
    /// The collections items are filed in, the inbox first.
    pub org_collections: Vec<crate::organizer::OrgCollection>,
    /// The collection whose table is showing, by id.
    pub org_collection: usize,
    /// The filters and the sort order of that table.
    pub org_view: crate::organizer::OrgView,
    /// The collection being renamed and the name being typed, while the sidebar is asking.
    pub org_renaming: Option<(usize, String)>,
    /// The name being typed for a new collection, while the sidebar is asking.
    pub org_new_collection: Option<String>,
    /// What became of the last collection that was deleted, to say where its items went.
    pub org_message: String,

    // extensions
    pub show_settings: bool,
    pub settings_page: SettingsPage,
    /// Card the Settings window scrolls to once (deep links from the command palette).
    pub settings_focus: Option<&'static str>,
    // automation
    /// Which registered program or pipeline the Automation tab has open for editing.
    pub automation_sel: crate::ui_automation::AutomationSel,
    /// What the Automation sidebar's search box holds: it narrows both of the lists under it
    /// and is a view of the session, not something registered, so it is never saved.
    pub automation_filter: String,
    /// A bundle chosen for import, waiting at the preview dialog for the user to look it over.
    /// `None` when no import is being considered.
    pub automation_import: Option<crate::ui_automation::ImportPreview>,
    /// The address a run is started on, and the recorded exchange it was picked from (None
    /// when it was typed by hand).
    pub automation_target: String,
    pub automation_source: Option<usize>,
    /// Which of the console's three tabs is showing, and which run it is showing.
    pub automation_console: crate::ui_automation::ConsoleTab,
    pub automation_run_sel: Option<u64>,
    /// The line under the run bar: what was started, or why nothing was.
    pub automation_msg: String,
    /// Active Automation sub-view (`0` = External tools, `1` = Scripts).
    pub automation_subtab: u8,
    /// Currently selected script index in `settings.scripts`.
    pub script_sel: Option<usize>,
    /// Last Compile & Test result shown in the Script Manager console.
    pub script_test_outcome: Option<crate::script::ScriptTestOutcome>,
    /// Status banner message in the Script Manager (import/export/delete feedback).
    pub script_msg: String,
    /// Monotonic counter bumped whenever `settings.scripts` is edited so cached traffic
    /// filters rebuild immediately.
    pub script_revision: u64,
    /// Every program and pipeline run this session, newest last, bounded.
    pub runs: crate::tooling::RunLog,
    /// Issues reported by a program, through the Automation tab. Kept beside the scan tasks'
    /// own findings, and shown with them in the Dashboard and the All issues drawer.
    pub findings: Vec<Finding>,
    /// The shortcut editor is listening for the keys to give this action. While it is, the
    /// dispatch stands down: otherwise the keys being offered are swallowed by whatever they
    /// are currently bound to, and a shortcut already in use could never be moved.
    pub hotkey_capturing: Option<String>,
    /// Repeater: decompress gzip/deflate responses.
    pub rep_unpack: bool,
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
    /// Font size of the HTTP message editors.
    pub show_palette: bool,
    pub palette_query: String,
    /// Highlighted row in the command palette.
    pub palette_sel: usize,
    /// Bottom drawer above the status bar: which tab is open, if any.
    pub drawer: Option<DrawerTab>,
    /// The navigation rail collapsed to icons by hand, with the `<<` button at its foot.
    ///
    /// This is the user's own say, and only ever *narrows* the rail: the window's width has
    /// the final word on how wide the rail may be (see [`crate::ui_core::rail_mode`]), so a
    /// window too narrow for labels shows icons whatever this holds.
    pub rail_collapsed: bool,
    /// Whether the rail is showing as an overlay, which is the only way to reach it on a
    /// window too narrow to give it a column of its own. Closes on any navigation.
    pub rail_overlay: bool,
    pub rep_follow: bool,
    pub int_concurrency: usize,
    pub int_delay_ms: u64,
    /// Sequencer live capture: requests sent at once.
    pub sequencer_threads: usize,

    // dashboard
    pub tasks: Vec<Task>,
    pub task_sel: usize,
    pub task_sub: u8,
    pub finding_sel: usize,
    pub show_new_scan: bool,
    pub new_scan_urls: String,
    pub new_scan_crawl: bool,
    pub new_scan_browser_crawl: bool,
    pub report_msg: String,
    pub report_filter: crate::export::ReportFilter,
    /// Named scan profiles stored in the project (intensity, crawl bounds, per-check toggles).
    pub scan_profiles: Vec<crate::scan::ScanProfile>,
    /// Index into `scan_profiles` used by "New scan" and Settings > Scanner > Scan profiles.
    pub active_scan_profile: usize,
    /// New profile draft name in Settings > Scanner > Scan profiles.
    pub new_profile_name: String,
    /// Check filter query in Settings > Scanner > Check toggles.
    pub scan_check_filter: String,
    /// Project-scoped session handling (cookie jar, login macros, session rules, user identities).
    pub session: crate::session::SharedSession,
    /// UI draft state for Settings > Network > Sessions.
    pub sess_macro_sel: usize,
    pub sess_new_macro_name: String,
    pub sess_msg: String,
    pub sess_macro_running: bool,

    // interactor
    pub interactor_server: String,
    /// Sent as the `Authorization` header to a relay that asks for one. Blank for the public
    /// relays, which do not.
    pub interactor_token: String,
    /// Whether the "Self-host Interactsh" helper modal is open.
    pub show_interactor_self_host: bool,
    /// Domain input in the "Self-host Interactsh" helper modal.
    pub interactor_self_host_domain: String,
    /// Generated or user-edited token in the "Self-host Interactsh" helper modal.
    pub interactor_self_host_token: String,
    /// Settings > Scanner: credentials for the authenticated crawl, kept with the project.
    pub scan_login_user: String,
    pub scan_login_password: String,
    /// The session registered with the relay: the correlation id payloads are built from and
    /// the key the interactions come back encrypted to.
    pub interactor_session: Option<crate::interactor::OastSession>,
    /// A session is being registered in the background.
    pub interactor_registering: bool,
    /// Which interaction's message is open under the table, by its stable
    /// [`crate::interactor::InteractorInteraction::id`] rather than by row, so that re-sorting or
    /// filtering the table cannot move the selection onto a different interaction.
    pub interactor_sel: Option<usize>,
    /// The protocol pill that is on, the search box, and the column the table is sorted by.
    pub interactor_view: crate::interactor::InteractorView,
    /// Poll on a timer while the Interactor tab is open. Switched off again by a failed
    /// poll or registration, so a relay that has gone away is asked once, not forever.
    pub interactor_auto_poll: bool,
    /// When the timer last started a poll. Not kept in a project: a timer is about this run
    /// of the app, not about the work saved in it.
    pub interactor_last_poll: Option<std::time::Instant>,
    pub interactor_payloads: Vec<String>,
    pub interactor_interactions: Vec<crate::interactor::InteractorInteraction>,
    pub interactor_polling: bool,
    pub interactor_msg: String,
    pub interactor_custom: String,
    pub interactor_with_server: bool,
    pub event_log: crate::proxy::Events,

    // site map / logger selection
    pub history_sel: Option<usize>,
    // traffic filter bar (HTTP history, site map, Logger)
    /// HTTP history / Logger / site map filter ribbon and sort order.
    pub history_filter: crate::history::HistoryFilter,
    /// "Search request and response": reads the messages on disk on a worker.
    pub message_search: crate::history::MessageSearch,
    /// A filter expression that reads the messages: checked against the store on a worker.
    pub expression_search: crate::history::BackgroundHits,
    /// "Find in message" was asked for: the pane in use opens its find bar this frame.
    pub find_in_message: bool,
    pub sitemap_path: Option<String>,

    // one-off CLI startup overrides: honored for this session without overwriting settings.json
    pub cli_proxy_host: Option<String>,
    pub cli_proxy_port: Option<String>,
    pub cli_theme: Option<ThemeMode>,
    pub last_resolved_rules_key: Option<(Vec<crate::rewrite::Rule>, Vec<crate::tooling::ExternalTool>)>,

    // screenshot driver
    pub shot_path: Option<String>,
    pub frame: u64,
    pub shot_requested: bool,
}

#[allow(dead_code)]
pub type AppState = App;

impl App {
    /// The app with nothing asked for on the command line. `main` goes through
    /// [`App::new_with`], so outside the tests that build an app of their own nothing calls
    /// this.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn new(cc: &eframe::CreationContext<'_>, shot_path: Option<String>, start_tab: Option<Tab>, light: bool) -> Self {
        Self::new_with(cc, shot_path, start_tab, light, &crate::cli::Startup::default())
    }

    /// As [`App::new`], with what the command line asked for at startup applied in time to
    /// matter: the listener address before the listener goes up, and the project before
    /// anything is drawn.
    pub fn new_with(
        cc: &eframe::CreationContext<'_>,
        shot_path: Option<String>,
        start_tab: Option<Tab>,
        light: bool,
        startup: &crate::cli::Startup,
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
        let history = crate::store::Store::temporary();
        let next_id = Arc::new(Mutex::new(0usize));
        let capture_paused = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let entry_limit = Arc::new(std::sync::atomic::AtomicUsize::new(settings.max_entries));
        let body_limit = Arc::new(std::sync::atomic::AtomicUsize::new(settings.max_body_kib.saturating_mul(1024)));
        let pause_when_full = Arc::new(std::sync::atomic::AtomicBool::new(settings.pause_when_full));
        let events: crate::proxy::Events = Arc::new(Mutex::new(Default::default()));
        let ws_messages: crate::websocket::MessageLog = Arc::new(Mutex::new(Vec::new()));
        let ws_next_id = Arc::new(Mutex::new(0usize));
        let start_proxy = shot_path.is_none();
        let mut app = Self {
            settings_last_seen: settings.clone(),
            settings_dirty_at: None,
            settings_write_failed: false,
            settings,
            overrides: Overrides::default(),
            tab: start_tab.unwrap_or(Tab::Dashboard),
            history: history.clone(),
            next_id: next_id.clone(),
            capture_paused: capture_paused.clone(),
            entry_limit: entry_limit.clone(),
            pause_when_full: pause_when_full.clone(),
            tx, rx,
            project_dialog: None,
            project_name: String::new(),
            project_file: String::new(),
            project_path: None,
            show_exit_save_dialog: false,
            show_new_project_dialog: false,
            // screenshot runs close themselves when done
            force_exit: shot_path.is_some(),
            autosave: Default::default(),
            exit_after_save: false,
            project_msg: String::new(),
            proxy: crate::proxy::Shared {
                history: history.clone(),
                next_id: next_id.clone(),
                ws_messages: ws_messages.clone(),
                ws_next_id: ws_next_id.clone(),
                ws_live: Arc::new(Mutex::new(Vec::new())),
                capture_paused: capture_paused.clone(),
                entry_limit: entry_limit.clone(),
                body_limit,
                pause_when_full: pause_when_full.clone(),
                intercept: Arc::new(std::sync::atomic::AtomicBool::new(rules::INTERCEPT_AT_STARTUP)),
                intercept_requests: Arc::new(std::sync::atomic::AtomicBool::new(true)),
                intercept_responses: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                intercept_response_skip_media: Arc::new(std::sync::atomic::AtomicBool::new(true)),
                intercept_ws_c2s: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                intercept_ws_s2c: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                held: Arc::new(Mutex::new(Vec::new())),
                rules: Arc::new(Mutex::new(rewrite::defaults())),
                events: events.clone(),
                running: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                stop: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                use_rules: Arc::new(std::sync::atomic::AtomicBool::new(true)),
                fix_length: Arc::new(std::sync::atomic::AtomicBool::new(true)),
                // on out of the box: the launched browser trusts the root CA by its SPKI pin
                decrypt_https: Arc::new(std::sync::atomic::AtomicBool::new(true)),
                intercept_only_in_scope: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                scope: Arc::new(Mutex::new(crate::scope::TargetScope::default())),
                tls_passthrough: Arc::new(Mutex::new(Vec::new())),
                skip_extensions: Arc::new(Mutex::new(rules::default_skip_extensions())),
                read_timeout_secs: Arc::new(std::sync::atomic::AtomicU64::new(DEFAULT_PROXY_READ_TIMEOUT)),
                upstream_proxy: Arc::new(Mutex::new(UpstreamProxyConfig::default())),
                platform_auth: Arc::new(Mutex::new(Vec::new())),
                client_certs: Arc::new(Mutex::new(Vec::new())),
                verify_upstream_tls: Arc::new(std::sync::atomic::AtomicBool::new(ProtocolSettings::default().verify_upstream_tls)),
                enable_http2: Arc::new(std::sync::atomic::AtomicBool::new(ProtocolSettings::default().enable_http2)),
                scripts: Arc::new(Mutex::new(Vec::new())),
                tls: Arc::new(Mutex::new(None)),
                upstream_tls: crate::proxy::upstream_client_config(),
            },
            proxy_host: rules::PROXY_HOST.into(),
            proxy_port: rules::PROXY_PORT.to_string(),
            proxy_msg: String::new(),
            extra_listeners: Vec::new(),
            held_edit: String::new(),
            held_loaded: None,
            mr_sel: None,
            proxy_sub: 0,
            ws_sel: None,
            ws_compose: String::new(),
            ws_compose_binary: false,
            ws_compose_msg: String::new(),
            mr_rules: rewrite::defaults(),
            target_sub: 0,
            target_scope: crate::scope::TargetScope::default(),
            site_map: crate::target::SiteMap::default(),
            site_map_cursor: 0,
            site_map_scope_only: false,
            site_map_search: String::new(),
            site_map_expression: String::new(),
            site_map_expression_search: Default::default(),
            site_map_global_search: String::new(),
            site_map_global_hits: Default::default(),
            site_map_panel_tab: 0,
            site_map_insights_cache: None,
            target_selected_node: None,
            target_selected_history_id: None,
            scope_sel: None,
            issue_sel: 0,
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
            disc_run_id: 0,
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
            ws_rep_conn_id: 0,
            ws_rep_handle: None,
            ws_rep_messages: Vec::new(),
            ws_rep_sel: None,
            ws_rep_draft: String::new(),
            ws_rep_binary: false,
            ws_iter_source: Default::default(),
            ws_iter_list: String::new(),
            ws_iter_delay_ms: 50,
            ws_iter_running: false,
            ws_iter_run_id: 0,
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
            int_attack_id: 0,
            int_stop: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            show_attack: false,
            int_update_host: true,
            int_payload_encoding: crate::intruder::PayloadEncoding::default(),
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
            seq_run_id: 0,
            seq_stop: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            seq_paste: String::new(),
            seq_message: String::new(),
            seq_analysis: None,
            dec_blocks: vec![DecBlock { text: String::new(), hex: false, label: None, color: Color32::TRANSPARENT }],
            dec_raw: vec![Vec::new()],
            dec_hex_input: String::new(),
            dec_hex_error: None,
            dec_view: 0,
            decoder_pending_delete: None,
            dec_hmac_key: String::new(),
            inspector: crate::ui_inspector::InspectorState::default(),
            ca: None,
            ca_error: None,
            tls_cache: None,
            ca_export_dir: crate::ca::default_export_dir().display().to_string(),
            ca_msg: String::new(),
            ca_confirm_regenerate: false,
            jwt_input: String::new(),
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
            show_settings: false,
            settings_page: SettingsPage::Proxy,
            settings_focus: None,
            automation_sel: crate::ui_automation::AutomationSel::None,
            automation_filter: String::new(),
            automation_import: None,
            automation_target: String::new(),
            automation_source: None,
            automation_console: crate::ui_automation::ConsoleTab::Stdout,
            automation_run_sel: None,
            automation_msg: String::new(),
            automation_subtab: 0,
            script_sel: None,
            script_test_outcome: None,
            script_msg: String::new(),
            script_revision: 0,
            runs: crate::tooling::RunLog::new(Some(cc.egui_ctx.clone())),
            findings: Vec::new(),
            hotkey_capturing: None,
            rep_unpack: true,
            intercept_default: rules::INTERCEPT_AT_STARTUP,
            intercept_only_in_scope: false,
            tls_passthrough: Vec::new(),
            skip_extensions: rules::default_skip_extensions(),
            skip_extensions_new: String::new(),
            skip_extensions_sel: None,
            tls_passthrough_new: String::new(),
            tls_passthrough_sel: None,
            show_palette: false,
            palette_query: String::new(),
            palette_sel: 0,
            drawer: None,
            rail_collapsed: false,
            rail_overlay: false,
            rep_follow: rules::REPEATER_FOLLOW_REDIRECTS,
            int_concurrency: rules::POOL_CONCURRENT_LIMIT,
            int_delay_ms: 0,
            sequencer_threads: rules::SEQUENCER_THREADS,
            tasks: default_tasks(),
            task_sel: 0,
            task_sub: 0,
            finding_sel: 0,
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
            interactor_server: crate::interactor::DEFAULT_SERVER.into(),
            interactor_token: String::new(),
            show_interactor_self_host: false,
            interactor_self_host_domain: String::new(),
            interactor_self_host_token: String::new(),
            scan_login_user: String::new(),
            scan_login_password: String::new(),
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
            event_log: events,
            history_sel: None,
            history_filter: crate::history::HistoryFilter::default(),
            message_search: Default::default(),
            expression_search: Default::default(),
            find_in_message: false,
            sitemap_path: None,
            cli_proxy_host: None,
            cli_proxy_port: None,
            cli_theme,
            last_resolved_rules_key: None,
            shot_path,
            frame: 0,
            shot_requested: false,
        };
        if let Some(w) = settings_warning {
            crate::proxy::log_warning(&app.proxy.events, w);
        }
        // unit tests construct App too; they must not touch the real config directory
        #[cfg(not(test))]
        app.load_ca();
        // the persisted former-session settings become the live values before the listener starts
        app.apply_user_settings();
        // and the command line has the last word over them, also before it starts
        app.apply_startup(startup);
        if start_proxy {
            crate::ui_proxy::start_listener(&mut app);
        }
        app
    }

    /// Apply what the command line asked for, on top of the saved settings: the address to
    /// listen on, the address a pipeline would run on, and the project to open. A project that
    /// cannot be read is said so in the Event log and the app opens without it, rather than
    /// refusing to open at all.
    fn apply_startup(&mut self, s: &crate::cli::Startup) {
        if let Some(host) = s.bind.as_deref().map(str::trim).filter(|h| !h.is_empty()) {
            self.proxy_host = host.to_string();
            self.cli_proxy_host = Some(host.to_string());
        }
        if let Some(port) = s.port {
            let p = port.to_string();
            self.proxy_port = p.clone();
            self.cli_proxy_port = Some(p);
        }
        if let Some(url) = s.target.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
            self.automation_target = url.to_string();
        }
        if let Some(path) = &s.project {
            if let Err(e) = crate::project::open(self, path) {
                crate::proxy::log_error(&self.proxy.events, e);
            }
        }
    }

    /// Resolve the effective user settings for this project: the global `settings`, with any
    /// per-project `overrides` applied on top (clamped to valid ranges).
    pub fn eff(&self) -> UserSettings {
        let mut s = self.settings.clone();
        if let Some(t) = self.cli_theme {
            s.theme = t;
        }
        let o = &self.overrides;
        if let Some(v) = o.theme { s.theme = v; }
        if let Some(v) = o.http_timeout_secs { s.http_timeout_secs = v.clamp(1, 120); }
        if let Some(v) = o.proxy_read_timeout_secs { s.proxy_read_timeout_secs = v.clamp(5, 3600); }
        if let Some(v) = &o.upstream_proxy { s.upstream_proxy = v.clone(); }
        if let Some(v) = &o.platform_auth { s.platform_auth = v.clone(); }
        if let Some(v) = &o.client_certs { s.client_certs = v.clone(); }
        if let Some(v) = o.verify_upstream_tls { s.protocol.verify_upstream_tls = v; }
        s
    }

    /// Set the effective theme: writes to the project override when one is active, else to the
    /// global setting. Used by the menu-bar quick toggle.
    pub fn set_theme(&mut self, look: ThemeMode) {
        self.cli_theme = None;
        match &mut self.overrides.theme {
            Some(t) => *t = look,
            None => self.settings.theme = look,
        }
    }

    /// Copy the persisted former-session settings into the live `App`/proxy fields (on startup).
    fn apply_user_settings(&mut self) {
        let s = &self.settings;
        self.proxy_host = s.proxy_host.clone();
        self.proxy_port = s.proxy_port.clone();
        self.int_concurrency = s.int_concurrency;
        self.int_delay_ms = s.int_delay_ms;
        self.int_update_host = s.int_update_host;
        self.int_payload_encoding = s.int_payload_encoding;
        self.rep_follow = s.rep_follow;
        self.rep_unpack = s.rep_unpack;
        self.sequencer_threads = s.sequencer_threads;
        self.proxy.use_rules.store(s.intercept_rules, std::sync::atomic::Ordering::SeqCst);
        self.proxy.intercept_requests.store(s.intercept_requests, std::sync::atomic::Ordering::SeqCst);
        self.proxy.intercept_responses.store(s.intercept_responses, std::sync::atomic::Ordering::SeqCst);
        self.proxy.intercept_response_skip_media.store(s.intercept_response_skip_media, std::sync::atomic::Ordering::SeqCst);
        self.proxy.intercept_ws_c2s.store(s.intercept_ws_c2s, std::sync::atomic::Ordering::SeqCst);
        self.proxy.intercept_ws_s2c.store(s.intercept_ws_s2c, std::sync::atomic::Ordering::SeqCst);
        self.proxy.fix_length.store(s.fix_length, std::sync::atomic::Ordering::SeqCst);
        // an empty setting means nobody has chosen a folder yet, so the usual one stands
        if !s.ca_export_dir.trim().is_empty() {
            self.ca_export_dir = s.ca_export_dir.clone();
        }
    }

    /// Copy the live former-session settings back into `settings` (before saving on exit).
    /// One-off CLI `--bind`/`--port` overrides are not persisted unless the user edits them.
    fn collect_user_settings(&mut self) {
        if self.cli_proxy_host.as_deref() != Some(self.proxy_host.as_str()) {
            self.cli_proxy_host = None;
            self.settings.proxy_host = self.proxy_host.clone();
        }
        if self.cli_proxy_port.as_deref() != Some(self.proxy_port.as_str()) {
            self.cli_proxy_port = None;
            self.settings.proxy_port = self.proxy_port.clone();
        }
        self.settings.int_concurrency = self.int_concurrency;
        self.settings.int_delay_ms = self.int_delay_ms;
        self.settings.int_update_host = self.int_update_host;
        self.settings.int_payload_encoding = self.int_payload_encoding;
        self.settings.rep_follow = self.rep_follow;
        self.settings.rep_unpack = self.rep_unpack;
        self.settings.sequencer_threads = self.sequencer_threads;
        self.settings.intercept_rules = self.proxy.use_rules.load(std::sync::atomic::Ordering::SeqCst);
        self.settings.intercept_requests = self.proxy.intercept_requests.load(std::sync::atomic::Ordering::SeqCst);
        self.settings.intercept_responses = self.proxy.intercept_responses.load(std::sync::atomic::Ordering::SeqCst);
        self.settings.intercept_response_skip_media = self.proxy.intercept_response_skip_media.load(std::sync::atomic::Ordering::SeqCst);
        self.settings.intercept_ws_c2s = self.proxy.intercept_ws_c2s.load(std::sync::atomic::Ordering::SeqCst);
        self.settings.intercept_ws_s2c = self.proxy.intercept_ws_s2c.load(std::sync::atomic::Ordering::SeqCst);
        self.settings.fix_length = self.proxy.fix_length.load(std::sync::atomic::Ordering::SeqCst);
        self.settings.ca_export_dir = self.ca_export_dir.clone();
    }

    /// Notice a change to the user settings and write them out once the change has settled.
    ///
    /// These used to reach disk only in `on_exit`, so anything that ended the run another way
    /// -- a crash, a signal -- took the session's settings with it. The change is found by
    /// comparing against the previous frame rather than by a flag on every control, so a
    /// setting changed from a menu or a toolbar is noticed exactly like one changed in the
    /// Settings window, and a control added later needs no wiring to be saved.
    fn flush_user_settings(&mut self, ctx: &egui::Context) {
        // a test must not write to the person's real configuration directory, and a
        // screenshot run deliberately leaves no trace
        if cfg!(test) || self.shot_path.is_some() {
            return;
        }
        self.collect_user_settings();
        if self.settings != self.settings_last_seen {
            self.settings_last_seen = self.settings.clone();
            self.settings_dirty_at = Some(std::time::Instant::now());
        }
        let Some(changed_at) = self.settings_dirty_at else {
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
        self.settings_dirty_at = None;
        match self.settings.save(&crate::ca::config_dir()) {
            Ok(()) => self.settings_write_failed = false,
            Err(e) => {
                if !self.settings_write_failed {
                    self.settings_write_failed = true;
                    crate::proxy::log_error(&self.event_log, format!("Couldn't save settings: {e}"));
                }
            }
        }
    }

    pub fn p(&self) -> Palette { theme::palette(self.eff().theme) }

    /// The traffic store, as a background sender takes it: a clone it can keep for as long as
    /// it runs, through which everything it sends reaches Logger.
    pub fn recorder(&self) -> crate::http::Recorder {
        crate::http::Recorder {
            history: self.history.clone(),
            next_id: self.next_id.clone(),
            paused: self.capture_paused.clone(),
            limit: self.entry_limit.clone(),
            pause_when_full: self.pause_when_full.clone(),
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
            max_body: (self.settings.max_body_kib as u64).saturating_mul(1024),
        }
    }

    /// Something a project file would keep is in the app: captured history, a Repeater
    /// Whether any traffic has been captured yet, so a passive audit of it has something to read.
    pub fn has_traffic(&self) -> bool {
        !self.history.is_empty()
    }

    /// request, Organizer items, scope rules or Intruder payloads (saved or not).
    pub fn has_project_data(&self) -> bool {
        !self.history.is_empty()
            || !self.proxy.ws_messages.lock().unwrap_or_else(|e| e.into_inner()).is_empty()
            || self.repeater_tabs.len() > 1
            || self.repeater_tabs.iter().any(|t| t.has_data())
            || !self.organizer.is_empty()
            || !self.findings.is_empty()
            || self.tasks.iter().any(|t| !t.findings.is_empty())
            || self.target_scope != crate::scope::TargetScope::default()
            || !self.int_payloads.trim().is_empty()
            || !self.int_payloads_b.trim().is_empty()
            || self.int_source_a != Default::default()
            || self.int_source_b != Default::default()
            || !self.int_rules_a.is_empty()
            || !self.int_rules_b.is_empty()
            || !self.int_extra_sets.is_empty()
            || !self.int_grep_match.is_empty()
            || !self.int_grep_extract.is_empty()
            || !self.interactor_interactions.is_empty()
            || !self.interactor_payloads.is_empty()
            || self.overrides != Overrides::default()
            || self.mr_rules != crate::rewrite::defaults()
    }

    /// A temporary (never saved) project holding something a project file would keep:
    /// captured history, a Repeater request, Organizer items, scope rules or Intruder
    /// payloads. Saved projects are written on exit anyway (`on_exit`).
    pub fn has_unsaved_data(&self) -> bool {
        self.project_path.is_none() && self.has_project_data()
    }

    /// Exit handling for this frame: a close request on a temporary project with data in it
    /// is cancelled and the save prompt shown instead; after "Save Project", close once the
    /// save worked (or drop back to the app if the save dialog was cancelled).
    pub fn handle_close(&mut self, ctx: &egui::Context) {
        if ctx.input(|i| i.viewport().close_requested()) && !self.force_exit && self.has_unsaved_data() {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.show_exit_save_dialog = true;
        }
        if self.exit_after_save && self.project_dialog.is_none() {
            self.exit_after_save = false;
            if self.project_path.is_some() {
                self.force_exit = true;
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
                crate::proxy::log(&self.proxy.events, format!("Root CA certificate {what}: CN={} (SHA-256 {}…) in {}",
                    crate::ca::COMMON_NAME, &ca.fingerprint()[..23], dir.display()));
                if let Some(w) = crate::ca::key_permission_warning(&dir) {
                    crate::proxy::log_warning(&self.proxy.events, w);
                }
                self.set_ca(ca);
            }
            Err(e) => {
                crate::proxy::log_error(&self.proxy.events, format!("Root CA certificate unavailable: {e}"));
                self.ca = None;
                self.tls_cache = None;
                *self.proxy.tls.lock().unwrap_or_else(|e| e.into_inner()) = None;
                self.ca_error = Some(e.to_string());
            }
        }
    }

    /// Use `ca`, with a fresh leaf-certificate cache (certificates from an older CA would no
    /// longer be trusted).
    fn set_ca(&mut self, ca: crate::ca::CertificateAuthority) {
        let ca = Arc::new(ca);
        let cache = Arc::new(crate::ca::TlsConfigCache::new(ca.clone()));
        // the proxy threads see the new CA's certificates from the next CONNECT on
        *self.proxy.tls.lock().unwrap_or_else(|e| e.into_inner()) = Some(cache.clone());
        self.tls_cache = Some(cache);
        self.ca = Some(ca);
        self.ca_error = None;
    }

    /// Replace the root CA with a new one, on disk too.
    pub fn regenerate_ca(&mut self) {
        let dir = crate::ca::config_dir();
        let result = crate::ca::CertificateAuthority::generate().and_then(|ca| { ca.save(&dir)?; Ok(ca) });
        match result {
            Ok(ca) => {
                let msg = format!("Root CA certificate regenerated (SHA-256 {}…). Re-export it and replace the old one wherever it was trusted.", &ca.fingerprint()[..23]);
                crate::proxy::log(&self.proxy.events, msg.clone());
                self.set_ca(ca);
                self.ca_msg = msg;
            }
            Err(e) => {
                let msg = format!("Couldn't regenerate the root CA: {e}");
                crate::proxy::log_error(&self.proxy.events, msg.clone());
                self.ca_msg = msg;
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
                crate::proxy::log(&self.proxy.events, msg.clone());
                self.set_ca(ca);
                self.ca_msg = msg;
            }
            Err(e) => {
                let msg = format!("Couldn't import the root CA: {e}");
                crate::proxy::log_error(&self.proxy.events, msg.clone());
                self.ca_msg = msg;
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
                crate::proxy::log_error(&self.event_log, format!("Interactor registration failed: {err}"));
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
                crate::proxy::log_error(&self.event_log, format!("Interactor: {}", run.note));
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
                crate::proxy::log_error(&self.event_log, format!("Interactor poll failed: {err}"));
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
                color: Color32::TRANSPARENT,
            }];
            self.dec_raw = vec![Vec::new()];
            self.dec_hex_input.clear();
            self.dec_hex_error = None;
        } else if idx < self.dec_blocks.len() {
            self.dec_blocks.truncate(idx);
            self.dec_raw.truncate(idx);
        }
        self.decoder_pending_delete = None;
    }
}

impl eframe::App for App {
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.proxy.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        for l in &self.extra_listeners {
            l.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        if let Some(path) = self.project_path.clone() {
            let _ = crate::project::save(self, &path);
        }
        // user settings outlive the project (not from unit tests or screenshot runs)
        if self.shot_path.is_none() && !cfg!(test) {
            self.collect_user_settings();
            let _ = self.settings.save(&crate::ca::config_dir());
        }
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.handle_close(ctx);
        let mut intruder_dirty = false;
        while let Ok(job) = self.rx.try_recv() {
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
                        self.int_results.push(result);
                        intruder_dirty = true;
                    }
                }
                Job::IntruderDone { attack } => {
                    if attack == self.int_attack_id {
                        self.int_running = false;
                    }
                }
                Job::ScanProgress { task, requests, line } => {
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
                                f.status = prev.status;
                                f.notes = prev.notes.clone();
                                f.severity_override = prev.severity_override;
                                if prev.severity == crate::scan::Severity::FalsePositive || prev.severity_override.is_some() {
                                    f.severity = prev.severity;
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
                }
                Job::InteractorPoll(res) => {
                    self.apply_interactor_poll(res);
                }
                Job::InteractorSession(res) => {
                    self.apply_interactor_session(res);
                }
                Job::SessionMacroDone(msg) => {
                    self.sess_msg = msg;
                    self.sess_macro_running = false;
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

        // keep the proxy's copies of the match-and-replace rules, the scope and the
        // "Only in scope" switch current (only re-resolving rules when inputs change)
        let rules_changed = match &self.last_resolved_rules_key {
            Some((r, t)) => r != &self.mr_rules || t != &self.settings.external_tools,
            None => true,
        };
        if rules_changed {
            *self.proxy.rules.lock().unwrap_or_else(|e| e.into_inner()) =
                crate::rewrite::resolve(&self.mr_rules, &self.settings.external_tools);
            self.last_resolved_rules_key = Some((self.mr_rules.clone(), self.settings.external_tools.clone()));
        }
        {
            let mut scope = self.proxy.scope.lock().unwrap_or_else(|e| e.into_inner());
            if *scope != self.target_scope { *scope = self.target_scope.clone(); }
        }
        self.proxy.intercept_only_in_scope.store(self.intercept_only_in_scope, std::sync::atomic::Ordering::SeqCst);
        {
            let mut list = self.proxy.tls_passthrough.lock().unwrap_or_else(|e| e.into_inner());
            if *list != self.tls_passthrough { *list = self.tls_passthrough.clone(); }
        }
        {
            let mut list = self.proxy.skip_extensions.lock().unwrap_or_else(|e| e.into_inner());
            if *list != self.skip_extensions { *list = self.skip_extensions.clone(); }
        }
        let eff = self.eff();
        self.proxy.read_timeout_secs.store(eff.proxy_read_timeout_secs, std::sync::atomic::Ordering::SeqCst);
        // the storage budget reaches the senders already running through the same shared values
        self.entry_limit.store(self.settings.max_entries.max(1), std::sync::atomic::Ordering::Relaxed);
        self.proxy.body_limit.store(self.settings.max_body_kib.saturating_mul(1024), std::sync::atomic::Ordering::Relaxed);
        self.pause_when_full.store(self.settings.pause_when_full, std::sync::atomic::Ordering::Relaxed);
        self.proxy.verify_upstream_tls.store(eff.protocol.verify_upstream_tls, std::sync::atomic::Ordering::SeqCst);
        self.proxy.enable_http2.store(eff.protocol.enable_http2, std::sync::atomic::Ordering::SeqCst);
        {
            let mut up = self.proxy.upstream_proxy.lock().unwrap_or_else(|e| e.into_inner());
            if *up != eff.upstream_proxy { *up = eff.upstream_proxy.clone(); }
        }
        {
            let mut auth = self.proxy.platform_auth.lock().unwrap_or_else(|e| e.into_inner());
            if *auth != eff.platform_auth { *auth = eff.platform_auth.clone(); }
        }
        {
            let mut certs = self.proxy.client_certs.lock().unwrap_or_else(|e| e.into_inner());
            if *certs != eff.client_certs { *certs = eff.client_certs.clone(); }
        }
        {
            let mut scripts = self.proxy.scripts.lock().unwrap_or_else(|e| e.into_inner());
            if *scripts != self.settings.scripts { *scripts = self.settings.scripts.clone(); }
        }
        // findings a background run parsed reach the issue store here, on the one thread
        // that may touch it
        crate::actions::drain_tool_findings(self);
        if self.int_running
            || self.seq_running
            || self.interactor_polling
            || self.interactor_registering
            || self.repeater_tabs.iter().any(|t| t.waiting)
            || self.ws_rep_connected
            || self.ws_rep_connecting
            || self.ws_iter_running
            || self.disc_running
            || self.tasks.iter().any(|t| t.running && !matches!(t.kind, TaskKind::LiveCrawl))
            || self.runs.running() > 0
        {
            // Background worker results arrive via channels; keep the UI moving even if proxy is stopped.
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
        } else if !self.proxy.held.lock().unwrap_or_else(|e| e.into_inner()).is_empty() || self.proxy.running.load(std::sync::atomic::Ordering::SeqCst) {
            ctx.request_repaint_after(std::time::Duration::from_millis(250));
        }
        crate::actions::sync_site_map(self);
        // a write the traffic store could not make (disk full, say) is said once, in the log
        if let Some(e) = self.history.take_error() {
            crate::proxy::log_error(&self.proxy.events, e);
        }
        crate::project::autosave(self);
        if std::mem::take(&mut self.find_in_message) {
            crate::editor::request_find_in_active_pane(ctx);
        }
        crate::ui_core::frame(self, ctx);
        self.flush_user_settings(ctx);

        if self.shot_path.is_some() {
            self.frame += 1;
            ctx.request_repaint();
            if self.frame == 120 && !self.shot_requested {
                self.shot_requested = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(egui::UserData::default()));
            }
            if self.shot_requested {
                let img = ctx.input(|i| i.events.iter().find_map(|e| match e {
                    egui::Event::Screenshot { image, .. } => Some(image.clone()),
                    _ => None,
                }));
                if let Some(image) = img {
                    save_png(&image, self.shot_path.as_ref().unwrap());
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

#[cfg(test)]
mod close_tests {
    use super::*;

    fn new_app() -> (egui::Context, App) {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        // a screenshot path keeps the proxy listener off; then behave like a normal run
        let mut app = App::new(&cc, Some("/dev/null".into()), None, false);
        app.force_exit = false;
        (ctx, app)
    }

    /// Run one frame (with a close request if `close`), returning the viewport commands sent.
    fn frame(ctx: &egui::Context, app: &mut App, close: bool) -> Vec<egui::ViewportCommand> {
        let mut input = egui::RawInput::default();
        if close {
            input.viewports.entry(egui::ViewportId::ROOT).or_default().events.push(egui::ViewportEvent::Close);
        }
        let out = ctx.run(input, |ctx| app.handle_close(ctx));
        out.viewport_output.get(&egui::ViewportId::ROOT).map(|v| v.commands.clone()).unwrap_or_default()
    }

    fn entry() -> crate::http::HttpEntry {
        crate::http::HttpEntry {
            row: crate::http::EntryRow { id: 1, tool: "Proxy".into(), method: "GET".into(), host: "a.test".into(), path: "/".into(), status: "200 OK".into(),
                length: 0, mime: String::new(), url: "http://a.test/".into(), truncated: false, time: 0, elapsed_ms: 0, graphql: String::new(),
                ..Default::default()
            }, request: Default::default(), response: Default::default(),
        }
    }

    #[test]
    fn https_interception_is_on_by_default() {
        let (_, app) = new_app();
        assert!(app.proxy.decrypt_https.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[test]
    fn what_counts_as_unsaved() {
        let (_, mut app) = new_app();
        assert!(!app.has_unsaved_data(), "a fresh temporary project has nothing to lose");
        app.history.push(entry());
        assert!(app.has_unsaved_data());
        app.project_path = Some("/tmp/x.forge".into());
        assert!(!app.has_unsaved_data(), "saved projects are written on exit anyway");
        let (_, mut app) = new_app();
        app.rep_mut().request = "GET /edited HTTP/1.1\n\n".into();
        assert!(app.has_unsaved_data(), "a Repeater request");
        let (_, mut app) = new_app();
        app.target_scope.include.push(crate::scope::ScopeRule::new("a.test"));
        assert!(app.has_unsaved_data(), "scope rules");
    }

    #[test]
    fn closing_asks_only_when_there_is_something_to_lose() {
        let (ctx, mut app) = new_app();
        // nothing to lose: the close goes ahead
        assert!(!frame(&ctx, &mut app, true).contains(&egui::ViewportCommand::CancelClose));
        assert!(!app.show_exit_save_dialog);
        // history in a temporary project: cancelled, and the dialog shows
        app.history.push(entry());
        assert!(frame(&ctx, &mut app, true).contains(&egui::ViewportCommand::CancelClose));
        assert!(app.show_exit_save_dialog);
        // "Discard & Exit" sets force_exit: the next close goes through
        app.show_exit_save_dialog = false;
        app.force_exit = true;
        assert!(!frame(&ctx, &mut app, true).contains(&egui::ViewportCommand::CancelClose));
    }

    #[test]
    fn save_then_exit() {
        let (ctx, mut app) = new_app();
        app.history.push(entry());
        // "Save Project": the Save As dialog is open, nothing happens yet
        app.exit_after_save = true;
        app.project_dialog = Some(ProjectDialog::SaveAs);
        assert!(frame(&ctx, &mut app, false).is_empty());
        // the save worked (dialog closed, project has a path): close
        app.project_dialog = None;
        app.project_path = Some("/tmp/x.forge".into());
        assert!(frame(&ctx, &mut app, false).contains(&egui::ViewportCommand::Close));
        assert!(app.force_exit && !app.exit_after_save);
        // the Save As dialog was cancelled instead: stay in the app
        let (ctx, mut app) = new_app();
        app.history.push(entry());
        app.exit_after_save = true;
        assert!(frame(&ctx, &mut app, false).is_empty());
        assert!(!app.force_exit && !app.exit_after_save);
    }

    #[test]
    fn interactor_poll_updates_interactions_and_logs_errors() {
        let (_ctx, mut app) = new_app();
        let hit = crate::interactor::InteractorInteraction {
            interaction_type: "DNS".into(),
            client_ip: "192.0.2.10".into(),
            timestamp: "18:55:00".into(),
            protocol_details: "A query".into(),
            comment: "Custom data: test1".into(),
            payload: "abc.interactor.test".into(),
            ..Default::default()
        };
        app.apply_interactor_poll(Ok(crate::interactor::PollRun { session: None, hits: vec![hit.clone()], note: String::new() }));
        assert_eq!(app.interactor_interactions.len(), 1);
        assert!(app.interactor_msg.contains("Received 1 new interaction(s)"));

        // Unreachable server logs an error to event_log and sets a failure notice
        app.apply_interactor_poll(Err("Interactor server 127.0.0.1:1 is unreachable: connection refused".into()));
        assert!(app.interactor_msg.starts_with("Poll failed:"));
        let log = app.event_log.lock().unwrap();
        assert!(log.iter().any(|e| e.level == crate::proxy::Level::Error && e.message.contains("Interactor poll failed")));
    }

    #[test]
    fn decoder_cascading_delete_and_modal_messages() {
        let (_ctx, mut app) = new_app();
        app.dec_blocks = vec![
            DecBlock { text: "root".into(), hex: false, label: None, color: Color32::TRANSPARENT },
            DecBlock { text: "stage1".into(), hex: false, label: Some("Encoded as Base64".into()), color: Color32::WHITE },
            DecBlock { text: "stage2".into(), hex: false, label: Some("Encoded as URL".into()), color: Color32::WHITE },
            DecBlock { text: "stage3".into(), hex: false, label: Some("SHA-256 hash".into()), color: Color32::WHITE },
        ];
        assert_eq!(
            crate::ui_tools::decoder_delete_message(0, 4),
            "Reset Decoder? This will clear all input and remove all transformation stages."
        );
        assert_eq!(
            crate::ui_tools::decoder_delete_message(1, 4),
            "Delete this stage? This will also remove the 2 subsequent transformation(s) below it."
        );
        assert_eq!(
            crate::ui_tools::decoder_delete_message(3, 4),
            "Remove this transformation stage?"
        );

        // Delete last stage (count == 1)
        app.decoder_pending_delete = Some(3);
        app.confirm_decoder_delete(3);
        assert_eq!(app.dec_blocks.len(), 3);
        assert!(app.decoder_pending_delete.is_none());

        // Cascade delete stage 1 (removes stage 1 and stage 2)
        app.decoder_pending_delete = Some(1);
        app.confirm_decoder_delete(1);
        assert_eq!(app.dec_blocks.len(), 1);
        assert_eq!(app.dec_blocks[0].text, "root");

        // Reset root stage 0
        app.decoder_pending_delete = Some(0);
        app.confirm_decoder_delete(0);
        assert_eq!(app.dec_blocks.len(), 1);
        assert!(app.dec_blocks[0].text.is_empty());
        assert!(app.decoder_pending_delete.is_none());
    }

    #[test]
    fn decoder_box1_hex_edit_updates_downstream_and_handles_invalid_hex() {
        let (_ctx, mut app) = new_app();
        app.dec_blocks = vec![
            DecBlock { text: String::new(), hex: true, label: None, color: Color32::TRANSPARENT },
            DecBlock { text: String::new(), hex: false, label: Some("Encoded as Base64".into()), color: Color32::WHITE },
        ];
        app.dec_raw = vec![Vec::new(), Vec::new()];

        // Formatted hex "61 64 6d" -> "adm" -> Base64 "YWRt"
        app.dec_hex_input = "61 64 6d".into();
        crate::ui_tools::apply_box1_hex_edit(&mut app);
        assert!(app.dec_hex_error.is_none());
        assert_eq!(app.dec_raw[0], b"adm");
        assert_eq!(app.dec_blocks[0].text, "adm");
        assert_eq!(app.dec_blocks[1].text, "YWRt");

        // Unformatted hex "61646d696e" -> "admin" -> Base64 "YWRtaW4="
        app.dec_hex_input = "61646d696e".into();
        crate::ui_tools::apply_box1_hex_edit(&mut app);
        assert!(app.dec_hex_error.is_none());
        assert_eq!(app.dec_raw[0], b"admin");
        assert_eq!(app.dec_blocks[1].text, "YWRtaW4=");

        // Odd-length or invalid hex while typing sets warning without clearing buffer or panicking
        app.dec_hex_input = "61 64 6".into();
        crate::ui_tools::apply_box1_hex_edit(&mut app);
        assert!(app.dec_hex_error.as_deref().unwrap_or("").contains("Invalid hex sequence"));
        assert_eq!(app.dec_hex_input, "61 64 6");
        assert_eq!(app.dec_raw[0], b"admin");
    }

    #[test]
    fn comparer_remove_selected_respects_active_pane_and_fallback() {
        let (_ctx, mut app) = new_app();
        crate::comparer::add_text(&mut app, "first", "one");
        crate::comparer::add_text(&mut app, "second", "two");
        crate::comparer::add_text(&mut app, "third", "three");
        assert_eq!(app.comparer_items.len(), 3);

        // Select row 0 in Item 1, row 2 in Item 2 with pane 1 active -> removes row 2
        app.comparer_sel_a = Some(0);
        app.comparer_sel_b = Some(2);
        app.comparer_active_pane = 1;
        crate::comparer::remove_selected(&mut app);
        assert_eq!(app.comparer_items.len(), 2);
        assert_eq!(app.comparer_sel_a, Some(0));
        assert_eq!(app.comparer_sel_b, None);

        // Fallback: pane 0 is active, but only Item 2 has a selection -> removes Item 2's selection
        app.comparer_sel_a = None;
        app.comparer_sel_b = Some(1);
        app.comparer_active_pane = 0;
        crate::comparer::remove_selected(&mut app);
        assert_eq!(app.comparer_items.len(), 1);
        assert_eq!(app.comparer_items[0].label, "first");
        assert_eq!(app.comparer_sel_b, None);

        // Out-of-bounds selection is safely clamped without panicking
        app.comparer_sel_a = Some(99);
        crate::comparer::remove_selected(&mut app);
        assert_eq!(app.comparer_sel_a, Some(0));
    }
}

#[cfg(test)]
mod startup_tests {
    use super::App;
    use crate::cli::Startup;
    use eframe::egui;

    /// An app built as a run started from the command line would build it, with the proxy
    /// listener kept off (a screenshot path does that) so the test binds nothing.
    fn launched(startup: &Startup) -> App {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        App::new_with(&cc, Some("/dev/null".into()), None, false, startup)
    }

    /// `--bind` and `--port` reach the live listener address, and `--target` the Automation
    /// tab's target bar, before anything is drawn or started.
    #[test]
    fn the_command_line_has_the_last_word_over_the_saved_settings() {
        let plain = launched(&Startup::default());
        let (saved_host, saved_port) = (plain.proxy_host.clone(), plain.proxy_port.clone());
        assert!(plain.automation_target.is_empty(), "and nothing is filled in that was not asked for");

        let app = launched(&Startup {
            bind: Some("0.0.0.0".into()),
            port: Some(8081),
            target: Some("  http://shop.test/account  ".into()),
            project: None,
        });
        assert_eq!(app.proxy_host, "0.0.0.0");
        assert_eq!(app.proxy_port, "8081");
        assert_eq!(app.automation_target, "http://shop.test/account", "trimmed, as a typed one would be");
        assert_ne!((saved_host.as_str(), saved_port.as_str()), ("0.0.0.0", "8081"), "which is not what was saved");

        // an address given as nothing but spaces is not an address, and the saved one stands
        let blank = launched(&Startup { bind: Some("   ".into()), ..Default::default() });
        assert_eq!(blank.proxy_host, saved_host);
    }

    /// A project named on the command line is open before the window is, and one that cannot
    /// be read leaves the app open without it rather than refusing to start.
    #[test]
    fn a_project_named_on_the_command_line_is_open_from_the_start() {
        let dir = std::env::temp_dir().join(format!("forge-startup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a place to work");
        let path = dir.join("triage.forge").display().to_string();
        let mut file = crate::project::ProjectFile::fresh("Saved triage");
        file.imported_findings = vec![crate::scan::Finding {
            cwe: crate::scan::NO_CWE,
            name: "Folder contents listed".into(),
            severity: crate::scan::Severity::Low,
            confidence: crate::scan::Confidence::Firm,
            host: "shop.test".into(),
            path: "/files/".into(),
            detail: String::new(),
            remediation: String::new(),
            request: String::new(),
            response: String::new(),
            point: String::new(),
            payload: String::new(),
            ..Default::default()
        }];
        crate::project::write(&file, &path).expect("the project");

        let app = launched(&Startup { project: Some(path.clone()), ..Default::default() });
        assert_eq!(app.project_name, "Saved triage");
        assert_eq!(app.project_path.as_deref(), Some(path.as_str()), "and it saves back over itself");
        let names: Vec<&str> = app.findings.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["Folder contents listed"], "with what it was holding");

        // a path that is not a project: the app opens, the Event log says why it is empty
        let not_a_project = dir.join("notes.txt").display().to_string();
        std::fs::write(&not_a_project, b"nothing like a project").expect("a file");
        let app = launched(&Startup { project: Some(not_a_project), ..Default::default() });
        assert_eq!(app.project_path, None, "nothing was opened");
        let log = app.proxy.events.lock().unwrap_or_else(|e| e.into_inner());
        assert!(log.iter().any(|e| e.message.contains("Not a project file")), "the Event log says why: {log:?}");
        drop(log);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod settings_tests {
    use super::*;

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("forgeproxy-settings-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn missing_file_gives_defaults() {
        let dir = temp_dir("missing");
        let s = UserSettings::load(&dir).unwrap();
        assert_eq!(s, UserSettings::default());
        assert_eq!((s.http_timeout_secs, s.proxy_read_timeout_secs), (15, 120));
    }

    #[test]
    fn settings_round_trip_owner_only() {
        let dir = temp_dir("round");
        let s = UserSettings {
            theme: ThemeMode::LightWorkstation, editor_font_size: 15.5, http_timeout_secs: 45, proxy_read_timeout_secs: 300,
            upstream_proxy: UpstreamProxyConfig { enabled: true, proxy_type: UpstreamProxyType::Socks5, host: "10.1.2.3".into(), port: 1080, ..Default::default() },
            protocol: ProtocolSettings { verify_upstream_tls: true, ..Default::default() },
            ..Default::default()
        };
        s.save(&dir).unwrap();
        assert_eq!(UserSettings::load(&dir).unwrap(), s);
        let text = std::fs::read_to_string(dir.join(SETTINGS_FILE)).unwrap();
        assert!(text.contains("\"proxy_type\": \"socks5\"") && text.contains("\"verify_upstream_tls\": true"), "{text}");
        assert!(text.contains("\"theme\": \"light_workstation\""), "{text}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(dir.join(SETTINGS_FILE)).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The Intruder payload encoding is remembered between sessions, and a settings file
    /// written before the setting existed opens with payloads encoded rather than raw.
    ///
    /// The default matters: a file from an older build must not silently reinstate the
    /// behaviour where a payload with a space is cut short on the wire.
    #[test]
    fn the_payload_encoding_is_remembered_and_defaults_to_encoding() {
        let dir = temp_dir("payload-encoding");
        let s = UserSettings { int_payload_encoding: crate::intruder::PayloadEncoding::Raw, ..Default::default() };
        s.save(&dir).unwrap();
        assert_eq!(UserSettings::load(&dir).unwrap().int_payload_encoding, crate::intruder::PayloadEncoding::Raw);

        // a file written before the setting existed
        std::fs::write(dir.join(SETTINGS_FILE), r#"{"http_timeout_secs": 30}"#).unwrap();
        assert_eq!(
            UserSettings::load(&dir).unwrap().int_payload_encoding,
            crate::intruder::PayloadEncoding::Auto,
            "an older settings file opens with payloads encoded for their positions"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn partial_and_out_of_range_files_are_fixed_up() {
        let dir = temp_dir("partial");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(SETTINGS_FILE), r#"{"http_timeout_secs": 9999, "editor_font_size": 2.0, "unknown": 1}"#).unwrap();
        let s = UserSettings::load(&dir).unwrap();
        assert_eq!(s.http_timeout_secs, 120);
        assert_eq!(s.editor_font_size, 9.0);
        assert_eq!(s.theme, ThemeMode::default(), "missing fields take the defaults");
        assert_eq!(s.proxy_read_timeout_secs, DEFAULT_PROXY_READ_TIMEOUT);
        // files from before the network settings: off, and certificates not checked
        assert_eq!(s.upstream_proxy, UpstreamProxyConfig::default());
        assert!(!s.upstream_proxy.enabled && !s.protocol.verify_upstream_tls);
        std::fs::write(dir.join(SETTINGS_FILE), "not json").unwrap();
        assert!(UserSettings::load(&dir).unwrap_err().contains("Using default settings"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The newer workstation settings survive a write and a read, and a hand-written file with
    /// a nonsense interval in it is brought back into range rather than used as written.
    #[test]
    fn the_newer_settings_round_trip_and_are_clamped() {
        let dir = temp_dir("newer");
        std::fs::create_dir_all(&dir).unwrap();
        let mut s = UserSettings::default();
        s.interactor_default_server = "relay.example.com".into();
        s.interactor_poll_secs = 45;
        s.default_message_view = crate::viewer::MessageViewMode::Pretty;
        s.ca_export_dir = "/tmp/forge-export".into();
        s.hotkeys.insert("send_to_repeater".into(), "Ctrl+Alt+R".into());
        s.save(&dir).unwrap();

        let back = UserSettings::load(&dir).unwrap();
        assert_eq!(back, s, "everything came back as written");

        // a file edited by hand, with an interval nobody wants and an action that is not real
        std::fs::write(
            dir.join(SETTINGS_FILE),
            r#"{"interactor_poll_secs": 99999, "hotkeys": {"nonsense_action": "Ctrl+Q", "send_to_repeater": "not a shortcut"}}"#,
        )
        .unwrap();
        let fixed = UserSettings::load(&dir).expect("a hand-edited file still loads");
        assert_eq!(fixed.interactor_poll_secs, *UserSettings::INTERACTOR_POLL_RANGE.end(), "brought into range");
        assert_eq!(fixed.interactor_default_server, "", "and the missing fields take their defaults");
        assert_eq!(fixed.default_message_view, crate::viewer::MessageViewMode::Raw);
        // the unusable shortcut entries are kept in the file but cost nothing: every action
        // still answers to a key
        let live = crate::hotkeys::bindings(&fixed.hotkeys);
        assert_eq!(live.len(), crate::hotkeys::ACTIONS.len());
        let repeater = live.iter().find(|(a, _)| a.id == "send_to_repeater").expect("the action");
        assert_eq!(repeater.1, crate::hotkeys::Binding::ctrl(eframe::egui::Key::R), "back to its default");

        // a file written before any of these fields existed
        std::fs::write(dir.join(SETTINGS_FILE), r#"{"theme":"classic98"}"#).unwrap();
        let older = UserSettings::load(&dir).unwrap();
        assert_eq!(older.theme, ThemeMode::LightWorkstation, "what it did say");
        assert_eq!(older.interactor_poll_secs, DEFAULT_INTERACTOR_POLL_SECS, "and defaults for what it did not");
        assert!(older.hotkeys.is_empty() && older.ca_export_dir.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The storage budget, the registry and the browser profile survive a write and a read,
    /// and a hand-written file with impossible figures in it is brought into range.
    #[test]
    fn the_workstation_settings_round_trip_and_are_clamped() {
        let dir = temp_dir("workstation");
        std::fs::create_dir_all(&dir).unwrap();
        let mut s = UserSettings::default();
        s.max_entries = 120_000;
        s.max_body_kib = 2048;
        s.display_limit_kib = 512;
        s.pause_when_full = true;
        s.browser_binary = "/opt/browser/run".into();
        s.browser_profile_dir = "/home/a/profile".into();
        s.browser_extra_args = "--window-size=1280,900".into();
        s.browser_start_url = "http://shop.test/".into();
        s.external_tools = vec![crate::tooling::ExternalTool {
            name: "Inspect in script".into(),
            command: "python3".into(),
            args: "-u check.py {url} {req_file}".into(),
            stdin_mode: crate::tooling::ToolStdinMode::JsonEnvelope,
            timeout_secs: 120,
            import_findings: true,
            // off, so the round trip proves the flag is written and read back rather than
            // landing on its default either way
            show_in_menu: false,
            description: "Reads the response and reports what it finds.".into(),
        }];
        s.automation_plans = vec![crate::tooling::AutomationPlan {
            name: "Collect and report".into(),
            description: "One step, for the round trip.".into(),
            steps: vec![crate::tooling::PipelineStep {
                tool_index: 0,
                tool_name: "Inspect in script".into(),
                args_override: "--from {prev_out_file}".into(),
                on_failure: crate::tooling::StepFailurePolicy::Continue,
                import_findings: true,
            }],
        }];
        s.save(&dir).unwrap();
        assert_eq!(UserSettings::load(&dir).unwrap(), s, "everything came back as written");

        // figures nobody wants, from a file edited by hand
        std::fs::write(
            dir.join(SETTINGS_FILE),
            r#"{"max_entries": 1, "max_body_kib": 99999999, "display_limit_kib": 1}"#,
        )
        .unwrap();
        let fixed = UserSettings::load(&dir).expect("it still loads");
        assert_eq!(fixed.max_entries, *crate::rules::ENTRY_LIMIT_RANGE.start());
        assert_eq!(fixed.max_body_kib, *crate::rules::BODY_LIMIT_KIB_RANGE.end());
        assert_eq!(fixed.display_limit_kib, *crate::rules::DISPLAY_LIMIT_KIB_RANGE.start());

        // a file from before any of this: the defaults, and no tools offered
        std::fs::write(dir.join(SETTINGS_FILE), r#"{"theme":"dark_workstation"}"#).unwrap();
        let older = UserSettings::load(&dir).unwrap();
        assert_eq!(older.max_entries, crate::rules::MAX_RECORDED_REQUESTS);
        assert_eq!(older.max_body_kib, crate::rules::DEFAULT_BODY_LIMIT_KIB);
        assert_eq!(older.display_limit_kib, crate::rules::DEFAULT_DISPLAY_LIMIT_KIB);
        assert!(!older.pause_when_full, "the oldest entries give way, as they always did");
        assert!(older.external_tools.is_empty(), "no program is offered that was not set up");
        assert!(older.automation_plans.is_empty(), "and no pipeline that was not built");
        assert!(older.browser_binary.is_empty() && older.browser_profile_dir.is_empty());
        assert_eq!(older.browser_start_url, crate::browser::DEFAULT_START_URL);

        // a tool entry missing its fields is read as an unfinished one, not a failure
        std::fs::write(dir.join(SETTINGS_FILE), r#"{"external_tools":[{"name":"half"}]}"#).unwrap();
        let partial = UserSettings::load(&dir).expect("a partial tool still loads");
        assert_eq!(partial.external_tools.len(), 1);
        assert!(!partial.external_tools[0].is_runnable(), "and it is not offered on a menu");
        assert_eq!(partial.external_tools[0].stdin_mode, crate::tooling::ToolStdinMode::None);
        assert_eq!(
            partial.external_tools[0].timeout_secs,
            crate::tooling::DEFAULT_TIMEOUT_SECS,
            "and it is given the usual amount of time, not none at all"
        );
        assert!(!partial.external_tools[0].import_findings);
        assert!(
            partial.external_tools[0].show_in_menu,
            "a file written before the menus could be turned off had every program on them"
        );

        // and the flag is honoured when the file does carry it, either way round
        std::fs::write(
            dir.join(SETTINGS_FILE),
            r#"{"external_tools":[{"name":"a","command":"b","show_in_menu":false},{"name":"c","command":"d","show_in_menu":true}]}"#,
        )
        .unwrap();
        let hidden = UserSettings::load(&dir).expect("it still loads");
        assert!(!hidden.external_tools[0].show_in_menu);
        assert!(!hidden.external_tools[0].on_menus(), "runnable, but kept off the menus");
        assert!(hidden.external_tools[1].on_menus(), "while the one beside it is offered");

        // a timeout nobody wants, from a file edited by hand, is brought into range on load
        std::fs::write(
            dir.join(SETTINGS_FILE),
            r#"{"external_tools":[{"name":"a","command":"b","timeout_secs":0},{"name":"c","command":"d","timeout_secs":999999}]}"#,
        )
        .unwrap();
        let clamped = UserSettings::load(&dir).expect("it still loads");
        let range = crate::tooling::TIMEOUT_RANGE;
        assert_eq!(clamped.external_tools[0].timeout_secs, *range.start());
        assert_eq!(clamped.external_tools[1].timeout_secs, *range.end());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
