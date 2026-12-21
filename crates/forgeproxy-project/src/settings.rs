//! Persisted user settings, per-project overrides, startup flags, and Dashboard task models.

use crate::findings::Finding;
use crate::highlights::ThemeMode;
use crate::upstream::{ProtocolSettings, UpstreamProxyConfig};
use std::sync::Arc;

pub const DEFAULT_HTTP_TIMEOUT: u64 = 15;
pub const DEFAULT_PROXY_READ_TIMEOUT: u64 = 120;
pub const SETTINGS_FILE: &str = "settings.json";
pub const DEFAULT_INTERACTOR_POLL_SECS: u64 = 10;
pub const SETTINGS_DEBOUNCE: std::time::Duration = std::time::Duration::from_millis(1500);

pub const DEFAULT_INT_TARGET: &str = "https://example.com";
pub const DEFAULT_INT_TEMPLATE: &str = "POST /example?p1=§p1val§&p2=§p2val§ HTTP/1.0\nHost: example.com\nCookie: c=§cval§\nContent-Length: 17\n\np3=§p3val§&p4=§p4val§";

/// The part of the command line the app has to know about as it starts, before the proxy
/// listener is up and before anything is drawn.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Startup {
    pub bind: Option<String>,
    pub port: Option<u16>,
    pub target: Option<String>,
    pub project: Option<String>,
}

#[derive(Clone, Copy, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum TaskKind {
    LiveCrawl,
    Scan { crawl: bool },
}

/// A Dashboard task: the live passive crawl, or a scan started with "New scan".
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Task {
    #[serde(skip)]
    pub id: u64,
    #[serde(skip)]
    pub stop: Option<Arc<std::sync::atomic::AtomicBool>>,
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
        self.pause
            .as_ref()
            .is_some_and(|p| p.load(std::sync::atomic::Ordering::SeqCst))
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
            TaskKind::Scan { crawl: true } => {
                format!("Crawl and audit of {}", crate::http::split_url(&self.url).0)
            }
            TaskKind::Scan { crawl: false } => {
                if self.url.starts_with("Passive audit ") || self.url.starts_with("Audit of ") {
                    self.url.clone()
                } else {
                    format!("Audit of {}", crate::http::split_url(&self.url).0)
                }
            }
        }
    }
}

/// A new project's Dashboard tasks: the live passive crawl.
pub fn default_tasks() -> Vec<Task> {
    vec![Task {
        id: next_task_id(),
        stop: None,
        pause: None,
        kind: TaskKind::LiveCrawl,
        url: String::new(),
        capturing: true,
        running: true,
        requests: 0,
        findings: Vec::new(),
        log: Vec::new(),
    }]
}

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
    pub upstream_proxy: UpstreamProxyConfig,
    #[serde(default)]
    pub platform_auth: Vec<crate::auth::PlatformAuthRule>,
    #[serde(default)]
    pub client_certs: Vec<crate::auth::ClientCertRule>,
    pub protocol: ProtocolSettings,
    pub proxy_host: String,
    pub proxy_port: String,
    #[serde(default)]
    pub proxy_invisible: bool,
    #[serde(default)]
    pub extra_listeners: Vec<crate::proxy::ListenerConfig>,
    #[serde(default = "default_true")]
    pub decrypt_https: bool,
    pub intercept_rules: bool,
    pub intercept_requests: bool,
    pub intercept_responses: bool,
    pub intercept_response_skip_media: bool,
    pub intercept_ws_c2s: bool,
    pub intercept_ws_s2c: bool,
    pub fix_length: bool,
    pub int_concurrency: usize,
    pub int_delay_ms: u64,
    pub pool_retries: u32,
    pub pool_back_off: bool,
    pub pool_max_backoff_secs: u64,
    pub scan_delay_ms: u64,
    pub int_update_host: bool,
    #[serde(default)]
    pub int_payload_encoding: crate::intruder::PayloadEncoding,
    pub rep_follow: bool,
    pub rep_unpack: bool,
    pub sequencer_threads: usize,
    pub interactor_default_server: String,
    pub interactor_poll_secs: u64,
    #[serde(default)]
    pub scan_intensity: crate::checks::Intensity,
    #[serde(default = "default_scan_depth")]
    pub scan_depth: usize,
    #[serde(default = "default_scan_max_pages")]
    pub scan_max_pages: usize,
    #[serde(default, deserialize_with = "crate::view_mode::de_view_mode")]
    pub default_message_view: crate::view_mode::MessageViewMode,
    pub ca_export_dir: String,
    pub hotkeys: std::collections::BTreeMap<String, String>,
    pub max_entries: usize,
    pub max_body_kib: usize,
    pub display_limit_kib: usize,
    pub pause_when_full: bool,
    pub external_tools: Vec<crate::tokenize::ExternalTool>,
    #[serde(default)]
    pub scripts: Vec<crate::script::UserScript>,
    pub browser_binary: String,
    pub browser_profile_dir: String,
    pub browser_extra_args: String,
    pub browser_start_url: String,
    #[serde(default)]
    pub filter_presets: Vec<crate::query::FilterPreset>,
}

fn default_true() -> bool {
    true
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
            theme: ThemeMode::default(),
            zoom_factor: default_zoom_factor(),
            editor_font_size: crate::rules::DEFAULT_EDITOR_FONT,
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
            decrypt_https: true,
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
            default_message_view: crate::view_mode::MessageViewMode::Raw,
            ca_export_dir: String::new(),
            hotkeys: std::collections::BTreeMap::new(),
            max_entries: crate::rules::MAX_RECORDED_REQUESTS,
            max_body_kib: crate::rules::DEFAULT_BODY_LIMIT_KIB,
            display_limit_kib: crate::rules::DEFAULT_DISPLAY_LIMIT_KIB,
            pause_when_full: false,
            external_tools: Vec::new(),
            scripts: Vec::new(),
            browser_binary: String::new(),
            browser_profile_dir: String::new(),
            browser_extra_args: String::new(),
            browser_start_url: crate::browser::DEFAULT_START_URL.to_string(),
            filter_presets: Vec::new(),
        }
    }
}

impl UserSettings {
    /// The resource pool for a run of `concurrency` requests at once, `delay_ms` apart.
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
    pub const INTERACTOR_POLL_RANGE: std::ops::RangeInclusive<u64> = 2..=300;
    pub const HTTP_TIMEOUT_RANGE: std::ops::RangeInclusive<u64> = 1..=120;
    pub const SCAN_DEPTH_MAX: usize = 20;
    pub const SCAN_MAX_PAGES_MAX: usize = 100_000;
    pub const PROXY_TIMEOUT_RANGE: std::ops::RangeInclusive<u64> = 5..=3600;

    /// Values brought into their ranges (a hand-edited file can hold anything).
    fn clamped(mut self) -> Self {
        self.zoom_factor = if self.zoom_factor.is_finite() {
            self.zoom_factor.clamp(0.75, 2.0)
        } else {
            1.0
        };
        let f = Self::FONT_RANGE;
        self.editor_font_size = if self.editor_font_size.is_finite() {
            self.editor_font_size.clamp(*f.start(), *f.end())
        } else {
            crate::rules::DEFAULT_EDITOR_FONT
        };
        let h = Self::HTTP_TIMEOUT_RANGE;
        self.http_timeout_secs = self.http_timeout_secs.clamp(*h.start(), *h.end());
        let p = Self::PROXY_TIMEOUT_RANGE;
        self.proxy_read_timeout_secs = self.proxy_read_timeout_secs.clamp(*p.start(), *p.end());
        self.int_concurrency = self.int_concurrency.clamp(1, 50);
        self.int_delay_ms = self.int_delay_ms.min(60_000);
        let pool = self.pool(1, self.scan_delay_ms);
        (
            self.pool_retries,
            self.pool_max_backoff_secs,
            self.scan_delay_ms,
        ) = (pool.retries, pool.max_backoff_secs, pool.delay_ms);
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
        let t = crate::tokenize::TIMEOUT_RANGE;
        for tool in &mut self.external_tools {
            tool.timeout_secs = tool.timeout_secs.clamp(*t.start(), *t.end());
        }
        self
    }

    /// Read `dir/settings.json`.
    pub fn load(dir: &std::path::Path) -> Result<Self, String> {
        let path = dir.join(SETTINGS_FILE);
        match std::fs::read_to_string(&path) {
            Ok(text) => serde_json::from_str::<Self>(&text)
                .map(Self::clamped)
                .map_err(|e| {
                    format!(
                        "Couldn't read {}: {e}. Using default settings.",
                        path.display()
                    )
                }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(format!(
                "Couldn't read {}: {e}. Using default settings.",
                path.display()
            )),
        }
    }

    /// The settings a run starts with: settings.json from the config directory, unless
    /// `load` is off (screenshot runs) or this is a unit test; plus a load warning, if any.
    pub fn initial(load: bool) -> (Self, Option<String>) {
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

    /// Apply per-project [`Overrides`] on top of these user settings and clamp the result.
    pub fn with_overrides(&self, o: &Overrides) -> Self {
        let mut eff = self.clone();
        if let Some(t) = o.theme {
            eff.theme = t;
        }
        if let Some(v) = o.http_timeout_secs {
            eff.http_timeout_secs = v;
        }
        if let Some(v) = o.proxy_read_timeout_secs {
            eff.proxy_read_timeout_secs = v;
        }
        if let Some(v) = &o.upstream_proxy {
            eff.upstream_proxy = v.clone();
        }
        if let Some(v) = &o.platform_auth {
            eff.platform_auth = v.clone();
        }
        if let Some(v) = &o.client_certs {
            eff.client_certs = v.clone();
        }
        if let Some(v) = o.verify_upstream_tls {
            eff.protocol.verify_upstream_tls = v;
        }
        eff.clamped()
    }

    /// The network options a request uses, built from these settings alone.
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

    /// Build the narrow [`crate::proxy::HeadlessProxyConfig`] for headless proxy runs.
    pub fn headless_proxy_config(&self) -> crate::proxy::HeadlessProxyConfig {
        crate::proxy::HeadlessProxyConfig {
            max_entries: self.max_entries,
            max_body_kib: self.max_body_kib,
            pause_when_full: self.pause_when_full,
            intercept_requests: self.intercept_requests,
            intercept_responses: self.intercept_responses,
            intercept_response_skip_media: self.intercept_response_skip_media,
            intercept_ws_c2s: self.intercept_ws_c2s,
            intercept_ws_s2c: self.intercept_ws_s2c,
            intercept_rules: self.intercept_rules,
            fix_length: self.fix_length,
            proxy_read_timeout_secs: self.proxy_read_timeout_secs,
            upstream_proxy: self.upstream_proxy.clone(),
            platform_auth: self.platform_auth.clone(),
            client_certs: self.client_certs.clone(),
            verify_upstream_tls: self.protocol.verify_upstream_tls,
            enable_http2: self.protocol.enable_http2,
            scripts: self.scripts.clone(),
        }
    }
}

/// Per-project overrides of user settings.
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

#[cfg(test)]
mod tests {
    use super::*;

    fn make_task(kind: TaskKind, url: &str) -> Task {
        Task {
            id: 1,
            stop: None,
            pause: None,
            kind,
            url: url.into(),
            capturing: false,
            running: false,
            requests: 0,
            findings: Vec::new(),
            log: Vec::new(),
        }
    }

    #[test]
    fn task_title_avoids_duplicate_audit_prefix_for_passive_audit() {
        assert_eq!(
            make_task(TaskKind::LiveCrawl, "").title(),
            "Live passive crawl from Proxy (all traffic)"
        );
        assert_eq!(
            make_task(TaskKind::Scan { crawl: true }, "https://example.com/a").title(),
            "Crawl and audit of example.com"
        );
        assert_eq!(
            make_task(TaskKind::Scan { crawl: false }, "http://example.com/").title(),
            "Audit of example.com"
        );
        assert_eq!(
            make_task(TaskKind::Scan { crawl: false }, "POST http://127.0.0.1:3001/rest/user/login").title(),
            "Audit of 127.0.0.1:3001"
        );
        assert_eq!(
            make_task(TaskKind::Scan { crawl: false }, "Passive audit of 1525 captured responses").title(),
            "Passive audit of 1525 captured responses"
        );
    }

    #[test]
    fn settings_json_with_legacy_automation_plans_and_show_in_menu_loads_cleanly() {
        let json = r#"{
            "proxy_port": "8085",
            "external_tools": [
                {"name": "curl", "command": "curl", "args": "{url}", "show_in_menu": false}
            ],
            "automation_plans": [
                {"name": "Legacy", "steps": [{"tool_index": 0, "tool_name": "curl"}]}
            ]
        }"#;
        let loaded: UserSettings = serde_json::from_str::<UserSettings>(json)
            .expect("legacy settings.json must deserialize without shims")
            .clamped();
        assert_eq!(loaded.proxy_port, "8085");
        assert_eq!(loaded.external_tools.len(), 1);
        assert_eq!(loaded.external_tools[0].name, "curl");
        assert!(loaded.external_tools[0].is_runnable());
    }
}
