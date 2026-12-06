//! Repeater tabs: each holds a request, its address bar and its last response. The tab
//! operations (add, duplicate, close, rename) keep two rules: there is always at least one
//! tab, and `active_repeater_tab` always points at one.

use crate::view_mode::MessageViewMode;
use serde::{Deserialize, Serialize};

/// Maximum exchanges kept per Repeater tab so memory stays bounded.
pub const MAX_TAB_HISTORY: usize = 50;
/// Cap stored history response snapshots so multi-MB responses don't accumulate across 50 sends.
const MAX_HISTORY_TEXT_BYTES: usize = 256 * 1024;

/// HTTP protocol version preference for a Repeater tab.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpVersion {
    /// Negotiate HTTP/2 over ALPN when HTTP/2 is enabled on HTTPS targets, falling back to HTTP/1.1.
    #[default]
    Auto,
    /// Force HTTP/1.1.
    Http11,
    /// Require HTTP/2 (ALPN `h2`); fails if the server does not negotiate `h2`.
    Http2,
}

impl HttpVersion {
    pub const ALL: [HttpVersion; 3] = [HttpVersion::Auto, HttpVersion::Http11, HttpVersion::Http2];

    pub fn label(self) -> &'static str {
        match self {
            HttpVersion::Auto => "Auto",
            HttpVersion::Http11 => "HTTP/1.1",
            HttpVersion::Http2 => "HTTP/2",
        }
    }
}

/// How a Repeater tab group is dispatched (A13).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupSendMode {
    /// Send tabs one after another in tab order (preserves session/state transitions).
    Sequential,
    /// Release all tabs at once behind a barrier (for race-condition testing).
    Parallel,
}

/// One historical send recorded on a [`RepeaterTab`] for back/forward navigation (A13).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RepeaterExchange {
    pub method: String,
    pub url: String,
    pub request: String,
    pub response: Option<String>,
    pub response_status: Option<u16>,
    pub response_time_ms: Option<u128>,
    pub response_bytes: Option<usize>,
    #[serde(default)]
    pub status_text: String,
    #[serde(default)]
    pub time_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RepeaterTab {
    pub id: usize,
    pub title: String,
    pub method: String,
    pub url: String,
    pub request: String,
    /// The last response as shown ("200 OK\n<headers>\n\n<body>"); None before the first send.
    pub response: Option<String>,
    pub response_status: Option<u16>,
    pub response_time_ms: Option<u128>,
    pub response_bytes: Option<usize>,
    #[serde(default, deserialize_with = "crate::view_mode::de_view_mode")]
    pub view_mode: MessageViewMode,
    /// Status line text shown above the response ("200 OK", "Sending...", an error).
    #[serde(default)]
    pub status_text: String,
    /// Optional tab group name for organizing tabs and sending groups (A13).
    #[serde(default)]
    pub group: Option<String>,
    /// Preferred HTTP protocol version (Auto / HTTP/1.1 / HTTP/2).
    #[serde(default)]
    pub http_version: HttpVersion,
    /// Per-tab send history for back/forward navigation (A13).
    #[serde(default)]
    pub history: Vec<RepeaterExchange>,
    /// Index into `history` currently being viewed, if any.
    #[serde(default)]
    pub history_pos: Option<usize>,
    /// A request is on its way (not saved: a reopened project has nothing in flight).
    #[serde(skip)]
    pub waiting: bool,
    /// Monotonic send generation so cancelling or re-sending ignores late responses.
    #[serde(skip)]
    pub send_gen: u64,
}

fn cap_history_text(s: &str) -> String {
    if s.len() <= MAX_HISTORY_TEXT_BYTES {
        return s.to_string();
    }
    let cut = s.floor_char_boundary(MAX_HISTORY_TEXT_BYTES);
    format!("{}\n\n[truncated in tab history: {} bytes total]", &s[..cut], s.len())
}

impl RepeaterTab {
    pub fn new(id: usize, title: String, method: &str, url: &str, request: &str) -> Self {
        RepeaterTab {
            id,
            title,
            method: method.to_string(),
            url: url.to_string(),
            request: request.to_string(),
            response: None,
            response_status: None,
            response_time_ms: None,
            response_bytes: None,
            view_mode: MessageViewMode::Raw,
            status_text: String::new(),
            group: None,
            http_version: HttpVersion::Auto,
            history: Vec::new(),
            history_pos: None,
            waiting: false,
            send_gen: 0,
        }
    }

    /// Record a completed exchange in this tab's bounded send history and point `history_pos` to it.
    pub fn record_exchange(&mut self, mut ex: RepeaterExchange) {
        ex.request = cap_history_text(&ex.request);
        ex.response = ex.response.as_deref().map(cap_history_text);
        if self.history.len() >= MAX_TAB_HISTORY {
            let drop_n = self.history.len() - MAX_TAB_HISTORY + 1;
            self.history.drain(..drop_n);
        }
        self.history.push(ex);
        self.history_pos = Some(self.history.len() - 1);
    }

    pub fn can_go_back(&self) -> bool {
        self.history_pos.is_some_and(|p| p > 0)
    }

    pub fn can_go_forward(&self) -> bool {
        self.history_pos.is_some_and(|p| p + 1 < self.history.len())
    }

    pub fn go_back(&mut self) -> bool {
        if let Some(p) = self.history_pos.filter(|&p| p > 0) {
            self.select_history(p - 1)
        } else {
            false
        }
    }

    pub fn go_forward(&mut self) -> bool {
        if let Some(p) = self.history_pos.filter(|&p| p + 1 < self.history.len()) {
            self.select_history(p + 1)
        } else {
            false
        }
    }

    pub fn select_history(&mut self, idx: usize) -> bool {
        let Some(ex) = self.history.get(idx).cloned() else { return false };
        self.method = ex.method;
        self.url = ex.url;
        self.request = ex.request;
        self.response = ex.response;
        self.response_status = ex.response_status;
        self.response_time_ms = ex.response_time_ms;
        self.response_bytes = ex.response_bytes;
        self.status_text = ex.status_text;
        self.history_pos = Some(idx);
        true
    }

    /// Cancel an in-flight request by bumping `send_gen` so any late reply is ignored.
    pub fn cancel_send(&mut self) {
        if self.waiting {
            self.waiting = false;
            self.send_gen = self.send_gen.wrapping_add(1);
            self.status_text = "Cancelled".into();
        }
    }

    /// The first tab of a new project: the example request.
    pub fn example(id: usize) -> Self {
        Self::new(id, "1".into(), "GET", crate::http::DEFAULT_REP_URL, crate::http::DEFAULT_REP_REQUEST)
    }

    /// Nothing in it yet (the "+" button, or after closing every tab).
    pub fn blank(id: usize, title: String) -> Self {
        Self::new(id, title, "GET", "", "")
    }

    /// Can it be sent? (Not while a request is in flight, and not with an empty request.)
    pub fn can_send(&self) -> bool {
        !self.waiting && !self.request.trim().is_empty()
    }

    /// Something worth saving: a request other than the example, or a response.
    pub fn has_data(&self) -> bool {
        self.response.is_some() || (self.request != crate::http::DEFAULT_REP_REQUEST && !self.request.trim().is_empty())
    }
}

/// The first positive number not already used as a tab title ("1", "2", ...).
pub fn next_title(tabs: &[RepeaterTab]) -> String {
    (1..).map(|n: usize| n.to_string()).find(|t| !tabs.iter().any(|tab| &tab.title == t)).unwrap_or_default()
}

/// The tabs a new project starts with: the example request in tab "1".
pub fn default_tabs() -> Vec<RepeaterTab> {
    vec![RepeaterTab::example(1)]
}

