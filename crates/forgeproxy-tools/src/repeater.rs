//! Repeater tabs and shared headless execution engine: each tab holds a request, its address
//! bar, optional raw binary body bytes, and its last response. Both GUI and CLI execute requests
//! through [`execute_repeater`] so protocol negotiation, redirects, platform auth, scoped Match &
//! Replace, session rules, custom `Content-Length`, cancellation, and parallel group sync behave
//! identically everywhere.

use crate::view_mode::MessageViewMode;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

fn default_true() -> bool {
    true
}

/// Runtime-only cancellation handle kept on [`RepeaterTab`] without breaking `PartialEq` or serde.
#[derive(Clone, Debug, Default)]
pub struct CancelSlot(pub Option<Arc<AtomicBool>>);

impl PartialEq for CancelSlot {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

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
    /// When true (default), auto-syncs `Content-Length` to the body length before sending.
    /// Uncheck to send custom/mismatched `Content-Length` headers verbatim.
    #[serde(default = "default_true")]
    pub update_content_length: bool,
    /// Selected identity override for manual auth testing: `None` sends the request as-is
    /// (Primary), `Some(ANONYMOUS_IDENTITY)` strips auth headers, and any other name applies
    /// the matching enabled [`crate::session::UserIdentity`].
    #[serde(default)]
    pub identity: Option<String>,
    /// Optional raw binary body bytes when a non-UTF-8 request was loaded into this tab.
    #[serde(skip)]
    pub raw_body: Option<Vec<u8>>,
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
    /// Cooperative cancel token for the active in-flight send worker.
    #[serde(skip)]
    pub cancel: CancelSlot,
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
            update_content_length: true,
            identity: None,
            raw_body: None,
            history: Vec::new(),
            history_pos: None,
            waiting: false,
            send_gen: 0,
            cancel: CancelSlot::default(),
        }
    }

    /// Raw request bytes to send on the wire, preserving [`Self::raw_body`] if present.
    pub fn raw_request_bytes(&self) -> Vec<u8> {
        let Some(bin_body) = &self.raw_body else {
            return self.request.as_bytes().to_vec();
        };
        let (head, _) = crate::http::split_head_body(&self.request);
        let sep = if head.contains("\r\n") { "\r\n\r\n" } else { "\n\n" };
        let mut out = Vec::with_capacity(head.len() + sep.len() + bin_body.len());
        out.extend_from_slice(head.as_bytes());
        out.extend_from_slice(sep.as_bytes());
        out.extend_from_slice(bin_body);
        out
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
        self.raw_body = None;
        self.response = ex.response;
        self.response_status = ex.response_status;
        self.response_time_ms = ex.response_time_ms;
        self.response_bytes = ex.response_bytes;
        self.status_text = ex.status_text;
        self.history_pos = Some(idx);
        true
    }

    /// Cancel an in-flight request: signals the worker's cancel flag (aborting socket I/O,
    /// login-macro retries, and SQLite recording) and bumps `send_gen` so late replies are ignored.
    pub fn cancel_send(&mut self) {
        if let Some(flag) = self.cancel.0.take() {
            flag.store(true, Ordering::SeqCst);
        }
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

// =========================================================================
// Shared headless Repeater execution engine & deadlock-safe parallel gate
// =========================================================================

struct GateState {
    remaining: usize,
    released: bool,
}

/// Deadlock-safe, cancellable synchronization gate for [`GroupSendMode::Parallel`].
///
/// Unlike `std::sync::Barrier`, if any worker thread exits early, panics, or is cancelled before
/// reaching the gate, its [`GateParticipant`] drops and releases all sibling participants cleanly.
pub struct CancellableSyncGate {
    state: Mutex<GateState>,
    cv: Condvar,
}

impl CancellableSyncGate {
    /// Allocate a gate and one RAII [`GateParticipant`] per worker thread.
    #[allow(clippy::new_ret_no_self)]
    pub fn new(participants: usize) -> Vec<GateParticipant> {
        let gate = Arc::new(Self {
            state: Mutex::new(GateState {
                remaining: participants,
                released: participants == 0,
            }),
            cv: Condvar::new(),
        });
        (0..participants)
            .map(|_| GateParticipant {
                gate: gate.clone(),
                disarmed: false,
            })
            .collect()
    }
}

/// RAII participant handle for [`CancellableSyncGate`]. Dropping without arriving decrements the
/// remaining participant count and wakes waiting siblings so panics/early exits never deadlock.
pub struct GateParticipant {
    gate: Arc<CancellableSyncGate>,
    disarmed: bool,
}

impl GateParticipant {
    /// Arrive at the gate and wait until all active participants arrive, `cancel` turns true, or
    /// `timeout` expires. Returns `true` if released normally, `false` if cancelled/timed out.
    pub fn arrive_and_wait(mut self, cancel: &AtomicBool, timeout: Duration) -> bool {
        self.disarmed = true;
        let mut st = self.gate.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.remaining > 0 {
            st.remaining -= 1;
        }
        if st.remaining == 0 {
            st.released = true;
            self.gate.cv.notify_all();
            return !cancel.load(Ordering::SeqCst);
        }
        let deadline = Instant::now() + timeout;
        const SLICE: Duration = Duration::from_millis(25);
        while !st.released {
            if cancel.load(Ordering::SeqCst) {
                return false;
            }
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return false;
            };
            let (guard, _) = self
                .gate
                .cv
                .wait_timeout(st, rem.min(SLICE))
                .unwrap_or_else(|e| e.into_inner());
            st = guard;
        }
        !cancel.load(Ordering::SeqCst)
    }
}

impl Drop for GateParticipant {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        let mut st = self.gate.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.remaining > 0 {
            st.remaining -= 1;
        }
        if st.remaining == 0 {
            st.released = true;
        }
        self.gate.cv.notify_all();
    }
}

/// Sentinel [`RepeaterSendRequest::identity_name`] value that strips authentication headers
/// on that send without mutating the editor buffer.
pub const ANONYMOUS_IDENTITY: &str = "__anonymous__";

const COMMON_AUTH_HEADERS: &[&str] = &[
    "cookie",
    "authorization",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-access-token",
];

fn strip_auth_headers(hv: &mut Vec<(String, String)>) {
    hv.retain(|(k, _)| {
        let name = k.trim();
        !COMMON_AUTH_HEADERS.iter().any(|h| name.eq_ignore_ascii_case(h))
    });
}

fn apply_identity_headers(hv: &mut Vec<(String, String)>, id: &crate::session::UserIdentity) {
    strip_auth_headers(hv);
    if id.is_anonymous() {
        return;
    }
    for (k, v) in &id.headers {
        let name = k.trim();
        let val = v.trim();
        if name.is_empty() || val.is_empty() {
            continue;
        }
        hv.retain(|(ek, _)| !ek.trim().eq_ignore_ascii_case(name));
        hv.push((name.to_string(), val.to_string()));
    }
    let cookie = id.cookie_header.trim();
    if !cookie.is_empty() {
        hv.retain(|(ek, _)| !ek.trim().eq_ignore_ascii_case("cookie"));
        hv.push(("Cookie".to_string(), cookie.to_string()));
    }
}

/// Input specification for one Repeater request execution.
#[derive(Clone, Debug)]
pub struct RepeaterSendRequest {
    /// Raw HTTP request bytes (head + optional binary body).
    pub raw_bytes: Vec<u8>,
    /// Target URL hint (GUI address bar or CLI `--target`). May be empty when `Host` is present.
    pub target_url: String,
    pub http_version: HttpVersion,
    pub follow_redirects: bool,
    pub unpack_response: bool,
    /// When true, preserves an explicit `Content-Length` header verbatim on the wire.
    pub preserve_content_length: bool,
    /// Optional identity override (`None` = Primary as-is, `Some(ANONYMOUS_IDENTITY)` = strip
    /// auth headers, `Some(name)` = apply matching enabled [`crate::session::UserIdentity`]).
    pub identity_name: Option<String>,
}

/// Shared execution environment for Repeater (Match & Replace, scope, transport, session, recorder).
pub struct RepeaterEnv {
    pub match_replace: Vec<crate::rewrite::Rule>,
    pub scope: crate::scope::TargetScope,
    pub send_options: crate::http::SendOptions,
    pub session: Option<Arc<Mutex<crate::session::SessionManager>>>,
    pub recorder: Option<crate::store::Recorder>,
}

/// Result of executing one Repeater request.
#[derive(Clone, Debug)]
pub struct RepeaterOutcome {
    pub method: String,
    pub url: String,
    /// Exact raw bytes sent (with Match & Replace and session mutations applied).
    pub sent_request: crate::http::Message,
    pub result: crate::http::SendResult,
    pub elapsed_ms: u128,
    pub cancelled: bool,
    pub warnings: Vec<String>,
}

/// Ensure a logged raw request carrying a non-empty body records the `Content-Length` header that
/// the HTTP sender writes on the wire (when not preserving an explicit header or `Transfer-Encoding`).
fn ensure_wire_content_length_bytes(raw: Vec<u8>, body_len: usize) -> Vec<u8> {
    if body_len == 0 {
        return raw;
    }
    let Some((split_idx, sep)) = crate::http::find_head_body_sep(&raw) else {
        return raw;
    };
    let head = String::from_utf8_lossy(&raw[..split_idx]);
    let has_framing = head.lines().skip(1).any(|l| {
        l.split_once(':').is_some_and(|(k, _)| {
            k.trim().eq_ignore_ascii_case("content-length")
                || k.trim().eq_ignore_ascii_case("transfer-encoding")
        })
    });
    if has_framing {
        return raw;
    }
    let line_sep = if sep == b"\r\n\r\n" { "\r\n" } else { "\n" };
    let mut out = Vec::with_capacity(raw.len() + 32);
    out.extend_from_slice(&raw[..split_idx]);
    out.extend_from_slice(format!("{line_sep}Content-Length: {body_len}").as_bytes());
    out.extend_from_slice(sep);
    out.extend_from_slice(&raw[split_idx + sep.len()..]);
    out
}

/// Execute one Repeater request end-to-end: scoped Match & Replace, Host and optional custom
/// `Content-Length` preservation, session handling, H1/H2/Auto dispatch with redirects and
/// platform auth, cooperative cancellation, and SQLite recording.
pub fn execute_repeater(
    req: &RepeaterSendRequest,
    env: &RepeaterEnv,
    cancel: &AtomicBool,
    gate: Option<GateParticipant>,
) -> RepeaterOutcome {
    let mut warnings = Vec::new();
    let (head_raw, body_raw) = crate::http::split_head_body_bytes(&req.raw_bytes);
    let head_str = String::from_utf8_lossy(head_raw).into_owned();
    let initial_url = crate::http::repeater_target(&head_str, &req.target_url);
    let (rep_host, _) = crate::http::split_url(&initial_url);
    let in_scope = env.scope.is_in_scope(&initial_url);
    let scoped_rules = crate::rewrite::filter_for_target(&env.match_replace, &rep_host, in_scope);

    // Apply first-line Match & Replace only to the request head so binary bodies are never mangled.
    let head_after_first = crate::rewrite::apply_first_line_of(&scoped_rules, &head_str);
    let url = crate::http::repeater_target(&head_after_first, &req.target_url);
    let sep = crate::http::find_head_body_sep(&req.raw_bytes)
        .map(|(_, s)| s)
        .unwrap_or(b"\n\n");
    let mut rebuilt_for_parse = Vec::with_capacity(head_after_first.len() + sep.len() + body_raw.len());
    rebuilt_for_parse.extend_from_slice(head_after_first.as_bytes());
    rebuilt_for_parse.extend_from_slice(sep);
    rebuilt_for_parse.extend_from_slice(body_raw);
    let parsed = crate::http::parse_raw_request_bytes(&rebuilt_for_parse);
    let method = parsed.method;
    let mut headers = parsed.headers;
    if let Some(host) = parsed.host.clone() {
        headers.insert(0, ("Host".to_string(), host));
    }
    if req.preserve_content_length {
        if let Some(cl) = parsed.content_length.clone() {
            headers.push(("Content-Length".to_string(), cl));
        }
    }

    let orig_htext = headers
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect::<Vec<_>>()
        .join("\n");
    let (htext, body_bytes, body_changed) = match std::str::from_utf8(&parsed.body) {
        Ok(body_utf8) => {
            let (h2, b2) = crate::rewrite::apply(&scoped_rules, true, &orig_htext, body_utf8);
            let changed = b2 != body_utf8;
            (h2, b2.into_bytes(), changed)
        }
        Err(_) => {
            // Binary request body: rewrite headers only and keep raw bytes intact.
            let (h2, _) = crate::rewrite::apply(&scoped_rules, true, &orig_htext, "");
            (h2, parsed.body, false)
        }
    };
    let mut hv = crate::http::parse_headers(&htext);
    let hv_before_session = hv.clone();

    let (session_active, sent_gen) = match req.identity_name.as_deref() {
        Some(ANONYMOUS_IDENTITY) => {
            strip_auth_headers(&mut hv);
            (false, 0u64)
        }
        Some(name) => {
            let matched = env.session.as_ref().and_then(|s| {
                let mgr = s.lock().unwrap_or_else(|e| e.into_inner());
                mgr.identities
                    .iter()
                    .find(|id| id.enabled && id.name == name)
                    .cloned()
            });
            if let Some(id) = matched {
                apply_identity_headers(&mut hv, &id);
            } else {
                let msg = format!(
                    "Repeater identity '{name}' not found or disabled; switch to Primary or re-enable it."
                );
                return RepeaterOutcome {
                    method,
                    url,
                    sent_request: crate::http::Message::from(rebuilt_for_parse),
                    result: crate::http::SendResult {
                        status: "— (error)".into(),
                        version: String::new(),
                        body: msg.clone(),
                        raw_body: None,
                        elapsed: Duration::ZERO,
                        headers: String::new(),
                        length: msg.len(),
                        mime: String::new(),
                        error: Some(msg),
                    },
                    elapsed_ms: 0,
                    cancelled: false,
                    warnings,
                };
            }
            (false, 0u64)
        }
        None => env.session.as_ref().map_or((false, 0u64), |s| {
            let mgr = s.lock().unwrap_or_else(|e| e.into_inner());
            if mgr.has_active_rule(crate::session::SessionTool::Repeater, &url) {
                (
                    true,
                    mgr.prepare_request(crate::session::SessionTool::Repeater, &url, &mut hv),
                )
            } else {
                (false, 0)
            }
        }),
    };

    if let Some(g) = gate {
        if !g.arrive_and_wait(cancel, env.send_options.timeout) {
            return RepeaterOutcome {
                method,
                url,
                sent_request: crate::http::Message::from(rebuilt_for_parse),
                result: crate::http::SendResult {
                    status: "— (cancelled)".into(),
                    version: String::new(),
                    body: "Cancelled".into(),
                    raw_body: None,
                    elapsed: Duration::ZERO,
                    headers: String::new(),
                    length: 0,
                    mime: String::new(),
                    error: Some("Cancelled".into()),
                },
                elapsed_ms: 0,
                cancelled: true,
                warnings,
            };
        }
    }

    if cancel.load(Ordering::SeqCst) {
        return RepeaterOutcome {
            method,
            url,
            sent_request: crate::http::Message::from(rebuilt_for_parse),
            result: crate::http::SendResult {
                status: "— (cancelled)".into(),
                version: String::new(),
                body: "Cancelled".into(),
                raw_body: None,
                elapsed: Duration::ZERO,
                headers: String::new(),
                length: 0,
                mime: String::new(),
                error: Some("Cancelled".into()),
            },
            elapsed_ms: 0,
            cancelled: true,
            warnings,
        };
    }

    let raw_cfg = crate::http::RawSendConfig {
        follow_redirects: req.follow_redirects,
        unpack: req.unpack_response,
        preserve_content_length: req.preserve_content_length,
        cancel: Some(cancel),
    };
    let send_opts: std::borrow::Cow<'_, crate::http::SendOptions> =
        if req.identity_name.is_some() && !env.send_options.net.platform_auth.is_empty() {
            let mut opts = env.send_options.clone();
            opts.net.platform_auth.clear();
            std::borrow::Cow::Owned(opts)
        } else {
            std::borrow::Cow::Borrowed(&env.send_options)
        };
    let dispatch = |hdrs: &[(String, String)]| -> crate::http::SendResult {
        match req.http_version {
            HttpVersion::Http2 => crate::h2::send_http2_request_with(
                &method,
                &url,
                hdrs,
                &body_bytes,
                raw_cfg,
                false,
                send_opts.as_ref(),
            ),
            HttpVersion::Auto if send_opts.net.enable_http2 && url.starts_with("https://") => {
                crate::h2::send_http2_request_with(
                    &method,
                    &url,
                    hdrs,
                    &body_bytes,
                    raw_cfg,
                    true,
                    send_opts.as_ref(),
                )
            }
            _ => crate::http::send_raw_bytes(
                &method,
                &url,
                hdrs,
                &body_bytes,
                raw_cfg,
                send_opts.as_ref(),
            ),
        }
    };

    let started = Instant::now();
    let mut r = dispatch(&hv);
    if session_active && !cancel.load(Ordering::SeqCst) {
        if let Some(sess) = env.session.as_ref() {
            let should_retry = match crate::session::on_response_shared(
                sess,
                crate::session::SessionTool::Repeater,
                &url,
                &r,
                sent_gen,
                &env.send_options,
                Some(cancel),
            ) {
                Ok(v) => v,
                Err(e) => {
                    warnings.push(format!("Session rule: {e}"));
                    false
                }
            };
            if should_retry && !cancel.load(Ordering::SeqCst) {
                sess.lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .prepare_request(crate::session::SessionTool::Repeater, &url, &mut hv);
                r = dispatch(&hv);
            }
        }
    }

    let elapsed = started.elapsed();
    let elapsed_ms = elapsed.as_millis();

    let sent_bytes: Vec<u8> = if htext == orig_htext && !body_changed && hv == hv_before_session {
        if req.preserve_content_length {
            rebuilt_for_parse
        } else {
            let synced = crate::http::sync_content_length_bytes(rebuilt_for_parse);
            ensure_wire_content_length_bytes(synced, body_bytes.len())
        }
    } else {
        let first_line = head_after_first
            .lines()
            .next()
            .unwrap_or("GET / HTTP/1.1")
            .trim_end_matches('\r');
        let mut wire = String::from(first_line);
        if !hv.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
            if let Some(host) = &parsed.host {
                wire.push_str("\nHost: ");
                wire.push_str(host);
            }
        }
        let has_te = hv
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"));
        let mut wrote_cl = false;
        for (k, v) in &hv {
            if k.eq_ignore_ascii_case("content-length") {
                if !req.preserve_content_length {
                    continue;
                }
                wrote_cl = true;
            }
            wire.push('\n');
            wire.push_str(k);
            wire.push_str(": ");
            wire.push_str(v);
        }
        if !body_bytes.is_empty() && !has_te && !wrote_cl {
            wire.push_str(&format!("\nContent-Length: {}", body_bytes.len()));
        }
        wire.push_str("\n\n");
        let mut out = wire.into_bytes();
        out.extend_from_slice(&body_bytes);
        out
    };
    let sent_message = crate::http::Message::from(sent_bytes);

    if cancel.load(Ordering::SeqCst) {
        return RepeaterOutcome {
            method,
            url,
            sent_request: sent_message,
            result: r,
            elapsed_ms,
            cancelled: true,
            warnings,
        };
    }

    if !scoped_rules.is_empty() && r.error.is_none() {
        let (rh, rb) = crate::rewrite::apply(&scoped_rules, false, &r.headers, &r.body);
        let body_rewritten = rb != r.body;
        r.headers = rh;
        r.body = rb;
        if body_rewritten {
            r.raw_body = None;
            r.length = r.body.len();
        }
    }

    if let Some(rec) = &env.recorder {
        let _ = crate::store::record_bg_full_message(
            rec,
            "Repeater",
            &method,
            &url,
            sent_message.clone(),
            elapsed,
            &r,
        );
    }

    RepeaterOutcome {
        method,
        url,
        sent_request: sent_message,
        result: r,
        elapsed_ms,
        cancelled: false,
        warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn parallel_sync_gate_releases_siblings_when_participant_drops_early() {
        let mut parts = CancellableSyncGate::new(3);
        let p0 = parts.remove(0);
        let p1 = parts.remove(0);
        let p2 = parts.remove(0);
        let cancel = Arc::new(AtomicBool::new(false));

        let c0 = cancel.clone();
        let t0 = std::thread::spawn(move || p0.arrive_and_wait(&c0, Duration::from_secs(5)));
        let c1 = cancel.clone();
        let t1 = std::thread::spawn(move || p1.arrive_and_wait(&c1, Duration::from_secs(5)));
        // Participant 2 exits/panics without ever calling arrive_and_wait.
        std::thread::sleep(Duration::from_millis(50));
        drop(p2);

        let started = Instant::now();
        assert!(t0.join().unwrap());
        assert!(t1.join().unwrap());
        assert!(started.elapsed() < Duration::from_secs(2), "must not deadlock on dropped sibling");
    }

    #[test]
    fn execute_repeater_preserves_binary_body_custom_cl_and_cancels_without_recording() {
        let received = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let rec_srv = received.clone();
        let srv = std::thread::spawn(move || {
            if let Ok((mut s, _)) = l.accept() {
                let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                while let Ok(n) = s.read(&mut tmp) {
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some((i, sep)) = crate::http::find_head_body_sep(&buf) {
                        if buf.len() >= i + sep.len() + 5 {
                            break;
                        }
                    }
                }
                rec_srv.lock().unwrap().push(buf);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            }
        });

        let rec = crate::store::Recorder::new(50);
        let mut raw = b"POST /bin HTTP/1.1\r\nHost: vhost.test\r\nContent-Length: 77\r\n\r\n".to_vec();
        raw.extend_from_slice(&[0x00, 0xfe, 0xff, 0x0d, 0x0a]);
        let req = RepeaterSendRequest {
            raw_bytes: raw,
            target_url: format!("http://127.0.0.1:{port}/bin"),
            http_version: HttpVersion::Http11,
            follow_redirects: false,
            unpack_response: true,
            preserve_content_length: true,
            identity_name: None,
        };
        let env = RepeaterEnv {
            match_replace: Vec::new(),
            scope: crate::scope::TargetScope::default(),
            send_options: crate::http::SendOptions::default(),
            session: None,
            recorder: Some(rec.clone()),
        };
        let cancel = AtomicBool::new(false);
        let outcome = execute_repeater(&req, &env, &cancel, None);
        srv.join().unwrap();

        assert!(!outcome.cancelled);
        assert_eq!(outcome.result.error, None);
        assert_eq!(outcome.result.status, "200 OK");
        assert_eq!(rec.history.len(), 1);
        let wire = received.lock().unwrap()[0].clone();
        let (head, body) = crate::http::split_head_body_bytes(&wire);
        let head_text = String::from_utf8_lossy(head);
        assert!(head_text.contains("Host: vhost.test\r\n"), "explicit Host kept: {head_text}");
        assert!(head_text.contains("Content-Length: 77\r\n"), "custom CL kept: {head_text}");
        assert_eq!(body, &[0x00, 0xfe, 0xff, 0x0d, 0x0a]);

        // Now verify cancelled send does NOT record into SQLite history.
        let l2 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port2 = l2.local_addr().unwrap().port();
        let release = Arc::new(AtomicBool::new(false));
        let rel_srv = release.clone();
        let srv2 = std::thread::spawn(move || {
            if let Ok((_s, _)) = l2.accept() {
                while !rel_srv.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        });
        let cancel2 = Arc::new(AtomicBool::new(false));
        let c_bg = cancel2.clone();
        let kicker = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            c_bg.store(true, Ordering::SeqCst);
        });
        let req2 = RepeaterSendRequest {
            raw_bytes: b"GET /slow HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec(),
            target_url: format!("http://127.0.0.1:{port2}/slow"),
            http_version: HttpVersion::Http11,
            follow_redirects: false,
            unpack_response: true,
            preserve_content_length: false,
            identity_name: None,
        };
        let out2 = execute_repeater(&req2, &env, &cancel2, None);
        release.store(true, Ordering::SeqCst);
        kicker.join().unwrap();
        srv2.join().unwrap();
        assert!(out2.cancelled);
        assert_eq!(rec.history.len(), 1, "cancelled request must not be recorded in SQLite");
    }

    #[test]
    fn execute_repeater_applies_primary_anonymous_and_multi_header_identity() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let received: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let rec_srv = received.clone();
        let srv = std::thread::spawn(move || {
            for _ in 0..3 {
                let (mut s, _) = listener.accept().unwrap();
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let n = s.read(&mut tmp).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if crate::http::find_head_body_sep(&buf).is_some() {
                        break;
                    }
                }
                rec_srv.lock().unwrap().push(String::from_utf8_lossy(&buf).into_owned());
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            }
        });

        let mut mgr = crate::session::SessionManager::default();
        mgr.identities.push(crate::session::UserIdentity {
            name: "peer-user".into(),
            enabled: true,
            role: "peer".into(),
            cookie_header: "sid=peer-cookie".into(),
            headers: vec![
                ("Authorization".into(), "Bearer peer-token".into()),
                ("X-API-Key".into(), "peer-api-key".into()),
                ("X-Tenant-Id".into(), "tenant-b".into()),
            ],
            macro_name: String::new(),
        });
        let env = RepeaterEnv {
            match_replace: Vec::new(),
            scope: crate::scope::TargetScope::default(),
            send_options: crate::http::SendOptions::default(),
            session: Some(Arc::new(Mutex::new(mgr))),
            recorder: None,
        };
        let raw = format!(
            "GET /profile HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: sid=primary\r\nAuthorization: Bearer primary-token\r\nx-api-key: primary-key\r\nApi-Key: legacy-key\r\nX-Auth-Token: auth-tok\r\nX-Access-Token: access-tok\r\nX-Keep: yes\r\n\r\n"
        )
        .into_bytes();
        let make_req = |identity_name: Option<String>| RepeaterSendRequest {
            raw_bytes: raw.clone(),
            target_url: format!("http://127.0.0.1:{port}/profile"),
            http_version: HttpVersion::Http11,
            follow_redirects: false,
            unpack_response: true,
            preserve_content_length: false,
            identity_name,
        };
        let cancel = AtomicBool::new(false);

        // 1. Primary (request as-is)
        let out_primary = execute_repeater(&make_req(None), &env, &cancel, None);
        assert_eq!(out_primary.result.error, None);
        // 2. Anonymous (strips Cookie, Authorization, and common auth headers)
        let out_anon = execute_repeater(&make_req(Some(ANONYMOUS_IDENTITY.into())), &env, &cancel, None);
        assert_eq!(out_anon.result.error, None);
        // 3. Multi-header UserIdentity (replaces case-insensitively and adds extra header)
        let out_peer = execute_repeater(&make_req(Some("peer-user".into())), &env, &cancel, None);
        assert_eq!(out_peer.result.error, None);

        srv.join().unwrap();
        let wire = received.lock().unwrap();
        assert_eq!(wire.len(), 3);

        let w_primary = wire[0].to_ascii_lowercase();
        assert!(w_primary.contains("cookie: sid=primary"));
        assert!(w_primary.contains("authorization: bearer primary-token"));
        assert!(w_primary.contains("x-api-key: primary-key"));

        let w_anon = wire[1].to_ascii_lowercase();
        for forbidden in [
            "cookie:",
            "authorization:",
            "x-api-key:",
            "api-key:",
            "x-auth-token:",
            "x-access-token:",
        ] {
            assert!(!w_anon.contains(forbidden), "anonymous request kept {forbidden}: {}", wire[1]);
        }
        assert!(w_anon.contains("x-keep: yes"));

        let w_peer = wire[2].to_ascii_lowercase();
        assert!(w_peer.contains("cookie: sid=peer-cookie"));
        assert!(!w_peer.contains("sid=primary"));
        assert!(w_peer.contains("authorization: bearer peer-token"));
        assert!(!w_peer.contains("primary-token"));
        assert!(w_peer.contains("x-api-key: peer-api-key"));
        assert!(!w_peer.contains("primary-key"));
        assert!(w_peer.contains("x-tenant-id: tenant-b"));
        assert!(w_peer.contains("x-keep: yes"));
    }

    #[test]
    fn execute_repeater_skips_platform_auth_for_anonymous_and_named_identity() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let received: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let rec_srv = received.clone();
        let srv = std::thread::spawn(move || {
            for _ in 0..3 {
                let (mut s, _) = listener.accept().unwrap();
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let n = s.read(&mut tmp).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if crate::http::find_head_body_sep(&buf).is_some() {
                        break;
                    }
                }
                rec_srv.lock().unwrap().push(String::from_utf8_lossy(&buf).into_owned());
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            }
        });

        let mut mgr = crate::session::SessionManager::default();
        mgr.identities.push(crate::session::UserIdentity {
            name: "peer-user".into(),
            enabled: true,
            role: "peer".into(),
            cookie_header: String::new(),
            headers: vec![("Authorization".into(), "Bearer peer-token".into())],
            macro_name: String::new(),
        });
        let mut send_options = crate::http::SendOptions::default();
        send_options.net.platform_auth.push(forgeproxy_net::auth::PlatformAuthRule {
            enabled: true,
            host: "127.0.0.1".into(),
            scheme: forgeproxy_net::auth::AuthScheme::Bearer,
            token: "platform-secret".into(),
            overwrite_existing: true,
            ..Default::default()
        });
        let env = RepeaterEnv {
            match_replace: Vec::new(),
            scope: crate::scope::TargetScope::default(),
            send_options,
            session: Some(Arc::new(Mutex::new(mgr))),
            recorder: None,
        };
        let raw = format!(
            "GET /protected HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer primary-token\r\n\r\n"
        )
        .into_bytes();
        let make_req = |identity_name: Option<String>| RepeaterSendRequest {
            raw_bytes: raw.clone(),
            target_url: format!("http://127.0.0.1:{port}/protected"),
            http_version: HttpVersion::Http11,
            follow_redirects: false,
            unpack_response: true,
            preserve_content_length: false,
            identity_name,
        };
        let cancel = AtomicBool::new(false);

        assert_eq!(execute_repeater(&make_req(None), &env, &cancel, None).result.error, None);
        assert_eq!(
            execute_repeater(&make_req(Some(ANONYMOUS_IDENTITY.into())), &env, &cancel, None).result.error,
            None
        );
        assert_eq!(
            execute_repeater(&make_req(Some("peer-user".into())), &env, &cancel, None).result.error,
            None
        );

        srv.join().unwrap();
        let wire = received.lock().unwrap();
        assert_eq!(wire.len(), 3);

        let w_primary = wire[0].to_ascii_lowercase();
        assert!(w_primary.contains("authorization: bearer platform-secret"));

        let w_anon = wire[1].to_ascii_lowercase();
        assert!(!w_anon.contains("authorization:"), "anonymous request must not get platform auth: {}", wire[1]);

        let w_peer = wire[2].to_ascii_lowercase();
        assert!(w_peer.contains("authorization: bearer peer-token"));
        assert!(!w_peer.contains("platform-secret"));
    }

    #[test]
    fn execute_repeater_errors_on_missing_or_disabled_identity_without_sending() {
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let rec = crate::store::Recorder::new(16);

        let mut mgr = crate::session::SessionManager::default();
        mgr.identities.push(crate::session::UserIdentity {
            name: "bob".into(),
            enabled: false,
            role: "peer".into(),
            cookie_header: "sid=bob".into(),
            headers: Vec::new(),
            macro_name: String::new(),
        });
        let env = RepeaterEnv {
            match_replace: Vec::new(),
            scope: crate::scope::TargetScope::default(),
            send_options: crate::http::SendOptions::default(),
            session: Some(Arc::new(Mutex::new(mgr))),
            recorder: Some(rec.clone()),
        };
        let make_req = |name: &str| RepeaterSendRequest {
            raw_bytes: format!("GET /me HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: sid=primary\r\n\r\n").into_bytes(),
            target_url: format!("http://127.0.0.1:{port}/me"),
            http_version: HttpVersion::Http11,
            follow_redirects: false,
            unpack_response: true,
            preserve_content_length: false,
            identity_name: Some(name.into()),
        };
        let cancel = AtomicBool::new(false);

        let out_disabled = execute_repeater(&make_req("bob"), &env, &cancel, None);
        assert!(!out_disabled.cancelled);
        assert!(out_disabled.result.error.as_deref().is_some_and(|e| e.contains("bob")));

        let out_deleted = execute_repeater(&make_req("ghost"), &env, &cancel, None);
        assert!(!out_deleted.cancelled);
        assert!(out_deleted.result.error.as_deref().is_some_and(|e| e.contains("ghost")));

        assert!(listener.accept().is_err(), "missing/disabled identity must not send over the wire");
        assert_eq!(rec.history.len(), 0, "missing/disabled identity error must not be recorded");
    }

    #[test]
    fn apply_identity_headers_strips_primary_auth_before_partial_named_identity() {
        let mut hv = vec![
            ("Host".into(), "api.example.com".into()),
            ("Authorization".into(), "Bearer primary".into()),
            ("Cookie".into(), "sid=primary".into()),
            ("X-API-Key".into(), "primary-key".into()),
            ("X-Trace".into(), "keep".into()),
        ];
        let bob = crate::session::UserIdentity {
            name: "bob".into(),
            enabled: true,
            cookie_header: "sid=bob".into(),
            ..Default::default()
        };
        apply_identity_headers(&mut hv, &bob);
        assert_eq!(
            hv,
            vec![
                ("Host".into(), "api.example.com".into()),
                ("X-Trace".into(), "keep".into()),
                ("Cookie".into(), "sid=bob".into()),
            ]
        );
    }

    #[test]
    fn select_history_clears_stale_raw_body() {
        let mut tab = RepeaterTab::new(1, "1".into(), "POST", "https://example.com/upload", "POST /upload HTTP/1.1\r\nHost: example.com\r\n\r\nold");
        tab.raw_body = Some(vec![0x00, 0x01, 0xff]);
        tab.record_exchange(RepeaterExchange {
            method: "POST".into(),
            url: "https://example.com/upload".into(),
            request: "POST /upload HTTP/1.1\r\nHost: example.com\r\n\r\nhistory".into(),
            response: Some("HTTP/1.1 200 OK\r\n\r\nok".into()),
            response_status: Some(200),
            response_time_ms: Some(12),
            response_bytes: Some(2),
            status_text: "200 OK".into(),
            time_ms: 1,
        });
        assert!(tab.select_history(0));
        assert!(tab.raw_body.is_none());
        assert_eq!(tab.raw_request_bytes(), tab.request.as_bytes());
    }
}

