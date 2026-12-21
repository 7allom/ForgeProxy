//! Project-scoped session handling (roadmap C3):
//! - [`CookieJar`]: tracks `Set-Cookie` headers per domain/path/scheme across tools.
//! - [`LoginMacro`]: recorded multi-step request sequences with response value extractors
//!   (regex, header, JSON pointer) feeding `{{var}}` placeholders into subsequent steps.
//! - [`SessionRule`]: detects expired/logged-out responses, re-runs a login macro, updates the
//!   cookie jar and extracted headers, and signals the caller (Scanner, Repeater, Intruder) to retry.
//! - [`UserIdentity`]: secondary user / anonymous identities for access-control comparison (B3).

use crate::http::SendResult;
use crate::insertion::PreparedRequest;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

/// Which tool is making a request, so session rules can target any combination of tools.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionTool {
    Scanner,
    Repeater,
    Intruder,
}

/// One cookie stored in a project's [`CookieJar`].
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct CookieEntry {
    pub name: String,
    pub value: String,
    pub domain: String,
    pub path: String,
    pub secure: bool,
    pub http_only: bool,
}

impl Default for CookieEntry {
    fn default() -> Self {
        CookieEntry {
            name: String::new(),
            value: String::new(),
            domain: String::new(),
            path: "/".into(),
            secure: false,
            http_only: false,
        }
    }
}

/// Normalize a cookie domain by trimming whitespace, stripping leading dots, and lowercasing.
pub(crate) fn normalize_cookie_domain(raw: &str) -> String {
    raw.trim().trim_start_matches('.').to_ascii_lowercase()
}

/// Domain/path/scheme-aware cookie jar shared across tools within a project.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct CookieJar {
    pub entries: Vec<CookieEntry>,
}

impl CookieJar {
    /// Parse all `Set-Cookie` lines from `response_headers` for `request_url` and update the jar.
    pub fn ingest_set_cookie(&mut self, request_url: &str, response_headers: &str) {
        let (host_port, req_path) = crate::http::split_url(request_url);
        let req_host = crate::http::split_host_port(&host_port)
            .0
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        if req_host.is_empty() {
            return;
        }
        let default_path = default_cookie_path(&req_path);
        for line in response_headers.lines() {
            let Some((k, v)) = line.split_once(':') else { continue };
            if !k.trim().eq_ignore_ascii_case("set-cookie") {
                continue;
            }
            let mut parts = v.split(';');
            let Some(nv) = parts.next() else { continue };
            let Some((name, value)) = nv.split_once('=') else { continue };
            let name = name.trim().to_string();
            if name.is_empty() {
                continue;
            }
            let value = value.trim().to_string();
            let mut domain = req_host.clone();
            let mut path = default_path.clone();
            let mut secure = false;
            let mut http_only = false;
            let mut delete = false;

            for attr in parts {
                let a = attr.trim();
                let low = a.to_ascii_lowercase();
                if low == "secure" {
                    secure = true;
                } else if low == "httponly" {
                    http_only = true;
                } else if let Some(d) = low.strip_prefix("domain=") {
                    let d = d.trim().trim_start_matches('.').to_string();
                    if !d.is_empty() && (req_host == d || req_host.ends_with(&format!(".{d}"))) {
                        domain = d;
                    }
                } else if let Some(p) = a.get(..5).filter(|s| s.eq_ignore_ascii_case("path=")).map(|_| &a[5..]) {
                    let p = p.trim();
                    if p.starts_with('/') {
                        path = p.to_string();
                    }
                } else if let Some(age) = low.strip_prefix("max-age=") {
                    if age.trim().parse::<i64>().is_ok_and(|n| n <= 0) {
                        delete = true;
                    }
                } else if let Some(exp) = low.strip_prefix("expires=") {
                    if exp.contains("1970") || exp.contains("1969") {
                        delete = true;
                    }
                }
            }

            if delete || value.is_empty() {
                self.entries.retain(|c| !(c.name == name && c.domain == domain && c.path == path));
                continue;
            }

            let entry = CookieEntry { name: name.clone(), value, domain: domain.clone(), path: path.clone(), secure, http_only };
            if let Some(existing) = self.entries.iter_mut().find(|c| c.name == name && c.domain == domain && c.path == path) {
                *existing = entry;
            } else {
                self.entries.push(entry);
            }
        }
    }

    /// Build the `Cookie` header value for `url`, or `None` when no stored cookie matches.
    pub fn cookie_header_for(&self, url: &str) -> Option<String> {
        let is_https = url.trim().to_ascii_lowercase().starts_with("https://");
        let (host_port, path) = crate::http::split_url(url);
        let host = crate::http::split_host_port(&host_port)
            .0
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        let path_only = path.split(['?', '#']).next().unwrap_or("/");
        let mut matched: Vec<&CookieEntry> = self
            .entries
            .iter()
            .filter(|c| {
                if c.secure && !is_https {
                    return false;
                }
                let dom = normalize_cookie_domain(&c.domain);
                let host_ok = !dom.is_empty() && (host == dom || host.ends_with(&format!(".{dom}")));
                let path_ok = path_only == c.path
                    || path_only.starts_with(&c.path)
                        && (c.path.ends_with('/') || path_only.as_bytes().get(c.path.len()) == Some(&b'/'));
                host_ok && path_ok
            })
            .collect();
        if matched.is_empty() {
            return None;
        }
        // More specific paths first (RFC 6265 §5.4)
        matched.sort_by(|a, b| b.path.len().cmp(&a.path.len()));
        let mut seen = std::collections::HashSet::new();
        let pairs: Vec<String> = matched
            .into_iter()
            .filter(|c| seen.insert(c.name.as_str()))
            .map(|c| format!("{}={}", c.name, c.value))
            .collect();
        (!pairs.is_empty()).then(|| pairs.join("; "))
    }

    /// Merge matching jar cookies into `headers` (updating any existing `Cookie` header values).
    pub fn apply_to_headers(&self, url: &str, headers: &mut Vec<(String, String)>) {
        let Some(jar_val) = self.cookie_header_for(url) else { return };
        if let Some((_, existing)) = headers.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case("cookie")) {
            let mut order: Vec<String> = Vec::new();
            let mut map: HashMap<String, String> = HashMap::new();
            for pair in existing.split(';').chain(jar_val.split(';')) {
                let p = pair.trim();
                if let Some((k, v)) = p.split_once('=') {
                    let key = k.trim().to_string();
                    if !map.contains_key(&key) {
                        order.push(key.clone());
                    }
                    map.insert(key, v.trim().to_string());
                }
            }
            *existing = order.into_iter().filter_map(|k| map.get(&k).map(|v| format!("{k}={v}"))).collect::<Vec<_>>().join("; ");
        } else {
            headers.push(("Cookie".into(), jar_val));
        }
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

fn default_cookie_path(req_path: &str) -> String {
    let p = req_path.split(['?', '#']).next().unwrap_or("/");
    if !p.starts_with('/') || p == "/" {
        return "/".into();
    }
    match p.rfind('/') {
        Some(0) | None => "/".into(),
        Some(i) => p[..i].to_string(),
    }
}

pub use crate::session_capture::*;

// ---- Recorded login macros -----------------------------------------------------------------

/// Where a [`MacroExtractor`] reads a value from a step's HTTP response.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ExtractorTarget {
    /// First capture group (or full match) of a regex applied to the response body.
    #[default]
    BodyRegex,
    /// Value of a named response header (case-insensitive).
    Header,
    /// Value at an RFC 6901 JSON pointer (e.g. `/access_token` or `/data/token`) in a JSON body.
    JsonPointer,
}

impl ExtractorTarget {
    pub fn label(&self) -> &'static str {
        match self {
            ExtractorTarget::BodyRegex => "Body regex",
            ExtractorTarget::Header => "Response header",
            ExtractorTarget::JsonPointer => "JSON pointer",
        }
    }
}

/// Extracts a dynamic value (CSRF token, bearer JWT, nonce) from one macro step's response into
/// `var_name`, which later steps reference as `{{var_name}}`.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct MacroExtractor {
    pub var_name: String,
    pub target: ExtractorTarget,
    pub pattern: String,
}

/// Outcome of evaluating a single [`MacroExtractor`] during a traced macro run (S3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractorOutcome {
    pub var_name: String,
    pub target: ExtractorTarget,
    pub pattern: String,
    pub matched: Option<String>,
    pub error: Option<String>,
}

/// Per-step execution record from [`LoginMacro::run_traced`] (S3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MacroStepTrace {
    pub step_index: usize,
    pub method: String,
    pub url: String,
    pub status: String,
    pub elapsed_ms: u64,
    pub set_cookies_added: usize,
    pub extractors: Vec<ExtractorOutcome>,
    /// Response body snippet capped at 512 bytes.
    pub response_snippet: String,
    pub error: Option<String>,
}

/// Transient dry-run trace produced by [`LoginMacro::run_traced`] (S3). Never serialized.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MacroRunTrace {
    pub macro_name: String,
    pub steps: Vec<MacroStepTrace>,
    pub total_elapsed_ms: u64,
    pub succeeded: bool,
    pub error: Option<String>,
}

fn cap_snippet_512(s: &str) -> String {
    if s.len() <= 512 {
        s.to_string()
    } else {
        let end = s.floor_char_boundary(512);
        format!("{}…", &s[..end])
    }
}

impl MacroExtractor {
    pub fn extract(&self, resp: &SendResult) -> Option<String> {
        self.extract_detailed(resp).matched
    }

    /// Evaluate this extractor and return either the matched string or a human-readable diagnostic
    /// explaining why it failed to match.
    pub fn extract_detailed(&self, resp: &SendResult) -> ExtractorOutcome {
        let var_name = self.var_name.clone();
        let pattern = self.pattern.clone();
        let target = self.target;
        let pat = self.pattern.trim();
        let fail = |msg: String| ExtractorOutcome {
            var_name: var_name.clone(),
            target,
            pattern: pattern.clone(),
            matched: None,
            error: Some(msg),
        };
        if self.var_name.trim().is_empty() {
            return fail("Variable name is empty.".into());
        }
        if pat.is_empty() {
            return fail("Extractor pattern is empty.".into());
        }
        let matched = match target {
            ExtractorTarget::BodyRegex => {
                let Some(re) = crate::regex_cache::get(pat) else {
                    return fail(format!("Invalid regex: {pat}"));
                };
                let Some(caps) = re.captures(&resp.body) else {
                    return fail("Regex did not match response body.".into());
                };
                let Some(m) = caps.get(1).or_else(|| caps.get(0)) else {
                    return fail("Regex produced no capture.".into());
                };
                Some(m.as_str().to_string())
            }
            ExtractorTarget::Header => {
                let Some(val) = crate::checks::header_value(&resp.headers, pat) else {
                    return fail(format!("Response header '{pat}' not found."));
                };
                Some(val)
            }
            ExtractorTarget::JsonPointer => {
                let Ok(v) = serde_json::from_str::<serde_json::Value>(&resp.body) else {
                    return fail("Response body is not valid JSON.".into());
                };
                let ptr = if pat.starts_with('/') { pat.to_string() } else { format!("/{pat}") };
                let Some(slot) = v.pointer(&ptr) else {
                    return fail(format!("JSON pointer '{ptr}' not found."));
                };
                match slot {
                    serde_json::Value::String(s) => Some(s.clone()),
                    serde_json::Value::Number(n) => Some(n.to_string()),
                    serde_json::Value::Bool(b) => Some(b.to_string()),
                    _ => return fail(format!("JSON pointer '{ptr}' is not a scalar string/number/bool.")),
                }
            }
        };
        ExtractorOutcome {
            var_name,
            target,
            pattern,
            matched,
            error: None,
        }
    }
}

/// One HTTP request inside a [`LoginMacro`].
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct MacroStep {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub extractors: Vec<MacroExtractor>,
}

/// Execution backend for a [`LoginMacro`].
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MacroKind {
    Http {
        #[serde(default)]
        steps: Vec<MacroStep>,
    },
    Browser {
        #[serde(default)]
        steps: Vec<crate::cdp::BrowserLoginStep>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capture_url: Option<String>,
    },
}

impl Default for MacroKind {
    fn default() -> Self {
        MacroKind::Http { steps: Vec::new() }
    }
}

/// A recorded multi-step sequence of HTTP requests or headless CDP browser login actions.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LoginMacro {
    pub name: String,
    #[serde(flatten)]
    pub kind: MacroKind,
}

/// Typed error returned by [`on_response_shared`] and browser macro execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionRefreshError {
    /// Headless browser replay hit MFA/WebAuthn/CAPTCHA, a timeout, or a missing runtime secret
    /// and needs the user to re-authenticate in a visible browser window.
    InteractiveRequired(String),
    /// Standard network, config, or HTTP macro failure.
    Failed(String),
}

impl std::fmt::Display for SessionRefreshError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InteractiveRequired(reason) => write!(f, "Interactive sign-in required: {reason}"),
            Self::Failed(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for SessionRefreshError {}

impl LoginMacro {
    /// Construct an HTTP-backed login macro.
    pub fn new_http(name: impl Into<String>, steps: Vec<MacroStep>) -> Self {
        Self {
            name: name.into(),
            kind: MacroKind::Http { steps },
        }
    }

    /// Construct a browser/CDP-backed login macro.
    pub fn new_browser(
        name: impl Into<String>,
        steps: Vec<crate::cdp::BrowserLoginStep>,
        capture_url: Option<String>,
    ) -> Self {
        Self {
            name: name.into(),
            kind: MacroKind::Browser { steps, capture_url },
        }
    }

    pub fn is_browser(&self) -> bool {
        matches!(self.kind, MacroKind::Browser { .. })
    }

    pub fn step_count(&self) -> usize {
        match &self.kind {
            MacroKind::Http { steps } => steps.len(),
            MacroKind::Browser { steps, .. } => steps.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.step_count() == 0
    }

    pub fn http_steps(&self) -> &[MacroStep] {
        match &self.kind {
            MacroKind::Http { steps } => steps.as_slice(),
            MacroKind::Browser { .. } => &[],
        }
    }

    pub fn http_steps_mut(&mut self) -> Option<&mut Vec<MacroStep>> {
        match &mut self.kind {
            MacroKind::Http { steps } => Some(steps),
            MacroKind::Browser { .. } => None,
        }
    }

    pub fn browser_steps(&self) -> &[crate::cdp::BrowserLoginStep] {
        match &self.kind {
            MacroKind::Browser { steps, .. } => steps.as_slice(),
            MacroKind::Http { .. } => &[],
        }
    }

    pub fn browser_steps_mut(&mut self) -> Option<&mut Vec<crate::cdp::BrowserLoginStep>> {
        match &mut self.kind {
            MacroKind::Browser { steps, .. } => Some(steps),
            MacroKind::Http { .. } => None,
        }
    }

    /// Return unique runtime secret slot names referenced by `Browser` steps
    /// (`"password"` for `{{secret:password}}`, `"totp"` for `{{totp}}` / `{totp}`).
    pub fn referenced_secrets(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for step in self.browser_steps() {
            if let crate::cdp::BrowserLoginStep::Fill { value, .. } = step {
                if (value.contains("{{totp}}") || value.contains("{totp}"))
                    && !out.iter().any(|k| k == "totp")
                {
                    out.push("totp".to_string());
                }
                let mut rest = value.as_str();
                while let Some(start) = rest.find("{{secret:") {
                    let after = &rest[start + 9..];
                    let Some(end) = after.find("}}") else {
                        break;
                    };
                    let key = after[..end].trim();
                    if !key.is_empty() && !out.iter().any(|k| k == key) {
                        out.push(key.to_string());
                    }
                    rest = &after[end + 2..];
                }
            }
        }
        out
    }
    /// Execute every step in order using `jar` and `opts`, updating `jar` with every `Set-Cookie`
    /// and returning all extracted variables.
    pub fn run(
        &self,
        jar: &mut CookieJar,
        opts: &crate::http::SendOptions,
    ) -> Result<HashMap<String, String>, String> {
        self.run_with_stop(jar, opts, None)
    }

    /// Execute every step in order, checking `stop` between steps so a cancelled tool exits
    /// promptly without issuing additional network requests.
    pub fn run_with_stop(
        &self,
        jar: &mut CookieJar,
        opts: &crate::http::SendOptions,
        stop: Option<&AtomicBool>,
    ) -> Result<HashMap<String, String>, String> {
        self.run_with_stop_and_pause(jar, opts, stop, None)
    }

    /// Execute every step in order, honoring `pause`, `stop`, and `initial_vars`.
    pub fn run_with_stop_and_pause(
        &self,
        jar: &mut CookieJar,
        opts: &crate::http::SendOptions,
        stop: Option<&AtomicBool>,
        pause: Option<&AtomicBool>,
    ) -> Result<HashMap<String, String>, String> {
        self.run_with_vars_stop_and_pause(jar, &HashMap::new(), opts, stop, pause)
    }

    /// Execute every step in order, seeding template substitution from `initial_vars` (so
    /// persistent variables such as rotating OAuth2 `refresh_token` values are available to step 1)
    /// and returning only newly extracted variables.
    pub fn run_with_vars_stop_and_pause(
        &self,
        jar: &mut CookieJar,
        initial_vars: &HashMap<String, String>,
        opts: &crate::http::SendOptions,
        stop: Option<&AtomicBool>,
        pause: Option<&AtomicBool>,
    ) -> Result<HashMap<String, String>, String> {
        self.run_traced(jar, initial_vars, opts, stop, pause).0
    }

    /// Execute every step in order and return both the extracted variable map and a per-step
    /// [`MacroRunTrace`] for UI diagnostics.
    pub fn run_traced(
        &self,
        jar: &mut CookieJar,
        initial_vars: &HashMap<String, String>,
        opts: &crate::http::SendOptions,
        stop: Option<&AtomicBool>,
        pause: Option<&AtomicBool>,
    ) -> (Result<HashMap<String, String>, String>, MacroRunTrace) {
        let run_start = std::time::Instant::now();
        let mut working_vars: HashMap<String, String> = initial_vars.clone();
        let mut extracted: HashMap<String, String> = HashMap::new();
        let http_steps = self.http_steps();
        let mut trace = MacroRunTrace {
            macro_name: self.name.clone(),
            steps: Vec::with_capacity(http_steps.len()),
            total_elapsed_ms: 0,
            succeeded: false,
            error: None,
        };

        if self.is_browser() {
            let err = format!(
                "Browser macro '{}' requires headless CDP replay; run via SessionManager::run_macro_by_name or on_response_shared.",
                self.name
            );
            trace.total_elapsed_ms = run_start.elapsed().as_millis() as u64;
            trace.error = Some(err.clone());
            return (Err(err), trace);
        }

        for (idx, step) in http_steps.iter().enumerate() {
            if let Some(p) = pause {
                while p.load(Ordering::Relaxed) && !stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            }
            if stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
                let err = format!("Macro '{}' cancelled before step {}.", self.name, idx + 1);
                trace.total_elapsed_ms = run_start.elapsed().as_millis() as u64;
                trace.error = Some(err.clone());
                return (Err(err), trace);
            }
            let method = if step.method.trim().is_empty() { "GET" } else { step.method.trim() };
            let url = substitute_vars(&step.url, &working_vars);
            let body = substitute_vars(&step.body, &working_vars);
            let mut headers: Vec<(String, String)> = step
                .headers
                .iter()
                .map(|(k, v)| (k.clone(), substitute_vars(v, &working_vars)))
                .collect();
            jar.apply_to_headers(&url, &mut headers);

            let step_start = std::time::Instant::now();
            let resp = crate::http::send(method, &url, &headers, &body, false, true, opts);
            let elapsed_ms = step_start.elapsed().as_millis() as u64;

            if let Some(err) = resp.error {
                let msg = format!("Macro '{}' step {} ({} {}) failed: {err}", self.name, idx + 1, method, url);
                trace.steps.push(MacroStepTrace {
                    step_index: idx + 1,
                    method: method.to_string(),
                    url,
                    status: resp.status,
                    elapsed_ms,
                    set_cookies_added: 0,
                    extractors: Vec::new(),
                    response_snippet: cap_snippet_512(&resp.body),
                    error: Some(err),
                });
                trace.total_elapsed_ms = run_start.elapsed().as_millis() as u64;
                trace.error = Some(msg.clone());
                return (Err(msg), trace);
            }

            let set_cookies_added = resp
                .headers
                .lines()
                .filter(|line| {
                    line.split_once(':')
                        .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("set-cookie"))
                })
                .count();
            jar.ingest_set_cookie(&url, &resp.headers);

            let mut outcomes = Vec::with_capacity(step.extractors.len());
            for ext in &step.extractors {
                let outcome = ext.extract_detailed(&resp);
                if let Some(val) = &outcome.matched {
                    working_vars.insert(ext.var_name.clone(), val.clone());
                    extracted.insert(ext.var_name.clone(), val.clone());
                }
                outcomes.push(outcome);
            }

            trace.steps.push(MacroStepTrace {
                step_index: idx + 1,
                method: method.to_string(),
                url,
                status: resp.status,
                elapsed_ms,
                set_cookies_added,
                extractors: outcomes,
                response_snippet: cap_snippet_512(&resp.body),
                error: None,
            });
        }

        trace.total_elapsed_ms = run_start.elapsed().as_millis() as u64;
        trace.succeeded = true;
        (Ok(extracted), trace)
    }
}

// ---- Session rules -------------------------------------------------------------------------

/// Rule governing automatic session maintenance: attaches the project cookie jar (and optional
/// extracted header), watches for logged-out responses, re-runs a named [`LoginMacro`], and
/// signals the tool to retry once with the refreshed session.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct SessionRule {
    pub name: String,
    pub enabled: bool,
    /// Host pattern (`*`, `example.com`, `*.example.com`).
    pub host_pattern: String,
    /// Name of the [`LoginMacro`] to execute when the session is detected as invalid.
    pub macro_name: String,
    pub apply_scanner: bool,
    pub apply_repeater: bool,
    pub apply_intruder: bool,
    pub use_cookie_jar: bool,
    /// HTTP status codes that indicate a logged-out response (e.g. `401`, `403`, or `302`).
    pub invalid_status_codes: Vec<u16>,
    /// Optional substring in the `Location` response header indicating a login redirect (e.g. `/login`).
    pub invalid_location_contains: String,
    /// Optional case-insensitive substring in the response body indicating a logged-out page.
    pub invalid_body_contains: String,
    /// Optional headers injected from macro variables (e.g. `("Authorization", "Bearer {{access_token}}")`,
    /// `("X-CSRF-Token", "{{csrf}}")`).
    pub inject_headers: Vec<(String, String)>,
}

impl Default for SessionRule {
    fn default() -> Self {
        SessionRule {
            name: "Default session rule".into(),
            enabled: true,
            host_pattern: "*".into(),
            macro_name: String::new(),
            apply_scanner: true,
            apply_repeater: true,
            apply_intruder: true,
            use_cookie_jar: true,
            invalid_status_codes: vec![401],
            invalid_location_contains: "/login".into(),
            invalid_body_contains: String::new(),
            inject_headers: Vec::new(),
        }
    }
}

impl SessionRule {
    pub fn applies_to(&self, tool: SessionTool, url: &str) -> bool {
        if !self.enabled {
            return false;
        }
        let tool_ok = match tool {
            SessionTool::Scanner => self.apply_scanner,
            SessionTool::Repeater => self.apply_repeater,
            SessionTool::Intruder => self.apply_intruder,
        };
        if !tool_ok {
            return false;
        }
        let (host_port, _) = crate::http::split_url(url);
        let (raw_host, port_opt) = crate::http::split_host_port(&host_port);
        let host = raw_host.trim_start_matches('[').trim_end_matches(']');
        let default_port = if url.trim().to_ascii_lowercase().starts_with("https://") { 443 } else { 80 };
        let port = port_opt.and_then(|p| p.parse::<u16>().ok()).unwrap_or(default_port);
        let target = crate::upstream::authority(host, port);
        crate::upstream::host_matches_pattern(&target, &self.host_pattern)
    }

    /// True when `resp` matches this rule's logged-out detection criteria.
    pub fn is_logged_out(&self, resp: &SendResult) -> bool {
        if resp.error.is_some() {
            return false;
        }
        if let Some(code) = crate::http::status_code(&resp.status) {
            if self.invalid_status_codes.contains(&code) {
                return true;
            }
            if matches!(code, 301 | 302 | 303 | 307 | 308) && !self.invalid_location_contains.trim().is_empty() {
                if let Some(loc) = crate::checks::header_value(&resp.headers, "location") {
                    if loc.to_ascii_lowercase().contains(&self.invalid_location_contains.trim().to_ascii_lowercase()) {
                        return true;
                    }
                }
            }
        }
        if !self.invalid_body_contains.trim().is_empty()
            && resp.body.to_ascii_lowercase().contains(&self.invalid_body_contains.trim().to_ascii_lowercase())
        {
            return true;
        }
        false
    }
}

// ---- Multi-user identities (B3 access-control testing) -------------------------------------

/// A secondary user (or anonymous) identity for access-control / IDOR comparison testing.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct UserIdentity {
    pub name: String,
    pub enabled: bool,
    /// Human-readable role label (e.g. `"low-priv"`, `"peer-user"`, `"anonymous"`).
    pub role: String,
    /// Optional `Cookie` header value for this identity (empty for anonymous).
    pub cookie_header: String,
    /// Optional auth/API-key headers for this identity (e.g. `("Authorization", "Bearer ...")`,
    /// `("X-API-Key", "...")`). Empty for anonymous or cookie-only identities.
    pub headers: Vec<(String, String)>,
    /// Optional [`LoginMacro`] name to run once before a scan to populate this identity's cookies/tokens.
    pub macro_name: String,
}

const PRIMARY_AUTH_HEADERS: &[&str] = &[
    "cookie",
    "authorization",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-access-token",
];

impl UserIdentity {
    /// True when this identity carries no static credentials and no login macro (unauthenticated).
    pub fn is_anonymous(&self) -> bool {
        self.cookie_header.trim().is_empty()
            && self.headers.iter().all(|(k, v)| k.trim().is_empty() || v.trim().is_empty())
            && self.macro_name.trim().is_empty()
    }

    /// Build a copy of `req` with the primary session's `Cookie`, `Authorization`, and any
    /// identity-specific header names replaced by this identity's credentials (or stripped
    /// completely for an anonymous identity).
    pub fn apply_to(
        &self,
        req: &PreparedRequest,
        resolved_cookies: Option<&str>,
        resolved_vars: &HashMap<String, String>,
    ) -> PreparedRequest {
        let mut out = req.clone();
        out.headers.retain(|(k, _)| {
            let name = k.trim();
            !PRIMARY_AUTH_HEADERS.iter().any(|h| name.eq_ignore_ascii_case(h))
                && !self
                    .headers
                    .iter()
                    .any(|(hk, _)| !hk.trim().is_empty() && name.eq_ignore_ascii_case(hk.trim()))
        });
        let cookie = resolved_cookies
            .filter(|c| !c.trim().is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| substitute_vars(&self.cookie_header, resolved_vars));
        if !cookie.trim().is_empty() {
            out.headers.push(("Cookie".into(), cookie.trim().to_string()));
        }
        for (name, tmpl) in &self.headers {
            let name = name.trim();
            if name.is_empty() {
                continue;
            }
            let val = substitute_vars(tmpl, resolved_vars);
            if !val.trim().is_empty() {
                out.headers.push((name.to_string(), val.trim().to_string()));
            }
        }
        out
    }
}

/// A [`UserIdentity`] whose optional login macro has been executed into an isolated cookie jar
/// and variable map, ready to replay primary authenticated requests without mutating the primary
/// session.
#[derive(Clone, Debug)]
pub struct ResolvedIdentity {
    pub identity: UserIdentity,
    pub cookie_jar: CookieJar,
    pub vars: HashMap<String, String>,
}

impl ResolvedIdentity {
    pub fn apply_to(&self, req: &PreparedRequest) -> PreparedRequest {
        let resolved_cookies = self.cookie_jar.cookie_header_for(&req.url);
        self.identity.apply_to(req, resolved_cookies.as_deref(), &self.vars)
    }
}

/// Primary authenticated request/response pair collected during a scan for multi-identity replay.
#[derive(Clone, Debug)]
pub struct AccessCheckCandidate {
    pub req: PreparedRequest,
    pub primary_resp: SendResult,
    /// True when the user explicitly targeted this single request (e.g. "Scan this request" / `--req`).
    pub explicit_target: bool,
}

/// True when `headers` carries primary authentication (`Cookie`, `Authorization`, or common API-key headers).
pub fn has_primary_auth(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(k, v)| {
        let name = k.trim();
        PRIMARY_AUTH_HEADERS.iter().any(|h| name.eq_ignore_ascii_case(h)) && !v.trim().is_empty()
    })
}

/// Heuristic for endpoints that represent non-public / protected functionality or object resources
/// (API paths, auth/account/admin segments, object IDs, JSON payloads, or state-changing methods).
fn looks_protected_endpoint(req: &PreparedRequest, resp: &SendResult) -> bool {
    if matches!(req.method.to_ascii_uppercase().as_str(), "POST" | "PUT" | "PATCH" | "DELETE") {
        return true;
    }
    if req.headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("authorization") && !v.trim().is_empty()) {
        return true;
    }
    let mime = resp.mime.to_ascii_lowercase();
    let trimmed = resp.body.trim_start();
    if mime.contains("json") || trimmed.starts_with('{') || trimmed.starts_with('[') {
        return true;
    }
    let (_, raw_path) = crate::http::split_url(&req.url);
    let path = raw_path.split(['?', '#']).next().unwrap_or(&raw_path).to_ascii_lowercase();
    const PROTECTED_MARKERS: &[&str] = &[
        "/api/", "/admin", "/account", "/profile", "/user", "/order", "/invoice", "/me",
        "/settings", "/dashboard", "/private", "/secret", "/billing", "/report", "/org",
        "/tenant", "/project", "/member", "/document", "/record",
    ];
    if PROTECTED_MARKERS.iter().any(|m| path.contains(m)) {
        return true;
    }
    // Path segment that looks like a numeric or UUID object identifier (e.g. /items/42)
    path.split('/').any(|seg| {
        !seg.is_empty()
            && (seg.chars().all(|c| c.is_ascii_digit())
                || (seg.len() >= 32 && seg.chars().all(|c| c.is_ascii_hexdigit() || c == '-')))
    })
}

/// Compare a secondary or anonymous identity's replay response against the primary authenticated
/// response and return an access-control finding when authorization appears to be missing or
/// broken.
///
/// `anon_rejected` is `Some(true)` when an unauthenticated replay of the same request was denied
/// (401/403/404/3xx or materially different body), which proves the endpoint is gated and raises
/// confidence for cross-user findings.
pub fn compare_identity_replay(
    candidate: &AccessCheckCandidate,
    identity: &UserIdentity,
    replay_req: &PreparedRequest,
    replay_resp: &SendResult,
    anon_rejected: Option<bool>,
) -> Option<crate::scan::Finding> {
    if candidate.primary_resp.error.is_some() || replay_resp.error.is_some() {
        return None;
    }
    let primary_code = crate::http::status_code(&candidate.primary_resp.status)?;
    if !(200..=299).contains(&primary_code) {
        return None;
    }
    let state_changing = matches!(
        candidate.req.method.to_ascii_uppercase().as_str(),
        "POST" | "PUT" | "PATCH" | "DELETE"
    );
    if !state_changing && candidate.primary_resp.body.trim().len() < 16 {
        return None;
    }

    let replay_code = crate::http::status_code(&replay_resp.status)?;
    if !(200..=299).contains(&replay_code) {
        return None;
    }

    let sim = crate::checks::active::body_similarity(&candidate.primary_resp.body, &replay_resp.body);
    if sim < 0.85 {
        return None;
    }

    let exact_match = candidate.primary_resp.body == replay_resp.body;
    let protected = looks_protected_endpoint(&candidate.req, &candidate.primary_resp);
    let (host, path) = crate::http::split_url(&candidate.req.url);
    let role = if identity.role.trim().is_empty() {
        if identity.is_anonymous() { "anonymous" } else { "secondary" }
    } else {
        identity.role.trim()
    };
    let sim_pct = (sim * 100.0).round() as u32;

    if identity.is_anonymous() {
        if !protected && !candidate.explicit_target {
            return None;
        }
        let confidence = if exact_match || protected {
            crate::scan::Confidence::Firm
        } else {
            crate::scan::Confidence::Tentative
        };
        let mut f = crate::scan::Finding::new(
            crate::scan::MISSING_AUTHORIZATION,
            confidence,
            &host,
            &path,
            &format!(
                "Replaying {} {} without credentials as '{}' ({role}) returned HTTP {} ({} bytes, {sim_pct}% body similarity to the primary authenticated HTTP {} response of {} bytes).",
                candidate.req.method,
                path,
                identity.name,
                replay_resp.status,
                replay_resp.length,
                candidate.primary_resp.status,
                candidate.primary_resp.length,
            ),
        );
        f.point = format!("Identity: {} ({role})", identity.name);
        f.request = replay_req.to_raw();
        f.response = replay_resp.raw_response();
        return Some(f);
    }

    // Secondary authenticated user: if anonymous also succeeded on a non-sensitive public page,
    // skip to avoid flagging public HTML pages as cross-user IDOR.
    if anon_rejected == Some(false) && !protected && !candidate.explicit_target {
        return None;
    }
    if anon_rejected.is_none() && !protected && !candidate.explicit_target && !exact_match {
        return None;
    }

    let confidence = if anon_rejected == Some(true) {
        if exact_match { crate::scan::Confidence::Certain } else { crate::scan::Confidence::Firm }
    } else if exact_match && (protected || candidate.explicit_target) {
        crate::scan::Confidence::Firm
    } else {
        crate::scan::Confidence::Tentative
    };
    let anon_note = match anon_rejected {
        Some(true) => "; unauthenticated access was denied",
        Some(false) => "; unauthenticated access also succeeded",
        None => "",
    };
    let mut f = crate::scan::Finding::new(
        crate::scan::BROKEN_ACCESS_CONTROL,
        confidence,
        &host,
        &path,
        &format!(
            "Replaying {} {} as '{}' ({role}) returned HTTP {} ({} bytes, {sim_pct}% body similarity to the primary user's HTTP {} response of {} bytes{anon_note}).",
            candidate.req.method,
            path,
            identity.name,
            replay_resp.status,
            replay_resp.length,
            candidate.primary_resp.status,
            candidate.primary_resp.length,
        ),
    );
    f.point = format!("Identity: {} ({role})", identity.name);
    f.request = replay_req.to_raw();
    f.response = replay_resp.raw_response();
    Some(f)
}

/// Parse a comma- or space-separated list of HTTP status codes (e.g. `"401, 403"`).
pub fn parse_status_codes(csv: &str) -> Vec<u16> {
    let mut out = Vec::new();
    for tok in csv.split([',', ' ', ';']) {
        if let Ok(code) = tok.trim().parse::<u16>() {
            if (100..=599).contains(&code) && !out.contains(&code) {
                out.push(code);
            }
        }
    }
    out
}

/// Format HTTP status codes as a compact comma-separated list (e.g. `"401, 403"`).
pub fn format_status_codes(codes: &[u16]) -> String {
    codes.iter().map(u16::to_string).collect::<Vec<_>>().join(", ")
}

/// Parse `Name: value` lines (one per line) for a [`MacroStep`]'s request headers.
pub fn parse_header_lines(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            let k = k.trim();
            if k.is_empty() { None } else { Some((k.to_string(), v.trim().to_string())) }
        })
        .collect()
}

/// Format [`MacroStep`] request headers as `Name: value` lines.
pub fn format_header_lines(headers: &[(String, String)]) -> String {
    headers.iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join("\n")
}

// ---- Project-level session manager & thread-safe runtime -----------------------------------

/// Substitute `{{var}}` placeholders in `input` using `vars`.
pub fn substitute_vars(input: &str, vars: &HashMap<String, String>) -> String {
    if !input.contains("{{") || vars.is_empty() {
        return input.to_string();
    }
    let mut out = input.to_string();
    for (k, v) in vars {
        let needle = format!("{{{{{k}}}}}");
        if out.contains(&needle) {
            out = out.replace(&needle, v);
        }
    }
    out
}

/// Coordination state for an in-flight login macro refresh so concurrent workers can deduplicate
/// refreshes without holding the `SessionManager` mutex across blocking network I/O.
#[derive(Debug)]
struct RefreshState {
    done: bool,
    result: Result<(), SessionRefreshError>,
}

type RefreshWaiter = Arc<(Mutex<RefreshState>, Condvar)>;

#[derive(Debug, Default)]
struct RefreshSlot(HashMap<String, RefreshWaiter>);

impl Clone for RefreshSlot {
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl CookieJar {
    /// Merge the delta between `before` and `after` into `self` without clobbering unrelated
    /// cookies added concurrently while a login macro ran outside the session mutex.
    pub fn merge_diff(&mut self, before: &CookieJar, after: &CookieJar) {
        let same_key = |a: &CookieEntry, b: &CookieEntry| {
            a.domain.eq_ignore_ascii_case(&b.domain) && a.path == b.path && a.name == b.name
        };
        for old in &before.entries {
            if !after.entries.iter().any(|cur| same_key(old, cur)) {
                self.entries.retain(|e| !same_key(e, old));
            }
        }
        for cur in &after.entries {
            let unchanged = before.entries.iter().any(|old| old == cur);
            if unchanged {
                continue;
            }
            if let Some(existing) = self.entries.iter_mut().find(|e| same_key(e, cur)) {
                *existing = cur.clone();
            } else {
                self.entries.push(cur.clone());
            }
        }
    }
}

/// Opt-in configuration for passively syncing cookies and auth/CSRF tokens from live Proxy traffic.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ProxySyncConfig {
    /// Master toggle (opt-in, defaults to `false`).
    pub enabled: bool,
    /// Optional explicit host pattern (e.g. `api.example.com`, `*.example.com`, or `[::1]:8443`).
    /// When empty, syncing is restricted to the project's `TargetScope` (if it has an enabled
    /// include rule; an empty scope syncs nothing so unrelated browsing cannot clobber the jar).
    pub host_pattern: String,
    /// Ingest response `Set-Cookie` headers into `SessionManager::cookie_jar`.
    pub sync_cookies: bool,
    /// When non-empty, capture `Authorization: Bearer <token>` from in-scope requests/responses
    /// into this `SessionManager::vars` key.
    pub bearer_var: String,
    /// Optional custom/CSRF header name to watch on in-scope requests/responses (e.g. `X-CSRF-Token`).
    pub token_header: String,
    /// When `token_header` and `token_var` are non-empty, store the observed header value in this
    /// `SessionManager::vars` key.
    pub token_var: String,
}

impl Default for ProxySyncConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            host_pattern: String::new(),
            sync_cookies: true,
            bearer_var: String::new(),
            token_header: String::new(),
            token_var: String::new(),
        }
    }
}

impl ProxySyncConfig {
    /// True when passive Proxy sync is enabled and `url` matches either the explicit
    /// `host_pattern` or a non-empty `TargetScope`.
    pub fn matches_target(&self, url: &str, scope: &crate::scope::TargetScope) -> bool {
        if !self.enabled {
            return false;
        }
        let pat = self.host_pattern.trim();
        if !pat.is_empty() {
            let (host_port, _) = crate::http::split_url(url);
            let (raw_host, port_opt) = crate::http::split_host_port(&host_port);
            let host = raw_host.trim_start_matches('[').trim_end_matches(']');
            if host.is_empty() {
                return false;
            }
            let default_port = if url.trim().to_ascii_lowercase().starts_with("https://") { 443 } else { 80 };
            let port = port_opt.and_then(|p| p.parse::<u16>().ok()).unwrap_or(default_port);
            let target = crate::upstream::authority(host, port);
            return crate::upstream::host_matches_pattern(&target, pat);
        }
        // TargetScope::is_in_scope returns true when no include rules exist; require an explicit
        // enabled include rule so an empty scope never ingests unrelated browsing traffic.
        let has_active_include = scope
            .include
            .iter()
            .any(|r| r.enabled && (!r.prefix.trim().is_empty() || (scope.advanced && r.has_parts())));
        if !has_active_include {
            return false;
        }
        scope.is_in_scope(url)
    }
}

/// Summary returned by [`SessionManager::sync_from_proxy_exchange`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProxySyncUpdate {
    pub cookies_changed: bool,
    pub vars_updated: usize,
}

fn extract_header_value(raw_headers: &str, name: &str) -> Option<String> {
    let mut found = None;
    for line in raw_headers.lines() {
        let Some((k, v)) = line.split_once(':') else { continue };
        if k.trim().eq_ignore_ascii_case(name) {
            let val = v.trim();
            if !val.is_empty() {
                found = Some(val.to_string());
            }
        }
    }
    found
}

fn response_status_code(response_headers: &str) -> Option<u16> {
    let first = response_headers.lines().next()?;
    let rest = first.split_once(' ')?.1;
    crate::http::status_code(rest)
}

fn extract_bearer_token(raw_headers: &str) -> Option<String> {
    let auth = extract_header_value(raw_headers, "authorization")?;
    let (scheme, token) = auth.split_once(char::is_whitespace)?;
    if scheme.eq_ignore_ascii_case("bearer") {
        let tok = token.trim();
        if !tok.is_empty() {
            return Some(tok.to_string());
        }
    }
    None
}

/// All session state persisted with a project: cookie jar, recorded login macros, session rules,
/// secondary user identities, extracted macro variables, and opt-in Proxy sync settings.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct SessionManager {
    pub cookie_jar: CookieJar,
    pub macros: Vec<LoginMacro>,
    pub rules: Vec<SessionRule>,
    pub identities: Vec<UserIdentity>,
    pub vars: HashMap<String, String>,
    pub proxy_sync: ProxySyncConfig,
    /// Option B runtime-only secret storage (`password`, `totp`, etc.) held strictly in memory
    /// and never serialized into `.forge` project files. CLI falls back to `FORGEPROXY_SECRET_*` env vars.
    #[serde(skip)]
    pub runtime_secrets: HashMap<String, String>,
    /// Monotonic refresh counter so concurrent workers that observe expiry for the same stale
    /// session do not trigger duplicate login macro runs.
    #[serde(skip)]
    generation: u64,
    /// Active in-flight macro refresh, used by [`on_response_shared`] to deduplicate concurrent
    /// refresh attempts without holding the `SessionManager` mutex across network I/O.
    #[serde(skip)]
    refresh_in_flight: RefreshSlot,
}

impl PartialEq for SessionManager {
    fn eq(&self, other: &Self) -> bool {
        self.cookie_jar == other.cookie_jar
            && self.macros == other.macros
            && self.rules == other.rules
            && self.identities == other.identities
            && self.vars == other.vars
            && self.proxy_sync == other.proxy_sync
    }
}

impl Eq for SessionManager {}

impl SessionManager {
    /// True when at least one session rule is enabled for `tool` and `url`.
    pub fn has_active_rule(&self, tool: SessionTool, url: &str) -> bool {
        self.rules.iter().any(|r| r.applies_to(tool, url))
    }

    /// True when an active rule for `(tool, url)` watches `Location` redirects for session expiry,
    /// so the caller should inspect the initial 3xx response before following redirects.
    pub fn has_location_rule(&self, tool: SessionTool, url: &str) -> bool {
        self.rules.iter().any(|r| r.applies_to(tool, url) && !r.invalid_location_contains.trim().is_empty())
    }

    /// True when at least one secondary or anonymous [`UserIdentity`] is enabled.
    pub fn has_enabled_identities(&self) -> bool {
        self.identities.iter().any(|id| id.enabled)
    }

    /// Store a runtime-only secret in memory (Option B: never persisted to `.forge`).
    pub fn set_runtime_secret(&mut self, key: impl Into<String>, value: impl Into<String>) {
        let k = key.into().trim().to_string();
        if !k.is_empty() {
            self.runtime_secrets.insert(k, value.into());
        }
    }

    /// Resolve a runtime secret from memory first, falling back to `FORGEPROXY_SECRET_<KEY>` env var.
    pub fn resolve_secret(&self, key: &str) -> Option<String> {
        let trimmed = key.trim();
        if let Some(v) = self.runtime_secrets.get(trimmed) {
            if !v.is_empty() {
                return Some(v.clone());
            }
        }
        resolve_secret_from_env(trimmed)
    }

    /// Passively ingest `Set-Cookie` headers and configured Bearer/CSRF/custom header tokens from
    /// a completed proxied exchange. Returns zero changes when disabled or outside scope.
    pub fn sync_from_proxy_exchange(
        &mut self,
        url: &str,
        request_headers: &str,
        response_headers: &str,
        scope: &crate::scope::TargetScope,
    ) -> ProxySyncUpdate {
        if !self.proxy_sync.matches_target(url, scope) {
            return ProxySyncUpdate::default();
        }
        let mut update = ProxySyncUpdate::default();
        if self.proxy_sync.sync_cookies && !response_headers.is_empty() {
            let before = self.cookie_jar.entries.clone();
            self.cookie_jar.ingest_set_cookie(url, response_headers);
            if self.cookie_jar.entries != before {
                update.cookies_changed = true;
            }
        }
        // Skip falling back to outgoing request tokens when the server rejected auth (401/403),
        // so a stale browser tab or probe never overwrites a fresh saved token.
        let allow_req_fallback = !matches!(response_status_code(response_headers), Some(401 | 403));
        let bearer_var = self.proxy_sync.bearer_var.trim().to_string();
        if !bearer_var.is_empty() {
            let token = extract_bearer_token(response_headers)
                .or_else(|| allow_req_fallback.then(|| extract_bearer_token(request_headers)).flatten());
            if let Some(tok) = token {
                if self.vars.get(&bearer_var).map(String::as_str) != Some(tok.as_str()) {
                    self.vars.insert(bearer_var, tok);
                    update.vars_updated += 1;
                }
            }
        }
        let token_hdr = self.proxy_sync.token_header.trim().to_string();
        let token_var = self.proxy_sync.token_var.trim().to_string();
        if !token_hdr.is_empty() && !token_var.is_empty() {
            let val = extract_header_value(response_headers, &token_hdr)
                .or_else(|| allow_req_fallback.then(|| extract_header_value(request_headers, &token_hdr)).flatten());
            if let Some(v) = val {
                if self.vars.get(&token_var).map(String::as_str) != Some(v.as_str()) {
                    self.vars.insert(token_var, v);
                    update.vars_updated += 1;
                }
            }
        }
        if update.cookies_changed || update.vars_updated > 0 {
            self.generation = self.generation.wrapping_add(1);
        }
        update
    }

    /// Apply matching rules' cookie jar and injected header templates to `headers`. Returns the
    /// session generation active when the request was prepared.
    pub fn prepare_request(&self, tool: SessionTool, url: &str, headers: &mut Vec<(String, String)>) -> u64 {
        let mut use_jar = false;
        let mut inject: Vec<(String, String)> = Vec::new();
        for rule in &self.rules {
            if !rule.applies_to(tool, url) {
                continue;
            }
            if rule.use_cookie_jar {
                use_jar = true;
            }
            for (name, tmpl) in &rule.inject_headers {
                let name = name.trim();
                if !name.is_empty() && !tmpl.trim().is_empty() {
                    let val = substitute_vars(tmpl, &self.vars);
                    if !val.contains("{{") {
                        inject.push((name.to_string(), val));
                    }
                }
            }
        }
        if use_jar {
            self.cookie_jar.apply_to_headers(url, headers);
        }
        for (name, val) in inject {
            if let Some((_, existing)) = headers.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case(&name)) {
                *existing = val;
            } else {
                headers.push((name, val));
            }
        }
        self.generation
    }

    /// Execute a named [`LoginMacro`] against the primary cookie jar and variable map.
    pub fn run_macro_by_name(&mut self, name: &str, opts: &crate::http::SendOptions) -> Result<(usize, usize), String> {
        let Some(m) = self.macros.iter().find(|m| m.name == name).cloned() else {
            return Err(format!("Session rule referenced missing login macro '{name}'"));
        };
        let secrets = self.runtime_secrets.clone();
        let new_vars = match &m.kind {
            MacroKind::Http { .. } => {
                m.run_with_vars_stop_and_pause(&mut self.cookie_jar, &self.vars, opts, None, None)?
            }
            MacroKind::Browser { steps, .. } => {
                run_browser_macro_steps(&m.name, steps, &mut self.cookie_jar, &secrets, opts, None)
                    .map_err(|e| e.to_string())?
            }
        };
        let extracted = new_vars.len();
        self.vars.extend(new_vars);
        self.generation = self.generation.wrapping_add(1);
        Ok((self.cookie_jar.entries.len(), extracted))
    }

    /// Process a response: ingest `Set-Cookie` into the jar if a matching rule uses it, and if
    /// any matching rule detects a logged-out response, execute its configured login macro (unless
    /// another worker already refreshed past `sent_gen`) and return `Ok(true)` to signal that the
    /// caller should retry the request once.
    pub fn on_response(
        &mut self,
        tool: SessionTool,
        url: &str,
        resp: &SendResult,
        sent_gen: u64,
        opts: &crate::http::SendOptions,
    ) -> Result<bool, String> {
        let mut macro_to_run: Option<String> = None;
        for rule in &self.rules {
            if !rule.applies_to(tool, url) {
                continue;
            }
            if rule.use_cookie_jar {
                self.cookie_jar.ingest_set_cookie(url, &resp.headers);
            }
            if macro_to_run.is_none() && !rule.macro_name.trim().is_empty() && rule.is_logged_out(resp) {
                macro_to_run = Some(rule.macro_name.clone());
            }
        }
        if let Some(mname) = macro_to_run {
            if self.generation != sent_gen {
                // Another worker already refreshed this session while our request was in flight.
                return Ok(true);
            }
            self.run_macro_by_name(&mname, opts)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Prepare all enabled [`UserIdentity`] entries for multi-user replay. Identities backed by a
    /// [`LoginMacro`] run into their own isolated [`CookieJar`] so primary cookies are untouched.
    pub fn resolve_identities(&self, opts: &crate::http::SendOptions) -> (Vec<ResolvedIdentity>, Vec<String>) {
        self.resolve_identities_with_stop(opts, None, None)
    }

    /// Same as [`Self::resolve_identities`], honoring `stop` and `pause` between identities and
    /// macro steps so cancelled or paused scans do not keep running background logins.
    pub fn resolve_identities_with_stop(
        &self,
        opts: &crate::http::SendOptions,
        stop: Option<&AtomicBool>,
        pause: Option<&AtomicBool>,
    ) -> (Vec<ResolvedIdentity>, Vec<String>) {
        let mut resolved = Vec::new();
        let mut warnings = Vec::new();
        for id in self.identities.iter().filter(|i| i.enabled) {
            if let Some(p) = pause {
                while p.load(Ordering::Relaxed) && !stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            }
            if stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
                break;
            }
            let mname = id.macro_name.trim();
            if mname.is_empty() {
                resolved.push(ResolvedIdentity {
                    identity: id.clone(),
                    cookie_jar: CookieJar::default(),
                    vars: self.vars.clone(),
                });
                continue;
            }
            let Some(m) = self.macros.iter().find(|m| m.name == mname) else {
                warnings.push(format!(
                    "User identity '{}' references missing login macro '{mname}'; skipped.",
                    id.name
                ));
                continue;
            };
            let mut isolated_jar = CookieJar::default();
            match m.run_with_vars_stop_and_pause(&mut isolated_jar, &self.vars, opts, stop, pause) {
                Ok(mut vars) => {
                    let mut merged_vars = self.vars.clone();
                    merged_vars.extend(vars.drain());
                    resolved.push(ResolvedIdentity {
                        identity: id.clone(),
                        cookie_jar: isolated_jar,
                        vars: merged_vars,
                    });
                }
                Err(e) => {
                    if stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
                        break;
                    }
                    warnings.push(format!("User identity '{}' login macro failed: {e}", id.name));
                }
            }
        }
        (resolved, warnings)
    }
}

/// Shared handle used by background worker threads (Scanner, Repeater, Intruder) to coordinate
/// cookie-jar updates and macro re-authentication safely.
pub type SharedSession = Arc<Mutex<SessionManager>>;

fn resolve_secret_from_env(key: &str) -> Option<String> {
    let env_name = format!("FORGEPROXY_SECRET_{}", key.to_ascii_uppercase().replace('-', "_"));
    std::env::var(env_name).ok().filter(|v| !v.is_empty())
}

fn run_browser_macro_steps(
    macro_name: &str,
    steps: &[crate::cdp::BrowserLoginStep],
    jar: &mut CookieJar,
    runtime_secrets: &HashMap<String, String>,
    opts: &crate::http::SendOptions,
    stop: Option<&AtomicBool>,
) -> Result<HashMap<String, String>, SessionRefreshError> {
    let default_stop = AtomicBool::new(false);
    let stop_ref = stop.unwrap_or(&default_stop);

    // Pre-check missing runtime secrets before spawning Chromium.
    for step in steps {
        if let crate::cdp::BrowserLoginStep::Fill { value, .. } = step {
            let resolver = |k: &str| {
                runtime_secrets
                    .get(k)
                    .filter(|v| !v.is_empty())
                    .cloned()
                    .or_else(|| resolve_secret_from_env(k))
            };
            if let Err(crate::cdp::BrowserReplayError::InteractiveRequired(r)) =
                crate::cdp::expand_login_value(value, &resolver, 0)
            {
                return Err(SessionRefreshError::InteractiveRequired(format!(
                    "Browser macro '{macro_name}': {r}"
                )));
            }
        }
    }

    let browser = crate::cdp::CdpBrowser::launch_with_mode(
        crate::cdp::CdpLaunchMode::Headless,
        None,
        "",
        &opts.net.upstream,
        opts.net.verify_tls,
        Duration::from_secs(20),
        Some(stop_ref),
    )
    .map_err(SessionRefreshError::Failed)?;

    let client = crate::cdp::CdpClient::connect_with_stop(&browser.ws_url, Duration::from_secs(10), stop_ref)
        .map_err(SessionRefreshError::Failed)?;
    let _ = client.call_with_stop("Network.enable", serde_json::json!({}), stop_ref);
    let _ = client.call_with_stop("Page.enable", serde_json::json!({}), stop_ref);

    let resolver = |k: &str| {
        runtime_secrets
            .get(k)
            .filter(|v| !v.is_empty())
            .cloned()
            .or_else(|| resolve_secret_from_env(k))
    };
    let replay_res = crate::cdp::replay_browser_login_with_secrets(&client, steps, &resolver, None, stop_ref);
    if let Err(err) = replay_res {
        client.close();
        drop(browser);
        return Err(match err {
            crate::cdp::BrowserReplayError::InteractiveRequired(r) => {
                SessionRefreshError::InteractiveRequired(format!("Browser macro '{macro_name}': {r}"))
            }
            crate::cdp::BrowserReplayError::Failed(e) => {
                SessionRefreshError::Failed(format!("Browser macro '{macro_name}' failed: {e}"))
            }
        });
    }

    let mut observed_headers = Vec::new();
    let events = client.drain_events();
    let _ = crate::cdp::observe_auth_headers_from_events(&events, &mut observed_headers);

    let cookies = crate::cdp::extract_all_cookie_entries(&client, stop_ref)
        .map_err(SessionRefreshError::Failed)?;
    let storage_tokens = crate::cdp::extract_web_storage_tokens(&client, stop_ref);
    client.close();
    drop(browser);

    for mut entry in cookies {
        entry.domain = normalize_cookie_domain(&entry.domain);
        if let Some(pos) = jar.entries.iter().position(|e| {
            e.name == entry.name
                && normalize_cookie_domain(&e.domain) == entry.domain
                && e.path == entry.path
        }) {
            jar.entries[pos] = entry;
        } else {
            jar.entries.push(entry);
        }
    }

    let mut extracted = HashMap::new();
    for (_origin, name, value) in observed_headers {
        if name.eq_ignore_ascii_case("authorization") {
            let low = value.to_ascii_lowercase();
            if let Some(tok) = value.get(7..).filter(|_| low.starts_with("bearer ")) {
                extracted.insert("access_token".to_string(), tok.trim().to_string());
            }
        }
    }
    if !extracted.contains_key("access_token") {
        if let Some(jwt) = storage_tokens.into_iter().find(|t| t.is_jwt) {
            extracted.insert("access_token".to_string(), jwt.value);
        }
    }
    Ok(extracted)
}

enum RefreshDecision {
    NoRetry,
    AlreadyRefreshed,
    Wait(RefreshWaiter),
    Run {
        login_macro: LoginMacro,
        before_jar: CookieJar,
        initial_vars: HashMap<String, String>,
        runtime_secrets: HashMap<String, String>,
        waiter: RefreshWaiter,
    },
}

struct RefreshGuard<'a> {
    session: &'a SharedSession,
    macro_name: String,
    waiter: RefreshWaiter,
    completed: bool,
}

impl Drop for RefreshGuard<'_> {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        {
            let mut mgr = self.session.lock().unwrap_or_else(|e| e.into_inner());
            if mgr
                .refresh_in_flight
                .0
                .get(&self.macro_name)
                .is_some_and(|w| Arc::ptr_eq(w, &self.waiter))
            {
                mgr.refresh_in_flight.0.remove(&self.macro_name);
            }
        }
        let (lock, cvar) = &*self.waiter;
        let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
        st.done = true;
        st.result = Err(SessionRefreshError::Failed("Session refresh aborted.".into()));
        cvar.notify_all();
    }
}

/// Process a response against a [`SharedSession`] without holding the `SessionManager` mutex
/// across blocking [`LoginMacro::run_with_stop`] network I/O.
///
/// - Unrelated workers can lock `session` freely (for `prepare_request`, `has_active_rule`, or
///   non-expired `on_response` calls) while a login macro is executing over the network.
/// - Concurrent workers that observe expiry for the same `sent_gen` deduplicate onto the single
///   in-flight macro refresh rather than firing duplicate logins.
/// - Respects `stop` both before/between macro steps and while waiting on an in-flight refresh.
pub fn on_response_shared(
    session: &SharedSession,
    tool: SessionTool,
    url: &str,
    resp: &SendResult,
    sent_gen: u64,
    opts: &crate::http::SendOptions,
    stop: Option<&AtomicBool>,
) -> Result<bool, SessionRefreshError> {
    let decision = {
        let mut guard = session.lock().unwrap_or_else(|e| e.into_inner());
        let mgr = &mut *guard;
        let mut macro_to_run: Option<String> = None;
        for rule in &mgr.rules {
            if !rule.applies_to(tool, url) {
                continue;
            }
            if rule.use_cookie_jar {
                mgr.cookie_jar.ingest_set_cookie(url, &resp.headers);
            }
            if macro_to_run.is_none() && !rule.macro_name.trim().is_empty() && rule.is_logged_out(resp) {
                macro_to_run = Some(rule.macro_name.clone());
            }
        }
        match macro_to_run {
            None => RefreshDecision::NoRetry,
            Some(_) if stop.is_some_and(|s| s.load(Ordering::Relaxed)) => RefreshDecision::NoRetry,
            Some(mname) => {
                if let Some(waiter) = mgr.refresh_in_flight.0.get(&mname) {
                    RefreshDecision::Wait(Arc::clone(waiter))
                } else if mgr.generation != sent_gen {
                    RefreshDecision::AlreadyRefreshed
                } else {
                    let Some(login_macro) = mgr.macros.iter().find(|m| m.name == mname).cloned() else {
                        return Err(SessionRefreshError::Failed(format!(
                            "Session rule referenced missing login macro '{mname}'"
                        )));
                    };
                    let waiter: RefreshWaiter = Arc::new((
                        Mutex::new(RefreshState { done: false, result: Ok(()) }),
                        Condvar::new(),
                    ));
                    mgr.refresh_in_flight.0.insert(mname, Arc::clone(&waiter));
                    RefreshDecision::Run {
                        login_macro,
                        before_jar: mgr.cookie_jar.clone(),
                        initial_vars: mgr.vars.clone(),
                        runtime_secrets: mgr.runtime_secrets.clone(),
                        waiter,
                    }
                }
            }
        }
    };

    match decision {
        RefreshDecision::NoRetry => Ok(false),
        RefreshDecision::AlreadyRefreshed => Ok(true),
        RefreshDecision::Wait(waiter) => {
            let (lock, cvar) = &*waiter;
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                if st.done {
                    if stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
                        return Ok(false);
                    }
                    return match &st.result {
                        Ok(()) => Ok(true),
                        Err(e) => Err(e.clone()),
                    };
                }
                if stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
                    return Ok(false);
                }
                let (next_st, _) = cvar
                    .wait_timeout(st, Duration::from_millis(50))
                    .unwrap_or_else(|e| e.into_inner());
                st = next_st;
            }
        }
        RefreshDecision::Run { login_macro, before_jar, initial_vars, runtime_secrets, waiter } => {
            let mut guard = RefreshGuard {
                session,
                macro_name: login_macro.name.clone(),
                waiter: Arc::clone(&waiter),
                completed: false,
            };
            let mut working_jar = before_jar.clone();
            let run_res = match &login_macro.kind {
                MacroKind::Http { .. } => login_macro
                    .run_with_vars_stop_and_pause(&mut working_jar, &initial_vars, opts, stop, None)
                    .map_err(SessionRefreshError::Failed),
                MacroKind::Browser { steps, .. } => run_browser_macro_steps(
                    &login_macro.name,
                    steps,
                    &mut working_jar,
                    &runtime_secrets,
                    opts,
                    stop,
                ),
            };
            let notify_res = {
                let mut mgr = session.lock().unwrap_or_else(|e| e.into_inner());
                if mgr
                    .refresh_in_flight
                    .0
                    .get(&login_macro.name)
                    .is_some_and(|w| Arc::ptr_eq(w, &waiter))
                {
                    mgr.refresh_in_flight.0.remove(&login_macro.name);
                }
                match run_res {
                    Ok(new_vars) => {
                        mgr.cookie_jar.merge_diff(&before_jar, &working_jar);
                        mgr.vars.extend(new_vars);
                        mgr.generation = mgr.generation.wrapping_add(1);
                        Ok(())
                    }
                    Err(e) => Err(e),
                }
            };
            guard.completed = true;
            {
                let (lock, cvar) = &*waiter;
                let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
                st.done = true;
                st.result = notify_res.clone();
                cvar.notify_all();
            }
            if stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
                return Ok(false);
            }
            notify_res.map(|()| true)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;

    #[test]
    fn cookie_jar_scoping_and_deletion() {
        let mut jar = CookieJar::default();
        jar.ingest_set_cookie(
            "https://app.example.com/admin/panel",
            "Set-Cookie: sid=v1; Path=/admin; Secure; HttpOnly\nSet-Cookie: global=g1; Domain=example.com; Path=/\n",
        );
        // HTTPS + matching path gets both
        let h = jar.cookie_header_for("https://app.example.com/admin/users").unwrap();
        assert!(h.contains("sid=v1") && h.contains("global=g1"), "{h}");
        // Plain HTTP omits Secure cookie
        let http_h = jar.cookie_header_for("http://app.example.com/admin/users").unwrap();
        assert!(!http_h.contains("sid=v1") && http_h.contains("global=g1"), "{http_h}");
        // Sibling subdomain gets Domain=example.com cookie only
        let sib = jar.cookie_header_for("https://api.example.com/v1").unwrap();
        assert_eq!(sib, "global=g1");
        // Max-Age=0 deletes cookie
        jar.ingest_set_cookie("https://app.example.com/admin/panel", "Set-Cookie: sid=gone; Path=/admin; Max-Age=0");
        let after = jar.cookie_header_for("https://app.example.com/admin/users").unwrap();
        assert!(!after.contains("sid="), "{after}");
    }

    #[test]
    fn login_macro_extracts_csrf_and_token_and_rule_triggers_relogin() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten().take(8) {
                let Ok(rh) = stream.try_clone() else { continue };
                let mut reader = BufReader::new(rh);
                let mut first = String::new();
                if reader.read_line(&mut first).unwrap_or(0) == 0 {
                    continue;
                }
                let mut len = 0usize;
                let mut cookie = String::new();
                let mut auth = String::new();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) <= 2 {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            len = v.trim().parse().unwrap_or(0);
                        } else if k.trim().eq_ignore_ascii_case("cookie") {
                            cookie = v.trim().to_string();
                        } else if k.trim().eq_ignore_ascii_case("authorization") {
                            auth = v.trim().to_string();
                        }
                    }
                }
                let mut body = vec![0u8; len];
                if len > 0 {
                    let _ = reader.read_exact(&mut body);
                }
                let body_str = String::from_utf8_lossy(&body);
                let path = first.split_whitespace().nth(1).unwrap_or("/");
                let resp = match path {
                    "/login-form" => {
                        let b = r#"<input name="csrf" value="tok_987">"#;
                        format!("HTTP/1.1 200 OK\r\nSet-Cookie: pre=1; Path=/\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len())
                    }
                    "/do-login" if body_str.contains("csrf=tok_987") && cookie.contains("pre=1") => {
                        let b = r#"{"access_token":"jwt_fresh"}"#;
                        format!("HTTP/1.1 200 OK\r\nSet-Cookie: sid=fresh_sess; Path=/\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len())
                    }
                    "/me" if cookie.contains("sid=fresh_sess") && auth == "Bearer jwt_fresh" => {
                        let b = "profile-ok";
                        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len())
                    }
                    _ => "HTTP/1.1 401 Unauthorized\r\nContent-Length: 7\r\nConnection: close\r\n\r\nexpired".to_string(),
                };
                let mut stream = stream;
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(200)));
                let mut drain = [0u8; 64];
                while matches!(stream.read(&mut drain), Ok(n) if n > 0) {}
            }
        });

        let base = format!("http://{addr}");
        let mut mgr = SessionManager::default();
        mgr.macros.push(LoginMacro::new_http(
            "StandardLogin",
            vec![
                MacroStep {
                    method: "GET".into(),
                    url: format!("{base}/login-form"),
                    headers: Vec::new(),
                    body: String::new(),
                    extractors: vec![MacroExtractor {
                        var_name: "csrf".into(),
                        target: ExtractorTarget::BodyRegex,
                        pattern: r#"name="csrf" value="([^"]+)""#.into(),
                    }],
                },
                MacroStep {
                    method: "POST".into(),
                    url: format!("{base}/do-login"),
                    headers: vec![("Content-Type".into(), "application/x-www-form-urlencoded".into())],
                    body: "user=alice&csrf={{csrf}}".into(),
                    extractors: vec![MacroExtractor {
                        var_name: "token".into(),
                        target: ExtractorTarget::JsonPointer,
                        pattern: "/access_token".into(),
                    }],
                },
            ],
        ));
        mgr.rules.push(SessionRule {
            name: "Auto relogin".into(),
            enabled: true,
            host_pattern: "*".into(),
            macro_name: "StandardLogin".into(),
            apply_scanner: true,
            apply_repeater: true,
            apply_intruder: true,
            use_cookie_jar: true,
            invalid_status_codes: vec![401],
            invalid_location_contains: String::new(),
            invalid_body_contains: String::new(),
            inject_headers: vec![("Authorization".into(), "Bearer {{token}}".into())],
        });

        let opts = crate::http::SendOptions::default();
        let me_url = format!("{base}/me");
        let mut hdrs = Vec::new();
        let gen0 = mgr.prepare_request(SessionTool::Repeater, &me_url, &mut hdrs);
        let r1 = crate::http::send("GET", &me_url, &hdrs, "", false, true, &opts);
        assert!(r1.status.starts_with("401"));
        assert!(mgr.on_response(SessionTool::Repeater, &me_url, &r1, gen0, &opts).unwrap());

        // A second stale worker observing 401 from the same generation gets Ok(true) without
        // re-running the macro.
        assert!(mgr.on_response(SessionTool::Repeater, &me_url, &r1, gen0, &opts).unwrap());

        // Retry with refreshed jar + Bearer token
        let mut hdrs2 = Vec::new();
        let gen1 = mgr.prepare_request(SessionTool::Repeater, &me_url, &mut hdrs2);
        assert_ne!(gen0, gen1);
        let r2 = crate::http::send("GET", &me_url, &hdrs2, "", false, true, &opts);
        assert!(r2.status.starts_with("200") && r2.body == "profile-ok", "status={} body={} err={:?}", r2.status, r2.body, r2.error);
    }

    #[test]
    fn user_identity_replaces_or_strips_credentials() {
        let req = PreparedRequest {
            method: "GET".into(),
            url: "https://a.test/api/orders/1".into(),
            headers: vec![("Cookie".into(), "sid=admin".into()), ("Authorization".into(), "Bearer adm".into()), ("Accept".into(), "application/json".into())],
            body: String::new(),
        };
        let anon = UserIdentity { name: "Anon".into(), enabled: true, role: "anonymous".into(), ..Default::default() };
        assert!(anon.is_anonymous());
        let r_anon = anon.apply_to(&req, None, &HashMap::new());
        assert!(!r_anon.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("cookie") || k.eq_ignore_ascii_case("authorization")));
        assert!(r_anon.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("accept")));

        let user_b = UserIdentity { name: "Bob".into(), enabled: true, role: "user".into(), cookie_header: "sid=bob".into(), ..Default::default() };
        assert!(!user_b.is_anonymous());
        let r_bob = user_b.apply_to(&req, None, &HashMap::new());
        assert_eq!(r_bob.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("cookie")).unwrap().1, "sid=bob");
    }

    #[test]
    fn session_rule_helpers_and_logout_detection_matrix() {
        assert_eq!(parse_status_codes("401, 403; 401 999"), vec![401, 403]);
        assert_eq!(format_status_codes(&[401, 403]), "401, 403");
        let hdrs = parse_header_lines("Content-Type: application/json\nX-Custom: val:1\ninvalid");
        assert_eq!(hdrs, vec![("Content-Type".into(), "application/json".into()), ("X-Custom".into(), "val:1".into())]);
        assert_eq!(format_header_lines(&hdrs), "Content-Type: application/json\nX-Custom: val:1");

        let rule = SessionRule {
            invalid_status_codes: vec![401],
            invalid_location_contains: "/auth/login".into(),
            invalid_body_contains: "session expired".into(),
            ..Default::default()
        };
        let mk = |status: &str, headers: &str, body: &str| SendResult {
            status: status.into(),
            version: "HTTP/1.1".into(),
            body: body.into(),
            raw_body: None,
            elapsed: Default::default(),
            headers: headers.into(),
            length: body.len(),
            mime: "text/html".into(),
            error: None,
        };
        assert!(rule.is_logged_out(&mk("401 Unauthorized", "", "")));
        assert!(rule.is_logged_out(&mk("302 Found", "location: /auth/login?next=/app\n", "")));
        assert!(rule.is_logged_out(&mk("200 OK", "", "Your Session Expired, please sign in")));
        assert!(!rule.is_logged_out(&mk("302 Found", "location: /dashboard\n", "")));
        assert!(!rule.is_logged_out(&mk("200 OK", "", "Welcome back")));
    }

    #[test]
    fn compare_identity_replay_distinguishes_idor_missing_auth_and_safe_endpoints() {
        let mk_resp = |status: &str, mime: &str, body: &str| SendResult {
            status: status.into(),
            version: "HTTP/1.1".into(),
            body: body.into(),
            raw_body: None,
            elapsed: Default::default(),
            headers: format!("content-type: {mime}\n"),
            length: body.len(),
            mime: mime.into(),
            error: None,
        };
        let alice_order = r#"{"order_id":42,"owner":"alice","total":9500,"note":"confidential"}"#;
        let cand = AccessCheckCandidate {
            req: PreparedRequest {
                method: "GET".into(),
                url: "https://app.test/api/orders/42".into(),
                headers: vec![("Cookie".into(), "sid=alice".into())],
                body: String::new(),
            },
            primary_resp: mk_resp("200 OK", "application/json", alice_order),
            explicit_target: false,
        };
        let bob = UserIdentity { name: "Bob".into(), enabled: true, role: "peer-user".into(), cookie_header: "sid=bob".into(), ..Default::default() };
        let anon = UserIdentity { name: "Anonymous".into(), enabled: true, role: "anonymous".into(), ..Default::default() };
        let bob_req = bob.apply_to(&cand.req, None, &HashMap::new());
        let anon_req = anon.apply_to(&cand.req, None, &HashMap::new());

        // 1. Horizontal IDOR: anonymous rejected, Bob gets Alice's exact JSON -> Certain CWE-639
        let f_idor = compare_identity_replay(&cand, &bob, &bob_req, &mk_resp("200 OK", "application/json", alice_order), Some(true))
            .expect("IDOR should be reported");
        assert_eq!(f_idor.cwe, crate::scan::BROKEN_ACCESS_CONTROL.0);
        assert_eq!(f_idor.confidence, crate::scan::Confidence::Certain);
        assert!(f_idor.detail.contains("Bob") && f_idor.detail.contains("unauthenticated access was denied"));

        // 2. Properly isolated per-user data: Bob gets Bob's own distinct JSON -> no finding
        let bob_own = r#"{"order_id":99,"owner":"bob","total":120,"note":"personal"}"#;
        assert!(compare_identity_replay(&cand, &bob, &bob_req, &mk_resp("200 OK", "application/json", bob_own), Some(true)).is_none());

        // 3. Properly denied (403 / 302) -> no finding
        assert!(compare_identity_replay(&cand, &bob, &bob_req, &mk_resp("403 Forbidden", "text/plain", "denied"), Some(true)).is_none());
        assert!(compare_identity_replay(&cand, &anon, &anon_req, &mk_resp("302 Found", "text/html", ""), Some(true)).is_none());

        // 4. Missing authorization: Anonymous gets protected API JSON -> Firm CWE-862
        let f_anon = compare_identity_replay(&cand, &anon, &anon_req, &mk_resp("200 OK", "application/json", alice_order), Some(false))
            .expect("missing auth should be reported");
        assert_eq!(f_anon.cwe, crate::scan::MISSING_AUTHORIZATION.0);
        assert_eq!(f_anon.confidence, crate::scan::Confidence::Firm);

        // 5. Public landing HTML page: identical for everyone, not sensitive/explicit -> no FP
        let pub_cand = AccessCheckCandidate {
            req: PreparedRequest {
                method: "GET".into(),
                url: "https://app.test/about".into(),
                headers: vec![("Cookie".into(), "sid=alice".into())],
                body: String::new(),
            },
            primary_resp: mk_resp("200 OK", "text/html", "<html><body><h1>About our company</h1></body></html>"),
            explicit_target: false,
        };
        assert!(compare_identity_replay(&pub_cand, &anon, &anon_req, &pub_cand.primary_resp, Some(false)).is_none());
        assert!(compare_identity_replay(&pub_cand, &bob, &bob_req, &pub_cand.primary_resp, Some(false)).is_none());
    }

    #[test]
    fn resolve_identities_runs_macro_in_isolated_cookie_jar() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap_or(0) > 0 {
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                    line.clear();
                }
                let body = r#"{"token":"bob_jwt_99"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nSet-Cookie: sid=bob_isolated; Path=/\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let mut stream = stream;
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(200)));
                let mut drain = [0u8; 64];
                while matches!(stream.read(&mut drain), Ok(n) if n > 0) {}
            }
        });

        let base = format!("http://{addr}");
        let mut mgr = SessionManager::default();
        mgr.cookie_jar.ingest_set_cookie(&format!("{base}/"), "Set-Cookie: sid=alice_primary; Path=/\n");
        mgr.macros.push(LoginMacro::new_http(
            "BobLogin",
            vec![MacroStep {
                method: "POST".into(),
                url: format!("{base}/login-bob"),
                headers: Vec::new(),
                body: String::new(),
                extractors: vec![MacroExtractor {
                    var_name: "bob_jwt".into(),
                    target: ExtractorTarget::JsonPointer,
                    pattern: "/token".into(),
                }],
            }],
        ));
        mgr.identities.push(UserIdentity {
            name: "Bob".into(),
            enabled: true,
            role: "peer".into(),
            cookie_header: String::new(),
            headers: vec![("Authorization".into(), "Bearer {{bob_jwt}}".into())],
            macro_name: "BobLogin".into(),
        });

        let opts = crate::http::SendOptions::default();
        let (resolved, warnings) = mgr.resolve_identities(&opts);
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(resolved.len(), 1);
        // Primary cookie jar must remain untouched
        assert_eq!(mgr.cookie_jar.cookie_header_for(&format!("{base}/api")).as_deref(), Some("sid=alice_primary"));
        let req = PreparedRequest {
            method: "GET".into(),
            url: format!("{base}/api/orders/1"),
            headers: vec![("Cookie".into(), "sid=alice_primary".into()), ("Authorization".into(), "Bearer alice_jwt".into())],
            body: String::new(),
        };
        let replayed = resolved[0].apply_to(&req);
        assert_eq!(replayed.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("cookie")).unwrap().1, "sid=bob_isolated");
        assert_eq!(replayed.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("authorization")).unwrap().1, "Bearer bob_jwt_99");
    }

    #[test]
    fn on_response_shared_releases_mutex_during_macro_io_and_deduplicates_concurrent_refreshes() {
        use std::sync::atomic::AtomicUsize;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let login_hits = Arc::new(AtomicUsize::new(0));
        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let hits_srv = Arc::clone(&login_hits);

        let srv = std::thread::spawn(move || {
            for stream in listener.incoming().flatten().take(2) {
                let Ok(rh) = stream.try_clone() else { continue };
                let mut reader = BufReader::new(rh);
                let mut first = String::new();
                if reader.read_line(&mut first).unwrap_or(0) == 0 {
                    continue;
                }
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) <= 2 {
                        break;
                    }
                }
                let hit = hits_srv.fetch_add(1, Ordering::SeqCst);
                if hit == 0 {
                    let _ = entered_tx.send(());
                    let _ = release_rx.recv();
                }
                let body = r#"{"token":"fresh_tok_42"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nSet-Cookie: sid=fresh_sid; Path=/\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let mut stream = stream;
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
                let _ = stream.set_read_timeout(Some(Duration::from_millis(100)));
                let mut drain = [0u8; 64];
                while matches!(stream.read(&mut drain), Ok(n) if n > 0) {}
                break;
            }
        });

        let base = format!("http://{addr}");
        let mut mgr = SessionManager::default();
        mgr.cookie_jar.ingest_set_cookie(&format!("{base}/"), "Set-Cookie: sid=stale_sid; Path=/\n");
        mgr.macros.push(LoginMacro::new_http(
            "ReAuth",
            vec![MacroStep {
                method: "POST".into(),
                url: format!("{base}/login"),
                headers: Vec::new(),
                body: String::new(),
                extractors: vec![MacroExtractor {
                    var_name: "tok".into(),
                    target: ExtractorTarget::JsonPointer,
                    pattern: "/token".into(),
                }],
            }],
        ));
        mgr.rules.push(SessionRule {
            name: "Auth".into(),
            enabled: true,
            host_pattern: "*".into(),
            macro_name: "ReAuth".into(),
            apply_scanner: true,
            apply_repeater: true,
            apply_intruder: true,
            use_cookie_jar: true,
            invalid_status_codes: vec![401],
            invalid_location_contains: String::new(),
            invalid_body_contains: String::new(),
            inject_headers: vec![("Authorization".into(), "Bearer {{tok}}".into())],
        });

        let shared: SharedSession = Arc::new(Mutex::new(mgr));
        let sent_gen = {
            let mut h = Vec::new();
            shared.lock().unwrap().prepare_request(SessionTool::Intruder, &format!("{base}/api"), &mut h)
        };
        let expired = SendResult {
            status: "401 Unauthorized".into(),
            version: "HTTP/1.1".into(),
            headers: String::new(),
            body: String::new(),
            raw_body: None,
            length: 0,
            mime: String::new(),
            elapsed: Duration::from_millis(1),
            error: None,
        };

        // Worker 1 starts refreshing and blocks on the test server's /login gate.
        let s1 = Arc::clone(&shared);
        let u1 = format!("{base}/api");
        let r1 = expired.clone();
        let w1 = std::thread::spawn(move || {
            on_response_shared(&s1, SessionTool::Intruder, &u1, &r1, sent_gen, &crate::http::SendOptions::default(), None)
        });

        // Wait until Worker 1 is actively inside the blocking /login HTTP request.
        entered_rx.recv_timeout(Duration::from_secs(5)).expect("worker 1 should reach /login");

        // Prove the SessionManager mutex is NOT held during LoginMacro::run network I/O,
        // and that concurrent cookie updates from unrelated workers are preserved.
        {
            let mut guard = shared
                .try_lock()
                .expect("SessionManager mutex must be unlocked while LoginMacro::run performs network I/O");
            let mut hdrs = Vec::new();
            guard.prepare_request(SessionTool::Repeater, &format!("{base}/other"), &mut hdrs);
            guard.cookie_jar.ingest_set_cookie(&format!("{base}/"), "Set-Cookie: concurrent=kept; Path=/\n");
        }

        // Worker 2 observes the same stale generation while Worker 1 is still in flight; it must
        // deduplicate onto Worker 1's refresh rather than firing a second /login request.
        let s2 = Arc::clone(&shared);
        let u2 = format!("{base}/api");
        let r2 = expired;
        let w2 = std::thread::spawn(move || {
            on_response_shared(&s2, SessionTool::Intruder, &u2, &r2, sent_gen, &crate::http::SendOptions::default(), None)
        });

        // Wait briefly for Worker 2 to enter the Condvar wait, then verify mutex is still free.
        std::thread::sleep(Duration::from_millis(40));
        assert!(
            shared.try_lock().is_ok(),
            "SessionManager mutex must remain unlocked while Worker 2 waits on the in-flight refresh"
        );

        // Release /login so both workers complete.
        let _ = release_tx.send(());
        assert_eq!(w1.join().unwrap().unwrap(), true);
        assert_eq!(w2.join().unwrap().unwrap(), true);
        let _ = srv.join();

        assert_eq!(
            login_hits.load(Ordering::SeqCst),
            1,
            "concurrent workers observing the same stale generation must run the login macro only once"
        );

        let mut after_hdrs = Vec::new();
        let new_gen = shared
            .lock()
            .unwrap()
            .prepare_request(SessionTool::Intruder, &format!("{base}/api"), &mut after_hdrs);
        assert_eq!(new_gen, sent_gen + 1);
        let cookie = after_hdrs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("cookie"))
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        assert!(cookie.contains("sid=fresh_sid"), "refreshed session cookie missing: {cookie}");
        assert!(cookie.contains("concurrent=kept"), "concurrently ingested cookie was lost: {cookie}");
        let auth = after_hdrs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        assert_eq!(auth, "Bearer fresh_tok_42");
    }

    #[test]
    fn on_response_shared_respects_stop_for_waiting_follower() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();

        let srv = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let Ok(rh) = stream.try_clone() else { return };
                let mut reader = BufReader::new(rh);
                let mut first = String::new();
                let _ = reader.read_line(&mut first);
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) <= 2 {
                        break;
                    }
                }
                let _ = entered_tx.send(());
                let _ = release_rx.recv();
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                let _ = stream.flush();
            }
        });

        let base = format!("http://{addr}");
        let mut mgr = SessionManager::default();
        mgr.macros.push(LoginMacro::new_http(
            "SlowLogin",
            vec![MacroStep {
                method: "GET".into(),
                url: format!("{base}/slow-login"),
                headers: Vec::new(),
                body: String::new(),
                extractors: Vec::new(),
            }],
        ));
        mgr.rules.push(SessionRule {
            name: "Auth".into(),
            enabled: true,
            host_pattern: "*".into(),
            macro_name: "SlowLogin".into(),
            apply_scanner: true,
            apply_repeater: true,
            apply_intruder: true,
            use_cookie_jar: true,
            invalid_status_codes: vec![401],
            invalid_location_contains: String::new(),
            invalid_body_contains: String::new(),
            inject_headers: Vec::new(),
        });

        let shared: SharedSession = Arc::new(Mutex::new(mgr));
        let stop = Arc::new(AtomicBool::new(false));
        let expired = SendResult {
            status: "401 Unauthorized".into(),
            version: "HTTP/1.1".into(),
            headers: String::new(),
            body: String::new(),
            raw_body: None,
            length: 0,
            mime: String::new(),
            elapsed: Duration::from_millis(1),
            error: None,
        };

        let s1 = Arc::clone(&shared);
        let u1 = format!("{base}/api");
        let r1 = expired.clone();
        let stop1 = Arc::clone(&stop);
        let w1 = std::thread::spawn(move || {
            on_response_shared(&s1, SessionTool::Scanner, &u1, &r1, 0, &crate::http::SendOptions::default(), Some(&stop1))
        });

        entered_rx.recv_timeout(Duration::from_secs(5)).expect("leader should reach /slow-login");

        let s2 = Arc::clone(&shared);
        let u2 = format!("{base}/api");
        let stop2 = Arc::clone(&stop);
        let w2 = std::thread::spawn(move || {
            on_response_shared(&s2, SessionTool::Scanner, &u2, &expired, 0, &crate::http::SendOptions::default(), Some(&stop2))
        });

        // Trigger stop while leader is still blocked on the network: follower must return Ok(false)
        // promptly without waiting for release_tx.
        std::thread::sleep(Duration::from_millis(30));
        stop.store(true, Ordering::Relaxed);
        assert_eq!(w2.join().unwrap().unwrap(), false, "waiting follower should exit promptly on stop");

        // Now release leader so the test thread cleans up cleanly.
        let _ = release_tx.send(());
        assert_eq!(w1.join().unwrap().unwrap(), false, "stopped leader should not request retry");
        let _ = srv.join();
    }

    #[test]
    fn resolve_identities_with_stop_honors_stop_and_pause() {
        let mut mgr = SessionManager::default();
        mgr.macros.push(LoginMacro::new_http(
            "UserLogin",
            vec![MacroStep {
                method: "GET".into(),
                url: "http://127.0.0.1:1/unreachable".into(),
                headers: Vec::new(),
                body: String::new(),
                extractors: Vec::new(),
            }],
        ));
        mgr.identities.push(UserIdentity {
            name: "UserA".into(),
            enabled: true,
            role: "user".into(),
            macro_name: "UserLogin".into(),
            ..Default::default()
        });

        let stop = Arc::new(AtomicBool::new(false));
        let pause = Arc::new(AtomicBool::new(true));
        let stop2 = Arc::clone(&stop);
        let stopper = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(80));
            stop2.store(true, Ordering::SeqCst);
        });
        let started = std::time::Instant::now();
        let (resolved, warnings) = mgr.resolve_identities_with_stop(
            &crate::http::SendOptions::default(),
            Some(&stop),
            Some(&pause),
        );
        stopper.join().unwrap();
        assert!(resolved.is_empty(), "stopped resolution should not resolve identities");
        assert!(warnings.is_empty(), "stopped resolution should exit cleanly without warnings: {warnings:?}");
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn run_traced_captures_step_timings_extractor_diagnostics_and_caps_snippet() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let long_body = "A".repeat(900);
        let long_body_srv = long_body.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten().take(2) {
                let Ok(rh) = stream.try_clone() else { continue };
                let mut reader = BufReader::new(rh);
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap_or(0) > 0 {
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                    line.clear();
                }
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nSet-Cookie: sid=traced; Path=/\r\nX-Trace-Header: hdr_ok\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    long_body_srv.len(),
                    long_body_srv
                );
                let mut stream = stream;
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });

        let m = LoginMacro::new_http(
            "TraceTest",
            vec![MacroStep {
                method: "GET".into(),
                url: format!("http://{addr}/step1"),
                headers: Vec::new(),
                body: String::new(),
                extractors: vec![
                    MacroExtractor {
                        var_name: "hdr".into(),
                        target: ExtractorTarget::Header,
                        pattern: "X-Trace-Header".into(),
                    },
                    MacroExtractor {
                        var_name: "missing_ptr".into(),
                        target: ExtractorTarget::JsonPointer,
                        pattern: "/access_token".into(),
                    },
                    MacroExtractor {
                        var_name: "missing_re".into(),
                        target: ExtractorTarget::BodyRegex,
                        pattern: "csrf=([^&]+)".into(),
                    },
                ],
            }],
        );

        let mut jar = CookieJar::default();
        let (res, trace) = m.run_traced(&mut jar, &HashMap::new(), &crate::http::SendOptions::default(), None, None);
        let vars = res.expect("macro should succeed even if optional extractors miss");
        assert_eq!(vars.get("hdr").map(String::as_str), Some("hdr_ok"));
        assert!(trace.succeeded);
        assert_eq!(trace.steps.len(), 1);
        let st = &trace.steps[0];
        assert_eq!(st.set_cookies_added, 1);
        assert!(st.response_snippet.len() <= 515, "snippet should be capped near 512 bytes: {}", st.response_snippet.len());
        assert_eq!(st.extractors[0].matched.as_deref(), Some("hdr_ok"));
        assert!(st.extractors[1].error.as_deref().unwrap().contains("JSON"));
        assert!(st.extractors[2].error.as_deref().unwrap().contains("did not match"));
    }

    #[test]
    fn session_rule_injects_multiple_headers_and_identity_replays_custom_headers() {
        let mut mgr = SessionManager::default();
        mgr.vars.insert("jwt".into(), "tok_abc".into());
        mgr.vars.insert("csrf".into(), "csrf_xyz".into());
        mgr.rules.push(SessionRule {
            name: "MultiHeader".into(),
            enabled: true,
            host_pattern: "app.test".into(),
            inject_headers: vec![
                ("Authorization".into(), "Bearer {{jwt}}".into()),
                ("X-CSRF-Token".into(), "{{csrf}}".into()),
            ],
            ..Default::default()
        });

        let mut headers = vec![("Authorization".into(), "Bearer stale".into())];
        mgr.prepare_request(SessionTool::Repeater, "https://app.test/api/profile", &mut headers);
        assert_eq!(
            headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("authorization")).unwrap().1,
            "Bearer tok_abc"
        );
        assert_eq!(
            headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("x-csrf-token")).unwrap().1,
            "csrf_xyz"
        );

        let id = UserIdentity {
            name: "ApiClient".into(),
            enabled: true,
            role: "service".into(),
            cookie_header: String::new(),
            headers: vec![
                ("X-API-Key".into(), "secret-key-99".into()),
                ("X-Tenant".into(), "tenant-b".into()),
            ],
            macro_name: String::new(),
        };
        assert!(!id.is_anonymous());
        let req = PreparedRequest {
            method: "GET".into(),
            url: "https://app.test/api/items".into(),
            headers: vec![
                ("Cookie".into(), "sid=primary".into()),
                ("Authorization".into(), "Bearer primary".into()),
                ("X-API-Key".into(), "primary-key".into()),
            ],
            body: String::new(),
        };
        let replayed = id.apply_to(&req, None, &HashMap::new());
        assert!(!replayed.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("cookie") || k.eq_ignore_ascii_case("authorization")));
        assert_eq!(
            replayed.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case("x-api-key")).count(),
            1
        );
        assert_eq!(
            replayed.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("x-api-key")).unwrap().1,
            "secret-key-99"
        );
        assert_eq!(
            replayed.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("x-tenant")).unwrap().1,
            "tenant-b"
        );
    }

    #[test]
    fn proxy_sync_respects_enabled_toggle_scope_and_updates_cookies_and_vars() {
        let mut scope = crate::scope::TargetScope::default();
        let mut mgr = SessionManager::default();
        assert!(!mgr.proxy_sync.enabled, "proxy sync must be opt-in and default to false");

        let req_hdrs = "GET /api/me HTTP/1.1\r\nHost: app.example.com\r\nAuthorization: Bearer req_jwt_1\r\nX-CSRF-Token: csrf_req_1\r\n";
        let resp_hdrs = "HTTP/1.1 200 OK\r\nSet-Cookie: sid=s123; Path=/; Secure; HttpOnly\r\n";

        // 1. Disabled toggle is a no-op even when host matches scope.
        scope.add("https://app.example.com/");
        let upd = mgr.sync_from_proxy_exchange("https://app.example.com/api/me", req_hdrs, resp_hdrs, &scope);
        assert_eq!(upd, ProxySyncUpdate::default());
        assert!(mgr.cookie_jar.entries.is_empty());
        assert!(mgr.vars.is_empty());

        // 2. Enabled with empty TargetScope and empty host_pattern is a no-op (avoids clobbering jar).
        mgr.proxy_sync.enabled = true;
        mgr.proxy_sync.bearer_var = "access_token".into();
        mgr.proxy_sync.token_header = "X-CSRF-Token".into();
        mgr.proxy_sync.token_var = "csrf_token".into();
        let empty_scope = crate::scope::TargetScope::default();
        let upd = mgr.sync_from_proxy_exchange("https://unrelated.test/", req_hdrs, resp_hdrs, &empty_scope);
        assert_eq!(upd, ProxySyncUpdate::default());
        assert!(mgr.cookie_jar.entries.is_empty());
        assert!(mgr.vars.is_empty());

        // 3. Out-of-scope host ignored when using TargetScope.
        let upd = mgr.sync_from_proxy_exchange("https://other.example.net/login", req_hdrs, resp_hdrs, &scope);
        assert_eq!(upd, ProxySyncUpdate::default());
        assert!(mgr.cookie_jar.entries.is_empty());

        // 4. In-scope host updates cookie jar, Bearer var, and CSRF var.
        let upd = mgr.sync_from_proxy_exchange("https://app.example.com/api/me", req_hdrs, resp_hdrs, &scope);
        assert!(upd.cookies_changed);
        assert_eq!(upd.vars_updated, 2);
        assert_eq!(mgr.cookie_jar.entries.len(), 1);
        assert_eq!(mgr.cookie_jar.entries[0].name, "sid");
        assert_eq!(mgr.cookie_jar.entries[0].value, "s123");
        assert!(mgr.cookie_jar.entries[0].http_only);
        assert_eq!(mgr.vars.get("access_token").map(String::as_str), Some("req_jwt_1"));
        assert_eq!(mgr.vars.get("csrf_token").map(String::as_str), Some("csrf_req_1"));

        // 5. Response Authorization/CSRF headers override request headers (token rotation).
        let rot_resp = "HTTP/1.1 200 OK\r\nAuthorization: Bearer resp_jwt_2\r\nX-CSRF-Token: csrf_resp_2\r\n";
        let upd = mgr.sync_from_proxy_exchange("https://app.example.com/api/refresh", req_hdrs, rot_resp, &scope);
        assert!(!upd.cookies_changed);
        assert_eq!(upd.vars_updated, 2);
        assert_eq!(mgr.vars.get("access_token").map(String::as_str), Some("resp_jwt_2"));
        assert_eq!(mgr.vars.get("csrf_token").map(String::as_str), Some("csrf_resp_2"));

        // 6. Explicit host_pattern handles IPv6 with port and ignores non-matching hosts.
        mgr.proxy_sync.host_pattern = "[::1]:8443".into();
        let upd_miss = mgr.sync_from_proxy_exchange("https://app.example.com/api/me", "", "HTTP/1.1 200 OK\r\nSet-Cookie: other=1\r\n", &scope);
        assert_eq!(upd_miss, ProxySyncUpdate::default());
        let upd_v6 = mgr.sync_from_proxy_exchange("https://[::1]:8443/api/me", "", "HTTP/1.1 200 OK\r\nSet-Cookie: v6sid=ok; Path=/\r\n", &empty_scope);
        assert!(upd_v6.cookies_changed);
        assert!(mgr.cookie_jar.entries.iter().any(|c| c.domain == "::1" && c.name == "v6sid" && c.value == "ok"));

        // 7. Disabling sync_cookies skips Set-Cookie while still updating vars.
        mgr.proxy_sync.sync_cookies = false;
        let upd_no_cookie = mgr.sync_from_proxy_exchange(
            "https://[::1]:8443/api/me",
            "GET /api/me HTTP/1.1\r\nAuthorization: Bearer v6_jwt\r\n",
            "HTTP/1.1 200 OK\r\nSet-Cookie: ignored=yes\r\n",
            &empty_scope,
        );
        assert!(!upd_no_cookie.cookies_changed);
        assert_eq!(upd_no_cookie.vars_updated, 1);
        assert!(!mgr.cookie_jar.entries.iter().any(|c| c.name == "ignored"));
        assert_eq!(mgr.vars.get("access_token").map(String::as_str), Some("v6_jwt"));
    }

    #[test]
    fn proxy_sync_does_not_overwrite_tokens_from_401_or_403_request_headers() {
        let mut scope = crate::scope::TargetScope::default();
        scope.add("https://app.example.com/");
        let mut mgr = SessionManager::default();
        mgr.proxy_sync.enabled = true;
        mgr.proxy_sync.bearer_var = "access_token".into();
        mgr.proxy_sync.token_header = "X-CSRF-Token".into();
        mgr.proxy_sync.token_var = "csrf_token".into();
        mgr.vars.insert("access_token".into(), "fresh_jwt".into());
        mgr.vars.insert("csrf_token".into(), "fresh_csrf".into());

        let stale_req = "GET /api/me HTTP/1.1\r\nHost: app.example.com\r\nAuthorization: Bearer stale_jwt\r\nX-CSRF-Token: stale_csrf\r\n";

        // 401 and 403 without response tokens must NOT overwrite saved vars with rejected request headers.
        for status in ["HTTP/1.1 401 Unauthorized\r\n\r\n", "HTTP/1.1 403 Forbidden\r\n\r\n"] {
            let upd = mgr.sync_from_proxy_exchange("https://app.example.com/api/me", stale_req, status, &scope);
            assert_eq!(upd.vars_updated, 0, "expected no var overwrite on {status:?}");
            assert_eq!(mgr.vars.get("access_token").map(String::as_str), Some("fresh_jwt"));
            assert_eq!(mgr.vars.get("csrf_token").map(String::as_str), Some("fresh_csrf"));
        }

        // Fresh response headers on 401/403 (e.g. rotated CSRF token) and Set-Cookie still ingest.
        let resp_with_fresh = "HTTP/1.1 403 Forbidden\r\nX-CSRF-Token: rotated_csrf\r\nSet-Cookie: sid=s_new; Path=/\r\n";
        let upd = mgr.sync_from_proxy_exchange("https://app.example.com/api/me", stale_req, resp_with_fresh, &scope);
        assert!(upd.cookies_changed);
        assert_eq!(upd.vars_updated, 1);
        assert_eq!(mgr.vars.get("access_token").map(String::as_str), Some("fresh_jwt"));
        assert_eq!(mgr.vars.get("csrf_token").map(String::as_str), Some("rotated_csrf"));
        assert!(mgr.cookie_jar.entries.iter().any(|c| c.name == "sid" && c.value == "s_new"));

        // 200 OK without repeating token headers still falls back to request headers.
        let ok_req = "GET /api/me HTTP/1.1\r\nHost: app.example.com\r\nAuthorization: Bearer ok_jwt\r\nX-CSRF-Token: ok_csrf\r\n";
        let upd = mgr.sync_from_proxy_exchange("https://app.example.com/api/me", ok_req, "HTTP/1.1 200 OK\r\n", &scope);
        assert_eq!(upd.vars_updated, 2);
        assert_eq!(mgr.vars.get("access_token").map(String::as_str), Some("ok_jwt"));
        assert_eq!(mgr.vars.get("csrf_token").map(String::as_str), Some("ok_csrf"));
    }

    #[test]
    fn macro_kind_browser_round_trip_and_runtime_secrets_never_serialized() {
        let mut mgr = SessionManager::default();
        let macro_def = LoginMacro::new_browser(
            "RecordedSso",
            vec![
                crate::cdp::BrowserLoginStep::Navigate { url: "https://sso.test/login".into() },
                crate::cdp::BrowserLoginStep::Fill {
                    selector: "input[type='password']".into(),
                    value: "{{secret:password}}".into(),
                },
                crate::cdp::BrowserLoginStep::Fill {
                    selector: "#otp".into(),
                    value: "{{totp}}".into(),
                },
                crate::cdp::BrowserLoginStep::WaitForUrl {
                    pattern: "/home".into(),
                    timeout_ms: 3000,
                },
            ],
            Some("https://sso.test/login".into()),
        );
        assert_eq!(macro_def.referenced_secrets(), vec!["password", "totp"]);
        mgr.macros.push(macro_def);
        mgr.set_runtime_secret("password", "super-secret-pw-99");
        mgr.set_runtime_secret("totp", "GEZDGNBVGY3TQOJQ");

        let json = serde_json::to_string(&mgr).unwrap();
        assert!(!json.contains("super-secret-pw-99"), "runtime password leaked into JSON");
        assert!(!json.contains("GEZDGNBVGY3TQOJQ"), "runtime TOTP seed leaked into JSON");

        let back: SessionManager = serde_json::from_str(&json).unwrap();
        assert!(back.runtime_secrets.is_empty());
        assert_eq!(back.macros.len(), 1);
        assert!(back.macros[0].is_browser());
        assert_eq!(back.macros[0].browser_steps().len(), 4);
        assert_eq!(back, mgr);
    }

    #[test]
    fn cookie_jar_matches_legacy_leading_dot_and_mixed_case_domain() {
        let jar = CookieJar {
            entries: vec![CookieEntry {
                name: "sid".into(),
                value: "v1".into(),
                domain: ".App.Example.COM".into(),
                path: "/".into(),
                secure: true,
                http_only: true,
            }],
        };
        assert_eq!(jar.cookie_header_for("https://app.example.com/dashboard"), Some("sid=v1".into()));
        assert_eq!(jar.cookie_header_for("https://api.app.example.com/v1"), Some("sid=v1".into()));
        assert_eq!(jar.cookie_header_for("https://other.example.com/"), None);
    }

    #[test]
    fn anonymous_and_named_identity_strip_primary_api_key_headers() {
        let headers = vec![
            ("X-API-Key".into(), "primary-key".into()),
            ("X-Auth-Token".into(), "primary-tok".into()),
            ("X-Custom".into(), "keep-me".into()),
        ];
        assert!(has_primary_auth(&headers));
        assert!(!has_primary_auth(&[("X-Custom".into(), "v".into())]));

        let req = PreparedRequest {
            method: "GET".into(),
            url: "https://api.example.com/me".into(),
            headers,
            body: String::new(),
        };
        let anon = UserIdentity { name: "Anon".into(), enabled: true, ..Default::default() };
        let anon_req = anon.apply_to(&req, None, &HashMap::new());
        assert_eq!(anon_req.headers, vec![("X-Custom".into(), "keep-me".into())]);

        let peer = UserIdentity {
            name: "Peer".into(),
            enabled: true,
            cookie_header: "sid=peer".into(),
            ..Default::default()
        };
        let peer_req = peer.apply_to(&req, None, &HashMap::new());
        assert_eq!(
            peer_req.headers,
            vec![("X-Custom".into(), "keep-me".into()), ("Cookie".into(), "sid=peer".into())]
        );
    }

    #[test]
    fn on_response_shared_runs_distinct_macros_concurrently() {
        use std::sync::mpsc;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (a_tx, a_rx) = mpsc::channel::<()>();
        let (b_tx, b_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let release_rx = Arc::new(Mutex::new(release_rx));
        let a_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let b_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let a_hits_srv = Arc::clone(&a_hits);
        let b_hits_srv = Arc::clone(&b_hits);

        let srv = std::thread::spawn(move || {
            let mut handlers = Vec::new();
            for _ in 0..2 {
                let Ok((mut stream, _)) = listener.accept() else { break };
                let a_tx = a_tx.clone();
                let b_tx = b_tx.clone();
                let release_rx = Arc::clone(&release_rx);
                let a_hits_srv = Arc::clone(&a_hits_srv);
                let b_hits_srv = Arc::clone(&b_hits_srv);
                handlers.push(std::thread::spawn(move || {
                    let mut req_line = String::new();
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let _ = reader.read_line(&mut req_line);
                    if req_line.contains("/macro-a") {
                        a_hits_srv.fetch_add(1, Ordering::SeqCst);
                        let _ = a_tx.send(());
                    } else if req_line.contains("/macro-b") {
                        b_hits_srv.fetch_add(1, Ordering::SeqCst);
                        let _ = b_tx.send(());
                    }
                    let _ = release_rx.lock().unwrap().recv_timeout(Duration::from_secs(3));
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                    let _ = stream.flush();
                }));
            }
            for h in handlers {
                let _ = h.join();
            }
        });

        let base = format!("http://{addr}");
        let mut mgr = SessionManager::default();
        for (name, path, host_pat) in [
            ("MacroA", "/macro-a", "a.example.test"),
            ("MacroB", "/macro-b", "b.example.test"),
        ] {
            mgr.macros.push(LoginMacro::new_http(
                name,
                vec![MacroStep {
                    method: "GET".into(),
                    url: format!("{base}{path}"),
                    headers: Vec::new(),
                    body: String::new(),
                    extractors: Vec::new(),
                }],
            ));
            mgr.rules.push(SessionRule {
                name: name.into(),
                enabled: true,
                host_pattern: host_pat.into(),
                macro_name: name.into(),
                apply_scanner: true,
                invalid_status_codes: vec![401],
                ..Default::default()
            });
        }

        let shared: SharedSession = Arc::new(Mutex::new(mgr));
        let expired = SendResult {
            status: "401 Unauthorized".into(),
            version: "HTTP/1.1".into(),
            headers: String::new(),
            body: String::new(),
            raw_body: None,
            length: 0,
            mime: String::new(),
            elapsed: Duration::from_millis(1),
            error: None,
        };

        let s1 = Arc::clone(&shared);
        let r1 = expired.clone();
        let t1 = std::thread::spawn(move || {
            on_response_shared(&s1, SessionTool::Scanner, "https://a.example.test/api", &r1, 0, &crate::http::SendOptions::default(), None)
        });
        a_rx.recv_timeout(Duration::from_secs(5)).expect("MacroA should start");

        let s2 = Arc::clone(&shared);
        let r2 = expired.clone();
        let t2 = std::thread::spawn(move || {
            on_response_shared(&s2, SessionTool::Scanner, "https://b.example.test/api", &r2, 0, &crate::http::SendOptions::default(), None)
        });
        b_rx.recv_timeout(Duration::from_secs(5)).expect("MacroB should run concurrently without waiting on MacroA");

        let _ = release_tx.send(());
        let _ = release_tx.send(());
        assert_eq!(t1.join().unwrap().unwrap(), true);
        assert_eq!(t2.join().unwrap().unwrap(), true);
        assert_eq!(a_hits.load(Ordering::SeqCst), 1);
        assert_eq!(b_hits.load(Ordering::SeqCst), 1);
        let _ = srv.join();
    }
}
