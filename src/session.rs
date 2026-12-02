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
use std::sync::{Arc, Mutex};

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
        let req_host = host_port.split(':').next().unwrap_or(&host_port).to_ascii_lowercase();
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
        let host = host_port.split(':').next().unwrap_or(&host_port).to_ascii_lowercase();
        let path_only = path.split(['?', '#']).next().unwrap_or("/");
        let mut matched: Vec<&CookieEntry> = self
            .entries
            .iter()
            .filter(|c| {
                if c.secure && !is_https {
                    return false;
                }
                let host_ok = host == c.domain || host.ends_with(&format!(".{}", c.domain));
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

impl MacroExtractor {
    pub fn extract(&self, resp: &SendResult) -> Option<String> {
        let pat = self.pattern.trim();
        if self.var_name.trim().is_empty() || pat.is_empty() {
            return None;
        }
        match self.target {
            ExtractorTarget::BodyRegex => {
                let re = crate::regex_cache::get(pat)?;
                let caps = re.captures(&resp.body)?;
                let m = caps.get(1).or_else(|| caps.get(0))?;
                Some(m.as_str().to_string())
            }
            ExtractorTarget::Header => crate::checks::header_value(&resp.headers, pat),
            ExtractorTarget::JsonPointer => {
                let v: serde_json::Value = serde_json::from_str(&resp.body).ok()?;
                let ptr = if pat.starts_with('/') { pat.to_string() } else { format!("/{pat}") };
                let slot = v.pointer(&ptr)?;
                match slot {
                    serde_json::Value::String(s) => Some(s.clone()),
                    serde_json::Value::Number(n) => Some(n.to_string()),
                    serde_json::Value::Bool(b) => Some(b.to_string()),
                    _ => None,
                }
            }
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

/// A recorded multi-step sequence of HTTP requests (for example: GET `/login` to extract a CSRF
/// token, then POST `/login` with credentials and `{{csrf}}`, extracting `{{access_token}}`).
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct LoginMacro {
    pub name: String,
    pub steps: Vec<MacroStep>,
}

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

impl LoginMacro {
    /// Execute every step in order using `jar` and `opts`, updating `jar` with every `Set-Cookie`
    /// and returning all extracted variables.
    pub fn run(
        &self,
        jar: &mut CookieJar,
        opts: &crate::http::SendOptions,
    ) -> Result<HashMap<String, String>, String> {
        let mut vars: HashMap<String, String> = HashMap::new();
        for (idx, step) in self.steps.iter().enumerate() {
            let method = if step.method.trim().is_empty() { "GET" } else { step.method.trim() };
            let url = substitute_vars(&step.url, &vars);
            let body = substitute_vars(&step.body, &vars);
            let mut headers: Vec<(String, String)> = step
                .headers
                .iter()
                .map(|(k, v)| (k.clone(), substitute_vars(v, &vars)))
                .collect();
            jar.apply_to_headers(&url, &mut headers);
            let resp = crate::http::send(method, &url, &headers, &body, false, true, opts);
            if let Some(err) = resp.error {
                return Err(format!("Macro '{}' step {} ({} {}) failed: {err}", self.name, idx + 1, method, url));
            }
            jar.ingest_set_cookie(&url, &resp.headers);
            for ext in &step.extractors {
                if let Some(val) = ext.extract(&resp) {
                    vars.insert(ext.var_name.clone(), val);
                }
            }
        }
        Ok(vars)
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
    /// Optional header injected from macro variables (e.g. `Authorization`).
    pub inject_header_name: String,
    /// Template for the injected header value (e.g. `Bearer {{access_token}}`).
    pub inject_header_template: String,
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
            inject_header_name: String::new(),
            inject_header_template: String::new(),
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
        let host = host_port.split(':').next().unwrap_or(&host_port);
        crate::upstream::host_matches_pattern(host, &self.host_pattern)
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
    /// Optional `Authorization` header value for this identity (empty for anonymous).
    pub auth_header: String,
    /// Optional [`LoginMacro`] name to run once before a scan to populate this identity's cookies/tokens.
    pub macro_name: String,
}

impl UserIdentity {
    /// Build a copy of `req` with the primary session's `Cookie` and `Authorization` headers
    /// replaced by this identity's credentials (or stripped completely for an anonymous identity).
    #[allow(dead_code)] // wired up next by multi-user authorization differential checks
    pub fn apply_to(
        &self,
        req: &PreparedRequest,
        resolved_cookies: Option<&str>,
        resolved_vars: &HashMap<String, String>,
    ) -> PreparedRequest {
        let mut out = req.clone();
        out.headers.retain(|(k, _)| !k.eq_ignore_ascii_case("cookie") && !k.eq_ignore_ascii_case("authorization"));
        let cookie = resolved_cookies
            .filter(|c| !c.trim().is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| substitute_vars(&self.cookie_header, resolved_vars));
        if !cookie.trim().is_empty() {
            out.headers.push(("Cookie".into(), cookie.trim().to_string()));
        }
        let auth = substitute_vars(&self.auth_header, resolved_vars);
        if !auth.trim().is_empty() {
            out.headers.push(("Authorization".into(), auth.trim().to_string()));
        }
        out
    }
}

// ---- Project-level session manager & thread-safe runtime -----------------------------------

/// All session state persisted with a project: cookie jar, recorded login macros, session rules,
/// secondary user identities, and extracted macro variables.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct SessionManager {
    pub cookie_jar: CookieJar,
    pub macros: Vec<LoginMacro>,
    pub rules: Vec<SessionRule>,
    pub identities: Vec<UserIdentity>,
    pub vars: HashMap<String, String>,
}

impl SessionManager {
    /// True when at least one session rule is enabled for `tool` and `url`.
    pub fn has_active_rule(&self, tool: SessionTool, url: &str) -> bool {
        self.rules.iter().any(|r| r.applies_to(tool, url))
    }

    /// Apply matching rules' cookie jar and injected header templates to `headers`.
    pub fn prepare_request(&self, tool: SessionTool, url: &str, headers: &mut Vec<(String, String)>) {
        let mut use_jar = false;
        let mut inject: Vec<(String, String)> = Vec::new();
        for rule in &self.rules {
            if !rule.applies_to(tool, url) {
                continue;
            }
            if rule.use_cookie_jar {
                use_jar = true;
            }
            if !rule.inject_header_name.trim().is_empty() && !rule.inject_header_template.trim().is_empty() {
                let val = substitute_vars(&rule.inject_header_template, &self.vars);
                if !val.contains("{{") {
                    inject.push((rule.inject_header_name.trim().to_string(), val));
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
    }

    /// Process a response: ingest `Set-Cookie` into the jar if a matching rule uses it, and if
    /// any matching rule detects a logged-out response, execute its configured login macro and
    /// return `Ok(true)` to signal that the caller should retry the request once.
    pub fn on_response(
        &mut self,
        tool: SessionTool,
        url: &str,
        resp: &SendResult,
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
            let Some(m) = self.macros.iter().find(|m| m.name == mname).cloned() else {
                return Err(format!("Session rule referenced missing login macro '{mname}'"));
            };
            let new_vars = m.run(&mut self.cookie_jar, opts)?;
            self.vars.extend(new_vars);
            return Ok(true);
        }
        Ok(false)
    }
}

/// Shared handle used by background worker threads (Scanner, Repeater, Intruder) to coordinate
/// cookie-jar updates and macro re-authentication safely.
pub type SharedSession = Arc<Mutex<SessionManager>>;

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
        mgr.macros.push(LoginMacro {
            name: "StandardLogin".into(),
            steps: vec![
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
        });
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
            inject_header_name: "Authorization".into(),
            inject_header_template: "Bearer {{token}}".into(),
        });

        let opts = crate::http::SendOptions::default();
        let me_url = format!("{base}/me");
        let mut hdrs = Vec::new();
        mgr.prepare_request(SessionTool::Repeater, &me_url, &mut hdrs);
        let r1 = crate::http::send("GET", &me_url, &hdrs, "", false, true, &opts);
        assert!(r1.status.starts_with("401"));
        assert!(mgr.on_response(SessionTool::Repeater, &me_url, &r1, &opts).unwrap());

        // Retry with refreshed jar + Bearer token
        let mut hdrs2 = Vec::new();
        mgr.prepare_request(SessionTool::Repeater, &me_url, &mut hdrs2);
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
        let r_anon = anon.apply_to(&req, None, &HashMap::new());
        assert!(!r_anon.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("cookie") || k.eq_ignore_ascii_case("authorization")));
        assert!(r_anon.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("accept")));

        let user_b = UserIdentity { name: "Bob".into(), enabled: true, role: "user".into(), cookie_header: "sid=bob".into(), ..Default::default() };
        let r_bob = user_b.apply_to(&req, None, &HashMap::new());
        assert_eq!(r_bob.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("cookie")).unwrap().1, "sid=bob");
    }
}
