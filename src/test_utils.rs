//! Shared test harness: fluent `MockAppBuilder`, `HttpFixture` request/response builders,
//! and the `assert_table!` table-driven test runner macro.

use crate::http::{EntryRow, HttpEntry};
use crate::state::{App, Tab};
use eframe::egui;
use std::sync::Arc;

/// Table-driven test runner macro that iterates `(description, case)` or arbitrary test cases,
/// reporting the 0-based case index and description if an assertion fails.
#[macro_export]
macro_rules! assert_table {
    ($cases:expr, |$idx:ident, $case:pat_param| $body:block) => {{
        for ($idx, $case) in ($cases).into_iter().enumerate() {
            $body
        }
    }};
    ($cases:expr, |$case:pat_param| $body:block) => {{
        for (_case_idx, $case) in ($cases).into_iter().enumerate() {
            $body
        }
    }};
}
pub use crate::assert_table;

/// Fluent builder for constructing an [`App`] instance in unit tests without boilerplate.
pub struct MockAppBuilder {
    start_tab: Option<Tab>,
    light: bool,
    int_target: Option<String>,
    int_template: Option<String>,
    repeater_tabs: Vec<(String, String, String)>,
    history_entries: Vec<HttpEntry>,
}

impl Default for MockAppBuilder {
    fn default() -> Self {
        Self::new()
    }
}

#[allow(dead_code)]
impl MockAppBuilder {
    pub fn new() -> Self {
        Self {
            start_tab: None,
            light: false,
            int_target: None,
            int_template: None,
            repeater_tabs: Vec::new(),
            history_entries: Vec::new(),
        }
    }

    pub fn with_tab(mut self, tab: Tab) -> Self {
        self.start_tab = Some(tab);
        self
    }

    pub fn with_light_theme(mut self, light: bool) -> Self {
        self.light = light;
        self
    }

    pub fn with_intruder_target(mut self, target: impl Into<String>) -> Self {
        self.int_target = Some(target.into());
        self
    }

    pub fn with_intruder_template(mut self, template: impl Into<String>) -> Self {
        self.int_template = Some(template.into());
        self
    }

    pub fn with_repeater_tab(
        mut self,
        method: impl Into<String>,
        url: impl Into<String>,
        request: impl Into<String>,
    ) -> Self {
        self.repeater_tabs.push((method.into(), url.into(), request.into()));
        self
    }

    pub fn with_history_entry(mut self, entry: HttpEntry) -> Self {
        self.history_entries.push(entry);
        self
    }

    pub fn build_with_ctx(self) -> (egui::Context, App) {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        let mut app = App::new(&cc, Some("/dev/null".into()), self.start_tab, self.light);
        if let Some(target) = self.int_target {
            app.int_target = target;
        }
        if let Some(template) = self.int_template {
            app.int_template = template;
        }
        for (method, url, req) in self.repeater_tabs {
            app.add_repeater_tab(&method, &url, &req);
        }
        if !self.history_entries.is_empty() {
            for entry in self.history_entries {
                app.history.push(entry);
            }
        }
        (ctx, app)
    }

    pub fn build(self) -> App {
        self.build_with_ctx().1
    }
}

/// Builder for generating realistic raw HTTP requests, responses, and [`HttpEntry`] fixtures.
#[derive(Clone, Debug)]
pub struct HttpFixture {
    pub method: String,
    pub is_tls: bool,
    pub host: String,
    pub port: Option<u16>,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub status: String,
    pub response_headers: Vec<(String, String)>,
    pub response_body: String,
}

#[allow(dead_code)]
impl HttpFixture {
    pub fn get(host: impl Into<String>, path: impl Into<String>) -> Self {
        Self {
            method: "GET".into(),
            is_tls: false,
            host: host.into(),
            port: None,
            path: path.into(),
            headers: vec![("User-Agent".into(), "ForgeProxy-Test/1.0".into())],
            body: String::new(),
            status: "200 OK".into(),
            response_headers: vec![("Content-Type".into(), "text/plain".into())],
            response_body: "ok".into(),
        }
    }

    pub fn post(host: impl Into<String>, path: impl Into<String>, body: impl Into<String>) -> Self {
        let body = body.into();
        Self {
            method: "POST".into(),
            is_tls: false,
            host: host.into(),
            port: None,
            path: path.into(),
            headers: vec![
                ("Content-Type".into(), "application/x-www-form-urlencoded".into()),
                ("Content-Length".into(), body.len().to_string()),
            ],
            body,
            status: "200 OK".into(),
            response_headers: vec![("Content-Type".into(), "application/json".into())],
            response_body: "{\"ok\":true}".into(),
        }
    }

    pub fn with_method(mut self, method: impl Into<String>) -> Self {
        self.method = method.into();
        self
    }

    pub fn with_tls(mut self, is_tls: bool) -> Self {
        self.is_tls = is_tls;
        self
    }

    pub fn with_port(mut self, port: u16) -> Self {
        self.port = Some(port);
        self
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    pub fn with_body(mut self, body: impl Into<String>) -> Self {
        self.body = body.into();
        self
    }

    pub fn with_response(mut self, status: impl Into<String>, body: impl Into<String>) -> Self {
        self.status = status.into();
        self.response_body = body.into();
        self
    }

    pub fn authority(&self) -> String {
        let bare = self.host.trim_start_matches('[').trim_end_matches(']');
        let host_fmt = if bare.contains(':') {
            format!("[{bare}]")
        } else {
            bare.to_string()
        };
        let default_port = if self.is_tls { 443 } else { 80 };
        match self.port {
            Some(p) if p != default_port => format!("{host_fmt}:{p}"),
            _ => host_fmt,
        }
    }

    pub fn origin(&self) -> String {
        let scheme = if self.is_tls { "https" } else { "http" };
        format!("{scheme}://{}", self.authority())
    }

    pub fn url(&self) -> String {
        let path = if self.path.starts_with('/') {
            self.path.clone()
        } else {
            format!("/{}", self.path)
        };
        format!("{}{path}", self.origin())
    }

    pub fn raw_request(&self) -> String {
        let path = if self.path.starts_with('/') {
            self.path.as_str()
        } else {
            "/"
        };
        let mut s = format!("{} {} HTTP/1.1\nHost: {}\n", self.method, path, self.authority());
        for (k, v) in &self.headers {
            s.push_str(&format!("{k}: {v}\n"));
        }
        s.push('\n');
        s.push_str(&self.body);
        s
    }

    pub fn raw_bytes(&self) -> Vec<u8> {
        self.raw_request().into_bytes()
    }

    pub fn raw_response(&self) -> String {
        let mut s = format!("HTTP/1.1 {}\n", self.status);
        for (k, v) in &self.response_headers {
            s.push_str(&format!("{k}: {v}\n"));
        }
        s.push('\n');
        s.push_str(&self.response_body);
        s
    }

    pub fn into_history_entry(self, id: usize, tool: &str) -> HttpEntry {
        let url = self.url();
        let req = self.raw_request();
        let resp = self.raw_response();
        let host = self.authority();
        let graphql = crate::graphql::operation_label(&req);
        HttpEntry {
            row: EntryRow {
                id,
                tool: tool.into(),
                method: self.method,
                host,
                path: self.path,
                status: self.status,
                length: self.response_body.len(),
                mime: "text/plain".into(),
                url,
                truncated: false,
                time: 0,
                elapsed_ms: 0,
                graphql,
                ..Default::default()
            },
            request: req.into(),
            response: resp.into(),
        }
    }
}

// ---- Out-of-band (OAST) mock relay + target ------------------------------

/// A mock target application and a mock Interactor relay, wired together, for exercising the
/// scanner's out-of-band auditing end to end.
///
/// The target records every correlation token it is sent (the long label a canary carries).
/// The relay reports an interaction for any token the target has seen -- which is exactly what
/// a real back-end resolving a canary would cause -- and otherwise reports nothing. The relay
/// answers `/register` with 404 so the scanner polls it in the plain, unencrypted way.
pub struct OastMocks {
    /// `http://host:port` of the mock target to point a scan at.
    pub target: String,
    /// `host:port` of the mock relay, as an `--interactor` value.
    pub relay: String,
    /// The correlation tokens the target has been sent, newest last.
    pub seen: Arc<std::sync::Mutex<Vec<String>>>,
}

/// Every maximal run of lowercase letters and digits at least 20 long: the shape a canary's
/// correlation label has, and nothing shorter in a request looks like one.
fn correlation_tokens(raw: &str) -> Vec<String> {
    let decoded = crate::codec::url_decode(raw);
    let mut out = Vec::new();
    let mut cur = String::new();
    for c in decoded.chars().chain(std::iter::once(' ')) {
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            cur.push(c);
        } else {
            if cur.len() >= 20 {
                out.push(std::mem::take(&mut cur));
            } else {
                cur.clear();
            }
        }
    }
    out
}

/// Read one HTTP request off a stream: the head, and the body named by Content-Length.
pub(crate) fn read_http_request(stream: &std::net::TcpStream) -> (String, String) {
    use std::io::{BufRead, Read};
    let mut reader = std::io::BufReader::new(stream);
    let mut head = String::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        head.push_str(&line);
    }
    let clen = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok())?
        })
        .unwrap_or(0);
    let mut body = vec![0u8; clen];
    let _ = reader.read_exact(&mut body);
    (head, String::from_utf8_lossy(&body).into_owned())
}

impl OastMocks {
    pub fn start() -> Self {
        use std::io::Write;
        let seen: Arc<std::sync::Mutex<Vec<String>>> = Arc::new(std::sync::Mutex::new(Vec::new()));

        // The target: record any correlation token it is sent, then answer plainly.
        let target_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let target = format!("http://{}", target_listener.local_addr().unwrap());
        let seen_t = Arc::clone(&seen);
        std::thread::spawn(move || {
            for stream in target_listener.incoming().flatten() {
                let (head, body) = read_http_request(&stream);
                for tok in correlation_tokens(&format!("{head}{body}")) {
                    seen_t.lock().unwrap().push(tok);
                }
                let mut stream = stream;
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\n\r\nok");
            }
        });

        // The relay: 404 to /register (so it is polled the plain way), and an interaction for
        // any polled id the target has already seen.
        let relay_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let relay = relay_listener.local_addr().unwrap().to_string();
        let seen_r = Arc::clone(&seen);
        std::thread::spawn(move || {
            for stream in relay_listener.incoming().flatten() {
                let (head, _) = read_http_request(&stream);
                let line = head.lines().next().unwrap_or("");
                let path = line.split_whitespace().nth(1).unwrap_or("");
                let (code, payload) = if line.starts_with("POST") {
                    (404, String::new())
                } else {
                    let id = path.split("id=").nth(1).unwrap_or("").split('&').next().unwrap_or("");
                    let fired = !id.is_empty() && seen_r.lock().unwrap().iter().any(|t| t == id);
                    if fired {
                        (200, format!(
                            "[{{\"protocol\":\"DNS\",\"q-type\":\"A\",\"remote-address\":\"203.0.113.9\",\
                             \"time\":\"2026-11-17T10:00:00Z\",\"unique-id\":\"{id}\",\"full-id\":\"{id}\"}}]"
                        ))
                    } else {
                        (200, "[]".to_string())
                    }
                };
                let reason = if code == 200 { "OK" } else { "Not Found" };
                let resp = format!(
                    "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
                    payload.len()
                );
                let mut stream = stream;
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        OastMocks { target, relay, seen }
    }
}

/// A small routed site for the scanner's tests: a landing page that links on to a page whose
/// query parameter is reflected unencoded, and a login form that only hands out a session when
/// it is given the right credentials.
///
/// The weakness is the reflection itself -- the parameter is written back into the markup as it
/// arrived -- so no attack string is stored here. The scanner brings its own test vectors.
pub struct ScanTarget {
    /// `http://127.0.0.1:<port>`, the base every path hangs off.
    pub base: String,
    /// Every request line the target was sent, in order, as `METHOD path` plus any body.
    pub seen: Arc<std::sync::Mutex<Vec<String>>>,
}

impl ScanTarget {
    /// Start the target on an ephemeral port. The thread ends with the test process.
    pub fn start() -> Self {
        use std::io::Write;
        let seen: Arc<std::sync::Mutex<Vec<String>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let seen_t = Arc::clone(&seen);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (head, body) = read_http_request(&stream);
                let line = head.lines().next().unwrap_or("").to_string();
                let method = line.split_whitespace().next().unwrap_or("").to_string();
                let target = line.split_whitespace().nth(1).unwrap_or("/").to_string();
                seen_t.lock().unwrap().push(format!("{method} {target} {body}"));
                let has_session = head.lines().any(|l| {
                    let (k, v) = l.split_once(':').unwrap_or(("", ""));
                    k.trim().eq_ignore_ascii_case("cookie") && v.contains("sid=live")
                });
                let (path, query) = target.split_once('?').unwrap_or((target.as_str(), ""));
                let value = query
                    .split('&')
                    .find_map(|kv| kv.strip_prefix("q="))
                    .map(crate::codec::url_decode)
                    .unwrap_or_default();
                let (code, extra, payload) = match (method.as_str(), path) {
                    // the landing page: no parameters of its own, two links onward
                    ("GET", "/") => (200, String::new(),
                        "<html><body><a href=\"/s?q=hi\">search</a> <a href=\"/s?q=there\">again</a> \
                         <a href=\"/login\">sign in</a> <a href=\"/home\">home</a></body></html>".to_string()),
                    // the reflecting page, reached only by following a link
                    ("GET", "/s") => (200, String::new(), format!("<html><body><p>you said {value}</p></body></html>")),
                    // the login form lives here, not on the landing page
                    ("GET", "/login") => (200, String::new(),
                        "<html><body><form method=\"post\" action=\"/login\">\
                         <input name=\"user\"><input type=\"password\" name=\"pass\">\
                         <button>go</button></form></body></html>".to_string()),
                    ("POST", "/login") if body.contains("user=agent") && body.contains("pass=secret") =>
                        (302, "Location: /home\r\nSet-Cookie: sid=live; Path=/\r\n".to_string(), String::new()),
                    ("POST", "/login") => (200, String::new(), "<html><body>no</body></html>".to_string()),
                    ("GET", "/home") if has_session => (200, String::new(),
                        "<html><body><p>signed in</p><a href=\"/vault\">vault</a></body></html>".to_string()),
                    ("GET", "/home") => (302, "Location: /login\r\n".to_string(), String::new()),
                    ("GET", "/vault") if has_session => (200, String::new(), "<html><body>vault</body></html>".to_string()),
                    _ => (404, String::new(), "<html><body>no such page</body></html>".to_string()),
                };
                let reason = match code { 200 => "OK", 302 => "Found", _ => "Not Found" };
                let resp = format!(
                    "HTTP/1.1 {code} {reason}\r\nContent-Type: text/html\r\nContent-Length: {}\r\n{extra}\r\n{payload}",
                    payload.len()
                );
                let mut stream = stream;
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        ScanTarget { base, seen }
    }

    /// Every request line the target was sent, as `METHOD path body`.
    pub fn requests(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }
}
