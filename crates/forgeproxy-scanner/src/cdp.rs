//! Chrome DevTools Protocol (CDP) client for browser-driven SPA crawling,
//! recorded browser login playback, and runtime client-side DOM inspection.
//!
//! Built directly on ForgeProxy's RFC 6455 WebSocket client (`crate::websocket`)
//! and Chromium discovery (`crate::browser`) with zero extra crate dependencies.

use crate::insertion::BaseRequest;
use crate::scan::{Confidence, Finding, DOM_XSS_SINK, POSTMESSAGE_NO_ORIGIN, PROTOTYPE_POLLUTION};
use crate::websocket::{connect_client, Direction, Opcode, WsClientHandle, WsReplayEvent};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// One step in a recorded browser login sequence played over CDP before crawling.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum BrowserLoginStep {
    Navigate { url: String },
    Fill { selector: String, value: String },
    Click { selector: String },
    WaitForSelector { selector: String, #[serde(default = "default_wait_ms")] timeout_ms: u64 },
    WaitMs { ms: u64 },
}

fn default_wait_ms() -> u64 {
    5000
}

/// Configuration for a CDP browser crawl run.
#[derive(Clone, Debug)]
pub struct CdpCrawlConfig {
    pub browser_binary: String,
    pub extra_args: String,
    pub max_pages: usize,
    pub settle_ms: u64,
    pub command_timeout: Duration,
    pub login_steps: Vec<BrowserLoginStep>,
    /// Optional form login credentials auto-filled into rendered SPA password forms when
    /// `login_steps` is empty.
    pub form_login: Option<crate::scan::Login>,
    pub initial_cookies: Vec<(String, String)>,
    pub verify_runtime_dom: bool,
}

impl Default for CdpCrawlConfig {
    fn default() -> Self {
        Self {
            browser_binary: String::new(),
            extra_args: String::new(),
            max_pages: 15,
            settle_ms: 400,
            command_timeout: Duration::from_secs(12),
            login_steps: Vec::new(),
            form_login: None,
            initial_cookies: Vec::new(),
            verify_runtime_dom: true,
        }
    }
}

/// Output of a browser-driven crawl: discovered URLs, observed XHR/fetch requests,
/// browser cookies captured after login/navigation, and runtime client-side findings.
#[derive(Clone, Debug, Default)]
pub struct CdpCrawlOutcome {
    pub visited_pages: Vec<String>,
    pub discovered_urls: Vec<String>,
    pub captured_requests: Vec<BaseRequest>,
    pub cookies: Vec<(String, String)>,
    pub findings: Vec<Finding>,
    pub notes: Vec<String>,
    /// True when either recorded `login_steps` or automatic `form_login` submitted credentials.
    pub logged_in: bool,
}

/// One CDP event delivered asynchronously over the WebSocket.
#[derive(Clone, Debug)]
pub struct CdpEvent {
    pub method: String,
    pub params: Value,
}

struct CdpInbox {
    connected: bool,
    closed: Option<String>,
    responses: HashMap<u64, Result<Value, String>>,
    events: VecDeque<CdpEvent>,
}

/// Synchronous JSON-RPC client speaking Chrome DevTools Protocol over WebSocket.
pub struct CdpClient {
    handle: WsClientHandle,
    next_id: AtomicU64,
    state: Arc<(Mutex<CdpInbox>, Condvar)>,
    timeout: Duration,
}

impl CdpClient {
    /// Connect to a CDP WebSocket target URL (`ws://127.0.0.1:<port>/devtools/page/...`).
    pub fn connect(ws_url: &str, timeout: Duration) -> Result<Self, String> {
        let state = Arc::new((
            Mutex::new(CdpInbox {
                connected: false,
                closed: None,
                responses: HashMap::new(),
                events: VecDeque::new(),
            }),
            Condvar::new(),
        ));
        let state_cb = Arc::clone(&state);
        let mut opts = crate::http::SendOptions::default();
        opts.timeout = timeout;
        opts.net.upstream = Default::default();
        let handle = connect_client(ws_url.to_string(), Vec::new(), opts, move |ev| {
            let (lock, cv) = &*state_cb;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            match ev {
                WsReplayEvent::Connected { .. } => {
                    guard.connected = true;
                    cv.notify_all();
                }
                WsReplayEvent::Closed(reason) => {
                    guard.closed = Some(reason);
                    cv.notify_all();
                }
                WsReplayEvent::Message(msg) => {
                    if msg.direction != Direction::ServerToClient || msg.opcode != Opcode::Text {
                        return;
                    }
                    if let Ok(val) = serde_json::from_str::<Value>(&msg.payload) {
                        if let Some(id) = val.get("id").and_then(Value::as_u64) {
                            let res = if let Some(err) = val.get("error") {
                                let text = err
                                    .get("message")
                                    .and_then(Value::as_str)
                                    .map(str::to_string)
                                    .unwrap_or_else(|| err.to_string());
                                Err(text)
                            } else {
                                Ok(val.get("result").cloned().unwrap_or(Value::Null))
                            };
                            guard.responses.insert(id, res);
                            cv.notify_all();
                        } else if let Some(method) = val.get("method").and_then(Value::as_str) {
                            if guard.events.len() < 4096 {
                                guard.events.push_back(CdpEvent {
                                    method: method.to_string(),
                                    params: val.get("params").cloned().unwrap_or(Value::Null),
                                });
                            }
                            cv.notify_all();
                        }
                    }
                }
            }
        })?;

        let deadline = Instant::now() + timeout;
        {
            let (lock, cv) = &*state;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            while !guard.connected && guard.closed.is_none() {
                let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                    handle.close();
                    return Err("Timed out waiting for CDP WebSocket handshake".into());
                };
                let (g, _) = cv.wait_timeout(guard, rem).unwrap_or_else(|e| e.into_inner());
                guard = g;
            }
            if !guard.connected {
                let reason = guard.closed.clone().unwrap_or_else(|| "connection closed".into());
                return Err(format!("CDP WebSocket failed to connect: {reason}"));
            }
        }

        Ok(Self { handle, next_id: AtomicU64::new(1), state, timeout })
    }

    /// Send a CDP method call and wait for its matching JSON-RPC result.
    pub fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let payload = json!({ "id": id, "method": method, "params": params }).to_string();
        self.handle.send(Opcode::Text, payload.into_bytes(), method.to_string())?;
        let deadline = Instant::now() + self.timeout;
        let (lock, cv) = &*self.state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(res) = guard.responses.remove(&id) {
                return res;
            }
            if let Some(reason) = &guard.closed {
                return Err(format!("CDP connection closed while waiting for {method}: {reason}"));
            }
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return Err(format!("CDP command {method} timed out"));
            };
            let (g, _) = cv.wait_timeout(guard, rem).unwrap_or_else(|e| e.into_inner());
            guard = g;
        }
    }

    /// Evaluate a JavaScript expression in the active page and return its JSON value.
    pub fn eval_value(&self, expression: &str) -> Result<Value, String> {
        let res = self.call(
            "Runtime.evaluate",
            json!({
                "expression": expression,
                "returnByValue": true,
                "awaitPromise": true,
            }),
        )?;
        if let Some(exc) = res.get("exceptionDetails") {
            let text = exc.get("text").and_then(Value::as_str).unwrap_or("script exception");
            return Err(format!("Runtime.evaluate failed: {text}"));
        }
        Ok(res.pointer("/result/value").cloned().unwrap_or(Value::Null))
    }

    /// Drain all queued asynchronous CDP events received so far.
    pub fn drain_events(&self) -> Vec<CdpEvent> {
        let (lock, _) = &*self.state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.events.drain(..).collect()
    }

    /// Wait until an event matching `method` arrives or `budget` elapses; returns all drained events.
    pub fn wait_for_event(&self, method: &str, budget: Duration, stop: &AtomicBool) -> Vec<CdpEvent> {
        let deadline = Instant::now() + budget;
        let (lock, cv) = &*self.state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        while !stop.load(Ordering::Relaxed) && guard.closed.is_none() {
            if guard.events.iter().any(|e| e.method == method) {
                break;
            }
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            let step = rem.min(Duration::from_millis(50));
            let (g, _) = cv.wait_timeout(guard, step).unwrap_or_else(|e| e.into_inner());
            guard = g;
        }
        guard.events.drain(..).collect()
    }

    pub fn close(&self) {
        self.handle.close();
    }
}

impl Drop for CdpClient {
    fn drop(&mut self) {
        self.handle.close();
    }
}

/// Managed headless Chromium process with automatic teardown and temp profile cleanup.
pub struct HeadlessBrowser {
    child: Child,
    profile_dir: PathBuf,
    pub ws_url: String,
}

impl HeadlessBrowser {
    /// Launch headless Chromium on an ephemeral loopback remote-debugging port.
    ///
    /// Retries once with `--no-sandbox` if the browser exits prematurely (for example,
    /// under Ubuntu 24.04 AppArmor unprivileged user-namespace restrictions or containers).
    pub fn launch(browser_override: Option<&str>, extra_args: &str, timeout: Duration) -> Result<Self, String> {
        let bin = crate::browser::find_chromium(browser_override).ok_or_else(|| {
            "No Chromium-family browser was found on PATH or standard install directories. \
             Install Chromium/Chrome or set its binary path."
                .to_string()
        })?;

        let extra_tokens = crate::tokenize::tokenize(extra_args);
        let has_no_sandbox = extra_tokens.iter().any(|a| a == "--no-sandbox");
        match Self::launch_with_flags(&bin, &extra_tokens, false, timeout) {
            Ok(me) => Ok(me),
            Err(first_err) if !has_no_sandbox => {
                Self::launch_with_flags(&bin, &extra_tokens, true, timeout)
                    .map_err(|retry_err| format!("{first_err}; retry with --no-sandbox failed: {retry_err}"))
            }
            Err(err) => Err(err),
        }
    }

    fn launch_with_flags(
        bin: &std::path::Path,
        extra_tokens: &[String],
        no_sandbox: bool,
        timeout: Duration,
    ) -> Result<Self, String> {
        let port = {
            let probe = std::net::TcpListener::bind("127.0.0.1:0")
                .map_err(|e| format!("Could not allocate loopback debugging port: {e}"))?;
            probe.local_addr().map_err(|e| e.to_string())?.port()
        };

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let profile_dir = std::env::temp_dir().join(format!(
            "forgeproxy-cdp-{}-{stamp}-{}",
            std::process::id(),
            if no_sandbox { "ns" } else { "sb" }
        ));
        crate::paths::create_private_dir(&profile_dir).map_err(|e| format!("Could not create temp profile: {e}"))?;
        let stderr_path = profile_dir.join("cdp-stderr.log");
        let stderr_stdio = std::fs::File::create(&stderr_path)
            .map(Stdio::from)
            .unwrap_or_else(|_| Stdio::null());

        let mut args = vec![
            "--headless=new".to_string(),
            "--disable-gpu".to_string(),
            "--disable-dev-shm-usage".to_string(),
            "--disable-software-rasterizer".to_string(),
            "--no-first-run".to_string(),
            "--no-default-browser-check".to_string(),
            "--disable-background-networking".to_string(),
            "--disable-sync".to_string(),
            "--disable-extensions".to_string(),
            "--mute-audio".to_string(),
            "--remote-debugging-address=127.0.0.1".to_string(),
            format!("--remote-debugging-port={port}"),
            "--remote-allow-origins=*".to_string(),
            format!("--user-data-dir={}", profile_dir.display()),
        ];
        if no_sandbox {
            args.push("--no-sandbox".to_string());
        }
        args.extend(extra_tokens.iter().cloned());
        args.push("about:blank".to_string());

        let child = Command::new(bin)
            .args(&args)
            .stdout(Stdio::null())
            .stderr(stderr_stdio)
            .spawn()
            .map_err(|e| format!("Could not launch headless Chromium ({}): {e}", bin.display()))?;

        let mut me = Self { child, profile_dir, ws_url: String::new() };
        match discover_page_ws_url(&mut me.child, port, &stderr_path, !no_sandbox, timeout) {
            Ok(ws) => {
                me.ws_url = ws;
                Ok(me)
            }
            Err(err) => {
                let tail = read_stderr_tail(&stderr_path);
                if tail.is_empty() {
                    Err(format!("{err} (binary: {})", bin.display()))
                } else {
                    Err(format!("{err} (binary: {}, stderr: {tail})", bin.display()))
                }
            }
        }
    }
}

fn read_stderr_tail(path: &std::path::Path) -> String {
    let Ok(text) = std::fs::read_to_string(path) else {
        return String::new();
    };
    let trimmed = text.trim();
    if trimmed.len() <= 320 {
        trimmed.replace(['\r', '\n'], " | ")
    } else {
        let mut start = trimmed.len() - 320;
        while !trimmed.is_char_boundary(start) {
            start += 1;
        }
        trimmed[start..].replace(['\r', '\n'], " | ")
    }
}

impl Drop for HeadlessBrowser {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.profile_dir);
    }
}

/// Poll Chromium's local JSON target list until a page WebSocket debugger URL is ready.
fn discover_page_ws_url(
    child: &mut Child,
    port: u16,
    stderr_path: &std::path::Path,
    fail_fast_on_crash: bool,
    timeout: Duration,
) -> Result<String, String> {
    let list_url = format!("http://127.0.0.1:{port}/json/list");
    let new_url = format!("http://127.0.0.1:{port}/json/new?about:blank");
    let mut opts = crate::http::SendOptions::default();
    opts.timeout = Duration::from_secs(2);
    opts.net.upstream = Default::default();
    let agent = crate::http::agent(false, &opts)?;
    let deadline = Instant::now() + timeout;
    let mut new_tab_attempts = 0u8;
    while Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            return Err(format!("Headless Chromium exited early ({status}) before opening DevTools on 127.0.0.1:{port}"));
        }
        if fail_fast_on_crash {
            if let Ok(log) = std::fs::read_to_string(stderr_path) {
                if log.contains("stack trace") || log.contains("--no-sandbox") || log.contains("FATAL:") {
                    return Err(format!("Headless Chromium reported a startup crash before opening DevTools on 127.0.0.1:{port}"));
                }
            }
        }
        if let Ok(Ok(resp)) = crate::http::call_ureq(|| agent.get(&list_url).call()) {
            if let Ok(raw) = crate::http::read_body(move || resp.into_reader(), 1024 * 1024) {
                if let Ok(targets) = serde_json::from_slice::<Vec<Value>>(&raw) {
                    if let Some(ws) = targets.iter().find_map(|t| {
                        let kind = t.get("type").and_then(Value::as_str).unwrap_or("");
                        if kind == "page" {
                            t.get("webSocketDebuggerUrl").and_then(Value::as_str).map(str::to_string)
                        } else {
                            None
                        }
                    }) {
                        return Ok(ws);
                    }
                    if new_tab_attempts < 3 {
                        new_tab_attempts += 1;
                        if let Ok(Ok(nr)) = crate::http::call_ureq(|| {
                            agent.put(&new_url).set("Content-Length", "0").send_bytes(&[])
                        }) {
                            if let Ok(nraw) = crate::http::read_body(move || nr.into_reader(), 256 * 1024) {
                                if let Ok(v) = serde_json::from_slice::<Value>(&nraw) {
                                    if let Some(ws) = v.get("webSocketDebuggerUrl").and_then(Value::as_str) {
                                        return Ok(ws.to_string());
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_millis(120));
    }
    Err(format!("Timed out waiting for headless Chromium DevTools endpoint on 127.0.0.1:{port}"))
}

/// Inject `(name, value)` cookies into Chromium for the given page URL before navigating.
pub fn inject_cookies(client: &CdpClient, url: &str, cookies: &[(String, String)]) {
    for (name, value) in cookies {
        if name.trim().is_empty() {
            continue;
        }
        let _ = client.call(
            "Network.setCookie",
            json!({
                "name": name,
                "value": value,
                "url": url,
            }),
        );
    }
}

/// Extract current browser cookies for `urls` via `Network.getCookies`.
pub fn extract_cookies(client: &CdpClient, urls: &[String]) -> Vec<(String, String)> {
    let params = if urls.is_empty() {
        json!({})
    } else {
        json!({ "urls": urls })
    };
    let Ok(res) = client.call("Network.getCookies", params) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(arr) = res.get("cookies").and_then(Value::as_array) {
        for c in arr {
            let name = c.get("name").and_then(Value::as_str).unwrap_or("").trim();
            let value = c.get("value").and_then(Value::as_str).unwrap_or("");
            if !name.is_empty() {
                out.push((name.to_string(), value.to_string()));
            }
        }
    }
    out
}

/// Format `(name, value)` cookie pairs into a standard `Cookie` header value.
#[cfg(test)]
pub fn format_cookie_header(cookies: &[(String, String)]) -> String {
    let mut seen = HashSet::new();
    let mut parts = Vec::new();
    for (k, v) in cookies {
        let name = k.trim();
        if !name.is_empty() && seen.insert(name.to_string()) {
            parts.push(format!("{name}={v}"));
        }
    }
    parts.join("; ")
}

/// Parse a `Cookie` header string (`a=1; b=2`) into `(name, value)` pairs.
pub fn parse_cookie_header(header: &str) -> Vec<(String, String)> {
    header
        .split(';')
        .filter_map(|pair| {
            let (k, v) = pair.trim().split_once('=')?;
            let k = k.trim();
            (!k.is_empty()).then(|| (k.to_string(), v.trim().to_string()))
        })
        .collect()
}

/// Play back a sequence of recorded browser login steps over CDP.
pub fn replay_browser_login(
    client: &CdpClient,
    steps: &[BrowserLoginStep],
    stop: &AtomicBool,
) -> Result<(), String> {
    for step in steps {
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        match step {
            BrowserLoginStep::Navigate { url } => {
                let _ = client.drain_events();
                client.call("Page.navigate", json!({ "url": url }))?;
                let _ = client.wait_for_event("Page.loadEventFired", Duration::from_secs(8), stop);
            }
            BrowserLoginStep::Fill { selector, value } => {
                let sel_json = serde_json::to_string(selector).unwrap_or_else(|_| "\"\"".into());
                let val_json = serde_json::to_string(value).unwrap_or_else(|_| "\"\"".into());
                let expr = format!(
                    "(() => {{\
                        const el = document.querySelector({sel_json});\
                        if (!el) return false;\
                        el.focus();\
                        const proto = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(el), 'value');\
                        if (proto && proto.set) proto.set.call(el, {val_json});\
                        else el.value = {val_json};\
                        el.dispatchEvent(new Event('input', {{ bubbles: true }}));\
                        el.dispatchEvent(new Event('change', {{ bubbles: true }}));\
                        return true;\
                    }})()"
                );
                let ok = client.eval_value(&expr)?.as_bool().unwrap_or(false);
                if !ok {
                    return Err(format!("Browser login step failed: selector not found ({selector})"));
                }
            }
            BrowserLoginStep::Click { selector } => {
                let sel_json = serde_json::to_string(selector).unwrap_or_else(|_| "\"\"".into());
                let expr = format!(
                    "(() => {{\
                        const el = document.querySelector({sel_json});\
                        if (!el) return false;\
                        el.click();\
                        return true;\
                    }})()"
                );
                let ok = client.eval_value(&expr)?.as_bool().unwrap_or(false);
                if !ok {
                    return Err(format!("Browser login step failed: click target not found ({selector})"));
                }
                let _ = client.wait_for_event("Page.loadEventFired", Duration::from_millis(1200), stop);
            }
            BrowserLoginStep::WaitForSelector { selector, timeout_ms } => {
                let sel_json = serde_json::to_string(selector).unwrap_or_else(|_| "\"\"".into());
                let expr = format!("Boolean(document.querySelector({sel_json}))");
                let deadline = Instant::now() + Duration::from_millis((*timeout_ms).max(100));
                let mut found = false;
                while Instant::now() < deadline && !stop.load(Ordering::Relaxed) {
                    if client.eval_value(&expr).ok().and_then(|v| v.as_bool()).unwrap_or(false) {
                        found = true;
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(80));
                }
                if !found && !stop.load(Ordering::Relaxed) {
                    return Err(format!("Browser login step timed out waiting for selector ({selector})"));
                }
            }
            BrowserLoginStep::WaitMs { ms } => {
                let deadline = Instant::now() + Duration::from_millis(*ms);
                while Instant::now() < deadline && !stop.load(Ordering::Relaxed) {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    std::thread::sleep(rem.min(Duration::from_millis(50)));
                }
            }
        }
    }
    Ok(())
}

/// Build a self-contained JavaScript expression that locates a rendered SPA login form
/// (single visible `<input type="password">` + matching username/email input), fills both
/// using the native `HTMLInputElement.prototype.value` setter (so React/Vue/Angular controlled
/// inputs update state), and submits the form. Returns `true` if a login form was submitted.
pub fn auto_form_login_script(username: &str, password: &str) -> String {
    let user_json = serde_json::to_string(username).unwrap_or_else(|_| "\"\"".into());
    let pass_json = serde_json::to_string(password).unwrap_or_else(|_| "\"\"".into());
    format!(
        "(() => {{\
            const visible = (el) => !!(el && !el.disabled && el.type !== 'hidden' && (el.offsetParent !== null || el.getClientRects().length > 0));\
            const setVal = (el, val) => {{\
                el.focus();\
                const proto = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');\
                if (proto && proto.set) proto.set.call(el, val);\
                else el.value = val;\
                el.dispatchEvent(new Event('input', {{ bubbles: true }}));\
                el.dispatchEvent(new Event('change', {{ bubbles: true }}));\
            }};\
            const pws = Array.from(document.querySelectorAll('input[type=\"password\"]')).filter(visible);\
            if (pws.length === 0) return false;\
            const pw = pws.find(el => !el.form || Array.from(el.form.querySelectorAll('input[type=\"password\"]')).filter(visible).length === 1) || pws[0];\
            const root = pw.form || document;\
            const texty = Array.from(root.querySelectorAll('input:not([type]), input[type=\"text\"], input[type=\"email\"], input[type=\"tel\"]')).filter(visible);\
            const hint = (el) => ((el.name || '') + ' ' + (el.id || '') + ' ' + (el.autocomplete || '') + ' ' + (el.placeholder || '')).toLowerCase();\
            const userEl = texty.find(el => /user|email|login|account|name/.test(hint(el))) || texty[0] || null;\
            if (userEl) setVal(userEl, {user_json});\
            setVal(pw, {pass_json});\
            const btns = Array.from(root.querySelectorAll('button, input[type=\"submit\"], input[type=\"button\"]')).filter(visible);\
            const submitBtn = btns.find(b => b.type === 'submit') || btns.find(b => /log\\s*in|sign\\s*in|submit|continue/.test(((b.textContent || b.value || '')).toLowerCase()));\
            if (submitBtn) {{ submitBtn.click(); return true; }}\
            if (pw.form) {{ if (pw.form.requestSubmit) pw.form.requestSubmit(); else pw.form.submit(); return true; }}\
            pw.dispatchEvent(new KeyboardEvent('keydown', {{ key: 'Enter', bubbles: true }}));\
            return true;\
        }})()"
    )
}

/// Attempt to fill and submit a rendered login form on the current CDP page.
pub fn try_auto_form_login(
    client: &CdpClient,
    login: &crate::scan::Login,
    settle_ms: u64,
    stop: &AtomicBool,
) -> Result<bool, String> {
    if !login.is_set() {
        return Ok(false);
    }
    let expr = auto_form_login_script(&login.username, &login.password);
    let submitted = client.eval_value(&expr)?.as_bool().unwrap_or(false);
    if !submitted {
        return Ok(false);
    }
    let _ = client.wait_for_event("Page.loadEventFired", Duration::from_secs(3), stop);
    let wait = settle_ms.max(400);
    let settle_end = Instant::now() + Duration::from_millis(wait);
    while Instant::now() < settle_end && !stop.load(Ordering::Relaxed) {
        let rem = settle_end.saturating_duration_since(Instant::now());
        std::thread::sleep(rem.min(Duration::from_millis(50)));
    }
    Ok(true)
}

/// Convert a CDP `Network.requestWillBeSent` event into a [`BaseRequest`] when it represents
/// an HTTP/HTTPS XHR, Fetch, or form submission request in scope.
pub fn request_from_cdp_event(ev: &CdpEvent) -> Option<BaseRequest> {
    if ev.method != "Network.requestWillBeSent" {
        return None;
    }
    let req = ev.params.get("request")?;
    let url = req.get("url").and_then(Value::as_str)?.trim();
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return None;
    }
    let resource_type = ev.params.get("type").and_then(Value::as_str).unwrap_or("");
    let method = req
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("GET")
        .to_ascii_uppercase();
    // Skip static subresources (images, fonts, stylesheets) unless they carry a body or non-GET verb.
    let interesting_type = matches!(resource_type, "" | "XHR" | "Fetch" | "Document" | "Other");
    let body = req
        .get("postData")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if !interesting_type && method == "GET" && body.is_empty() {
        return None;
    }
    let mut headers = Vec::new();
    if let Some(obj) = req.get("headers").and_then(Value::as_object) {
        for (k, v) in obj {
            let low = k.to_ascii_lowercase();
            if matches!(
                low.as_str(),
                "host" | "content-length" | "connection" | "accept-encoding" | "user-agent"
            ) || low.starts_with("sec-ch-")
                || low.starts_with("sec-fetch-")
            {
                continue;
            }
            if let Some(val) = v.as_str() {
                headers.push((k.clone(), val.to_string()));
            }
        }
    }
    Some(BaseRequest {
        method,
        url: url.to_string(),
        headers,
        body,
        custom_points: Vec::new(),
    })
}

/// Extract rendered links, form actions, and SPA route targets from the active document via CDP.
pub fn collect_dom_links(client: &CdpClient) -> Vec<String> {
    const JS: &str = r#"(() => {
        const urls = new Set();
        for (const a of document.querySelectorAll('a[href], area[href]')) {
            if (a.href) urls.add(a.href);
        }
        for (const f of document.querySelectorAll('form[action]')) {
            if (f.action) urls.add(f.action);
        }
        for (const el of document.querySelectorAll('[data-href], [data-url], [data-route]')) {
            const raw = el.getAttribute('data-href') || el.getAttribute('data-url') || el.getAttribute('data-route');
            if (raw) {
                try { urls.add(new URL(raw, location.href).href); } catch (_) {}
            }
        }
        return Array.from(urls);
    })()"#;
    let Ok(val) = client.eval_value(JS) else {
        return Vec::new();
    };
    val.as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// Install a small page bootstrap observer before document scripts execute so message listeners
/// registered via `window.addEventListener('message', ...)` can be audited for origin checks.
fn install_runtime_observer(client: &CdpClient) {
    const OBSERVER_JS: &str = r#"(() => {
        if (window.__fpObs) return;
        const obs = { messageHandlers: [] };
        const origAdd = EventTarget.prototype.addEventListener;
        EventTarget.prototype.addEventListener = function(type, fn, opts) {
            if (type === 'message' && typeof fn === 'function') {
                try { obs.messageHandlers.push(String(fn)); } catch (_) {}
            }
            return origAdd.call(this, type, fn, opts);
        };
        Object.defineProperty(window, '__fpObs', { value: obs, configurable: false, enumerable: false });
    })()"#;
    let _ = client.call(
        "Page.addScriptToEvaluateOnNewDocument",
        json!({ "source": OBSERVER_JS }),
    );
}

/// Inspect the rendered DOM and recorded runtime listener telemetry on `page_url`.
fn collect_runtime_findings(client: &CdpClient, page_url: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let (host, path) = crate::http::split_url(page_url);

    // 1. Check whether any registered `message` listener omits `event.origin` validation.
    let msg_js = r#"(() => {
        const list = (window.__fpObs && window.__fpObs.messageHandlers) ? window.__fpObs.messageHandlers.slice() : [];
        if (typeof window.onmessage === 'function') {
            try { list.push(String(window.onmessage)); } catch (_) {}
        }
        return list;
    })()"#;
    if let Ok(Value::Array(handlers)) = client.eval_value(msg_js) {
        for h in handlers {
            if let Some(src) = h.as_str() {
                if !src.contains("origin") {
                    let mut f = Finding::new(
                        POSTMESSAGE_NO_ORIGIN,
                        Confidence::Firm,
                        &host,
                        &path,
                        "Runtime CDP observation recorded a window 'message' event listener whose handler does not reference event.origin.",
                    );
                    f.remediation = "Verify event.origin against an explicit allow-list of trusted origins before processing message data.".into();
                    f.point = "window message listener".into();
                    f.response = src.chars().take(400).collect();
                    findings.push(f);
                    break;
                }
            }
        }
    }

    // 2. Check for client-side scripts that copy URL query/hash values into HTML rendering sinks
    //    or copy query keys onto Object.prototype on the rendered document.
    if let Ok(Value::String(html)) = client.eval_value("document.documentElement ? document.documentElement.outerHTML : ''") {
        let lower = html.to_ascii_lowercase();
        let has_url_source = lower.contains("location.hash")
            || lower.contains("location.search")
            || lower.contains("urlsearchparams");
        let has_html_sink = lower.contains("innerhtml")
            || lower.contains("outerhtml")
            || lower.contains("document.write");
        if has_url_source && has_html_sink {
            let mut f = Finding::new(
                DOM_XSS_SINK,
                Confidence::Tentative,
                &host,
                &path,
                "Rendered SPA document combines URL parameters/hash input with an HTML rendering sink (innerHTML/document.write).",
            );
            f.remediation = "Render untrusted strings with textContent or a strict HTML sanitizer instead of raw HTML assignment.".into();
            f.point = "rendered DOM script".into();
            findings.push(f);
        }
    }

    // 3. Check if any enumerable property was unexpectedly added to Object.prototype during page load.
    if let Ok(Value::Array(keys)) = client.eval_value("Object.keys(Object.prototype)") {
        if !keys.is_empty() {
            let names: Vec<&str> = keys.iter().filter_map(Value::as_str).collect();
            let mut f = Finding::new(
                PROTOTYPE_POLLUTION,
                Confidence::Firm,
                &host,
                &path,
                &format!(
                    "Runtime CDP observation detected enumerable properties added to Object.prototype during page execution: {}.",
                    names.join(", ")
                ),
            );
            f.remediation = "Reject __proto__, constructor, and prototype keys when merging user-controlled objects or query parameters.".into();
            f.point = "Object.prototype".into();
            findings.push(f);
        }
    }

    findings
}

/// Crawl an application using an already-connected [`CdpClient`].
///
/// Enables `Page`, `Network`, and `Runtime`, injects any initial cookies, replays optional
/// [`BrowserLoginStep`]s, visits in-scope pages up to `config.max_pages`, captures XHR/fetch
/// requests from `Network.requestWillBeSent`, extracts rendered links, and collects post-crawl
/// browser cookies and runtime DOM findings.
pub fn crawl_with_client(
    client: &CdpClient,
    start_url: &str,
    config: &CdpCrawlConfig,
    in_scope: &dyn Fn(&str) -> bool,
    stop: &AtomicBool,
) -> Result<CdpCrawlOutcome, String> {
    let mut outcome = CdpCrawlOutcome::default();
    client.call("Page.enable", json!({}))?;
    client.call("Network.enable", json!({}))?;
    client.call("Runtime.enable", json!({}))?;

    if config.verify_runtime_dom {
        install_runtime_observer(client);
    }
    if !config.initial_cookies.is_empty() {
        inject_cookies(client, start_url, &config.initial_cookies);
    }
    if !config.login_steps.is_empty() {
        match replay_browser_login(client, &config.login_steps, stop) {
            Ok(()) => outcome.logged_in = true,
            Err(err) => outcome.notes.push(err),
        }
    } else if let Some(login) = config.form_login.as_ref().filter(|l| l.is_set()) {
        if !login.login_url.trim().is_empty() && !stop.load(Ordering::Relaxed) {
            let login_url = crate::scan::resolve_login_url(start_url, &login.login_url);
            let _ = client.drain_events();
            if let Err(err) = client.call("Page.navigate", json!({ "url": login_url })) {
                outcome.notes.push(format!("Browser login navigation failed for {login_url}: {err}"));
            } else {
                let _ = client.wait_for_event("Page.loadEventFired", Duration::from_secs(8), stop);
                if config.settle_ms > 0 && !stop.load(Ordering::Relaxed) {
                    let settle_end = Instant::now() + Duration::from_millis(config.settle_ms);
                    while Instant::now() < settle_end && !stop.load(Ordering::Relaxed) {
                        let rem = settle_end.saturating_duration_since(Instant::now());
                        std::thread::sleep(rem.min(Duration::from_millis(50)));
                    }
                }
                match try_auto_form_login(client, login, config.settle_ms, stop) {
                    Ok(true) => outcome.logged_in = true,
                    Ok(false) => outcome.notes.push(format!("Browser crawl found no password form at {login_url}.")),
                    Err(err) => outcome.notes.push(format!("Browser auto-login failed at {login_url}: {err}")),
                }
            }
        }
    }

    let start_origin = crate::scan::origin_of_url(start_url);
    let mut queue = VecDeque::from([start_url.to_string()]);
    let mut seen = HashSet::from([start_url.to_string()]);
    let mut req_sigs = HashSet::new();
    let max_pages = config.max_pages.max(1);
    let mut auto_login_attempted = outcome.logged_in;

    let mut ingest_events = |events: Vec<CdpEvent>, outcome: &mut CdpCrawlOutcome| {
        for ev in events {
            if let Some(req) = request_from_cdp_event(&ev) {
                let allowed = in_scope(&req.url)
                    && (start_origin.is_none() || crate::scan::origin_of_url(&req.url) == start_origin || in_scope(&req.url));
                if allowed && req_sigs.insert(req.signature()) {
                    outcome.captured_requests.push(req);
                }
            }
        }
    };

    while let Some(url) = queue.pop_front() {
        if stop.load(Ordering::Relaxed) || outcome.visited_pages.len() >= max_pages {
            break;
        }
        let _ = client.drain_events();
        if let Err(err) = client.call("Page.navigate", json!({ "url": url })) {
            outcome.notes.push(format!("Browser navigation failed for {url}: {err}"));
            continue;
        }
        let mut events = client.wait_for_event("Page.loadEventFired", Duration::from_secs(8), stop);
        if config.settle_ms > 0 && !stop.load(Ordering::Relaxed) {
            let settle_end = Instant::now() + Duration::from_millis(config.settle_ms);
            while Instant::now() < settle_end && !stop.load(Ordering::Relaxed) {
                let rem = settle_end.saturating_duration_since(Instant::now());
                std::thread::sleep(rem.min(Duration::from_millis(50)));
            }
        }
        events.extend(client.drain_events());
        ingest_events(events, &mut outcome);
        outcome.visited_pages.push(url.clone());

        if !auto_login_attempted && config.login_steps.is_empty() && !stop.load(Ordering::Relaxed) {
            if let Some(login) = config.form_login.as_ref().filter(|l| l.is_set()) {
                match try_auto_form_login(client, login, config.settle_ms, stop) {
                    Ok(true) => {
                        auto_login_attempted = true;
                        outcome.logged_in = true;
                        ingest_events(client.drain_events(), &mut outcome);
                        seen.clear();
                        seen.insert(start_url.to_string());
                        queue.clear();
                        queue.push_back(start_url.to_string());
                        continue;
                    }
                    Ok(false) => {}
                    Err(err) => {
                        auto_login_attempted = true;
                        outcome.notes.push(format!("Browser auto-login failed on {url}: {err}"));
                    }
                }
            }
        }

        if config.verify_runtime_dom && !stop.load(Ordering::Relaxed) {
            outcome.findings.extend(collect_runtime_findings(client, &url));
        }

        for link in collect_dom_links(client) {
            let clean = link.split('#').next().unwrap_or(&link).to_string();
            if clean.is_empty() || (!clean.starts_with("http://") && !clean.starts_with("https://")) {
                continue;
            }
            if !in_scope(&clean) {
                continue;
            }
            if !outcome.discovered_urls.contains(&clean) {
                outcome.discovered_urls.push(clean.clone());
            }
            if seen.insert(clean.clone()) && outcome.visited_pages.len() + queue.len() < max_pages * 3 {
                queue.push_back(clean);
            }
        }
    }

    let cookie_urls: Vec<String> = if outcome.visited_pages.is_empty() {
        vec![start_url.to_string()]
    } else {
        outcome.visited_pages.iter().take(4).cloned().collect()
    };
    outcome.cookies = extract_cookies(client, &cookie_urls);
    outcome.findings = crate::scan::consolidate(outcome.findings);
    Ok(outcome)
}

/// Launch headless Chromium, run [`crawl_with_client`], and shut the browser down cleanly.
pub fn crawl_spa(
    start_url: &str,
    config: &CdpCrawlConfig,
    in_scope: &dyn Fn(&str) -> bool,
    stop: &AtomicBool,
) -> Result<CdpCrawlOutcome, String> {
    let bin = (!config.browser_binary.trim().is_empty()).then_some(config.browser_binary.as_str());
    let browser = HeadlessBrowser::launch(bin, &config.extra_args, config.command_timeout)?;
    let client = CdpClient::connect(&browser.ws_url, config.command_timeout)?;
    let res = crawl_with_client(&client, start_url, config, in_scope, stop);
    client.close();
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::websocket::{accept_key, encode, next_frame};
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn cookie_header_round_trip() {
        let parsed = parse_cookie_header("sid=abc123; theme=dark; sid=dup");
        assert_eq!(parsed.len(), 3);
        let formatted = format_cookie_header(&parsed);
        assert_eq!(formatted, "sid=abc123; theme=dark");
    }

    #[test]
    fn browser_login_step_json_round_trip() {
        let json_src = r##"[
            {"action": "navigate", "url": "http://127.0.0.1/login"},
            {"action": "fill", "selector": "#user", "value": "alice"},
            {"action": "click", "selector": "button[type=submit]"},
            {"action": "wait_for_selector", "selector": "#dashboard"},
            {"action": "wait_ms", "ms": 50}
        ]"##;
        let steps: Vec<BrowserLoginStep> = serde_json::from_str(json_src).unwrap();
        assert_eq!(steps.len(), 5);
        assert_eq!(
            steps[3],
            BrowserLoginStep::WaitForSelector { selector: "#dashboard".into(), timeout_ms: 5000 }
        );
    }

    #[test]
    fn cdp_network_event_extracts_xhr_and_skips_images() {
        let xhr = CdpEvent {
            method: "Network.requestWillBeSent".into(),
            params: json!({
                "type": "Fetch",
                "request": {
                    "url": "https://app.example/api/orders",
                    "method": "POST",
                    "headers": {
                        "Content-Type": "application/json",
                        "Authorization": "Bearer tok",
                        "Sec-Fetch-Mode": "cors"
                    },
                    "postData": "{\"item\":42}"
                }
            }),
        };
        let req = request_from_cdp_event(&xhr).expect("fetch request should be captured");
        assert_eq!(req.method, "POST");
        assert_eq!(req.url, "https://app.example/api/orders");
        assert_eq!(req.body, "{\"item\":42}");
        assert!(req.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("authorization")));
        assert!(!req.headers.iter().any(|(k, _)| k.to_ascii_lowercase().starts_with("sec-fetch-")));

        let img = CdpEvent {
            method: "Network.requestWillBeSent".into(),
            params: json!({
                "type": "Image",
                "request": { "url": "https://app.example/logo.png", "method": "GET", "headers": {} }
            }),
        };
        assert!(request_from_cdp_event(&img).is_none());
    }

    #[test]
    fn mock_cdp_server_crawl_login_cookies_and_runtime_findings() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
            let mut req = Vec::new();
            let mut tmp = [0u8; 2048];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = sock.read(&mut tmp).unwrap();
                if n == 0 {
                    return;
                }
                req.extend_from_slice(&tmp[..n]);
            }
            let req_s = String::from_utf8_lossy(&req);
            let key = req_s
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim().eq_ignore_ascii_case("sec-websocket-key").then(|| v.trim().to_string())
                })
                .unwrap();
            let handshake = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                accept_key(&key)
            );
            sock.write_all(handshake.as_bytes()).unwrap();

            let mut buf = Vec::new();
            let mut current_url = String::new();
            let mut set_cookies = Vec::<(String, String)>::new();
            let mut login_clicked = false;
            loop {
                match sock.read(&mut tmp) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                }
                while let Ok(Some((frame, used))) = next_frame(&buf) {
                    buf.drain(..used);
                    if frame.opcode == Opcode::Close {
                        let _ = sock.write_all(&encode(Opcode::Close, &[], None));
                        return;
                    }
                    if frame.opcode != Opcode::Text {
                        continue;
                    }
                    let msg: Value = serde_json::from_slice(&frame.payload).unwrap();
                    let id = msg.get("id").and_then(Value::as_u64).unwrap_or(0);
                    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
                    let params = msg.get("params").cloned().unwrap_or(Value::Null);

                    let mut send_json = |v: Value| {
                        let s = v.to_string();
                        let _ = sock.write_all(&encode(Opcode::Text, s.as_bytes(), None));
                    };

                    match method {
                        "Network.setCookie" => {
                            let n = params.get("name").and_then(Value::as_str).unwrap_or("").to_string();
                            let v = params.get("value").and_then(Value::as_str).unwrap_or("").to_string();
                            set_cookies.push((n, v));
                            send_json(json!({ "id": id, "result": { "success": true } }));
                        }
                        "Page.navigate" => {
                            current_url = params.get("url").and_then(Value::as_str).unwrap_or("").to_string();
                            send_json(json!({ "id": id, "result": { "frameId": "main" } }));
                            if current_url.ends_with("/app") {
                                send_json(json!({
                                    "method": "Network.requestWillBeSent",
                                    "params": {
                                        "type": "Fetch",
                                        "request": {
                                            "url": "http://127.0.0.1:9999/api/profile?role=user",
                                            "method": "POST",
                                            "headers": { "Content-Type": "application/json" },
                                            "postData": "{\"name\":\"alice\"}"
                                        }
                                    }
                                }));
                            }
                            send_json(json!({ "method": "Page.loadEventFired", "params": { "timestamp": 1.0 } }));
                        }
                        "Runtime.evaluate" => {
                            let expr = params.get("expression").and_then(Value::as_str).unwrap_or("");
                            let value = if expr.contains("el.click()") {
                                login_clicked = true;
                                json!(true)
                            } else if expr.contains("el.focus()") || expr.starts_with("Boolean(document.querySelector") {
                                json!(true)
                            } else if expr.contains("messageHandlers") {
                                json!(["function(e) { console.log(e.data); }"])
                            } else if expr.contains("outerHTML") {
                                json!("<html><body><script>document.body.innerHTML = location.hash;</script></body></html>")
                            } else if expr.contains("Object.keys(Object.prototype)") {
                                json!([])
                            } else if expr.contains("querySelectorAll('a[href]") {
                                if current_url.ends_with("/app") {
                                    json!([
                                        "http://127.0.0.1:9999/settings",
                                        "https://external.example/off-scope"
                                    ])
                                } else {
                                    json!([])
                                }
                            } else {
                                Value::Null
                            };
                            send_json(json!({ "id": id, "result": { "result": { "value": value } } }));
                        }
                        "Network.getCookies" => {
                            let mut cookies: Vec<Value> = set_cookies
                                .iter()
                                .map(|(n, v)| json!({ "name": n, "value": v }))
                                .collect();
                            if login_clicked {
                                cookies.push(json!({ "name": "auth_session", "value": "tok_xyz" }));
                            }
                            send_json(json!({ "id": id, "result": { "cookies": cookies } }));
                        }
                        _ => {
                            send_json(json!({ "id": id, "result": {} }));
                        }
                    }
                }
            }
        });

        let client = CdpClient::connect(&format!("ws://127.0.0.1:{port}/devtools/page/1"), Duration::from_secs(4)).unwrap();
        let cfg = CdpCrawlConfig {
            max_pages: 5,
            settle_ms: 10,
            initial_cookies: vec![("seed".into(), "1".into())],
            login_steps: vec![
                BrowserLoginStep::Navigate { url: "http://127.0.0.1:9999/login".into() },
                BrowserLoginStep::Fill { selector: "#u".into(), value: "alice".into() },
                BrowserLoginStep::Click { selector: "#submit".into() },
                BrowserLoginStep::WaitForSelector { selector: "#ok".into(), timeout_ms: 500 },
                BrowserLoginStep::WaitMs { ms: 5 },
            ],
            verify_runtime_dom: true,
            ..Default::default()
        };
        let stop = AtomicBool::new(false);
        let outcome = crawl_with_client(
            &client,
            "http://127.0.0.1:9999/app",
            &cfg,
            &|u| u.starts_with("http://127.0.0.1:9999/"),
            &stop,
        )
        .unwrap();
        client.close();
        let _ = srv.join();

        assert_eq!(outcome.visited_pages, vec!["http://127.0.0.1:9999/app", "http://127.0.0.1:9999/settings"]);
        assert_eq!(outcome.discovered_urls, vec!["http://127.0.0.1:9999/settings"]);
        assert_eq!(outcome.captured_requests.len(), 1);
        assert_eq!(outcome.captured_requests[0].method, "POST");
        assert_eq!(outcome.captured_requests[0].url, "http://127.0.0.1:9999/api/profile?role=user");
        assert!(outcome.cookies.iter().any(|(k, v)| k == "seed" && v == "1"));
        assert!(outcome.cookies.iter().any(|(k, v)| k == "auth_session" && v == "tok_xyz"));
        assert!(outcome.findings.iter().any(|f| f.cwe == POSTMESSAGE_NO_ORIGIN.0));
        assert!(outcome.findings.iter().any(|f| f.cwe == DOM_XSS_SINK.0));
    }

    #[test]
    fn live_headless_chromium_crawls_spa_when_available() {
        if crate::browser::find_chromium(None).is_none() {
            return;
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let done = Arc::new(AtomicBool::new(false));
        let done_srv = Arc::clone(&done);
        let srv = std::thread::spawn(move || {
            let _ = listener.set_nonblocking(true);
            while !done_srv.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 4096];
                        let n = sock.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let path = req
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("/");
                        let (ct, body) = match path {
                            "/api/items" => ("application/json", r#"{"items":["alpha","beta"]}"#),
                            "/details" => ("text/html; charset=utf-8", "<html><body><h1>Details</h1></body></html>"),
                            _ => (
                                "text/html; charset=utf-8",
                                r#"<!doctype html><html><body>
                                <div id="root"></div>
                                <script>
                                  document.cookie = "spa_sid=live123; Path=/";
                                  window.addEventListener('message', function(ev) { console.log(ev.data); });
                                  const a = document.createElement('a');
                                  a.href = '/details';
                                  a.textContent = 'Details';
                                  document.getElementById('root').appendChild(a);
                                  fetch('/api/items', {
                                    method: 'POST',
                                    headers: {'Content-Type': 'application/json'},
                                    body: JSON.stringify({page: 1})
                                  });
                                </script>
                                </body></html>"#,
                            ),
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(15));
                    }
                    Err(_) => break,
                }
            }
        });

        let base = format!("http://127.0.0.1:{port}/");
        let cfg = CdpCrawlConfig {
            max_pages: 4,
            settle_ms: 400,
            command_timeout: Duration::from_secs(25),
            verify_runtime_dom: true,
            ..Default::default()
        };
        let stop = AtomicBool::new(false);
        let outcome = crawl_spa(&base, &cfg, &|u| u.starts_with(&base), &stop);
        done.store(true, Ordering::Relaxed);
        let _ = srv.join();

        let outcome = outcome.expect("headless Chromium SPA crawl should succeed");
        assert!(
            outcome.discovered_urls.iter().any(|u| u.ends_with("/details")),
            "expected JS-rendered /details link, got {:?}",
            outcome.discovered_urls
        );
        assert!(
            outcome.captured_requests.iter().any(|r| r.method == "POST" && r.url.ends_with("/api/items")),
            "expected captured fetch POST /api/items, got {:?}",
            outcome.captured_requests
        );
        assert!(
            outcome.cookies.iter().any(|(k, v)| k == "spa_sid" && v == "live123"),
            "expected JS cookie spa_sid=live123, got {:?}",
            outcome.cookies
        );
        assert!(
            outcome.findings.iter().any(|f| f.cwe == POSTMESSAGE_NO_ORIGIN.0),
            "expected postMessage runtime finding, got {:?}",
            outcome.findings
        );
    }

    #[test]
    fn auto_form_login_script_escapes_credentials_and_targets_password_field() {
        let js = auto_form_login_script("alice\"'\n", "p@ss\\word");
        assert!(js.contains("input[type=\"password\"]"));
        assert!(js.contains("HTMLInputElement.prototype"));
        assert!(js.contains(r#""alice\"'\n""#));
        assert!(js.contains(r#""p@ss\\word""#));
    }

    #[test]
    fn crawl_with_client_auto_form_login_over_mock_cdp() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
            let mut req = Vec::new();
            let mut tmp = [0u8; 2048];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = sock.read(&mut tmp).unwrap();
                if n == 0 {
                    return;
                }
                req.extend_from_slice(&tmp[..n]);
            }
            let req_s = String::from_utf8_lossy(&req);
            let key = req_s
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim().eq_ignore_ascii_case("sec-websocket-key").then(|| v.trim().to_string())
                })
                .unwrap();
            let handshake = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                accept_key(&key)
            );
            sock.write_all(handshake.as_bytes()).unwrap();

            let mut buf = Vec::new();
            let mut current_url = String::new();
            let mut auto_submitted = false;
            loop {
                match sock.read(&mut tmp) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                }
                while let Ok(Some((frame, used))) = next_frame(&buf) {
                    buf.drain(..used);
                    if frame.opcode == Opcode::Close {
                        let _ = sock.write_all(&encode(Opcode::Close, &[], None));
                        return;
                    }
                    if frame.opcode != Opcode::Text {
                        continue;
                    }
                    let msg: Value = serde_json::from_slice(&frame.payload).unwrap();
                    let id = msg.get("id").and_then(Value::as_u64).unwrap_or(0);
                    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
                    let params = msg.get("params").cloned().unwrap_or(Value::Null);
                    let mut send_json = |v: Value| {
                        let s = v.to_string();
                        let _ = sock.write_all(&encode(Opcode::Text, s.as_bytes(), None));
                    };
                    match method {
                        "Page.navigate" => {
                            current_url = params.get("url").and_then(Value::as_str).unwrap_or("").to_string();
                            send_json(json!({ "id": id, "result": { "frameId": "f1" } }));
                            send_json(json!({ "method": "Page.loadEventFired", "params": { "timestamp": 1.0 } }));
                        }
                        "Runtime.evaluate" => {
                            let expr = params.get("expression").and_then(Value::as_str).unwrap_or("");
                            if expr.contains("input[type=\"password\"]") && current_url.ends_with("/spa-login") {
                                assert!(expr.contains("\"spa-user\"") && expr.contains("\"spa-pass\""));
                                auto_submitted = true;
                                send_json(json!({ "id": id, "result": { "result": { "value": true } } }));
                                send_json(json!({ "method": "Page.loadEventFired", "params": { "timestamp": 2.0 } }));
                            } else {
                                send_json(json!({ "id": id, "result": { "result": { "value": [] } } }));
                            }
                        }
                        "Network.getCookies" => {
                            let cookies = if auto_submitted {
                                vec![json!({ "name": "spa_auth", "value": "ok_789" })]
                            } else {
                                Vec::new()
                            };
                            send_json(json!({ "id": id, "result": { "cookies": cookies } }));
                        }
                        _ => send_json(json!({ "id": id, "result": {} })),
                    }
                }
            }
        });

        let client = CdpClient::connect(&format!("ws://127.0.0.1:{port}/devtools/page/1"), Duration::from_secs(4)).unwrap();
        let cfg = CdpCrawlConfig {
            max_pages: 3,
            settle_ms: 10,
            verify_runtime_dom: false,
            form_login: Some(crate::scan::Login {
                username: "spa-user".into(),
                password: "spa-pass".into(),
                login_url: "http://127.0.0.1:9999/spa-login".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let stop = AtomicBool::new(false);
        let outcome = crawl_with_client(
            &client,
            "http://127.0.0.1:9999/dashboard",
            &cfg,
            &|u| u.starts_with("http://127.0.0.1:9999/"),
            &stop,
        )
        .unwrap();
        client.close();
        let _ = srv.join();

        assert!(outcome.logged_in, "expected CDP auto form login to succeed");
        assert!(outcome.cookies.iter().any(|(k, v)| k == "spa_auth" && v == "ok_789"));
        assert_eq!(outcome.visited_pages, vec!["http://127.0.0.1:9999/dashboard"]);
    }
}
