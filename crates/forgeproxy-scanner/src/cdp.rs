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
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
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
    WaitForUrl { pattern: String, #[serde(default = "default_wait_ms")] timeout_ms: u64 },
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
    /// Upstream proxy configuration propagated to headless Chromium (`--proxy-server`).
    pub upstream: crate::upstream::UpstreamProxyConfig,
    /// Whether headless Chromium should verify TLS certificates; when `false`, passes
    /// `--ignore-certificate-errors` so self-signed HTTPS targets can be crawled.
    pub verify_tls: bool,
    /// Optional pause flag shared with the parent scan; checked between steps and navigations.
    pub pause: Option<Arc<AtomicBool>>,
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
            upstream: crate::upstream::UpstreamProxyConfig::default(),
            verify_tls: false,
            pause: None,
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
        let never_stop = AtomicBool::new(false);
        Self::connect_with_stop(ws_url, timeout, &never_stop)
    }

    /// Connect to a CDP WebSocket target URL, aborting promptly if `stop` is raised.
    pub fn connect_with_stop(ws_url: &str, timeout: Duration, stop: &AtomicBool) -> Result<Self, String> {
        if stop.load(Ordering::Relaxed) {
            return Err("CDP WebSocket connect cancelled".into());
        }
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
        let mut opts = crate::http::SendOptions { timeout, ..Default::default() };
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
                if stop.load(Ordering::Relaxed) {
                    handle.close();
                    return Err("CDP WebSocket connect cancelled".into());
                }
                let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                    handle.close();
                    return Err("Timed out waiting for CDP WebSocket handshake".into());
                };
                let step = rem.min(Duration::from_millis(50));
                let (g, _) = cv.wait_timeout(guard, step).unwrap_or_else(|e| e.into_inner());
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
        let never_stop = AtomicBool::new(false);
        self.call_with_stop(method, params, &never_stop)
    }

    /// Send a CDP method call and wait for its matching JSON-RPC result, waking within 50 ms if
    /// `stop` is raised so cancelled scans never block for the full RPC timeout.
    pub fn call_with_stop(&self, method: &str, params: Value, stop: &AtomicBool) -> Result<Value, String> {
        if stop.load(Ordering::Relaxed) {
            return Err(format!("CDP command {method} cancelled"));
        }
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
            if stop.load(Ordering::Relaxed) {
                return Err(format!("CDP command {method} cancelled"));
            }
            if let Some(reason) = &guard.closed {
                return Err(format!("CDP connection closed while waiting for {method}: {reason}"));
            }
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return Err(format!("CDP command {method} timed out"));
            };
            let step = rem.min(Duration::from_millis(50));
            let (g, _) = cv.wait_timeout(guard, step).unwrap_or_else(|e| e.into_inner());
            guard = g;
        }
    }

    /// Evaluate a JavaScript expression in the active page and return its JSON value.
    pub fn eval_value(&self, expression: &str) -> Result<Value, String> {
        let never_stop = AtomicBool::new(false);
        self.eval_value_with_stop(expression, &never_stop)
    }

    /// Evaluate a JavaScript expression in the active page, aborting promptly when `stop` is set.
    pub fn eval_value_with_stop(&self, expression: &str, stop: &AtomicBool) -> Result<Value, String> {
        let res = self.call_with_stop(
            "Runtime.evaluate",
            json!({
                "expression": expression,
                "returnByValue": true,
                "awaitPromise": true,
            }),
            stop,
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

#[cfg(windows)]
mod win_job {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;

    type Handle = *mut c_void;

    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

    #[repr(C)]
    #[derive(Default)]
    struct JobObjectBasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    #[derive(Default)]
    struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(security_attributes: *mut c_void, name: *const u16) -> Handle;
        fn SetInformationJobObject(
            job: Handle,
            info_class: u32,
            info: *const c_void,
            info_len: u32,
        ) -> i32;
        fn AssignProcessToJobObject(job: Handle, process: Handle) -> i32;
        fn TerminateJobObject(job: Handle, exit_code: u32) -> i32;
        fn CloseHandle(object: Handle) -> i32;
    }

    pub(super) struct JobGuard(Handle);

    // SAFETY: Win32 job object handles are kernel handles safe to move across threads.
    unsafe impl Send for JobGuard {}

    impl JobGuard {
        pub(super) fn attach(child: &Child) -> Option<Self> {
            // SAFETY: Creating an unnamed job object with null security attributes is valid.
            let job = unsafe { CreateJobObjectW(std::ptr::null_mut(), std::ptr::null()) };
            if job.is_null() {
                return None;
            }
            let mut info = JobObjectExtendedLimitInformation::default();
            info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            // SAFETY: `job` is a valid handle and `info` matches `JOBOBJECT_EXTENDED_LIMIT_INFORMATION`.
            let ok_set = unsafe {
                SetInformationJobObject(
                    job,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    (&info as *const JobObjectExtendedLimitInformation).cast::<c_void>(),
                    std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
                )
            };
            if ok_set == 0 {
                // SAFETY: `job` is a valid handle returned by `CreateJobObjectW`.
                unsafe { CloseHandle(job) };
                return None;
            }
            let proc_handle = child.as_raw_handle();
            // SAFETY: Both `job` and `proc_handle` are valid kernel handles for the live child.
            let ok_assign = unsafe { AssignProcessToJobObject(job, proc_handle) };
            if ok_assign == 0 {
                // SAFETY: `job` is a valid handle returned by `CreateJobObjectW`.
                unsafe { CloseHandle(job) };
                return None;
            }
            Some(Self(job))
        }

        pub(super) fn terminate(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is a valid job handle owned by this guard.
                unsafe {
                    TerminateJobObject(self.0, 1);
                    CloseHandle(self.0);
                }
                self.0 = std::ptr::null_mut();
            }
        }
    }

    impl Drop for JobGuard {
        fn drop(&mut self) {
            self.terminate();
        }
    }
}

#[cfg(unix)]
fn kill_process_group(pid: u32) {
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    const SIGKILL: i32 = 9;
    if pid > 0 && pid <= i32::MAX as u32 {
        // SAFETY: `pid` is the positive process-group leader created via `CommandExt::process_group(0)`,
        // so `-pid` targets only this spawned browser's process group.
        unsafe {
            let _ = kill(-(pid as i32), SIGKILL);
        }
    }
}

fn configure_browser_process_group(cmd: &mut Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    #[cfg(not(unix))]
    {
        let _ = cmd;
    }
}

fn remove_dir_with_retries(dir: &std::path::Path) {
    for attempt in 0..5 {
        match std::fs::remove_dir_all(dir) {
            Ok(()) => return,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(_) if attempt < 4 => std::thread::sleep(Duration::from_millis(40)),
            Err(_) => return,
        }
    }
}

fn is_loopback_host(host: &str) -> bool {
    let bare = host.trim().trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
    matches!(bare.as_str(), "localhost" | "127.0.0.1" | "::1")
}

/// Build Chromium network/TLS flags (`--proxy-server`, `--proxy-bypass-list`,
/// `--ignore-certificate-errors`) from the scan's upstream proxy and TLS verification settings,
/// respecting any explicit overrides already present in `extra_tokens`.
pub fn browser_network_args(
    upstream: &crate::upstream::UpstreamProxyConfig,
    verify_tls: bool,
    start_url: Option<&str>,
    extra_tokens: &[String],
) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let has_flag = |flag: &str| {
        extra_tokens
            .iter()
            .any(|t| t == flag || t.starts_with(&format!("{flag}=")))
    };

    if !verify_tls && !has_flag("--ignore-certificate-errors") {
        out.push("--ignore-certificate-errors".to_string());
    }

    let start_host = start_url.and_then(|u| {
        crate::scan::origin_of_url(u)
            .map(|(_, host, _)| host)
            .filter(|h| !h.is_empty())
    });
    let route = match start_host.as_deref() {
        Some(h) => upstream.route_for(h)?,
        None => upstream.route()?,
    };
    if let Some(r) = route {
        if !has_flag("--proxy-server") {
            let scheme = match r.kind {
                crate::upstream::UpstreamProxyType::HttpConnect => Some("http"),
                crate::upstream::UpstreamProxyType::Socks5 => Some("socks5"),
                crate::upstream::UpstreamProxyType::Direct => None,
            };
            if let Some(scheme) = scheme {
                let host = if r.host.contains(':') && !r.host.starts_with('[') {
                    format!("[{}]", r.host)
                } else {
                    r.host.clone()
                };
                out.push(format!("--proxy-server={scheme}://{host}:{}", r.port));
            }
        }
        if !has_flag("--proxy-bypass-list") {
            let mut bypass: Vec<String> = upstream
                .rules
                .iter()
                .filter(|rule| rule.enabled && rule.proxy_type == crate::upstream::UpstreamProxyType::Direct)
                .map(|rule| rule.destination.trim().to_string())
                .filter(|d| !d.is_empty())
                .collect();
            if start_host.as_deref().is_some_and(is_loopback_host) {
                // Tell Chromium not to silently bypass loopback when the operator explicitly
                // routed a loopback target through an upstream proxy.
                bypass.push("<-loopback>".to_string());
            }
            if !bypass.is_empty() {
                out.push(format!("--proxy-bypass-list={}", bypass.join(";")));
            }
        }
    }

    Ok(out)
}

/// Launch mode for [`CdpBrowser`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CdpLaunchMode {
    /// Headless Chromium for automated crawls and replay.
    Headless,
    /// Visible isolated Chromium window for interactive user sign-in (SSO / MFA / WebAuthn).
    Visible { start_url: String },
}

/// Build the Chromium CLI argument list for the given [`CdpLaunchMode`], profile directory,
/// loopback remote-debugging port, sandbox toggle, and extra flags.
pub fn build_browser_launch_args(
    mode: &CdpLaunchMode,
    profile_dir: &std::path::Path,
    port: u16,
    no_sandbox: bool,
    extra_tokens: &[String],
) -> Vec<String> {
    let mut args = match mode {
        CdpLaunchMode::Headless => vec![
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
        ],
        CdpLaunchMode::Visible { .. } => vec![
            "--new-window".to_string(),
            "--window-size=1100,800".to_string(),
            "--disable-dev-shm-usage".to_string(),
            "--no-first-run".to_string(),
            "--no-default-browser-check".to_string(),
            "--disable-sync".to_string(),
            "--disable-extensions".to_string(),
            "--disable-features=Translate,OptimizationHints".to_string(),
        ],
    };
    args.push("--remote-debugging-address=127.0.0.1".to_string());
    args.push(format!("--remote-debugging-port={port}"));
    args.push("--remote-allow-origins=*".to_string());
    args.push(format!("--user-data-dir={}", profile_dir.display()));
    if no_sandbox {
        args.push("--no-sandbox".to_string());
    }
    args.extend(extra_tokens.iter().cloned());
    let target_url = match mode {
        CdpLaunchMode::Headless => "about:blank",
        CdpLaunchMode::Visible { start_url } => {
            let trimmed = start_url.trim();
            if trimmed.is_empty() { "about:blank" } else { trimmed }
        }
    };
    args.push(target_url.to_string());
    args
}

fn resolve_launch_start_url<'a>(
    mode: &'a CdpLaunchMode,
    explicit_start_url: Option<&'a str>,
) -> Option<&'a str> {
    explicit_start_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| match mode {
            CdpLaunchMode::Headless => None,
            CdpLaunchMode::Visible { start_url } => {
                let s = start_url.trim();
                if s.is_empty() { None } else { Some(s) }
            }
        })
}

/// Managed Chromium process with automatic process-tree teardown and temp profile cleanup.
pub struct CdpBrowser {
    child: Child,
    #[cfg(windows)]
    job: Option<win_job::JobGuard>,
    profile_dir: PathBuf,
    pub ws_url: String,
    port: u16,
}

/// Backward-compatible alias for headless CDP browser launches.
pub type HeadlessBrowser = CdpBrowser;

impl CdpBrowser {
    /// Launch headless Chromium on an ephemeral loopback remote-debugging port.
    ///
    /// Retries once with `--no-sandbox` if the browser exits prematurely (for example,
    /// under Ubuntu 24.04 AppArmor unprivileged user-namespace restrictions or containers).
    pub fn launch(browser_override: Option<&str>, extra_args: &str, timeout: Duration) -> Result<Self, String> {
        let default_upstream = crate::upstream::UpstreamProxyConfig::default();
        Self::launch_with_options(browser_override, extra_args, &default_upstream, false, None, timeout, None)
    }

    /// Launch headless Chromium with upstream proxy, TLS verification, and cancellation support.
    pub fn launch_with_options(
        browser_override: Option<&str>,
        extra_args: &str,
        upstream: &crate::upstream::UpstreamProxyConfig,
        verify_tls: bool,
        start_url: Option<&str>,
        timeout: Duration,
        stop: Option<&AtomicBool>,
    ) -> Result<Self, String> {
        Self::launch_with_mode_and_start_url(
            CdpLaunchMode::Headless,
            browser_override,
            extra_args,
            upstream,
            verify_tls,
            start_url,
            timeout,
            stop,
        )
    }

    /// Launch Chromium in [`CdpLaunchMode::Headless`] or [`CdpLaunchMode::Visible`] mode with
    /// upstream proxy, TLS verification, and cancellation support.
    pub fn launch_with_mode(
        mode: CdpLaunchMode,
        browser_override: Option<&str>,
        extra_args: &str,
        upstream: &crate::upstream::UpstreamProxyConfig,
        verify_tls: bool,
        timeout: Duration,
        stop: Option<&AtomicBool>,
    ) -> Result<Self, String> {
        Self::launch_with_mode_and_start_url(
            mode,
            browser_override,
            extra_args,
            upstream,
            verify_tls,
            None,
            timeout,
            stop,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn launch_with_mode_and_start_url(
        mode: CdpLaunchMode,
        browser_override: Option<&str>,
        extra_args: &str,
        upstream: &crate::upstream::UpstreamProxyConfig,
        verify_tls: bool,
        explicit_start_url: Option<&str>,
        timeout: Duration,
        stop: Option<&AtomicBool>,
    ) -> Result<Self, String> {
        if stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
            return Err("Browser launch cancelled".into());
        }
        let bin = crate::browser::find_chromium(browser_override).ok_or_else(|| {
            "No Chromium-family browser was found on PATH or standard install directories. \
             Install Chromium/Chrome or set its binary path."
                .to_string()
        })?;

        let start_url_ref = resolve_launch_start_url(&mode, explicit_start_url);
        let extra_tokens = crate::tokenize::tokenize(extra_args);
        let net_args = browser_network_args(upstream, verify_tls, start_url_ref, &extra_tokens)?;
        let mut combined_extra = net_args;
        combined_extra.extend(extra_tokens);
        let has_no_sandbox = combined_extra.iter().any(|a| a == "--no-sandbox");
        match Self::launch_with_flags(&bin, &mode, &combined_extra, false, timeout, stop) {
            Ok(me) => Ok(me),
            Err(first_err) if !has_no_sandbox && !stop.is_some_and(|s| s.load(Ordering::Relaxed)) => {
                Self::launch_with_flags(&bin, &mode, &combined_extra, true, timeout, stop)
                    .map_err(|retry_err| format!("{first_err}; retry with --no-sandbox failed: {retry_err}"))
            }
            Err(err) => Err(err),
        }
    }

    fn launch_with_flags(
        bin: &std::path::Path,
        mode: &CdpLaunchMode,
        extra_tokens: &[String],
        no_sandbox: bool,
        timeout: Duration,
        stop: Option<&AtomicBool>,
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

        let args = build_browser_launch_args(mode, &profile_dir, port, no_sandbox, extra_tokens);

        let mut cmd = Command::new(bin);
        cmd.args(&args).stdout(Stdio::null()).stderr(stderr_stdio);
        configure_browser_process_group(&mut cmd);
        let label = match mode {
            CdpLaunchMode::Headless => "headless Chromium",
            CdpLaunchMode::Visible { .. } => "Chromium",
        };
        let child = cmd
            .spawn()
            .map_err(|e| format!("Could not launch {label} ({}): {e}", bin.display()))?;
        #[cfg(windows)]
        let job = win_job::JobGuard::attach(&child);

        let mut me = Self {
            child,
            #[cfg(windows)]
            job,
            profile_dir,
            ws_url: String::new(),
            port,
        };
        match discover_page_ws_url(&mut me.child, port, &stderr_path, !no_sandbox, timeout, stop) {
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

impl Drop for CdpBrowser {
    fn drop(&mut self) {
        #[cfg(unix)]
        kill_process_group(self.child.id());
        #[cfg(windows)]
        if let Some(ref mut job) = self.job {
            job.terminate();
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        remove_dir_with_retries(&self.profile_dir);
    }
}

/// Poll Chromium's local JSON target list until a page WebSocket debugger URL is ready.
fn discover_page_ws_url(
    child: &mut Child,
    port: u16,
    stderr_path: &std::path::Path,
    fail_fast_on_crash: bool,
    timeout: Duration,
    stop: Option<&AtomicBool>,
) -> Result<String, String> {
    let list_url = format!("http://127.0.0.1:{port}/json/list");
    let new_url = format!("http://127.0.0.1:{port}/json/new?about:blank");
    let mut opts = crate::http::SendOptions { timeout: Duration::from_secs(2), ..Default::default() };
    opts.net.upstream = Default::default();
    let agent = crate::http::agent_for_host(false, &opts, "127.0.0.1")?;
    let deadline = Instant::now() + timeout;
    let mut new_tab_attempts = 0u8;
    while Instant::now() < deadline {
        if stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
            return Err("Browser launch cancelled while waiting for DevTools endpoint".into());
        }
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
        #[allow(clippy::result_large_err)]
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
                        #[allow(clippy::result_large_err)]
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
        std::thread::sleep(Duration::from_millis(50));
    }
    Err(format!("Timed out waiting for headless Chromium DevTools endpoint on 127.0.0.1:{port}"))
}

/// Inject `(name, value)` cookies into Chromium for the given page URL before navigating.
pub fn inject_cookies(client: &CdpClient, url: &str, cookies: &[(String, String)]) {
    let never_stop = AtomicBool::new(false);
    inject_cookies_with_stop(client, url, cookies, &never_stop);
}

fn inject_cookies_with_stop(client: &CdpClient, url: &str, cookies: &[(String, String)], stop: &AtomicBool) {
    for (name, value) in cookies {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        if name.trim().is_empty() {
            continue;
        }
        let _ = client.call_with_stop(
            "Network.setCookie",
            json!({
                "name": name,
                "value": value,
                "url": url,
            }),
            stop,
        );
    }
}

/// Auth-like header names recorded by the live interactive sign-in observer.
pub const INTERACTIVE_AUTH_HEADERS: &[&str] = &[
    "authorization",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-access-token",
];

/// One auth-like token discovered in `localStorage` or `sessionStorage`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedStorageToken {
    /// `"localStorage"` or `"sessionStorage"`.
    pub storage: String,
    pub key: String,
    pub value: String,
    pub is_jwt: bool,
}

/// Result of an interactive "Sign in with Browser" capture.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InteractiveAuthCapture {
    pub cookies: Vec<crate::session::CookieEntry>,
    pub storage_tokens: Vec<CapturedStorageToken>,
    /// Most recent observed auth headers per origin: `(origin, header_name, header_value)`.
    pub observed_headers: Vec<(String, String, String)>,
    /// Recorded browser login steps captured during the session when `record_steps` was enabled.
    /// Password inputs are redacted to `{{secret:password}}` and OTP/TOTP inputs to `{{totp}}`.
    pub recorded_steps: Vec<BrowserLoginStep>,
}

impl InteractiveAuthCapture {
    /// True when no cookies, storage tokens, auth headers, or recorded steps were captured.
    pub fn is_empty(&self) -> bool {
        self.cookies.is_empty()
            && self.storage_tokens.is_empty()
            && self.observed_headers.is_empty()
            && self.recorded_steps.is_empty()
    }

    /// Convert selected cookies and headers into [`crate::session_capture::CapturedSessionArtifacts`]
    /// so applying to `SessionManager` / `Overrides.platform_auth` / `UserIdentity` reuses the
    /// shared PR 1 helpers.
    pub fn to_session_artifacts(
        &self,
        target_host: &str,
        scheme_is_https: bool,
        cookies: Vec<crate::session::CookieEntry>,
        selected_headers: &[(String, String)],
    ) -> crate::session_capture::CapturedSessionArtifacts {
        let mut bearer_token: Option<String> = None;
        let mut api_key_headers: Vec<(String, String)> = Vec::new();
        for (name, value) in selected_headers {
            let name = name.trim();
            let value = value.trim();
            if name.is_empty() || value.is_empty() {
                continue;
            }
            if name.eq_ignore_ascii_case("authorization") {
                let low = value.to_ascii_lowercase();
                if let Some(rest) = value.get(7..).filter(|_| low.starts_with("bearer ")) {
                    let tok = rest.trim();
                    if !tok.is_empty() {
                        bearer_token = Some(tok.to_string());
                        continue;
                    }
                }
            }
            if !api_key_headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(name)) {
                api_key_headers.push((name.to_string(), value.to_string()));
            }
        }
        crate::session_capture::CapturedSessionArtifacts {
            host: target_host.trim().to_ascii_lowercase(),
            scheme_is_https,
            path: "/".into(),
            cookies,
            bearer_token,
            basic_auth: None,
            api_key_headers,
        }
    }
}

/// Extract all non-expired browser cookies across all domains/origins via `Network.getAllCookies`
/// (falling back to `Storage.getCookies`), preserving `domain`, `path`, `secure`, and `http_only`.
pub fn extract_all_cookie_entries(
    client: &CdpClient,
    stop: &AtomicBool,
) -> Result<Vec<crate::session::CookieEntry>, String> {
    if stop.load(Ordering::Relaxed) {
        return Err("Cookie extraction cancelled".into());
    }
    let res = match client.call_with_stop("Network.getAllCookies", json!({}), stop) {
        Ok(v) => v,
        Err(_) => client.call_with_stop("Storage.getCookies", json!({}), stop)?,
    };
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);
    let mut out = Vec::new();
    if let Some(arr) = res.get("cookies").and_then(Value::as_array) {
        for c in arr {
            let name = c.get("name").and_then(Value::as_str).unwrap_or("").trim();
            if name.is_empty() {
                continue;
            }
            // Session cookies report `expires: -1` (or omitted/0); skip only past finite expiries.
            if let Some(exp) = c.get("expires").and_then(Value::as_f64) {
                if exp > 0.0 && exp < now_secs {
                    continue;
                }
            }
            let value = c.get("value").and_then(Value::as_str).unwrap_or("").to_string();
            let domain = crate::session::normalize_cookie_domain(
                c.get("domain").and_then(Value::as_str).unwrap_or(""),
            );
            let path = c
                .get("path")
                .and_then(Value::as_str)
                .filter(|p| !p.is_empty())
                .unwrap_or("/")
                .to_string();
            let secure = c.get("secure").and_then(Value::as_bool).unwrap_or(false);
            let http_only = c.get("httpOnly").and_then(Value::as_bool).unwrap_or(false);
            out.push(crate::session::CookieEntry {
                name: name.to_string(),
                value,
                domain,
                path,
                secure,
                http_only,
            });
        }
    }
    Ok(out)
}

const WEB_STORAGE_TOKEN_JS: &str = r#"(function(){
  const re = /token|auth|jwt|session|access|id_token|csrf/i;
  const out = [];
  const check = (storeName, store) => {
    if (!store) return;
    for (let i = 0; i < store.length && out.length < 32; i++) {
      const k = store.key(i);
      if (!k) continue;
      const v = store.getItem(k);
      if (!v || v.length > 8192) continue;
      const parts = v.split('.');
      const isJwt = parts.length === 3 && v.startsWith('eyJ') && parts.every(p => p.length > 0 && /^[A-Za-z0-9_-]+$/.test(p));
      if (isJwt || (re.test(k) && v.length >= 8)) {
        out.push({ storage: storeName, key: k, value: v, is_jwt: isJwt });
      }
    }
  };
  try { check('localStorage', window.localStorage); } catch (_) {}
  try { check('sessionStorage', window.sessionStorage); } catch (_) {}
  return out;
})()"#;

/// Extract auth-like tokens and JWTs from `localStorage` and `sessionStorage` on the active page.
pub fn extract_web_storage_tokens(client: &CdpClient, stop: &AtomicBool) -> Vec<CapturedStorageToken> {
    if stop.load(Ordering::Relaxed) {
        return Vec::new();
    }
    let Ok(val) = client.eval_value_with_stop(WEB_STORAGE_TOKEN_JS, stop) else {
        return Vec::new();
    };
    let Some(arr) = val.as_array() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr.iter().take(32) {
        let storage = item.get("storage").and_then(Value::as_str).unwrap_or("").to_string();
        let key = item.get("key").and_then(Value::as_str).unwrap_or("").to_string();
        let value = item.get("value").and_then(Value::as_str).unwrap_or("").to_string();
        let is_jwt = item.get("is_jwt").and_then(Value::as_bool).unwrap_or(false)
            || crate::codec::is_jwt(&value);
        if !key.is_empty() && !value.is_empty() {
            out.push(CapturedStorageToken {
                storage,
                key,
                value,
                is_jwt,
            });
        }
    }
    out
}

fn origin_string_of_url(url: &str) -> String {
    match crate::scan::origin_of_url(url) {
        Some((scheme, host, port)) => {
            let default_port = (scheme == "https" && port == 443) || (scheme == "http" && port == 80);
            if default_port || port == 0 {
                format!("{scheme}://{host}")
            } else {
                format!("{scheme}://{host}:{port}")
            }
        }
        None => String::new(),
    }
}

/// Inspect drained `Network.requestWillBeSent` events and record the latest
/// [`INTERACTIVE_AUTH_HEADERS`] per origin into `observed`.
/// Returns the number of entries inserted or updated.
pub fn observe_auth_headers_from_events(
    events: &[CdpEvent],
    observed: &mut Vec<(String, String, String)>,
) -> usize {
    let mut touched = 0usize;
    for ev in events {
        if ev.method != "Network.requestWillBeSent" {
            continue;
        }
        let Some(req) = ev.params.get("request") else {
            continue;
        };
        let Some(url) = req.get("url").and_then(Value::as_str) else {
            continue;
        };
        let origin = origin_string_of_url(url);
        if origin.is_empty() {
            continue;
        }
        let Some(headers) = req.get("headers").and_then(Value::as_object) else {
            continue;
        };
        for (k, v) in headers {
            let low = k.trim().to_ascii_lowercase();
            if !INTERACTIVE_AUTH_HEADERS.iter().any(|h| *h == low) {
                continue;
            }
            let Some(val) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                continue;
            };
            if let Some(existing) = observed
                .iter_mut()
                .find(|(o, hk, _)| o == &origin && hk.eq_ignore_ascii_case(k.trim()))
            {
                if existing.2 != val {
                    existing.2 = val.to_string();
                    touched += 1;
                }
            } else {
                observed.push((origin.clone(), k.trim().to_string(), val.to_string()));
                touched += 1;
            }
        }
    }
    touched
}

/// Configuration for launching an interactive visible browser sign-in session.
#[derive(Clone, Debug)]
pub struct InteractiveSignInConfig {
    pub start_url: String,
    pub browser_override: Option<String>,
    pub extra_args: String,
    pub upstream: crate::upstream::UpstreamProxyConfig,
    pub verify_tls: bool,
    pub launch_timeout: Duration,
    /// When true, injects the minimal DOM action recorder and captures redacted `BrowserLoginStep`s.
    pub record_steps: bool,
}

impl Default for InteractiveSignInConfig {
    fn default() -> Self {
        Self {
            start_url: String::new(),
            browser_override: None,
            extra_args: String::new(),
            upstream: crate::upstream::UpstreamProxyConfig::default(),
            verify_tls: true,
            launch_timeout: Duration::from_secs(20),
            record_steps: false,
        }
    }
}

/// Handle to a running interactive "Sign in with Browser" worker thread.
///
/// Dropping this handle cancels the session and tears down the spawned Chromium process
/// and its temporary profile directory.
pub struct InteractiveSignInHandle {
    capture_requested: Arc<AtomicBool>,
    cancel: Arc<AtomicBool>,
    active: Arc<AtomicBool>,
    observed_header_count: Arc<AtomicUsize>,
}

impl InteractiveSignInHandle {
    /// Launch a visible Chromium window on a background thread and invoke `on_done` once
    /// the user captures cookies/tokens, cancels, closes the window, or launch fails.
    pub fn spawn<F>(config: InteractiveSignInConfig, on_done: F) -> Self
    where
        F: FnOnce(Result<InteractiveAuthCapture, String>) + Send + 'static,
    {
        let capture_requested = Arc::new(AtomicBool::new(false));
        let cancel = Arc::new(AtomicBool::new(false));
        let active = Arc::new(AtomicBool::new(true));
        let observed_header_count = Arc::new(AtomicUsize::new(0));

        let cap_flag = capture_requested.clone();
        let cancel_flag = cancel.clone();
        let active_flag = active.clone();
        let header_count = observed_header_count.clone();

        std::thread::spawn(move || {
            let result = run_interactive_sign_in(config, &cap_flag, &cancel_flag, &header_count);
            active_flag.store(false, Ordering::SeqCst);
            on_done(result);
        });

        Self {
            capture_requested,
            cancel,
            active,
            observed_header_count,
        }
    }

    /// Ask the worker thread to extract cookies, storage tokens, and observed headers, then close Chromium.
    pub fn request_capture(&self) {
        self.capture_requested.store(true, Ordering::SeqCst);
    }

    /// Cancel the session and tear down Chromium without applying captured data.
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }

    /// True while the background thread is still launching or running the browser session.
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Relaxed)
    }

    /// Number of unique `(origin, header)` auth headers observed so far.
    pub fn observed_headers(&self) -> usize {
        self.observed_header_count.load(Ordering::Relaxed)
    }
}

impl Drop for InteractiveSignInHandle {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::SeqCst);
    }
}

fn find_active_page_ws_url(port: u16) -> Option<String> {
    let list_url = format!("http://127.0.0.1:{port}/json/list");
    let mut opts = crate::http::SendOptions { timeout: Duration::from_secs(2), ..Default::default() };
    opts.net.upstream = Default::default();
    let agent = crate::http::agent_for_host(false, &opts, "127.0.0.1").ok()?;
    #[allow(clippy::result_large_err)]
    let resp = crate::http::call_ureq(|| agent.get(&list_url).call()).ok()?.ok()?;
    let raw = crate::http::read_body(move || resp.into_reader(), 1024 * 1024).ok()?;
    let targets = serde_json::from_slice::<Vec<Value>>(&raw).ok()?;
    targets.into_iter().find_map(|t| {
        let kind = t.get("type").and_then(Value::as_str).unwrap_or("");
        if kind == "page" {
            t.get("webSocketDebuggerUrl").and_then(Value::as_str).map(str::to_string)
        } else {
            None
        }
    })
}

fn run_interactive_sign_in(
    config: InteractiveSignInConfig,
    capture_requested: &AtomicBool,
    cancel: &AtomicBool,
    observed_header_count: &AtomicUsize,
) -> Result<InteractiveAuthCapture, String> {
    let mut browser = CdpBrowser::launch_with_mode(
        CdpLaunchMode::Visible {
            start_url: config.start_url.clone(),
        },
        config.browser_override.as_deref(),
        &config.extra_args,
        &config.upstream,
        config.verify_tls,
        config.launch_timeout,
        Some(cancel),
    )?;
    let client = CdpClient::connect_with_stop(&browser.ws_url, Duration::from_secs(10), cancel)?;
    let _ = client.call_with_stop("Network.enable", json!({}), cancel);
    let mut recorded_steps: Vec<BrowserLoginStep> = Vec::new();
    let mut last_top_url: Option<String> = if config.start_url.trim().is_empty() {
        None
    } else {
        Some(config.start_url.trim().to_string())
    };
    if config.record_steps {
        install_login_recorder(&client, cancel);
    }

    let mut observed_headers: Vec<(String, String, String)> = Vec::new();
    loop {
        if cancel.load(Ordering::Relaxed) {
            client.close();
            drop(browser);
            return Err("Browser sign-in cancelled".into());
        }
        let events = client.drain_events();
        if !events.is_empty() {
            if observe_auth_headers_from_events(&events, &mut observed_headers) > 0 {
                observed_header_count.store(observed_headers.len(), Ordering::Relaxed);
            }
            if config.record_steps {
                for ev in &events {
                    if ev.method == "Runtime.bindingCalled" {
                        if ev.params.get("name").and_then(Value::as_str) == Some(LOGIN_RECORDER_BINDING) {
                            if let Some(payload) = ev.params.get("payload").and_then(Value::as_str) {
                                if let Ok(parsed) = serde_json::from_str::<Value>(payload) {
                                    ingest_recorded_event(&parsed, &mut recorded_steps);
                                }
                            }
                        }
                    } else if ev.method == "Page.frameNavigated" {
                        let is_top = ev
                            .params
                            .get("frame")
                            .and_then(|f| f.get("parentId"))
                            .is_none();
                        if is_top {
                            if let Some(url) = ev
                                .params
                                .get("frame")
                                .and_then(|f| f.get("url"))
                                .and_then(Value::as_str)
                                .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
                            {
                                last_top_url = Some(url.to_string());
                                ingest_recorded_event(
                                    &json!({ "kind": "navigate", "url": url }),
                                    &mut recorded_steps,
                                );
                            }
                        }
                    }
                }
            }
        }
        if config.record_steps {
            for ev in drain_recorded_events(&client, cancel) {
                ingest_recorded_event(&ev, &mut recorded_steps);
            }
        }
        if capture_requested.load(Ordering::Relaxed) {
            let never_stop = AtomicBool::new(false);
            if config.record_steps {
                for ev in drain_recorded_events(&client, &never_stop) {
                    ingest_recorded_event(&ev, &mut recorded_steps);
                }
                if let Ok(val) = client.eval_value_with_stop("window.location.href", &never_stop) {
                    if let Some(u) = val.as_str().filter(|u| u.starts_with("http://") || u.starts_with("https://")) {
                        last_top_url = Some(u.to_string());
                    }
                }
                finalize_recorded_steps(config.start_url.trim(), last_top_url.as_deref(), &mut recorded_steps);
            }
            let cookies = extract_all_cookie_entries(&client, &never_stop)?;
            let mut storage_tokens = extract_web_storage_tokens(&client, &never_stop);
            if let Some(active_ws) = find_active_page_ws_url(browser.port) {
                if active_ws != browser.ws_url {
                    if let Ok(active_client) =
                        CdpClient::connect_with_stop(&active_ws, Duration::from_secs(5), &never_stop)
                    {
                        let extra = extract_web_storage_tokens(&active_client, &never_stop);
                        for tok in extra {
                            if !storage_tokens
                                .iter()
                                .any(|t| t.storage == tok.storage && t.key == tok.key && t.value == tok.value)
                            {
                                storage_tokens.push(tok);
                            }
                        }
                        active_client.close();
                    }
                }
            }
            client.close();
            drop(browser);
            return Ok(InteractiveAuthCapture {
                cookies,
                storage_tokens,
                observed_headers,
                recorded_steps,
            });
        }
        if let Ok(Some(_status)) = browser.child.try_wait() {
            client.close();
            drop(browser);
            return Err("Browser window closed before capture.".into());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Extract current browser cookies for `urls` via `Network.getCookies`.
pub fn extract_cookies(client: &CdpClient, urls: &[String]) -> Vec<(String, String)> {
    let never_stop = AtomicBool::new(false);
    extract_cookies_with_stop(client, urls, &never_stop)
}

fn extract_cookies_with_stop(client: &CdpClient, urls: &[String], stop: &AtomicBool) -> Vec<(String, String)> {
    if stop.load(Ordering::Relaxed) {
        return Vec::new();
    }
    let params = if urls.is_empty() {
        json!({})
    } else {
        json!({ "urls": urls })
    };
    let Ok(res) = client.call_with_stop("Network.getCookies", params, stop) else {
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

/// Error returned by headless browser login replay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BrowserReplayError {
    /// Headless replay hit a condition requiring human interaction (timeout, MFA/WebAuthn/CAPTCHA,
    /// or missing runtime secret).
    InteractiveRequired(String),
    /// Non-interactive transport/DOM/launch error.
    Failed(String),
}

impl std::fmt::Display for BrowserReplayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InteractiveRequired(r) => write!(f, "Interactive sign-in required: {r}"),
            Self::Failed(e) => write!(f, "{e}"),
        }
    }
}

/// Pure-Rust RFC 6238 SHA-1 TOTP generator using workspace `sha1` and `forgeproxy-net` Base32.
pub fn generate_totp_sha1(
    base32_secret: &str,
    unix_secs: u64,
    period_secs: u64,
    digits: u32,
) -> Result<String, String> {
    use sha1::{Digest, Sha1};

    let cleaned: String = base32_secret
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    if cleaned.is_empty() {
        return Err("TOTP secret is empty".into());
    }
    let key = crate::decoder_ops::decode(crate::decoder_ops::Codec::Base32, cleaned.as_bytes())
        .ok_or_else(|| "TOTP secret is not valid Base32".to_string())?;
    let period = period_secs.max(1);
    let counter = unix_secs / period;
    let msg = counter.to_be_bytes();

    // RFC 2104 HMAC-SHA1 (block size 64 bytes).
    let mut k_pad = [0u8; 64];
    if key.len() > 64 {
        let hashed = Sha1::digest(&key);
        k_pad[..20].copy_from_slice(&hashed);
    } else {
        k_pad[..key.len()].copy_from_slice(&key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_pad[i];
        opad[i] ^= k_pad[i];
    }

    let mut inner = Sha1::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha1::new();
    outer.update(opad);
    outer.update(inner_hash);
    let mac = outer.finalize();

    // RFC 4226 dynamic truncation.
    let offset = (mac[19] & 0x0f) as usize;
    let code = u32::from_be_bytes([mac[offset] & 0x7f, mac[offset + 1], mac[offset + 2], mac[offset + 3]]);
    let d = digits.clamp(6, 10);
    let modulus = 10u64.pow(d);
    let otp = (code as u64) % modulus;
    Ok(format!("{otp:0width$}", width = d as usize))
}

fn current_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Expand `{{secret:NAME}}`, `{{totp}}`, and `{totp}` placeholders in a browser `Fill` value.
pub fn expand_login_value(
    raw: &str,
    resolve_secret: &dyn Fn(&str) -> Option<String>,
    unix_secs: u64,
) -> Result<String, BrowserReplayError> {
    let mut out = raw.to_string();

    // Expand {{totp}} and {totp}.
    if out.contains("{{totp}}") || out.contains("{totp}") {
        let secret = resolve_secret("totp").ok_or_else(|| {
            BrowserReplayError::InteractiveRequired(
                "Missing TOTP secret (set runtime secret 'totp' or FORGEPROXY_SECRET_TOTP)".into(),
            )
        })?;
        let code = generate_totp_sha1(&secret, unix_secs, 30, 6)
            .map_err(|e| BrowserReplayError::InteractiveRequired(format!("Invalid TOTP secret: {e}")))?;
        out = out.replace("{{totp}}", &code).replace("{totp}", &code);
    }

    // Expand {{secret:NAME}}.
    while let Some(start) = out.find("{{secret:") {
        let rest = &out[start + 9..];
        let Some(end_rel) = rest.find("}}") else {
            break;
        };
        let key = rest[..end_rel].trim();
        let val = resolve_secret(key).ok_or_else(|| {
            BrowserReplayError::InteractiveRequired(format!(
                "Missing runtime secret '{{{{secret:{key}}}}}' (set in Login macros or FORGEPROXY_SECRET_{})",
                key.to_ascii_uppercase().replace('-', "_")
            ))
        })?;
        out.replace_range(start..start + 9 + end_rel + 2, &val);
    }

    Ok(out)
}

/// Redact any sensitive input placeholder convention when inspecting recorded steps.
pub fn is_secret_placeholder(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed == "{{totp}}"
        || trimmed == "{totp}"
        || (trimmed.starts_with("{{secret:") && trimmed.ends_with("}}"))
}

const LOGIN_RECORDER_BINDING: &str = "__fpRecordEvent";

/// Minimal JS event recorder injected via `Page.addScriptToEvaluateOnNewDocument` when
/// "Record login steps" is enabled during interactive browser sign-in.
pub const LOGIN_RECORDER_JS: &str = r#"(() => {
  if (window.__fpRecInstalled) return;
  window.__fpRecInstalled = true;
  window.__fpRec = window.__fpRec || [];

  const emit = (ev) => {
    const fn = window.__fpRecordEvent;
    if (typeof fn === 'function') {
      try {
        fn(JSON.stringify(ev));
        return;
      } catch (_) {}
    }
    window.__fpRec.push(ev);
  };

  const isUuidLike = (s) => /^[0-9a-f]{8}-[0-9a-f]{4}-/i.test(s) || /[0-9a-f]{12,}/i.test(s);
  const esc = (s) => (window.CSS && CSS.escape) ? CSS.escape(s) : s.replace(/["\\]/g, '\\$&');

  const stableSelector = (el) => {
    if (!el || el.nodeType !== 1) return '';
    const testId = el.getAttribute('data-testid') || el.getAttribute('data-test');
    if (testId) return `[data-testid="${esc(testId)}"]`;
    if (el.id && !isUuidLike(el.id)) {
      const sel = `#${esc(el.id)}`;
      try { if (document.querySelectorAll(sel).length === 1) return sel; } catch (_) {}
    }
    const tag = el.tagName.toLowerCase();
    const name = el.getAttribute('name');
    if (name && (tag === 'input' || tag === 'textarea' || tag === 'select')) {
      const sel = `${tag}[name="${esc(name)}"]`;
      try { if (document.querySelectorAll(sel).length === 1) return sel; } catch (_) {}
    }
    const type = el.getAttribute('type');
    if (tag === 'button' && type === 'submit') {
      const sel = 'button[type="submit"]';
      try { if (document.querySelectorAll(sel).length === 1) return sel; } catch (_) {}
    }
    const aria = el.getAttribute('aria-label');
    if (aria) {
      const sel = `${tag}[aria-label="${esc(aria)}"]`;
      try { if (document.querySelectorAll(sel).length === 1) return sel; } catch (_) {}
    }
    const parts = [];
    let cur = el;
    for (let depth = 0; depth < 4 && cur && cur.nodeType === 1; depth++) {
      const t = cur.tagName.toLowerCase();
      if (t === 'body' || t === 'html') break;
      let idx = 1;
      let sib = cur.previousElementSibling;
      while (sib) {
        if (sib.tagName === cur.tagName) idx++;
        sib = sib.previousElementSibling;
      }
      parts.unshift(`${t}:nth-of-type(${idx})`);
      cur = cur.parentElement;
    }
    return parts.join(' > ') || tag;
  };

  const looksTotp = (el) => {
    const ac = (el.getAttribute('autocomplete') || '').toLowerCase();
    if (ac === 'one-time-code') return true;
    const meta = [el.getAttribute('name'), el.id, el.getAttribute('aria-label'), el.getAttribute('placeholder')]
      .filter(Boolean).join(' ').toLowerCase();
    return /\b(totp|otp|2fa|mfa|passcode|verification.?code|auth.?code)\b/.test(meta);
  };

  const pushFill = (el) => {
    if (!el || el.nodeType !== 1) return;
    const tag = el.tagName.toLowerCase();
    if (tag !== 'input' && tag !== 'textarea' && tag !== 'select') return;
    const type = (el.getAttribute('type') || '').toLowerCase();
    if (type === 'submit' || type === 'button' || type === 'checkbox' || type === 'radio' || type === 'hidden') return;
    const sel = stableSelector(el);
    if (!sel) return;
    const isSecret = type === 'password';
    const isTotp = !isSecret && looksTotp(el);
    emit({
      kind: 'fill',
      selector: sel,
      value: isSecret ? '{{secret:password}}' : (isTotp ? '{{totp}}' : String(el.value ?? '')),
      is_secret: isSecret,
      is_totp: isTotp
    });
  };

  document.addEventListener('change', (e) => pushFill(e.target), true);
  document.addEventListener('blur', (e) => pushFill(e.target), true);
  document.addEventListener('click', (e) => {
    const el = e.target && e.target.closest
      ? e.target.closest('button, a, [role="button"], input[type="submit"], input[type="button"]')
      : null;
    if (!el) return;
    const sel = stableSelector(el);
    if (!sel) return;
    emit({ kind: 'click', selector: sel });
  }, true);
  document.addEventListener('submit', (e) => {
    const form = e.target;
    if (!form || !form.querySelector) return;
    const active = document.activeElement;
    if (active && form.contains(active)) pushFill(active);
    const submitBtn = form.querySelector('button[type="submit"], input[type="submit"], button:not([type])');
    if (submitBtn) {
      const sel = stableSelector(submitBtn);
      if (sel) emit({ kind: 'click', selector: sel });
    }
  }, true);
})();"#;

fn install_login_recorder(client: &CdpClient, stop: &AtomicBool) {
    let _ = client.call_with_stop("Page.enable", json!({}), stop);
    let _ = client.call_with_stop("Runtime.enable", json!({}), stop);
    let _ = client.call_with_stop(
        "Runtime.addBinding",
        json!({ "name": LOGIN_RECORDER_BINDING }),
        stop,
    );
    let _ = client.call_with_stop(
        "Page.addScriptToEvaluateOnNewDocument",
        json!({ "source": LOGIN_RECORDER_JS }),
        stop,
    );
    let _ = client.eval_value_with_stop(LOGIN_RECORDER_JS, stop);
}

/// Drain any queued DOM recorder events from `window.__fpRec`.
pub fn drain_recorded_events(client: &CdpClient, stop: &AtomicBool) -> Vec<Value> {
    let expr = "(() => { const q = window.__fpRec; if (!Array.isArray(q) || q.length === 0) return []; window.__fpRec = []; return q; })()";
    client
        .eval_value_with_stop(expr, stop)
        .ok()
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default()
}

/// Ingest a single recorder JSON event into `steps`, coalescing consecutive edits to the same
/// selector and enforcing redaction for password/TOTP fields.
pub fn ingest_recorded_event(event: &Value, steps: &mut Vec<BrowserLoginStep>) {
    let kind = event.get("kind").and_then(Value::as_str).unwrap_or("");
    match kind {
        "navigate" => {
            let url = event.get("url").and_then(Value::as_str).unwrap_or("").trim();
            if url.is_empty() {
                return;
            }
            if matches!(steps.last(), Some(BrowserLoginStep::Navigate { url: prev }) if prev == url) {
                return;
            }
            steps.push(BrowserLoginStep::Navigate { url: url.to_string() });
        }
        "fill" => {
            let selector = event.get("selector").and_then(Value::as_str).unwrap_or("").trim();
            if selector.is_empty() {
                return;
            }
            let is_secret = event.get("is_secret").and_then(Value::as_bool).unwrap_or(false);
            let is_totp = event.get("is_totp").and_then(Value::as_bool).unwrap_or(false);
            let value = if is_secret {
                "{{secret:password}}".to_string()
            } else if is_totp {
                "{{totp}}".to_string()
            } else {
                event.get("value").and_then(Value::as_str).unwrap_or("").to_string()
            };
            if let Some(BrowserLoginStep::Fill { selector: prev_sel, value: prev_val }) = steps.last_mut() {
                if prev_sel == selector {
                    *prev_val = value;
                    return;
                }
            }
            steps.push(BrowserLoginStep::Fill {
                selector: selector.to_string(),
                value,
            });
        }
        "click" => {
            let selector = event.get("selector").and_then(Value::as_str).unwrap_or("").trim();
            if selector.is_empty() {
                return;
            }
            steps.push(BrowserLoginStep::Click {
                selector: selector.to_string(),
            });
        }
        _ => {}
    }
}

/// Ensure recorded login steps start with `Navigate { url: start_url }` and end with a
/// `WaitForUrl` when navigation ended on a different URL.
pub fn finalize_recorded_steps(start_url: &str, final_url: Option<&str>, steps: &mut Vec<BrowserLoginStep>) {
    let start = start_url.trim();
    if !start.is_empty() && !matches!(steps.first(), Some(BrowserLoginStep::Navigate { .. })) {
        steps.insert(0, BrowserLoginStep::Navigate { url: start.to_string() });
    }
    if let Some(final_u) = final_url.map(str::trim).filter(|u| !u.is_empty() && *u != start) {
        if !matches!(steps.last(), Some(BrowserLoginStep::WaitForUrl { pattern, .. }) if pattern == final_u) {
            steps.push(BrowserLoginStep::WaitForUrl {
                pattern: final_u.to_string(),
                timeout_ms: default_wait_ms(),
            });
        }
    }
}

/// Detect common interactive challenges (CAPTCHA iframes or WebAuthn/passkey prompts) on the page.
pub fn detect_interactive_challenge(client: &CdpClient, stop: &AtomicBool) -> Option<String> {
    let expr = r#"(() => {
      const iframes = Array.from(document.querySelectorAll('iframe[src]'));
      for (const f of iframes) {
        const src = (f.getAttribute('src') || '').toLowerCase();
        if (src.includes('recaptcha')) return 'reCAPTCHA detected';
        if (src.includes('hcaptcha')) return 'hCaptcha detected';
        if (src.includes('challenges.cloudflare.com/turnstile') || src.includes('turnstile')) return 'Cloudflare Turnstile detected';
      }
      if (document.querySelector('[data-sitekey]')) return 'CAPTCHA challenge detected';
      const bodyText = (document.body && document.body.innerText ? document.body.innerText : '').toLowerCase();
      if (bodyText.includes('verify you are human') || bodyText.includes('passkey') || bodyText.includes('security key')) {
        return 'Human verification or WebAuthn challenge detected';
      }
      return '';
    })()"#;
    client
        .eval_value_with_stop(expr, stop)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .filter(|s| !s.is_empty())
}

fn url_matches_pattern(current: &str, pattern: &str) -> bool {
    let pat = pattern.trim();
    if pat.is_empty() {
        return true;
    }
    if let Some(re_src) = pat.strip_prefix('/').and_then(|s| s.strip_suffix('/')) {
        if let Ok(re) = regex::Regex::new(re_src) {
            return re.is_match(current);
        }
    }
    if current.contains(pat) {
        return true;
    }
    regex::Regex::new(pat).is_ok_and(|re| re.is_match(current))
}

/// Play back a sequence of recorded browser login steps over CDP.
pub fn replay_browser_login(
    client: &CdpClient,
    steps: &[BrowserLoginStep],
    stop: &AtomicBool,
) -> Result<(), String> {
    replay_browser_login_with_secrets(client, steps, &|_| None, None, stop)
        .map_err(|e| e.to_string())
}

fn replay_browser_login_pausable(
    client: &CdpClient,
    steps: &[BrowserLoginStep],
    pause: Option<&Arc<AtomicBool>>,
    stop: &AtomicBool,
) -> Result<(), String> {
    replay_browser_login_with_secrets(client, steps, &|_| None, pause, stop)
        .map_err(|e| e.to_string())
}

const SPA_SELECTOR_WAIT: Duration = Duration::from_secs(5);

fn eval_bool_with_spa_wait(
    client: &CdpClient,
    expr: &str,
    timeout: Duration,
    pause: Option<&Arc<AtomicBool>>,
    stop: &AtomicBool,
) -> Result<bool, BrowserReplayError> {
    let deadline = Instant::now() + timeout;
    loop {
        crate::scan::wait_if_paused(pause, stop);
        if stop.load(Ordering::Relaxed) {
            return Ok(true);
        }
        let ok = client
            .eval_value_with_stop(expr, stop)
            .map_err(BrowserReplayError::Failed)?
            .as_bool()
            .unwrap_or(false);
        if ok {
            return Ok(true);
        }
        if Instant::now() >= deadline {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Play back recorded browser login steps with Option B runtime secret + RFC 6238 TOTP expansion
/// and typed [`BrowserReplayError`] signaling when interactive sign-in is required.
pub fn replay_browser_login_with_secrets(
    client: &CdpClient,
    steps: &[BrowserLoginStep],
    resolve_secret: &dyn Fn(&str) -> Option<String>,
    pause: Option<&Arc<AtomicBool>>,
    stop: &AtomicBool,
) -> Result<(), BrowserReplayError> {
    for step in steps {
        crate::scan::wait_if_paused(pause, stop);
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        match step {
            BrowserLoginStep::Navigate { url } => {
                let _ = client.drain_events();
                client
                    .call_with_stop("Page.navigate", json!({ "url": url }), stop)
                    .map_err(BrowserReplayError::Failed)?;
                let _ = client.wait_for_event("Page.loadEventFired", Duration::from_secs(8), stop);
            }
            BrowserLoginStep::Fill { selector, value } => {
                let expanded = expand_login_value(value, resolve_secret, current_unix_secs())?;
                let sel_json = serde_json::to_string(selector).unwrap_or_else(|_| "\"\"".into());
                let val_json = serde_json::to_string(&expanded).unwrap_or_else(|_| "\"\"".into());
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
                let ok = eval_bool_with_spa_wait(client, &expr, SPA_SELECTOR_WAIT, pause, stop)?;
                if !ok {
                    if let Some(challenge) = detect_interactive_challenge(client, stop) {
                        return Err(BrowserReplayError::InteractiveRequired(challenge));
                    }
                    return Err(BrowserReplayError::Failed(format!(
                        "Browser login step failed: selector not found ({selector})"
                    )));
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
                let ok = eval_bool_with_spa_wait(client, &expr, SPA_SELECTOR_WAIT, pause, stop)?;
                if !ok {
                    if let Some(challenge) = detect_interactive_challenge(client, stop) {
                        return Err(BrowserReplayError::InteractiveRequired(challenge));
                    }
                    return Err(BrowserReplayError::Failed(format!(
                        "Browser login step failed: click target not found ({selector})"
                    )));
                }
                let _ = client.wait_for_event("Page.loadEventFired", Duration::from_millis(1200), stop);
            }
            BrowserLoginStep::WaitForSelector { selector, timeout_ms } => {
                let sel_json = serde_json::to_string(selector).unwrap_or_else(|_| "\"\"".into());
                let expr = format!("Boolean(document.querySelector({sel_json}))");
                let deadline = Instant::now() + Duration::from_millis((*timeout_ms).max(100));
                let mut found = false;
                while Instant::now() < deadline && !stop.load(Ordering::Relaxed) {
                    crate::scan::wait_if_paused(pause, stop);
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    if client.eval_value_with_stop(&expr, stop).ok().and_then(|v| v.as_bool()).unwrap_or(false) {
                        found = true;
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                if !found && !stop.load(Ordering::Relaxed) {
                    let reason = detect_interactive_challenge(client, stop)
                        .unwrap_or_else(|| format!("timed out waiting for selector ({selector})"));
                    return Err(BrowserReplayError::InteractiveRequired(reason));
                }
            }
            BrowserLoginStep::WaitForUrl { pattern, timeout_ms } => {
                let deadline = Instant::now() + Duration::from_millis((*timeout_ms).max(100));
                let mut matched = false;
                let mut last_url = String::new();
                while Instant::now() < deadline && !stop.load(Ordering::Relaxed) {
                    crate::scan::wait_if_paused(pause, stop);
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    if let Ok(val) = client.eval_value_with_stop("window.location.href", stop) {
                        if let Some(u) = val.as_str() {
                            last_url = u.to_string();
                            if url_matches_pattern(u, pattern) {
                                matched = true;
                                break;
                            }
                        }
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                if !matched && !stop.load(Ordering::Relaxed) {
                    let reason = detect_interactive_challenge(client, stop).unwrap_or_else(|| {
                        format!("timed out waiting for URL matching '{pattern}' (last URL: '{last_url}')")
                    });
                    return Err(BrowserReplayError::InteractiveRequired(reason));
                }
            }
            BrowserLoginStep::WaitMs { ms } => {
                let deadline = Instant::now() + Duration::from_millis(*ms);
                while Instant::now() < deadline && !stop.load(Ordering::Relaxed) {
                    crate::scan::wait_if_paused(pause, stop);
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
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
    if !login.is_set() || stop.load(Ordering::Relaxed) {
        return Ok(false);
    }
    let expr = auto_form_login_script(&login.username, &login.password);
    let submitted = client.eval_value_with_stop(&expr, stop)?.as_bool().unwrap_or(false);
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
    let never_stop = AtomicBool::new(false);
    collect_dom_links_with_stop(client, &never_stop)
}

fn collect_dom_links_with_stop(client: &CdpClient, stop: &AtomicBool) -> Vec<String> {
    if stop.load(Ordering::Relaxed) {
        return Vec::new();
    }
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
    let Ok(val) = client.eval_value_with_stop(JS, stop) else {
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
fn install_runtime_observer(client: &CdpClient, stop: &AtomicBool) {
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
    let _ = client.call_with_stop(
        "Page.addScriptToEvaluateOnNewDocument",
        json!({ "source": OBSERVER_JS }),
        stop,
    );
}

/// Inspect the rendered DOM and recorded runtime listener telemetry on `page_url`.
fn collect_runtime_findings(client: &CdpClient, page_url: &str, stop: &AtomicBool) -> Vec<Finding> {
    let mut findings = Vec::new();
    if stop.load(Ordering::Relaxed) {
        return findings;
    }
    let (host, path) = crate::http::split_url(page_url);

    // 1. Check whether any registered `message` listener omits `event.origin` validation.
    let msg_js = r#"(() => {
        const list = (window.__fpObs && window.__fpObs.messageHandlers) ? window.__fpObs.messageHandlers.slice() : [];
        if (typeof window.onmessage === 'function') {
            try { list.push(String(window.onmessage)); } catch (_) {}
        }
        return list;
    })()"#;
    if let Ok(Value::Array(handlers)) = client.eval_value_with_stop(msg_js, stop) {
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

    if stop.load(Ordering::Relaxed) {
        return findings;
    }

    // 2. Check for client-side scripts that copy URL query/hash values into HTML rendering sinks
    //    or copy query keys onto Object.prototype on the rendered document.
    if let Ok(Value::String(html)) = client.eval_value_with_stop(
        "document.documentElement ? document.documentElement.outerHTML : ''",
        stop,
    ) {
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

    if stop.load(Ordering::Relaxed) {
        return findings;
    }

    // 3. Check if any enumerable property was unexpectedly added to Object.prototype during page load.
    if let Ok(Value::Array(keys)) = client.eval_value_with_stop("Object.keys(Object.prototype)", stop) {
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
    crate::scan::wait_if_paused(config.pause.as_ref(), stop);
    if stop.load(Ordering::Relaxed) {
        return Ok(outcome);
    }
    client.call_with_stop("Page.enable", json!({}), stop)?;
    client.call_with_stop("Network.enable", json!({}), stop)?;
    client.call_with_stop("Runtime.enable", json!({}), stop)?;

    if config.verify_runtime_dom {
        install_runtime_observer(client, stop);
    }
    if !config.initial_cookies.is_empty() {
        inject_cookies_with_stop(client, start_url, &config.initial_cookies, stop);
    }
    if !config.login_steps.is_empty() {
        match replay_browser_login_pausable(client, &config.login_steps, config.pause.as_ref(), stop) {
            Ok(()) => {
                if !stop.load(Ordering::Relaxed) {
                    outcome.logged_in = true;
                }
            }
            Err(err) => outcome.notes.push(err),
        }
    } else if let Some(login) = config.form_login.as_ref().filter(|l| l.is_set()) {
        crate::scan::wait_if_paused(config.pause.as_ref(), stop);
        if !login.login_url.trim().is_empty() && !stop.load(Ordering::Relaxed) {
            let login_url = crate::scan::resolve_login_url(start_url, &login.login_url);
            let _ = client.drain_events();
            if let Err(err) = client.call_with_stop("Page.navigate", json!({ "url": login_url }), stop) {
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

    let mut queue = VecDeque::from([start_url.to_string()]);
    let mut seen = HashSet::from([start_url.to_string()]);
    let mut req_sigs = HashSet::new();
    let max_pages = config.max_pages.max(1);
    let mut auto_login_attempted = outcome.logged_in;

    let mut ingest_events = |events: Vec<CdpEvent>, outcome: &mut CdpCrawlOutcome| {
        for ev in events {
            if let Some(req) = request_from_cdp_event(&ev) {
                if in_scope(&req.url) && req_sigs.insert(req.signature()) {
                    outcome.captured_requests.push(req);
                }
            }
        }
    };

    while let Some(url) = queue.pop_front() {
        crate::scan::wait_if_paused(config.pause.as_ref(), stop);
        if stop.load(Ordering::Relaxed) || outcome.visited_pages.len() >= max_pages {
            break;
        }
        let _ = client.drain_events();
        if let Err(err) = client.call_with_stop("Page.navigate", json!({ "url": url }), stop) {
            if stop.load(Ordering::Relaxed) {
                break;
            }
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

        crate::scan::wait_if_paused(config.pause.as_ref(), stop);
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
                        if stop.load(Ordering::Relaxed) {
                            break;
                        }
                        auto_login_attempted = true;
                        outcome.notes.push(format!("Browser auto-login failed on {url}: {err}"));
                    }
                }
            }
        }

        if config.verify_runtime_dom && !stop.load(Ordering::Relaxed) {
            outcome.findings.extend(collect_runtime_findings(client, &url, stop));
        }

        if stop.load(Ordering::Relaxed) {
            break;
        }
        for link in collect_dom_links_with_stop(client, stop) {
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

    if !stop.load(Ordering::Relaxed) {
        let mut cookie_urls = Vec::new();
        let mut seen_cookie_urls = HashSet::new();
        for u in std::iter::once(start_url).chain(outcome.visited_pages.iter().map(String::as_str)) {
            if seen_cookie_urls.insert(u) {
                cookie_urls.push(u.to_string());
            }
        }
        outcome.cookies = extract_cookies_with_stop(client, &cookie_urls, stop);
    }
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
    crate::scan::wait_if_paused(config.pause.as_ref(), stop);
    if stop.load(Ordering::Relaxed) {
        return Ok(CdpCrawlOutcome::default());
    }
    let bin = (!config.browser_binary.trim().is_empty()).then_some(config.browser_binary.as_str());
    let browser = HeadlessBrowser::launch_with_options(
        bin,
        &config.extra_args,
        &config.upstream,
        config.verify_tls,
        Some(start_url),
        config.command_timeout,
        Some(stop),
    )?;
    let client = CdpClient::connect_with_stop(&browser.ws_url, config.command_timeout, stop)?;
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
                        let _ = sock.set_nonblocking(false);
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

    #[test]
    fn browser_network_args_propagates_proxy_tls_and_respects_overrides() {
        use crate::upstream::{UpstreamProxyConfig, UpstreamProxyType, UpstreamRule};

        let direct = UpstreamProxyConfig::default();
        assert_eq!(
            browser_network_args(&direct, false, Some("https://app.test/"), &[]).unwrap(),
            vec!["--ignore-certificate-errors"]
        );
        assert!(browser_network_args(&direct, true, Some("https://app.test/"), &[]).unwrap().is_empty());

        let http_proxy = UpstreamProxyConfig {
            enabled: true,
            proxy_type: UpstreamProxyType::HttpConnect,
            host: "127.0.0.1".into(),
            port: 8080,
            rules: vec![UpstreamRule {
                enabled: true,
                destination: "*.internal".into(),
                proxy_type: UpstreamProxyType::Direct,
                ..Default::default()
            }],
            ..Default::default()
        };
        let args = browser_network_args(&http_proxy, false, Some("https://app.test/"), &[]).unwrap();
        assert!(args.contains(&"--ignore-certificate-errors".to_string()), "{args:?}");
        assert!(args.contains(&"--proxy-server=http://127.0.0.1:8080".to_string()), "{args:?}");
        assert!(args.contains(&"--proxy-bypass-list=*.internal".to_string()), "{args:?}");

        // Loopback target through proxy adds <-loopback> so Chromium does not bypass it.
        let lb_args = browser_network_args(&http_proxy, true, Some("http://127.0.0.1:3000/"), &[]).unwrap();
        assert!(lb_args.contains(&"--proxy-server=http://127.0.0.1:8080".to_string()), "{lb_args:?}");
        assert!(lb_args.contains(&"--proxy-bypass-list=*.internal;<-loopback>".to_string()), "{lb_args:?}");

        // Direct per-host rule skips --proxy-server.
        let direct_match = browser_network_args(&http_proxy, true, Some("https://api.internal/"), &[]).unwrap();
        assert!(direct_match.is_empty(), "{direct_match:?}");

        // SOCKS5 with IPv6 host brackets the address.
        let socks = UpstreamProxyConfig {
            enabled: true,
            proxy_type: UpstreamProxyType::Socks5,
            host: "::1".into(),
            port: 1080,
            ..Default::default()
        };
        let socks_args = browser_network_args(&socks, true, Some("https://app.test/"), &[]).unwrap();
        assert_eq!(socks_args, vec!["--proxy-server=socks5://[::1]:1080"]);

        // Explicit user override in extra_tokens is not duplicated.
        let extra = vec![
            "--proxy-server=http://custom:9000".to_string(),
            "--ignore-certificate-errors".to_string(),
        ];
        let overridden = browser_network_args(&http_proxy, false, Some("https://app.test/"), &extra).unwrap();
        assert!(!overridden.iter().any(|a| a.starts_with("--proxy-server")), "{overridden:?}");
        assert!(!overridden.iter().any(|a| a == "--ignore-certificate-errors"), "{overridden:?}");

        // Enabled upstream with empty host errors rather than silently going direct.
        let broken = UpstreamProxyConfig { enabled: true, host: String::new(), port: 8080, ..Default::default() };
        assert!(browser_network_args(&broken, true, Some("https://app.test/"), &[]).is_err());
    }

    #[test]
    fn resolve_launch_start_url_preserves_headless_start_url() {
        assert_eq!(
            resolve_launch_start_url(&CdpLaunchMode::Headless, Some(" https://app.test/ ")),
            Some("https://app.test/")
        );
        assert_eq!(resolve_launch_start_url(&CdpLaunchMode::Headless, Some("   ")), None);
        assert_eq!(resolve_launch_start_url(&CdpLaunchMode::Headless, None), None);
        assert_eq!(
            resolve_launch_start_url(
                &CdpLaunchMode::Visible { start_url: "https://login.test/".into() },
                None
            ),
            Some("https://login.test/")
        );
    }

    #[test]
    fn cdp_client_call_with_stop_aborts_promptly() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let done = Arc::new(AtomicBool::new(false));
        let done_srv = Arc::clone(&done);
        let srv = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
            let mut req = Vec::new();
            let mut tmp = [0u8; 2048];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = sock.read(&mut tmp).unwrap_or(0);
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
            let _ = sock.write_all(handshake.as_bytes());
            // Hold open without answering RPCs until test finishes.
            while !done_srv.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(20));
            }
        });

        let client = CdpClient::connect(&format!("ws://127.0.0.1:{port}/devtools/page/1"), Duration::from_secs(10)).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = Arc::clone(&stop);
        let stopper = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(80));
            stop2.store(true, Ordering::SeqCst);
        });
        let started = Instant::now();
        let err = client.call_with_stop("Page.navigate", json!({ "url": "http://example.test/" }), &stop).unwrap_err();
        stopper.join().unwrap();
        done.store(true, Ordering::Relaxed);
        client.close();
        let _ = srv.join();
        assert!(err.contains("cancelled"), "unexpected error: {err}");
        assert!(started.elapsed() < Duration::from_secs(2), "should cancel promptly, took {:?}", started.elapsed());
    }

    #[test]
    fn crawl_with_client_honors_pause_and_queries_all_visited_cookie_urls() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let cookie_urls_seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let cookie_urls_srv = Arc::clone(&cookie_urls_seen);
        let nav_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let nav_count_srv = Arc::clone(&nav_count);
        let srv = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
            let mut req = Vec::new();
            let mut tmp = [0u8; 2048];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = sock.read(&mut tmp).unwrap_or(0);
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
            let _ = sock.write_all(handshake.as_bytes());

            let mut buf = Vec::new();
            let mut current_url = String::new();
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
                            nav_count_srv.fetch_add(1, Ordering::SeqCst);
                            send_json(json!({ "id": id, "result": { "frameId": "f1" } }));
                            send_json(json!({ "method": "Page.loadEventFired", "params": { "timestamp": 1.0 } }));
                        }
                        "Runtime.evaluate" => {
                            let expr = params.get("expression").and_then(Value::as_str).unwrap_or("");
                            let value = if expr.contains("querySelectorAll('a[href]") && current_url.ends_with("/p1") {
                                json!([
                                    "http://127.0.0.1:9999/p2",
                                    "http://127.0.0.1:9999/p3",
                                    "http://127.0.0.1:9999/p4",
                                    "http://127.0.0.1:9999/p5",
                                    "http://127.0.0.1:9999/p6"
                                ])
                            } else {
                                json!([])
                            };
                            send_json(json!({ "id": id, "result": { "result": { "value": value } } }));
                        }
                        "Network.getCookies" => {
                            if let Some(arr) = params.get("urls").and_then(Value::as_array) {
                                *cookie_urls_srv.lock().unwrap() = arr
                                    .iter()
                                    .filter_map(Value::as_str)
                                    .map(str::to_string)
                                    .collect();
                            }
                            send_json(json!({ "id": id, "result": { "cookies": [] } }));
                        }
                        _ => send_json(json!({ "id": id, "result": {} })),
                    }
                }
            }
        });

        let client = CdpClient::connect(&format!("ws://127.0.0.1:{port}/devtools/page/1"), Duration::from_secs(4)).unwrap();
        let pause = Arc::new(AtomicBool::new(true));
        let stop = Arc::new(AtomicBool::new(false));
        let cfg = CdpCrawlConfig {
            max_pages: 6,
            settle_ms: 5,
            verify_runtime_dom: false,
            pause: Some(Arc::clone(&pause)),
            ..Default::default()
        };
        let pause_ctrl = Arc::clone(&pause);
        let nav_obs = Arc::clone(&nav_count);
        let ctrl = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(120));
            assert_eq!(nav_obs.load(Ordering::SeqCst), 0, "CDP crawl must not navigate while paused");
            pause_ctrl.store(false, Ordering::SeqCst);
        });
        let outcome = crawl_with_client(
            &client,
            "http://127.0.0.1:9999/p1",
            &cfg,
            &|u| u.starts_with("http://127.0.0.1:9999/"),
            &stop,
        )
        .unwrap();
        ctrl.join().unwrap();
        client.close();
        let _ = srv.join();

        assert_eq!(outcome.visited_pages.len(), 6);
        let seen = cookie_urls_seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 6, "Network.getCookies must query all 6 visited pages, not take(4): {seen:?}");
        assert!(seen.iter().any(|u| u.ends_with("/p6")), "expected /p6 in cookie URLs: {seen:?}");
    }

    #[cfg(unix)]
    #[test]
    fn process_group_teardown_cleans_profile_dir() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("forgeproxy-cdp-pgtest-{}-{stamp}", std::process::id()));
        crate::paths::create_private_dir(&dir).unwrap();
        let mut cmd = Command::new("sleep");
        cmd.arg("30").stdout(Stdio::null()).stderr(Stdio::null());
        configure_browser_process_group(&mut cmd);
        let mut child = cmd.spawn().unwrap();
        kill_process_group(child.id());
        let _ = child.kill();
        let _ = child.wait();
        remove_dir_with_retries(&dir);
        assert!(!dir.exists(), "temp profile directory should be removed after teardown");
    }

    #[test]
    fn launch_mode_visible_vs_headless_args_and_tls_gating() {
        let profile = std::path::Path::new("/tmp/fp-test-profile");
        let headless = build_browser_launch_args(&CdpLaunchMode::Headless, profile, 9222, false, &[]);
        assert!(headless.iter().any(|a| a == "--headless=new"));
        assert!(headless.iter().any(|a| a == "--disable-gpu"));
        assert!(headless.iter().any(|a| a == "--disable-software-rasterizer"));
        assert!(headless.iter().any(|a| a == "--mute-audio"));
        assert!(headless.iter().any(|a| a == "--remote-debugging-address=127.0.0.1"));
        assert!(headless.iter().any(|a| a == "--remote-debugging-port=9222"));
        assert!(headless.iter().any(|a| a.starts_with("--user-data-dir=")));
        assert_eq!(headless.last().map(String::as_str), Some("about:blank"));

        let visible = build_browser_launch_args(
            &CdpLaunchMode::Visible {
                start_url: "https://app.example.com/login".into(),
            },
            profile,
            9333,
            true,
            &[],
        );
        assert!(!visible.iter().any(|a| a == "--headless=new"));
        assert!(!visible.iter().any(|a| a == "--disable-gpu"));
        assert!(!visible.iter().any(|a| a == "--disable-software-rasterizer"));
        assert!(!visible.iter().any(|a| a == "--mute-audio"));
        assert!(visible.iter().any(|a| a == "--new-window"));
        assert!(visible.iter().any(|a| a == "--no-sandbox"));
        assert!(visible.iter().any(|a| a == "--remote-debugging-address=127.0.0.1"));
        assert!(visible.iter().any(|a| a == "--remote-debugging-port=9333"));
        assert!(visible.iter().any(|a| a.starts_with("--user-data-dir=")));
        assert_eq!(visible.last().map(String::as_str), Some("https://app.example.com/login"));

        // verify_tls gating: Visible default (true) must NOT emit --ignore-certificate-errors.
        let upstream = crate::upstream::UpstreamProxyConfig::default();
        let strict = browser_network_args(&upstream, true, Some("https://sso.example.com"), &[]).unwrap();
        assert!(!strict.iter().any(|a| a == "--ignore-certificate-errors"));
        let insecure = browser_network_args(&upstream, false, Some("https://sso.example.com"), &[]).unwrap();
        assert!(insecure.iter().any(|a| a == "--ignore-certificate-errors"));
    }

    #[test]
    fn mock_cdp_interactive_cookies_storage_and_headers() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSIsImV4cCI6MTkwMDAwMDAwMH0.sig_part";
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
                    let reply = match method {
                        "Network.getAllCookies" => json!({
                            "id": id,
                            "result": {
                                "cookies": [
                                    { "name": "sid", "value": "sess_live", "domain": ".app.example.com", "path": "/", "secure": true, "httpOnly": true, "expires": -1 },
                                    { "name": "sso", "value": "idp_tok", "domain": "idp.example.org", "path": "/oauth", "secure": true, "httpOnly": false, "expires": 4102444800.0 },
                                    { "name": "old", "value": "expired", "domain": "app.example.com", "path": "/", "secure": false, "httpOnly": false, "expires": 1.0 }
                                ]
                            }
                        }),
                        "Runtime.evaluate" => json!({
                            "id": id,
                            "result": {
                                "result": {
                                    "type": "object",
                                    "value": [
                                        { "storage": "localStorage", "key": "id_token", "value": jwt, "is_jwt": true },
                                        { "storage": "sessionStorage", "key": "app_auth", "value": "tok_987654321", "is_jwt": false }
                                    ]
                                }
                            }
                        }),
                        _ => json!({ "id": id, "result": {} }),
                    };
                    let s = reply.to_string();
                    let _ = sock.write_all(&encode(Opcode::Text, s.as_bytes(), None));
                }
            }
        });

        let client = CdpClient::connect(&format!("ws://127.0.0.1:{port}/devtools/page/1"), Duration::from_secs(5)).unwrap();
        let stop = AtomicBool::new(false);
        let cookies = extract_all_cookie_entries(&client, &stop).unwrap();
        assert_eq!(cookies.len(), 2, "expired cookie must be skipped");
        assert_eq!(cookies[0].name, "sid");
        assert_eq!(cookies[0].domain, "app.example.com");
        assert!(cookies[0].http_only && cookies[0].secure);
        let jar = crate::session::CookieJar { entries: cookies.clone() };
        assert_eq!(jar.cookie_header_for("https://app.example.com/"), Some("sid=sess_live".into()));
        assert_eq!(jar.cookie_header_for("https://sub.app.example.com/"), Some("sid=sess_live".into()));
        assert_eq!(cookies[1].name, "sso");
        assert_eq!(cookies[1].path, "/oauth");
        assert!(!cookies[1].http_only && cookies[1].secure);

        let tokens = extract_web_storage_tokens(&client, &stop);
        assert_eq!(tokens.len(), 2);
        assert!(tokens[0].is_jwt);
        assert_eq!(tokens[0].storage, "localStorage");
        assert_eq!(tokens[1].key, "app_auth");

        client.close();
        let _ = srv.join();

        // Live header observer captures all 5 configured auth headers per origin and ignores noise.
        let events = vec![
            CdpEvent {
                method: "Network.requestWillBeSent".into(),
                params: json!({
                    "request": {
                        "url": "https://api.example.com/v1/me",
                        "headers": {
                            "Authorization": "Bearer abc.def.ghi",
                            "X-API-Key": "k_1",
                            "Api-Key": "k_2",
                            "X-Auth-Token": "at_3",
                            "X-Access-Token": "act_4",
                            "Accept": "application/json"
                        }
                    }
                }),
            },
            CdpEvent {
                method: "Network.requestWillBeSent".into(),
                params: json!({
                    "request": {
                        "url": "https://other.example.org/data",
                        "headers": {
                            "Authorization": "Bearer other_tok"
                        }
                    }
                }),
            },
        ];
        let mut observed = Vec::new();
        let touched = observe_auth_headers_from_events(&events, &mut observed);
        assert_eq!(touched, 6);
        assert_eq!(observed.len(), 6);
        assert!(observed.iter().any(|(o, k, v)| o == "https://api.example.com" && k == "X-API-Key" && v == "k_1"));
        assert!(observed.iter().any(|(o, k, v)| o == "https://other.example.org" && k == "Authorization" && v == "Bearer other_tok"));
    }

    #[test]
    fn totp_rfc6238_official_sha1_vectors() {
        // RFC 6238 Appendix B test seed "12345678901234567890" encoded in Base32.
        const SECRET_B32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let vectors: &[(u64, &str)] = &[
            (59, "94287082"),
            (1_111_111_109, "07081804"),
            (1_111_111_111, "14050471"),
            (1_234_567_890, "89005924"),
            (2_000_000_000, "69279037"),
            (20_000_000_000, "65353130"),
        ];
        for (ts, expected) in vectors {
            let code = generate_totp_sha1(SECRET_B32, *ts, 30, 8).expect("valid Base32 secret");
            assert_eq!(code, *expected, "mismatch for unix_secs={ts}");
        }
        // Lowercase + whitespace formatting is normalized cleanly.
        assert_eq!(
            generate_totp_sha1("gezdgnbv gy3tqojq gezdgnbv gy3tqojq", 59, 30, 6).unwrap(),
            "287082"
        );
    }

    #[test]
    fn browser_login_step_wait_for_url_round_trip() {
        let steps = vec![
            BrowserLoginStep::Navigate { url: "https://app.test/login".into() },
            BrowserLoginStep::Fill { selector: "input[name='pw']".into(), value: "{{secret:password}}".into() },
            BrowserLoginStep::WaitForUrl { pattern: "/dashboard".into(), timeout_ms: 2500 },
        ];
        let json = serde_json::to_string(&steps).unwrap();
        let back: Vec<BrowserLoginStep> = serde_json::from_str(&json).unwrap();
        assert_eq!(back, steps);

        // Omitting timeout_ms uses default_wait_ms().
        let minimal: BrowserLoginStep =
            serde_json::from_str(r#"{"action":"wait_for_url","pattern":"/home"}"#).unwrap();
        assert_eq!(
            minimal,
            BrowserLoginStep::WaitForUrl {
                pattern: "/home".into(),
                timeout_ms: default_wait_ms(),
            }
        );
    }

    #[test]
    fn mock_cdp_recorder_redaction_and_interactive_required_timeout() {
        // 1. Recorder redacts password & OTP inputs, coalesces repeated fills, and finalizes WaitForUrl.
        let mut steps = Vec::new();
        ingest_recorded_event(
            &json!({ "kind": "fill", "selector": "#user", "value": "al", "is_secret": false, "is_totp": false }),
            &mut steps,
        );
        ingest_recorded_event(
            &json!({ "kind": "fill", "selector": "#user", "value": "alice", "is_secret": false, "is_totp": false }),
            &mut steps,
        );
        ingest_recorded_event(
            &json!({ "kind": "fill", "selector": "#pass", "value": "hunter2", "is_secret": true, "is_totp": false }),
            &mut steps,
        );
        ingest_recorded_event(
            &json!({ "kind": "fill", "selector": "#otp", "value": "123456", "is_secret": false, "is_totp": true }),
            &mut steps,
        );
        ingest_recorded_event(&json!({ "kind": "click", "selector": "button[type=\"submit\"]" }), &mut steps);
        finalize_recorded_steps("https://app.test/login", Some("https://app.test/dashboard"), &mut steps);

        assert_eq!(steps.len(), 6);
        assert_eq!(steps[0], BrowserLoginStep::Navigate { url: "https://app.test/login".into() });
        assert_eq!(steps[1], BrowserLoginStep::Fill { selector: "#user".into(), value: "alice".into() });
        assert_eq!(steps[2], BrowserLoginStep::Fill { selector: "#pass".into(), value: "{{secret:password}}".into() });
        assert_eq!(steps[3], BrowserLoginStep::Fill { selector: "#otp".into(), value: "{{totp}}".into() });
        assert_eq!(steps[4], BrowserLoginStep::Click { selector: "button[type=\"submit\"]".into() });
        assert_eq!(
            steps[5],
            BrowserLoginStep::WaitForUrl {
                pattern: "https://app.test/dashboard".into(),
                timeout_ms: default_wait_ms(),
            }
        );

        // 2. Missing runtime secret returns InteractiveRequired before DOM interaction.
        let missing_res = expand_login_value("{{secret:password}}", &|_| None, 59);
        assert!(matches!(missing_res, Err(BrowserReplayError::InteractiveRequired(_))));

        // 3. Mock WebSocket CDP server: WaitForUrl timeout returns InteractiveRequired.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            use std::io::{Read, Write};
            let (mut stream, _) = listener.accept().unwrap();
            let mut hdr_buf = [0u8; 2048];
            let n = stream.read(&mut hdr_buf).unwrap();
            let req = String::from_utf8_lossy(&hdr_buf[..n]);
            let key = req
                .lines()
                .find_map(|l| l.strip_prefix("Sec-WebSocket-Key: ").or_else(|| l.strip_prefix("sec-websocket-key: ")))
                .unwrap()
                .trim();
            use sha1::{Digest, Sha1};
            let mut h = Sha1::new();
            h.update(format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11"));
            let accept = crate::codec::base64_encode(&h.finalize(), false, true);
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            stream.write_all(resp.as_bytes()).unwrap();

            loop {
                let mut hdr = [0u8; 2];
                if stream.read_exact(&mut hdr).is_err() {
                    break;
                }
                let opcode = hdr[0] & 0x0f;
                if opcode == 0x08 {
                    break;
                }
                let masked = (hdr[1] & 0x80) != 0;
                let mut len = (hdr[1] & 0x7f) as usize;
                if len == 126 {
                    let mut ext = [0u8; 2];
                    stream.read_exact(&mut ext).unwrap();
                    len = u16::from_be_bytes(ext) as usize;
                }
                let mut mask = [0u8; 4];
                if masked {
                    stream.read_exact(&mut mask).unwrap();
                }
                let mut payload = vec![0u8; len];
                stream.read_exact(&mut payload).unwrap();
                if masked {
                    for (i, b) in payload.iter_mut().enumerate() {
                        *b ^= mask[i % 4];
                    }
                }
                let msg: Value = serde_json::from_slice(&payload).unwrap();
                let id = msg["id"].as_u64().unwrap();
                let method = msg["method"].as_str().unwrap_or("");
                let result = if method == "Runtime.evaluate" {
                    let expr = msg["params"]["expression"].as_str().unwrap_or("");
                    if expr.contains("recaptcha") {
                        json!({ "result": { "value": "reCAPTCHA detected" } })
                    } else {
                        json!({ "result": { "value": "https://app.test/login?step=mfa" } })
                    }
                } else {
                    json!({})
                };
                let body = json!({ "id": id, "result": result }).to_string();
                let b = body.as_bytes();
                let mut frame = Vec::with_capacity(4 + b.len());
                frame.push(0x81);
                if b.len() < 126 {
                    frame.push(b.len() as u8);
                } else {
                    frame.push(126);
                    frame.extend_from_slice(&(b.len() as u16).to_be_bytes());
                }
                frame.extend_from_slice(b);
                if stream.write_all(&frame).is_err() {
                    break;
                }
            }
        });

        let ws_url = format!("ws://{addr}/devtools/page/test");
        let stop = AtomicBool::new(false);
        let client = CdpClient::connect_with_stop(&ws_url, Duration::from_secs(3), &stop).unwrap();
        let replay = replay_browser_login_with_secrets(
            &client,
            &[BrowserLoginStep::WaitForUrl {
                pattern: "/dashboard".into(),
                timeout_ms: 150,
            }],
            &|_| None,
            None,
            &stop,
        );
        client.close();
        let _ = srv.join();

        match replay {
            Err(BrowserReplayError::InteractiveRequired(reason)) => {
                assert!(reason.contains("reCAPTCHA"), "unexpected reason: {reason}");
            }
            other => panic!("expected InteractiveRequired, got {other:?}"),
        }
    }

    #[test]
    fn login_recorder_uses_binding_and_hooks_submit() {
        assert!(LOGIN_RECORDER_JS.contains(LOGIN_RECORDER_BINDING));
        assert!(LOGIN_RECORDER_JS.contains("addEventListener('submit'"));
    }

    #[test]
    fn eval_bool_with_spa_wait_retries_until_selector_appears() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            let key = req
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim().eq_ignore_ascii_case("sec-websocket-key").then(|| v.trim())
                })
                .unwrap();
            let accept = crate::websocket::accept_key(key);
            let hs = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            stream.write_all(hs.as_bytes()).unwrap();
            let mut eval_count = 0usize;
            loop {
                let mut hdr = [0u8; 2];
                if stream.read_exact(&mut hdr).is_err() {
                    break;
                }
                let opcode = hdr[0] & 0x0f;
                if opcode == 0x8 {
                    break;
                }
                let masked = hdr[1] & 0x80 != 0;
                let mut len = (hdr[1] & 0x7f) as usize;
                if len == 126 {
                    let mut ext = [0u8; 2];
                    if stream.read_exact(&mut ext).is_err() {
                        break;
                    }
                    len = u16::from_be_bytes(ext) as usize;
                }
                let mut mask = [0u8; 4];
                if masked && stream.read_exact(&mut mask).is_err() {
                    break;
                }
                let mut payload = vec![0u8; len];
                if stream.read_exact(&mut payload).is_err() {
                    break;
                }
                if masked {
                    for (i, b) in payload.iter_mut().enumerate() {
                        *b ^= mask[i % 4];
                    }
                }
                let msg: Value = serde_json::from_slice(&payload).unwrap();
                let id = msg["id"].as_u64().unwrap();
                eval_count += 1;
                let ok = eval_count >= 3;
                let body = json!({ "id": id, "result": { "result": { "value": ok } } }).to_string();
                let b = body.as_bytes();
                let mut frame = Vec::with_capacity(4 + b.len());
                frame.push(0x81);
                if b.len() < 126 {
                    frame.push(b.len() as u8);
                } else {
                    frame.push(126);
                    frame.extend_from_slice(&(b.len() as u16).to_be_bytes());
                }
                frame.extend_from_slice(b);
                if stream.write_all(&frame).is_err() {
                    break;
                }
            }
        });

        let ws_url = format!("ws://{addr}/devtools/page/spa");
        let stop = AtomicBool::new(false);
        let client = CdpClient::connect_with_stop(&ws_url, Duration::from_secs(3), &stop).unwrap();
        let found = eval_bool_with_spa_wait(&client, "true", Duration::from_secs(2), None, &stop)
            .expect("spa wait succeeds");
        client.close();
        let _ = srv.join();
        assert!(found, "expected selector wait to retry until third poll returns true");
    }
}
