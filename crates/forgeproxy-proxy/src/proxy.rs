//! The local proxy listener (default 127.0.0.1:8080, loopback only).
//! - Plain HTTP requests are read, optionally held for interception (Forward / Drop),
//!   passed through the match-and-replace rules, sent on, and recorded in HTTP history.
//! - HTTPS (CONNECT): with "Intercept HTTPS" on and a root CA loaded, the proxy completes TLS
//!   with the browser using a certificate for the host signed by the root CA, opens its own
//!   verified TLS connection to the server, and puts each decrypted request through the same
//!   steps as plain HTTP (rules, Intercept, history). Otherwise the tunnel is passed through
//!   unchanged and recorded as one CONNECT entry.

use crate::http::{EntryRow, HttpEntry};
use crate::store::History;
use crate::rewrite::{self, Rule};
use crate::rules;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

pub enum Decision {
    Forward(String),
    /// Forward the request and hold its response when it comes back, even when automatic
    /// response interception is off.
    ForwardAndInterceptResponse(String),
    Drop,
}

/// What kind of message is waiting in the Intercept queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeldKind {
    Request,
    Response,
    WebSocket(crate::websocket::Direction),
}

impl HeldKind {
    pub fn label(self) -> &'static str {
        match self {
            HeldKind::Request => "Request",
            HeldKind::Response => "Response",
            HeldKind::WebSocket(crate::websocket::Direction::ClientToServer) => "WS -> Server",
            HeldKind::WebSocket(crate::websocket::Direction::ServerToClient) => "WS -> Client",
        }
    }
}

/// A message held by Intercept until the user forwards or drops it.
pub struct Held {
    /// Unique per held item, so the UI knows which one its editor holds.
    pub id: u64,
    pub kind: HeldKind,
    pub raw: String,
    /// Where the message is going or came from: "https://host/path" when it came through
    /// decrypted TLS, "http://host:8080/path" for plain HTTP (default ports left out).
    pub url: String,
    /// Extra context: for a Response, the originating request line; for WebSocket, opcode and direction.
    pub note: String,
    pub reply: Sender<Decision>,
}

/// A fresh `Held::id`.
pub fn next_held_id() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// Immutable runtime configuration snapshot for the MITM proxy.
/// Workers grab a single `Arc<ProxyConfig>` per exchange via [`Shared::config`] instead of
/// fanning out across separate mutexes and atomics.
#[derive(Clone, Debug, PartialEq)]
pub struct ProxyConfig {
    /// How much of one body is kept in history, in bytes. The client always gets all of it.
    pub body_limit: usize,
    /// Hold outgoing HTTP requests while master `intercept` is on (default true).
    pub intercept_requests: bool,
    /// Hold incoming HTTP responses while master `intercept` is on (default false).
    pub intercept_responses: bool,
    /// Response rule: skip media/binary MIME types (images, fonts, audio, video, octet-stream).
    pub intercept_response_skip_media: bool,
    /// Hold WebSocket client→server messages while master `intercept` is on (default false).
    pub intercept_ws_c2s: bool,
    /// Hold WebSocket server→client messages while master `intercept` is on (default false).
    pub intercept_ws_s2c: bool,
    /// "Intercept requests based on the following rules": off holds every request.
    pub use_rules: bool,
    /// "Automatically update Content-Length header" on forwarded requests/responses.
    pub fix_length: bool,
    /// "Intercept HTTPS": decrypt CONNECT tunnels (needs `tls`).
    pub decrypt_https: bool,
    /// "Only in scope": Intercept holds only requests inside `scope`.
    pub intercept_only_in_scope: bool,
    /// Read timeout for browser and target connections, in seconds.
    pub read_timeout_secs: u64,
    /// Check real servers' certificates (`upstream_tls`) or accept any.
    pub verify_upstream_tls: bool,
    /// Negotiate HTTP/2 (`h2`) via TLS ALPN on both browser and upstream legs.
    pub enable_http2: bool,
    /// Active HTTP Match & Replace rules.
    pub rules: Vec<Rule>,
    /// Target > Scope filter.
    pub scope: crate::scope::TargetScope,
    /// Host patterns whose HTTPS is tunnelled unopened even with "Intercept HTTPS" on.
    pub tls_passthrough: Vec<String>,
    /// File extensions Intercept lets through when `use_rules` is on.
    pub skip_extensions: Vec<String>,
    /// Upstream proxy routing configuration.
    pub upstream_proxy: crate::upstream::UpstreamProxyConfig,
    /// Per-host Basic/Bearer/Digest/NTLM/API-Key credentials.
    pub platform_auth: Vec<crate::auth::PlatformAuthRule>,
    /// Per-host client TLS certificates (mTLS).
    pub client_certs: Vec<crate::auth::ClientCertRule>,
    /// Embedded sandboxed Rhai traffic hooks.
    pub scripts: Vec<crate::script::UserScript>,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        let proto = crate::upstream::ProtocolSettings::default();
        ProxyConfig {
            body_limit: rules::DEFAULT_BODY_LIMIT_KIB * 1024,
            intercept_requests: true,
            intercept_responses: false,
            intercept_response_skip_media: true,
            intercept_ws_c2s: false,
            intercept_ws_s2c: false,
            use_rules: true,
            fix_length: true,
            decrypt_https: true,
            intercept_only_in_scope: false,
            read_timeout_secs: 120,
            verify_upstream_tls: proto.verify_upstream_tls,
            enable_http2: proto.enable_http2,
            rules: Vec::new(),
            scope: crate::scope::TargetScope::default(),
            tls_passthrough: Vec::new(),
            skip_extensions: rules::default_skip_extensions(),
            upstream_proxy: crate::upstream::UpstreamProxyConfig::default(),
            platform_auth: Vec::new(),
            client_certs: Vec::new(),
            scripts: Vec::new(),
        }
    }
}

impl ProxyConfig {
    pub fn read_timeout(&self) -> Duration {
        Duration::from_secs(self.read_timeout_secs.max(1))
    }

    pub fn from_headless(settings: &HeadlessProxyConfig, rules: Vec<Rule>, decrypt_https: bool) -> Self {
        ProxyConfig {
            body_limit: settings.max_body_kib.saturating_mul(1024),
            intercept_requests: settings.intercept_requests,
            intercept_responses: settings.intercept_responses,
            intercept_response_skip_media: settings.intercept_response_skip_media,
            intercept_ws_c2s: settings.intercept_ws_c2s,
            intercept_ws_s2c: settings.intercept_ws_s2c,
            use_rules: settings.intercept_rules,
            fix_length: settings.fix_length,
            decrypt_https,
            intercept_only_in_scope: false,
            read_timeout_secs: settings.proxy_read_timeout_secs,
            verify_upstream_tls: settings.verify_upstream_tls,
            enable_http2: settings.enable_http2,
            rules,
            scope: crate::scope::TargetScope::default(),
            tls_passthrough: Vec::new(),
            skip_extensions: rules::default_skip_extensions(),
            upstream_proxy: settings.upstream_proxy.clone(),
            platform_auth: settings.platform_auth.clone(),
            client_certs: settings.client_certs.clone(),
            scripts: settings.scripts.clone(),
        }
    }
}

#[derive(Clone)]
pub struct Shared {
    pub history: History,
    pub next_id: Arc<Mutex<usize>>,
    /// Logger's capture switch, shared with the rest of the app: while it is set the proxy
    /// forwards traffic as usual and records none of it.
    pub capture_paused: Arc<AtomicBool>,
    /// Settings > Proxy > Storage and limits (shared with `Recorder`).
    pub entry_limit: Arc<std::sync::atomic::AtomicUsize>,
    pub pause_when_full: Arc<AtomicBool>,
    pub intercept: Arc<AtomicBool>,
    pub held: Arc<Mutex<Vec<Held>>>,
    pub events: Events,
    pub running: Arc<AtomicBool>,
    pub stop: Arc<AtomicBool>,
    /// Immutable runtime configuration snapshot swapped atomically when settings change.
    pub config: Arc<RwLock<Arc<ProxyConfig>>>,
    /// Per-host certificates from the root CA; None when no CA is loaded.
    pub tls: Arc<Mutex<Option<Arc<crate::ca::TlsConfigCache>>>>,
    /// How the proxy verifies real servers when it intercepts HTTPS.
    pub upstream_tls: Arc<rustls::ClientConfig>,
    /// WebSocket messages captured so far, on the same storage budget as the history.
    pub ws_messages: crate::websocket::MessageLog,
    /// Hands out message ids, counting up for the life of the project.
    pub ws_next_id: Arc<Mutex<usize>>,
    /// The upgraded connections open right now, so the app can send a frame on one.
    pub ws_live: crate::websocket::LiveLinks,
    /// Optional UI wake callback invoked when proxy-side state (held items, WS frames, live links) changes.
    pub on_activity: Option<Arc<dyn Fn() + Send + Sync>>,
}

pub use crate::events::{Event, Events, Level, log, log_error, log_warning};
pub use crate::upstream::upstream_client_config;

/// True when the listener interface only accepts connections from this machine: a loopback
/// address (127.0.0.0/8, ::1) or "localhost". Anything else (0.0.0.0, ::, a LAN address, a
/// host name) lets other machines use the proxy, and through it reach anything it can.
pub fn is_loopback_interface(host: &str) -> bool {
    let h = host.trim();
    let bare = h.strip_prefix('[').and_then(|x| x.strip_suffix(']')).unwrap_or(h);
    bare.eq_ignore_ascii_case("localhost") || bare.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// The warning shown and logged for a listener that isn't on loopback.
pub fn exposed_listener_warning(host: &str) -> String {
    format!("The proxy listens on {}, not only on this machine: other devices on the network can send traffic through it and see what it records. Use 127.0.0.1 unless you need this.", host.trim())
}

/// Start listening on `addr`. Returns an error text if the port can't be opened.
#[cfg(test)]
pub fn start(shared: Shared, addr: String) -> Result<(), String> {
    // the app stops the listener through `shared.stop`; the handle is not needed here
    listen(shared, addr).map(drop)
}

/// Start a listener with explicit options and independent `running`/`stop` flags.
pub fn start_with(
    shared: Shared,
    addr: String,
    opts: ListenerOptions,
    running: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
) -> Result<(), String> {
    listen_with(shared, addr, opts, running, stop).map(drop)
}

/// A running listener: what is needed to stop it and wait for the traffic it let in.
pub struct Listener {
    stop: Arc<AtomicBool>,
    accept_loop: std::thread::JoinHandle<()>,
    in_flight: Arc<std::sync::atomic::AtomicUsize>,
}

impl Listener {
    /// Stop taking new connections, close the listening socket, and wait up to `grace` for the
    /// connections already accepted to finish, so what they record lands in the history.
    /// Returns how many were still open when the grace ran out (0 when all finished).
    pub fn shutdown(self, grace: Duration) -> usize {
        self.stop.store(true, Ordering::SeqCst);
        // the accept loop polls the flag every few milliseconds; joining it drops the socket
        let _ = self.accept_loop.join();
        let deadline = std::time::Instant::now() + grace;
        loop {
            let open = self.in_flight.load(Ordering::SeqCst);
            if open == 0 || std::time::Instant::now() >= deadline {
                return open;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

/// Counts a connection as open for as long as it lives, even if its handler panics.
struct InFlight(Arc<std::sync::atomic::AtomicUsize>);

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Maximum concurrent proxy worker threads so a connection flood cannot exhaust OS threads or RAM.
const MAX_CONCURRENT_CONNECTIONS: usize = 512;

/// Configuration for a proxy listener (additional listeners, and invisible/transparent mode).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct ListenerConfig {
    pub id: u64,
    pub host: String,
    pub port: u16,
    /// Invisible/transparent mode: accept origin-form HTTP requests (routed via `Host` or
    /// `redirect_host`) and direct TLS ClientHello connections (routed via SNI or `redirect_host`).
    pub invisible: bool,
    /// Optional fixed target host for invisible/transparent redirection.
    pub redirect_host: String,
    /// Optional fixed target port (0 = derive from Host header, or 80/443).
    pub redirect_port: u16,
    /// Connect to upstream over HTTPS even when the client arrived over plain HTTP.
    pub force_tls: bool,
}

impl Default for ListenerConfig {
    fn default() -> Self {
        ListenerConfig {
            id: 0,
            host: crate::rules::PROXY_HOST.into(),
            port: 8081,
            invisible: false,
            redirect_host: String::new(),
            redirect_port: 0,
            force_tls: false,
        }
    }
}

/// Per-listener routing options passed to connection handlers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ListenerOptions {
    pub invisible: bool,
    pub redirect_host: String,
    pub redirect_port: u16,
    pub force_tls: bool,
}

impl From<&ListenerConfig> for ListenerOptions {
    fn from(c: &ListenerConfig) -> Self {
        ListenerOptions {
            invisible: c.invisible,
            redirect_host: c.redirect_host.trim().to_string(),
            redirect_port: c.redirect_port,
            force_tls: c.force_tls,
        }
    }
}

/// Start listening on `addr` and return the handle that stops it. Setting `shared.stop` stops
/// it as well; the handle adds a join of the accept loop and a wait for open connections.
pub fn listen(shared: Shared, addr: String) -> Result<Listener, String> {
    let running = shared.running.clone();
    let stop = shared.stop.clone();
    listen_with(shared, addr, ListenerOptions::default(), running, stop)
}

/// Start a listener on `addr` with explicit options and its own `running`/`stop` flags so
/// multiple listeners can run concurrently against the same [`Shared`] state.
pub fn listen_with(
    shared: Shared,
    addr: String,
    opts: ListenerOptions,
    running: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
) -> Result<Listener, String> {
    let listener = TcpListener::bind(&addr).map_err(|e| format!("Proxy could not listen on {addr}: {e}"))?;
    listener.set_nonblocking(true).ok();
    running.store(true, Ordering::SeqCst);
    stop.store(false, Ordering::SeqCst);
    let mode = if opts.invisible { " (invisible mode)" } else { "" };
    log(&shared.events, format!("Proxy listener started on {addr}{mode}"));
    shared.notify_ui();
    let stop_ret = stop.clone();
    let in_flight = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let open = in_flight.clone();
    let accept_loop = std::thread::spawn(move || {
        while !stop.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    if open.load(Ordering::SeqCst) >= MAX_CONCURRENT_CONNECTIONS {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        let _ = stream.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        continue;
                    }
                    let sh = shared.clone();
                    let conn_opts = opts.clone();
                    let conn_stop = stop.clone();
                    open.fetch_add(1, Ordering::SeqCst);
                    let guard = InFlight(open.clone());
                    let spawned = std::thread::Builder::new().name("proxy-conn".into()).spawn(move || {
                        let _guard = guard;
                        let _ = stream.set_nonblocking(false);
                        handle_with(sh, stream, &conn_opts, conn_stop);
                    });
                    if let Err(e) = spawned {
                        log_error(&shared.events, format!("Proxy could not spawn worker thread: {e}"));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    log_error(&shared.events, format!("Proxy accept error: {e}"));
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }
        drop(listener);
        running.store(false, Ordering::SeqCst);
        log(&shared.events, format!("Proxy listener stopped on {addr}"));
        shared.notify_ui();
    });
    Ok(Listener { stop: stop_ret, accept_loop, in_flight })
}

/// Narrow configuration slice needed to construct a headless [`Shared`] proxy state without
/// depending on application settings or UI state.
#[derive(Clone, Debug)]
pub struct HeadlessProxyConfig {
    pub max_entries: usize,
    pub max_body_kib: usize,
    pub pause_when_full: bool,
    pub intercept_requests: bool,
    pub intercept_responses: bool,
    pub intercept_response_skip_media: bool,
    pub intercept_ws_c2s: bool,
    pub intercept_ws_s2c: bool,
    pub intercept_rules: bool,
    pub fix_length: bool,
    pub proxy_read_timeout_secs: u64,
    pub upstream_proxy: crate::upstream::UpstreamProxyConfig,
    pub platform_auth: Vec<crate::auth::PlatformAuthRule>,
    pub client_certs: Vec<crate::auth::ClientCertRule>,
    pub verify_upstream_tls: bool,
    pub enable_http2: bool,
    pub scripts: Vec<crate::script::UserScript>,
}

impl Shared {
    /// A proxy to run with no window behind it, from the saved settings.
    ///
    /// The listener, the Match & Replace rules and the capture all work exactly as they do in
    /// the app; what the app keeps current each frame -- scope, limits, upstream proxy -- is set
    /// once here from `settings` instead. Interception is left off, since there is no one to
    /// release a held request. `history`/`next_id` are shared so the caller can keep what was
    /// captured. The CA cache, when one is loaded, lets it open intercepted HTTPS.
    pub fn headless(
        history: History,
        next_id: Arc<Mutex<usize>>,
        rules: Vec<Rule>,
        settings: &HeadlessProxyConfig,
        tls: Option<Arc<crate::ca::TlsConfigCache>>,
        ws_messages: crate::websocket::MessageLog,
    ) -> Self {
        let cfg = ProxyConfig::from_headless(settings, rules, tls.is_some());
        Shared {
            history,
            next_id,
            ws_messages,
            ws_next_id: Arc::new(Mutex::new(0)),
            ws_live: Arc::new(Mutex::new(Vec::new())),
            capture_paused: Arc::new(AtomicBool::new(false)),
            entry_limit: Arc::new(std::sync::atomic::AtomicUsize::new(settings.max_entries.max(1))),
            pause_when_full: Arc::new(AtomicBool::new(settings.pause_when_full)),
            intercept: Arc::new(AtomicBool::new(false)),
            held: Arc::new(Mutex::new(Vec::new())),
            events: Arc::new(Mutex::new(Default::default())),
            running: Arc::new(AtomicBool::new(false)),
            stop: Arc::new(AtomicBool::new(false)),
            config: Arc::new(RwLock::new(Arc::new(cfg))),
            tls: Arc::new(Mutex::new(tls)),
            upstream_tls: upstream_client_config(),
            on_activity: None,
        }
    }

    /// The traffic store, as the recording path takes it.
    fn recorder(&self) -> crate::store::Recorder {
        crate::store::Recorder {
            history: self.history.clone(),
            next_id: self.next_id.clone(),
            paused: self.capture_paused.clone(),
            limit: self.entry_limit.clone(),
            pause_when_full: self.pause_when_full.clone(),
        }
    }
}

/// Largest request/response head the proxy reads (all header lines together).
pub const MAX_HEAD: usize = 256 * 1024;
/// Largest single header line after the request line (the request line may use the whole
/// `MAX_HEAD`, for long URLs).
pub const MAX_HEADER_LINE: usize = 64 * 1024;
/// Largest request body the proxy accepts (larger ones get 413).
pub const MAX_REQUEST_BODY: u64 = 64 * 1024 * 1024;

#[derive(Debug, PartialEq)]
enum HeadError {
    /// The connection ended (or failed) before a head arrived.
    Closed,
    /// A line or the whole head is over the limits.
    TooLarge,
}

/// Read a head (up to the blank line) as bytes, without ever holding more than the limits:
/// each line is read through a bounded reader, so a line that never ends can't grow memory.
fn read_head_bytes(r: &mut impl BufRead) -> Result<Vec<u8>, HeadError> {
    let mut head = Vec::new();
    let mut first = true;
    loop {
        let room = MAX_HEAD - head.len();
        let cap = if first { room } else { room.min(MAX_HEADER_LINE) };
        let mut line = Vec::new();
        let n = r.by_ref().take(cap as u64 + 1).read_until(b'\n', &mut line).map_err(|_| HeadError::Closed)?;
        if n == 0 {
            return if head.is_empty() { Err(HeadError::Closed) } else { Ok(head) };
        }
        if line.len() > cap {
            return Err(HeadError::TooLarge);
        }
        if line == b"\r\n" || line == b"\n" {
            return Ok(head);
        }
        head.extend_from_slice(&line);
        first = false;
    }
}

/// Poll interval while waiting for a client request head so listener `stop` is noticed promptly.
const STOP_POLL: Duration = Duration::from_millis(200);

/// Like [`read_head_bytes`], but polls `stop` every [`STOP_POLL`] so idle keep-alive or
/// unstarted client sockets exit cleanly when a listener shuts down.
fn read_head_bytes_stoppable<S: Read + PollTimeout>(
    r: &mut BufReader<S>,
    idle: Duration,
    stop: &AtomicBool,
) -> Result<Vec<u8>, HeadError> {
    r.get_mut().set_read_timeout_only(STOP_POLL);
    let mut last_data = std::time::Instant::now();
    let res = (|| {
        let mut head = Vec::new();
        let mut first = true;
        loop {
            if stop.load(Ordering::SeqCst) {
                return Err(HeadError::Closed);
            }
            let room = MAX_HEAD - head.len();
            let cap = if first { room } else { room.min(MAX_HEADER_LINE) };
            let mut line = Vec::new();
            loop {
                let prev_len = line.len();
                let rem_cap = cap.saturating_sub(prev_len);
                match r.by_ref().take(rem_cap as u64 + 1).read_until(b'\n', &mut line) {
                    Ok(0) => {
                        if !line.is_empty() {
                            if line == b"\r\n" || line == b"\n" {
                                return Ok(head);
                            }
                            head.extend_from_slice(&line);
                            return Ok(head);
                        }
                        return if head.is_empty() { Err(HeadError::Closed) } else { Ok(head) };
                    }
                    Ok(_) => {
                        last_data = std::time::Instant::now();
                        if line.len() > cap {
                            return Err(HeadError::TooLarge);
                        }
                        if line.ends_with(b"\n") {
                            if line == b"\r\n" || line == b"\n" {
                                return Ok(head);
                            }
                            head.extend_from_slice(&line);
                            first = false;
                            break;
                        }
                        head.extend_from_slice(&line);
                        return Ok(head);
                    }
                    Err(e) if is_timeout(&e) => {
                        if line.len() > prev_len {
                            last_data = std::time::Instant::now();
                        }
                        if line.len() > cap {
                            return Err(HeadError::TooLarge);
                        }
                        if stop.load(Ordering::SeqCst) || last_data.elapsed() >= idle {
                            return Err(HeadError::Closed);
                        }
                    }
                    Err(_) => return Err(HeadError::Closed),
                }
            }
        }
    })();
    r.get_mut().set_read_timeout_only(idle);
    res
}

/// `read_head_bytes` as text (UTF-8, or Latin-1 for other bytes); None if none arrived or
/// it was too large.
#[cfg(test)]
fn read_head(r: &mut impl BufRead) -> Option<String> {
    read_head_bytes(r).ok().map(|b| crate::codec::decode_header_bytes(&b).0)
}

/// Answer the client with an error and end the connection (nothing more is read from it, so
/// no leftover request bytes can be taken for another request).
fn reject(sh: &Shared, client: &mut impl Write, code: u16, reason: &str, msg: &str) {
    log_warning(&sh.events, format!("Rejected a request ({code} {reason}): {msg}"));
    let _ = client.write_all(format!("HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}", msg.len()).as_bytes());
    let _ = client.flush();
}

/// How a request's body is framed.
#[derive(Debug, PartialEq)]
enum BodyLen {
    /// `Content-Length` bytes (0 when the request has no body).
    Fixed(u64),
    /// `Transfer-Encoding: chunked`: read chunk by chunk, then forwarded with a length.
    Chunked,
}

/// How long a request's body is, by strict rules (desync prevention): at most one
/// Content-Length, made of digits only; a Transfer-Encoding only when it is exactly `chunked`
/// and comes without a Content-Length (with both, the two could be read differently
/// upstream); no more than `MAX_REQUEST_BODY`. Err: (status, reason, message) for the client.
fn request_body_length(head: &str) -> Result<BodyLen, (u16, &'static str, String)> {
    let mut lengths = Vec::new();
    let mut codings: Vec<String> = Vec::new();
    for line in head.lines().skip(1) {
        let Some((k, v)) = line.split_once(':') else { continue };
        let k = k.trim();
        if k.eq_ignore_ascii_case("content-length") {
            lengths.push(v.trim().to_string());
        } else if k.eq_ignore_ascii_case("transfer-encoding") {
            codings.extend(v.split(',').map(|c| c.trim().to_ascii_lowercase()).filter(|c| !c.is_empty()));
        }
    }
    if !codings.is_empty() {
        return if !lengths.is_empty() {
            Err((400, "Bad Request", "The request has both Content-Length and Transfer-Encoding.".into()))
        } else if codings == ["chunked"] {
            Ok(BodyLen::Chunked)
        } else {
            Err((501, "Not Implemented", format!("Request Transfer-Encoding {:?} isn't supported; only chunked is.", codings.join(", "))))
        };
    }
    match lengths.as_slice() {
        [] => Ok(BodyLen::Fixed(0)),
        [one] => {
            if one.is_empty() || one.len() > 19 || !one.bytes().all(|b| b.is_ascii_digit()) {
                return Err((400, "Bad Request", format!("Invalid Content-Length {one:?}: it must be digits only.")));
            }
            let n: u64 = one.parse().map_err(|_| (400, "Bad Request", format!("Invalid Content-Length {one:?}.")))?;
            if n > MAX_REQUEST_BODY {
                return Err((413, "Payload Too Large", format!("The request body is {n} bytes; the proxy accepts up to {} MiB.", MAX_REQUEST_BODY >> 20)));
            }
            Ok(BodyLen::Fixed(n))
        }
        _ => Err((400, "Bad Request", "The request has more than one Content-Length.".into())),
    }
}

/// Maximum number of trailer header lines accepted after the terminating zero-length chunk.
const MAX_CHUNK_TRAILERS: usize = 128;

/// Read a chunked request body from the client, joined up, refusing more than
/// `MAX_REQUEST_BODY`. Trailer fields are read and dropped. `None` when the client stops early
/// or sends something that is not chunked framing.
fn read_chunked_body(r: &mut impl BufRead) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let mut line = Vec::new();
        let n = r.by_ref().take(MAX_HEADER_LINE as u64 + 1).read_until(b'\n', &mut line).ok()?;
        if n == 0 || line.len() > MAX_HEADER_LINE || !line.ends_with(b"\n") {
            return None;
        }
        let text = std::str::from_utf8(&line).ok()?;
        let size_str = text.split(';').next()?.trim();
        if size_str.is_empty() || !size_str.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let size_u64 = u64::from_str_radix(size_str, 16).ok()?;
        if size_u64 == 0 {
            // trailers, up to the blank line that ends the body
            let mut trailer_lines = 0usize;
            loop {
                let mut t = Vec::new();
                let n = r.by_ref().take(MAX_HEADER_LINE as u64 + 1).read_until(b'\n', &mut t).ok()?;
                if n == 0 || t.len() > MAX_HEADER_LINE {
                    return None;
                }
                if t == b"\r\n" || t == b"\n" {
                    return Some(out);
                }
                trailer_lines += 1;
                if trailer_lines > MAX_CHUNK_TRAILERS {
                    return None;
                }
            }
        }
        let new_len_u64 = (out.len() as u64).checked_add(size_u64)?;
        if new_len_u64 > MAX_REQUEST_BODY {
            return None;
        }
        let new_len = usize::try_from(new_len_u64).ok()?;
        let start = out.len();
        out.resize(new_len, 0);
        r.read_exact(&mut out[start..]).ok()?;
        let mut crlf = [0u8; 2];
        r.read_exact(&mut crlf).ok()?;
        if &crlf != b"\r\n" {
            return None;
        }
    }
}

/// A header line made safe to forward: None when there's no valid header name (a field name
/// is a token: letters, digits and !#$%&'*+-.^_`|~, directly followed by ':'); otherwise the
/// line with control characters (bare CR, LF, NUL and the like, but not tab) removed from
/// the value, so nothing can start a new line upstream.
fn sanitize_header_line(line: &str) -> Option<String> {
    let (name, value) = line.split_once(':')?;
    let token = |c: char| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c);
    if name.is_empty() || !name.chars().all(token) {
        return None;
    }
    Some(format!("{name}:{}", strip_controls(value)))
}

/// `s` without ASCII control characters other than tab. (Bytes 0x80..=0xFF, kept as Latin-1
/// characters, are left alone.)
fn strip_controls(s: &str) -> String {
    s.chars().filter(|&c| c == '\t' || !((c as u32) < 0x20 || c == '\u{7f}')).collect()
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then_some(v.trim())
    })
}

/// True if any header named `name` carries `token` in a comma-separated token list.
fn header_has_token(head: &str, name: &str, token: &str) -> bool {
    head.lines().skip(1).any(|l| {
        let Some((k, v)) = l.split_once(':') else { return false };
        k.trim().eq_ignore_ascii_case(name)
            && v.split(',').any(|t| t.trim().eq_ignore_ascii_case(token))
    })
}

impl Shared {
    /// Notify the attached UI (if any) that proxy-managed state changed.
    pub fn notify_ui(&self) {
        if let Some(cb) = &self.on_activity {
            cb();
        }
    }

    /// Load the current immutable configuration snapshot in a single read-lock acquisition.
    pub fn config(&self) -> Arc<ProxyConfig> {
        Arc::clone(&*self.config.read().unwrap_or_else(|e| e.into_inner()))
    }

    /// Replace the active configuration snapshot if it differs from the current one.
    pub fn set_config(&self, cfg: ProxyConfig) {
        {
            let cur = self.config.read().unwrap_or_else(|e| e.into_inner());
            if **cur == cfg {
                return;
            }
        }
        *self.config.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(cfg);
    }

    /// Mutate a cloned copy of the active configuration snapshot and swap it in atomically.
    pub fn update_config(&self, f: impl FnOnce(&mut ProxyConfig)) {
        let mut guard = self.config.write().unwrap_or_else(|e| e.into_inner());
        let mut next = (**guard).clone();
        f(&mut next);
        if **guard != next {
            *guard = Arc::new(next);
        }
    }

    fn read_timeout(&self) -> Duration {
        self.config().read_timeout()
    }

    /// The upstream proxy route for `host` (None: direct; Err: switched on or rule matched but unusable).
    fn route_for(&self, cfg: &ProxyConfig, host: &str) -> Result<Option<crate::upstream::Route>, String> {
        cfg.upstream_proxy.route_for(host)
    }

    /// A connection to the target, directly or through the upstream proxy.
    fn connect_target(&self, cfg: &ProxyConfig, host: &str, port: u16) -> Result<TcpStream, String> {
        let route = self.route_for(cfg, host)?;
        crate::upstream::connect(route.as_ref(), host, port, cfg.read_timeout()).map_err(|e| e.to_string())
    }

    /// TLS settings for `host`, attaching any matching per-host client certificate (mTLS)
    /// and offering ALPN `h2` when HTTP/2 is enabled. Uses the global ALPN/mTLS cache unless
    /// a custom `upstream_tls` root store was injected (e.g. in tests).
    fn target_tls_for(&self, cfg: &ProxyConfig, host: &str, port: u16) -> Result<Arc<rustls::ClientConfig>, String> {
        self.target_tls_with_alpn(cfg, host, port, true)
    }

    /// TLS settings for `host` restricted to HTTP/1.1 ALPN (for WebSocket upgrades and NTLM,
    /// which cannot be spoken over HTTP/2).
    fn target_tls_for_h1(&self, cfg: &ProxyConfig, host: &str, port: u16) -> Result<Arc<rustls::ClientConfig>, String> {
        self.target_tls_with_alpn(cfg, host, port, false)
    }

    fn target_tls_with_alpn(
        &self,
        cfg: &ProxyConfig,
        host: &str,
        port: u16,
        allow_h2: bool,
    ) -> Result<Arc<rustls::ClientConfig>, String> {
        let match_target = crate::upstream::authority(host, port);
        let offer_h2 = allow_h2 && cfg.enable_http2;
        let alpn: &[&[u8]] = if offer_h2 { &[b"h2", b"http/1.1"] } else { &[b"http/1.1"] };
        if cfg.verify_upstream_tls
            && crate::auth::matching_cert(&cfg.client_certs, &match_target).is_none()
            && !Arc::ptr_eq(&self.upstream_tls, &upstream_client_config())
        {
            if offer_h2 {
                let mut custom = (*self.upstream_tls).clone();
                custom.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
                return Ok(Arc::new(custom));
            }
            if !self.upstream_tls.alpn_protocols.is_empty()
                && self.upstream_tls.alpn_protocols != [b"http/1.1".to_vec()]
            {
                let mut custom = (*self.upstream_tls).clone();
                custom.alpn_protocols = vec![b"http/1.1".to_vec()];
                return Ok(Arc::new(custom));
            }
            return Ok(Arc::clone(&self.upstream_tls));
        }
        crate::upstream::client_tls_config_with_alpn(cfg.verify_upstream_tls, &cfg.client_certs, &match_target, alpn)
    }
}


mod pipeline;
mod tls_h2;
mod upstream_io;
mod ws_exchange;

pub use tls_h2::{extract_tls_sni, should_passthrough_tls};
pub use upstream_io::MAX_BUFFERED;
#[cfg(test)]
use tls_h2::configure_client_timeouts;
use tls_h2::{handle_with, parse_wire_request_bytes, split_authority};
use upstream_io::{
    hold_item, plain_with, recorded_response, send_upstream_authed, should_hold_response_with,
    should_hold_with, should_hold_ws, stream_rest, tunnel, Target, Upstream,
};
#[cfg(test)]
use upstream_io::{absolute_form, response_complete, should_hold, split_target};
use ws_exchange::{exchange, is_timeout, wants_websocket, websocket_exchange, PollTimeout};

#[cfg(test)]
mod tests;
