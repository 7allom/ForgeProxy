//! Outgoing connections: directly, or through an upstream proxy (HTTP CONNECT or SOCKS5),
//! and whether real servers' certificates are checked. Used by the proxy (every connection
//! it opens to a target) and by the tools' HTTP client (`http::send`).

use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamProxyType {
    /// No upstream proxy (the same as switched off).
    Direct,
    /// An HTTP proxy: every connection is opened with `CONNECT host:port`.
    #[default]
    HttpConnect,
    /// A SOCKS5 proxy (no authentication); host names are resolved by the proxy.
    Socks5,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct UpstreamRule {
    pub enabled: bool,
    /// Destination host pattern: exact host (`api.internal`), wildcard (`*.internal`), or `*`.
    pub destination: String,
    pub proxy_type: UpstreamProxyType,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
}

impl Default for UpstreamRule {
    fn default() -> Self {
        UpstreamRule {
            enabled: true,
            destination: String::new(),
            proxy_type: UpstreamProxyType::Direct,
            host: String::new(),
            port: 8080,
            username: String::new(),
            password: String::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct UpstreamProxyConfig {
    pub enabled: bool,
    pub proxy_type: UpstreamProxyType,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    /// Per-host routing overrides evaluated top-to-bottom before the default upstream proxy.
    #[serde(default)]
    pub rules: Vec<UpstreamRule>,
}

impl Default for UpstreamProxyConfig {
    fn default() -> Self {
        UpstreamProxyConfig {
            enabled: false,
            proxy_type: UpstreamProxyType::HttpConnect,
            host: String::new(),
            port: 8080,
            username: String::new(),
            password: String::new(),
            rules: Vec::new(),
        }
    }
}

fn default_enable_http2() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProtocolSettings {
    /// Check real servers' certificates against Mozilla's roots. Off (the default) accepts
    /// any certificate, for internal and self-signed test targets.
    pub verify_upstream_tls: bool,
    /// Negotiate HTTP/2 (`h2`) over TLS ALPN in the proxy (both browser and upstream legs)
    /// and in Auto mode for tools.
    #[serde(default = "default_enable_http2")]
    pub enable_http2: bool,
}

#[allow(clippy::derivable_impls)]
impl Default for ProtocolSettings {
    fn default() -> Self {
        ProtocolSettings {
            verify_upstream_tls: false,
            enable_http2: true,
        }
    }
}

/// Where connections go when an upstream proxy is in use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    pub kind: UpstreamProxyType,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
}

impl Route {
    /// `Proxy-Authorization` header value (`Basic ...`) when credentials are configured.
    pub fn proxy_authorization(&self) -> Option<String> {
        if self.username.is_empty() {
            return None;
        }
        let creds = format!("{}:{}", self.username, self.password);
        Some(format!("Basic {}", crate::codec::base64_encode(creds.as_bytes(), false, true)))
    }
}

pub use crate::auth::host_matches_pattern;

impl UpstreamProxyConfig {
    /// The default route (ignoring per-host rules): None for direct connections; Err when the
    /// default upstream proxy is on but has no address. Connections then fail rather than quietly
    /// going direct (traffic meant for the proxy mustn't leak past it).
    pub fn route(&self) -> Result<Option<Route>, String> {
        if !self.enabled || self.proxy_type == UpstreamProxyType::Direct {
            return Ok(None);
        }
        let host = self.host.trim();
        if host.is_empty() || self.port == 0 {
            return Err("The upstream proxy is switched on but has no host or port (Settings > Network > Connections).".into());
        }
        Ok(Some(Route {
            kind: self.proxy_type,
            host: host.to_string(),
            port: self.port,
            username: self.username.clone(),
            password: self.password.clone(),
        }))
    }

    /// Resolve the route for `dest_host`: first matching enabled per-host rule wins (including
    /// an explicit `Direct` bypass), falling back to [`Self::route`].
    pub fn route_for(&self, dest_host: &str) -> Result<Option<Route>, String> {
        for rule in &self.rules {
            if !rule.enabled || !host_matches_pattern(dest_host, &rule.destination) {
                continue;
            }
            if rule.proxy_type == UpstreamProxyType::Direct {
                return Ok(None);
            }
            let host = rule.host.trim();
            if host.is_empty() || rule.port == 0 {
                return Err(format!(
                    "Upstream routing rule for {:?} has no proxy host or port (Settings > Network > Connections).",
                    rule.destination
                ));
            }
            return Ok(Some(Route {
                kind: rule.proxy_type,
                host: host.to_string(),
                port: rule.port,
                username: rule.username.clone(),
                password: rule.password.clone(),
            }));
        }
        self.route()
    }
}

/// Everything about outgoing connections a request needs (copied into worker threads).
#[derive(Clone, Debug, PartialEq)]
pub struct NetConfig {
    pub upstream: UpstreamProxyConfig,
    pub verify_tls: bool,
    pub enable_http2: bool,
    pub platform_auth: Vec<crate::auth::PlatformAuthRule>,
    pub client_certs: Vec<crate::auth::ClientCertRule>,
}

impl Default for NetConfig {
    fn default() -> Self {
        NetConfig {
            upstream: UpstreamProxyConfig::default(),
            verify_tls: false,
            enable_http2: true,
            platform_auth: Vec::new(),
            client_certs: Vec::new(),
        }
    }
}

/// "host:port", with IPv6 addresses in brackets.
pub fn authority(host: &str, port: u16) -> String {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if bare.contains(':') { format!("[{bare}]:{port}") } else { format!("{bare}:{port}") }
}

/// Connect to `host:port` honoring a shared `timeout` deadline across all resolved addresses,
/// aborting early if `cancel` turns true.
pub fn connect_tcp_timeout_cancellable(
    host: &str,
    port: u16,
    timeout: Duration,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> io::Result<TcpStream> {
    use std::net::ToSocketAddrs;
    use std::sync::atomic::Ordering;
    let cancelled = || io::Error::new(io::ErrorKind::ConnectionAborted, "Cancelled");
    if cancel.is_some_and(|c| c.load(Ordering::SeqCst)) {
        return Err(cancelled());
    }
    let bare = host.trim().trim_start_matches('[').trim_end_matches(']');
    if bare.is_empty() || bare.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("invalid host: {host:?}")));
    }
    let addrs: Vec<std::net::SocketAddr> = (bare, port).to_socket_addrs()?.collect();
    if addrs.is_empty() {
        return Err(io::Error::new(io::ErrorKind::AddrNotAvailable, format!("no address for {bare}:{port}")));
    }
    let deadline = std::time::Instant::now() + timeout;
    let mut last_err = None;
    for (idx, addr) in addrs.iter().enumerate() {
        if cancel.is_some_and(|c| c.load(Ordering::SeqCst)) {
            return Err(cancelled());
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            last_err = Some(io::Error::new(io::ErrorKind::TimedOut, format!("timed out connecting to {bare}:{port}")));
            break;
        }
        let left = (addrs.len() - idx) as u32;
        let attempt_timeout = (remaining / left).max(Duration::from_millis(50).min(remaining));
        match TcpStream::connect_timeout(addr, attempt_timeout) {
            Ok(s) => return Ok(s),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, format!("no address for {bare}:{port}"))))
}

/// Connect to `host:port` honoring a shared `timeout` deadline across all resolved addresses.
pub fn connect_tcp_timeout(host: &str, port: u16, timeout: Duration) -> io::Result<TcpStream> {
    connect_tcp_timeout_cancellable(host, port, timeout, None)
}

/// Open a TCP connection to `host:port`, directly or through `route`. `timeout` bounds the
/// TCP connect and proxy handshake, and is set as both the read and write timeout on the stream.
pub fn connect(route: Option<&Route>, host: &str, port: u16, timeout: Duration) -> io::Result<TcpStream> {
    connect_cancellable(route, host, port, timeout, None)
}

/// Like [`connect`], aborting promptly if `cancel` is raised before connect or proxy handshake.
pub fn connect_cancellable(
    route: Option<&Route>,
    host: &str,
    port: u16,
    timeout: Duration,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> io::Result<TcpStream> {
    use std::sync::atomic::Ordering;
    let check_cancel = || -> io::Result<()> {
        if cancel.is_some_and(|c| c.load(Ordering::SeqCst)) {
            Err(io::Error::new(io::ErrorKind::ConnectionAborted, "Cancelled"))
        } else {
            Ok(())
        }
    };
    check_cancel()?;
    let Some(r) = route else {
        let s = connect_tcp_timeout_cancellable(host, port, timeout, cancel)?;
        let _ = s.set_read_timeout(Some(timeout));
        let _ = s.set_write_timeout(Some(timeout));
        return Ok(s);
    };
    let mut s = connect_tcp_timeout_cancellable(&r.host, r.port, timeout, cancel)
        .map_err(|e| io::Error::new(e.kind(), format!("upstream proxy {}: {e}", authority(&r.host, r.port))))?;
    let _ = s.set_read_timeout(Some(timeout));
    let _ = s.set_write_timeout(Some(timeout));
    check_cancel()?;
    match r.kind {
        UpstreamProxyType::HttpConnect => http_connect(&mut s, host, port, r.proxy_authorization().as_deref())?,
        UpstreamProxyType::Socks5 => socks5_connect(&mut s, host, port, &r.username, &r.password)?,
        UpstreamProxyType::Direct => {}
    }
    Ok(s)
}

/// `CONNECT host:port`, then read the proxy's answer head without consuming any bytes after
/// it (the tunnel's first bytes). Uses buffered `peek` + exact `read_exact` so responses are
/// read in minimal syscalls without over-reading into the tunnel payload. Any 2xx opens the tunnel.
fn http_connect(s: &mut TcpStream, host: &str, port: u16, proxy_auth: Option<&str>) -> io::Result<()> {
    if host.is_empty() || host.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("invalid CONNECT target host: {host:?}")));
    }
    let target = authority(host, port);
    let auth_line = match proxy_auth {
        Some(v) => format!("Proxy-Authorization: {v}\r\n"),
        None => String::new(),
    };
    s.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{auth_line}\r\n").as_bytes())?;
    const MAX_CONNECT_HEAD: usize = 16 * 1024;
    let mut head = Vec::new();
    let mut peek_buf = [0u8; 2048];
    while !head.ends_with(b"\r\n\r\n") && !head.ends_with(b"\n\n") {
        let peeked = s.peek(&mut peek_buf)?;
        if peeked == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "upstream proxy closed the connection during CONNECT"));
        }
        // Check whether the head terminator completes inside `head + peek_buf[..peeked]`.
        let tail_start = head.len().saturating_sub(3);
        let mut probe = Vec::with_capacity((head.len() - tail_start) + peeked);
        probe.extend_from_slice(&head[tail_start..]);
        probe.extend_from_slice(&peek_buf[..peeked]);
        let end_in_probe = probe
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|i| i + 4)
            .into_iter()
            .chain(probe.windows(2).position(|w| w == b"\n\n").map(|i| i + 2))
            .min();
        let take_n = match end_in_probe {
            Some(pos) => pos.saturating_sub(head.len() - tail_start).max(1).min(peeked),
            None => peeked,
        };
        if head.len() + take_n > MAX_CONNECT_HEAD {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "upstream proxy sent an oversized CONNECT response"));
        }
        let start = head.len();
        head.resize(start + take_n, 0);
        s.read_exact(&mut head[start..])?;
    }
    let status = String::from_utf8_lossy(&head).lines().next().unwrap_or("").to_string();
    let code = status.split_whitespace().nth(1).unwrap_or("");
    if code.starts_with('2') && code.len() == 3 && code.bytes().all(|b| b.is_ascii_digit()) {
        Ok(())
    } else {
        Err(io::Error::new(io::ErrorKind::ConnectionRefused, format!("upstream proxy refused CONNECT {target}: {status}")))
    }
}

/// SOCKS5 (RFC 1928) with optional RFC 1929 username/password authentication: CONNECT to the
/// host by name (or IP literal).
fn socks5_connect(s: &mut TcpStream, host: &str, port: u16, username: &str, password: &str) -> io::Result<()> {
    let fail = |msg: String| io::Error::new(io::ErrorKind::ConnectionRefused, msg);
    if username.is_empty() {
        s.write_all(&[5, 1, 0])?;
    } else {
        s.write_all(&[5, 2, 0, 2])?;
    }
    let mut reply = [0u8; 2];
    s.read_exact(&mut reply)?;
    if reply[0] != 5 {
        return Err(fail("upstream proxy did not answer as SOCKS5".into()));
    }
    match reply[1] {
        0 => {}
        2 if !username.is_empty() => {
            let ub = username.as_bytes();
            let pb = password.as_bytes();
            if ub.len() > 255 || pb.len() > 255 {
                return Err(fail("SOCKS5 username or password exceeds 255 bytes".into()));
            }
            let mut auth = Vec::with_capacity(3 + ub.len() + pb.len());
            auth.push(1); // RFC 1929 subnegotiation version
            auth.push(ub.len() as u8);
            auth.extend_from_slice(ub);
            auth.push(pb.len() as u8);
            auth.extend_from_slice(pb);
            s.write_all(&auth)?;
            let mut auth_reply = [0u8; 2];
            s.read_exact(&mut auth_reply)?;
            if auth_reply[0] != 1 || auth_reply[1] != 0 {
                return Err(fail("SOCKS5 proxy rejected the username or password".into()));
            }
        }
        0xFF => {
            return Err(fail(if username.is_empty() {
                "SOCKS5 proxy wants authentication; set a username and password in Settings > Network > Connections".into()
            } else {
                "SOCKS5 proxy rejected the offered authentication methods".into()
            }));
        }
        _ => {
            return Err(fail("SOCKS5 proxy requested an unsupported authentication method".into()));
        }
    }
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let mut req = vec![5, 1, 0];
    match bare.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => { req.push(1); req.extend_from_slice(&ip.octets()); }
        Ok(std::net::IpAddr::V6(ip)) => { req.push(4); req.extend_from_slice(&ip.octets()); }
        Err(_) => {
            let name = bare.as_bytes();
            if name.len() > 255 {
                return Err(fail(format!("host name too long for SOCKS5: {bare}")));
            }
            req.push(3);
            req.push(name.len() as u8);
            req.extend_from_slice(name);
        }
    }
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req)?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head)?;
    if head[0] != 5 || head[1] != 0 {
        let why = match head[1] {
            1 => "general failure", 2 => "not allowed by its rules", 3 => "network unreachable", 4 => "host unreachable",
            5 => "connection refused", 6 => "TTL expired", 7 => "command not supported", 8 => "address type not supported", _ => "unknown error",
        };
        return Err(fail(format!("SOCKS5 proxy couldn't reach {}: {why}", authority(host, port))));
    }
    // the bound address the proxy reports (unused), then the port
    let skip = match head[3] {
        1 => 4,
        4 => 16,
        3 => { let mut n = [0u8; 1]; s.read_exact(&mut n)?; n[0] as usize }
        _ => return Err(fail("SOCKS5 proxy sent an invalid reply".into())),
    };
    let mut rest = vec![0u8; skip + 2];
    s.read_exact(&mut rest)?;
    Ok(())
}

/// The route as a ureq proxy ("http://[user:pass@]host:port" or "socks5://[user:pass@]host:port";
/// ureq resolves names through a SOCKS proxy, like socks5h).
pub fn ureq_proxy(route: &Route) -> Result<ureq::Proxy, String> {
    let scheme = match route.kind {
        UpstreamProxyType::Socks5 => "socks5",
        _ => "http",
    };
    let userinfo = if route.username.is_empty() {
        String::new()
    } else {
        let u = crate::codec::url_encode(&route.username, false);
        let p = crate::codec::url_encode(&route.password, false);
        format!("{u}:{p}@")
    };
    ureq::Proxy::new(format!("{scheme}://{userinfo}{}", authority(&route.host, route.port))).map_err(|e| e.to_string())
}

/// Accepts any server certificate, but still checks the handshake signatures (so the
/// connection is encrypted to whoever holds the certificate's key).
#[derive(Debug)]
struct AcceptAnyCert(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(&self, _: &rustls::pki_types::CertificateDer<'_>, _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>, _: &[u8], _: rustls::pki_types::UnixTime) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, message: &[u8], cert: &rustls::pki_types::CertificateDer<'_>, dss: &rustls::DigitallySignedStruct)
        -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, message: &[u8], cert: &rustls::pki_types::CertificateDer<'_>, dss: &rustls::DigitallySignedStruct)
        -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn ensure_default_crypto_provider() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

fn shared_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: std::sync::OnceLock<Arc<rustls::crypto::CryptoProvider>> = std::sync::OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            ensure_default_crypto_provider();
            Arc::new(rustls::crypto::ring::default_provider())
        })
        .clone()
}

fn shared_root_store() -> Arc<rustls::RootCertStore> {
    static ROOTS: std::sync::OnceLock<Arc<rustls::RootCertStore>> = std::sync::OnceLock::new();
    ROOTS
        .get_or_init(|| Arc::new(rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned())))
        .clone()
}

/// A TLS client config that doesn't verify server certificates ("Verify upstream server
/// certificates" off). ALPN http/1.1, like the verifying one.
pub fn insecure_client_config() -> Arc<rustls::ClientConfig> {
    static CFG: std::sync::OnceLock<Arc<rustls::ClientConfig>> = std::sync::OnceLock::new();
    CFG.get_or_init(|| {
        let provider = shared_crypto_provider();
        let mut cfg = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert(provider)))
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(cfg)
    })
    .clone()
}

/// TLS client configuration for `host` with HTTP/1.1 ALPN.
pub fn client_tls_config(
    verify: bool,
    certs: &[crate::auth::ClientCertRule],
    host: &str,
) -> Result<Arc<rustls::ClientConfig>, String> {
    client_tls_config_with_alpn(verify, certs, host, &[b"http/1.1"])
}

/// TLS client settings for connections to real servers: Mozilla's root certificates
/// (webpki-roots), ALPN http/1.1. Cached once per process so HTTPS requests don't rebuild
/// the root store on every call.
pub fn upstream_client_config() -> Arc<rustls::ClientConfig> {
    static CONFIG: std::sync::OnceLock<Arc<rustls::ClientConfig>> = std::sync::OnceLock::new();
    CONFIG
        .get_or_init(|| {
            ensure_default_crypto_provider();
            let mut cfg = rustls::ClientConfig::builder()
                .with_root_certificates(shared_root_store())
                .with_no_client_auth();
            cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            Arc::new(cfg)
        })
        .clone()
}

pub fn client_config_with(roots: rustls::RootCertStore) -> Arc<rustls::ClientConfig> {
    ensure_default_crypto_provider();
    let mut cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CertFileStamp {
    path: String,
    len: u64,
    modified_ns: u128,
}

impl CertFileStamp {
    fn of(path: &str) -> Option<Self> {
        let trimmed = path.trim();
        let meta = std::fs::metadata(trimmed).ok()?;
        let modified_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        Some(Self { path: trimmed.to_string(), len: meta.len(), modified_ns })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct TlsClientCacheKey {
    verify: bool,
    alpn: Vec<Vec<u8>>,
    cert: Option<(CertFileStamp, Option<CertFileStamp>)>,
}

fn tls_client_cache() -> &'static std::sync::Mutex<std::collections::HashMap<TlsClientCacheKey, Arc<rustls::ClientConfig>>> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<TlsClientCacheKey, Arc<rustls::ClientConfig>>>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

const MAX_TLS_CLIENT_CACHE: usize = 128;

/// Honours server certificate verification (`verify`) and attaches a per-host client certificate
/// when a matching enabled [`crate::auth::ClientCertRule`] is configured.
/// Caches built `Arc<rustls::ClientConfig>` instances by `(verify, alpn, client_cert_stamp)` so
/// HTTP/2 and mTLS requests share `webpki_roots`, avoid re-reading PEM files, and preserve TLS
/// session resumption.
pub fn client_tls_config_with_alpn(
    verify: bool,
    certs: &[crate::auth::ClientCertRule],
    host: &str,
    alpn: &[&[u8]],
) -> Result<Arc<rustls::ClientConfig>, String> {
    let rule = crate::auth::matching_cert(certs, host);
    if rule.is_none() && alpn == [b"http/1.1"] {
        return Ok(if verify { upstream_client_config() } else { insecure_client_config() });
    }
    let alpn_vec: Vec<Vec<u8>> = alpn.iter().map(|p| p.to_vec()).collect();
    let cert_stamp = match rule {
        Some(r) => {
            let cert_s = CertFileStamp::of(&r.cert_path);
            let key_s = if r.key_path.trim().is_empty() {
                Some(None)
            } else {
                CertFileStamp::of(&r.key_path).map(Some)
            };
            cert_s.zip(key_s)
        }
        None => None,
    };
    // Only consult/populate the cache when either no client cert matched or file stats succeeded.
    let cache_key = (rule.is_none() || cert_stamp.is_some()).then(|| TlsClientCacheKey {
        verify,
        alpn: alpn_vec.clone(),
        cert: cert_stamp,
    });
    if let Some(ref key) = cache_key {
        let guard = tls_client_cache().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cached) = guard.get(key) {
            return Ok(Arc::clone(cached));
        }
    }

    let provider = shared_crypto_provider();
    let mut cfg = match rule {
        None => {
            if verify {
                rustls::ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .map_err(|e| e.to_string())?
                    .with_root_certificates(shared_root_store())
                    .with_no_client_auth()
            } else {
                rustls::ClientConfig::builder_with_provider(provider.clone())
                    .with_safe_default_protocol_versions()
                    .map_err(|e| e.to_string())?
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(AcceptAnyCert(provider)))
                    .with_no_client_auth()
            }
        }
        Some(rule) => {
            let (chain, key) = crate::auth::load_client_cert(rule)?;
            if verify {
                rustls::ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .map_err(|e| e.to_string())?
                    .with_root_certificates(shared_root_store())
                    .with_client_auth_cert(chain, key)
                    .map_err(|e| format!("Client certificate for {host} failed: {e}"))?
            } else {
                rustls::ClientConfig::builder_with_provider(provider.clone())
                    .with_safe_default_protocol_versions()
                    .map_err(|e| e.to_string())?
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(AcceptAnyCert(provider)))
                    .with_client_auth_cert(chain, key)
                    .map_err(|e| format!("Client certificate for {host} failed: {e}"))?
            }
        }
    };
    cfg.alpn_protocols = alpn_vec;
    let built = Arc::new(cfg);
    if let Some(key) = cache_key {
        let mut guard = tls_client_cache().lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= MAX_TLS_CLIENT_CACHE {
            guard.clear();
        }
        guard.insert(key, Arc::clone(&built));
    }
    Ok(built)
}

#[cfg(any(test, feature = "test-support"))]
pub mod mock {
    //! Local upstream proxies for tests: each records the targets it was asked for.
    use super::*;
    use std::net::TcpListener;
    use std::sync::Mutex;

    /// Relay bytes both ways until either side closes.
    fn relay(a: TcpStream, b: TcpStream) {
        let (mut a2, mut b2) = (a.try_clone().unwrap(), b.try_clone().unwrap());
        let t = std::thread::spawn(move || { let mut a = a; let mut b = b; let _ = io::copy(&mut a, &mut b); let _ = b.shutdown(std::net::Shutdown::Write); });
        let _ = io::copy(&mut b2, &mut a2);
        let _ = a2.shutdown(std::net::Shutdown::Write);
        let _ = t.join();
    }

    /// An HTTP proxy: CONNECT tunnels, and absolute-URL requests ("GET http://h:p/x")
    /// forwarded as plain ones. `targets` collects each CONNECT's "host:port", or the
    /// absolute URL of a forwarded request.
    pub fn http_proxy() -> (u16, Arc<Mutex<Vec<String>>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let targets = Arc::new(Mutex::new(Vec::new()));
        let seen = targets.clone();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let seen = seen.clone();
                std::thread::spawn(move || {
                    let mut s = s;
                    let mut head = Vec::new();
                    let mut b = [0u8; 1];
                    while !head.ends_with(b"\r\n\r\n") && s.read(&mut b).unwrap_or(0) == 1 {
                        head.push(b[0]);
                    }
                    let line = String::from_utf8_lossy(&head).lines().next().unwrap_or("").to_string();
                    let target = line.split_whitespace().nth(1).unwrap_or("").to_string();
                    seen.lock().unwrap().push(target.clone());
                    if let Some(rest) = target.strip_prefix("http://") {
                        // forward: origin-form request line, the rest of the head, then relay
                        let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
                        let Ok(mut up) = TcpStream::connect(authority) else { return };
                        let method = line.split_whitespace().next().unwrap_or("GET");
                        let tail = &head[line.len()..];
                        let _ = up.write_all(format!("{method} {} HTTP/1.1", if path.is_empty() { "/" } else { path }).as_bytes());
                        let _ = up.write_all(tail);
                        relay(s, up);
                        return;
                    }
                    if target.starts_with("blocked") {
                        let _ = s.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
                        return;
                    }
                    let Ok(up) = TcpStream::connect(target.as_str()) else {
                        let _ = s.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
                        return;
                    };
                    let _ = s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n");
                    relay(s, up);
                });
            }
        });
        (port, targets)
    }

    /// A SOCKS5 proxy (no auth); `targets` collects "host:port" with the host as sent (a
    /// name stays a name).
    pub fn socks5_proxy() -> (u16, Arc<Mutex<Vec<String>>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let targets = Arc::new(Mutex::new(Vec::new()));
        let seen = targets.clone();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let seen = seen.clone();
                std::thread::spawn(move || {
                    let mut s = s;
                    let mut g = [0u8; 2];
                    if s.read_exact(&mut g).is_err() { return; }
                    let mut methods = vec![0u8; g[1] as usize];
                    let _ = s.read_exact(&mut methods);
                    let _ = s.write_all(&[5, 0]);
                    let mut h = [0u8; 4];
                    if s.read_exact(&mut h).is_err() { return; }
                    let host = match h[3] {
                        1 => { let mut a = [0u8; 4]; s.read_exact(&mut a).unwrap(); std::net::Ipv4Addr::from(a).to_string() }
                        3 => { let mut n = [0u8; 1]; s.read_exact(&mut n).unwrap(); let mut name = vec![0u8; n[0] as usize]; s.read_exact(&mut name).unwrap(); String::from_utf8(name).unwrap() }
                        _ => return,
                    };
                    let mut p = [0u8; 2];
                    s.read_exact(&mut p).unwrap();
                    let port = u16::from_be_bytes(p);
                    seen.lock().unwrap().push(format!("{host}:{port}"));
                    // "localhost.test" stands for 127.0.0.1: proves the name reached the proxy
                    let connect_host = if host == "localhost.test" { "127.0.0.1".to_string() } else { host };
                    match TcpStream::connect((connect_host.as_str(), port)) {
                        Ok(up) => { let _ = s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]); relay(s, up); }
                        Err(_) => { let _ = s.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]); }
                    }
                });
            }
        });
        (port, targets)
    }

    /// A server that answers one line ("hello\n") to each connection and closes.
    pub fn hello_server() -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut s in l.incoming().flatten() {
                let _ = s.write_all(b"hello\n");
            }
        });
        port
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::assert_table;

    fn route(kind: UpstreamProxyType, port: u16) -> Route {
        Route { kind, host: "127.0.0.1".into(), port, username: String::new(), password: String::new() }
    }

    fn read_all(mut s: TcpStream) -> String {
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    }

    #[test]
    fn upstream_proxy_routing_matrix() {
        // 1. Route resolution matrix across Direct, HttpConnect, Socks5, disabled, and invalid configs
        struct RouteCase {
            name: &'static str,
            config: UpstreamProxyConfig,
            expected: Result<Option<Route>, bool>, // Ok(route) or Err(true)
        }

        let route_cases = [
            RouteCase {
                name: "default disabled config routes directly (None)",
                config: UpstreamProxyConfig::default(),
                expected: Ok(None),
            },
            RouteCase {
                name: "enabled config with empty host fails closed with Err",
                config: UpstreamProxyConfig {
                    enabled: true,
                    proxy_type: UpstreamProxyType::HttpConnect,
                    host: String::new(),
                    port: 8080,
                    ..Default::default()
                },
                expected: Err(true),
            },
            RouteCase {
                name: "enabled config with whitespace-only host fails closed with Err",
                config: UpstreamProxyConfig {
                    enabled: true,
                    proxy_type: UpstreamProxyType::HttpConnect,
                    host: "   ".into(),
                    port: 8080,
                    ..Default::default()
                },
                expected: Err(true),
            },
            RouteCase {
                name: "enabled HttpConnect trims host and resolves Route",
                config: UpstreamProxyConfig {
                    enabled: true,
                    proxy_type: UpstreamProxyType::HttpConnect,
                    host: " proxy.lan ".into(),
                    port: 8080,
                    ..Default::default()
                },
                expected: Ok(Some(Route {
                    kind: UpstreamProxyType::HttpConnect,
                    host: "proxy.lan".into(),
                    port: 8080,
                    username: String::new(),
                    password: String::new(),
                })),
            },
            RouteCase {
                name: "enabled Direct proxy_type routes directly (None)",
                config: UpstreamProxyConfig {
                    enabled: true,
                    proxy_type: UpstreamProxyType::Direct,
                    host: "proxy.lan".into(),
                    port: 8080,
                    ..Default::default()
                },
                expected: Ok(None),
            },
            RouteCase {
                name: "enabled Socks5 on localhost:1080 resolves Socks5 Route",
                config: UpstreamProxyConfig {
                    enabled: true,
                    proxy_type: UpstreamProxyType::Socks5,
                    host: "127.0.0.1".into(),
                    port: 1080,
                    ..Default::default()
                },
                expected: Ok(Some(Route {
                    kind: UpstreamProxyType::Socks5,
                    host: "127.0.0.1".into(),
                    port: 1080,
                    username: String::new(),
                    password: String::new(),
                })),
            },
            RouteCase {
                name: "enabled Socks5 with port 0 fails closed with Err",
                config: UpstreamProxyConfig {
                    enabled: true,
                    proxy_type: UpstreamProxyType::Socks5,
                    host: "proxy.lan".into(),
                    port: 0,
                    ..Default::default()
                },
                expected: Err(true),
            },
        ];

        assert_table!(route_cases, |case| {
            let actual = case.config.route().map_err(|_| true);
            assert_eq!(actual, case.expected, "case '{}'", case.name);
        });

        // 2. Authority formatting & ureq proxy construction matrix
        let auth_cases = [
            ("unbracketed IPv6 literal wrapped in brackets", "::1", 80u16, "[::1]:80"),
            ("bracketed IPv6 literal avoids double brackets", "[::1]", 80u16, "[::1]:80"),
            ("domain host and TLS port", "a.test", 443u16, "a.test:443"),
            ("localhost and custom port", "localhost", 8888u16, "localhost:8888"),
            ("internal wildcard-style subdomain host", "app.internal", 8080u16, "app.internal:8080"),
        ];

        assert_table!(auth_cases, |(name, host, port, expected)| {
            assert_eq!(authority(host, port), expected, "{name}");
        });

        assert!(ureq_proxy(&route(UpstreamProxyType::HttpConnect, 8080)).is_ok());
        assert!(ureq_proxy(&route(UpstreamProxyType::Socks5, 1080)).is_ok());

        // 3. Settings serde round-trip
        let c = UpstreamProxyConfig {
            enabled: true,
            proxy_type: UpstreamProxyType::Socks5,
            host: "10.0.0.2".into(),
            port: 1080,
            ..Default::default()
        };
        let json = serde_json::to_string(&c).unwrap();
        assert!(json.contains("\"socks5\""), "{json}");
        assert_eq!(serde_json::from_str::<UpstreamProxyConfig>(&json).unwrap(), c);
        assert_eq!(serde_json::from_str::<UpstreamProxyConfig>("{}").unwrap(), UpstreamProxyConfig::default());
        assert!(!ProtocolSettings::default().verify_upstream_tls);
    }

    #[test]
    fn connects_through_an_http_connect_proxy() {
        let target = mock::hello_server();
        let (proxy, seen) = mock::http_proxy();
        let s = connect(Some(&route(UpstreamProxyType::HttpConnect, proxy)), "127.0.0.1", target, Duration::from_secs(5)).unwrap();
        assert_eq!(read_all(s), "hello\n");
        assert_eq!(*seen.lock().unwrap(), [format!("127.0.0.1:{target}")]);
        // a refusal is an error that says so
        let e = connect(Some(&route(UpstreamProxyType::HttpConnect, proxy)), "blocked.test", 443, Duration::from_secs(5)).unwrap_err();
        assert!(e.to_string().contains("403"), "{e}");
    }

    #[test]
    fn connects_through_a_socks5_proxy_by_name() {
        let target = mock::hello_server();
        let (proxy, seen) = mock::socks5_proxy();
        let s = connect(Some(&route(UpstreamProxyType::Socks5, proxy)), "localhost.test", target, Duration::from_secs(5)).unwrap();
        assert_eq!(read_all(s), "hello\n");
        assert_eq!(*seen.lock().unwrap(), [format!("localhost.test:{target}")], "the name is resolved by the proxy");
        let s = connect(Some(&route(UpstreamProxyType::Socks5, proxy)), "127.0.0.1", target, Duration::from_secs(5)).unwrap();
        assert_eq!(read_all(s), "hello\n");
        // nothing listening there: the proxy's failure comes back as an error
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let e = connect(Some(&route(UpstreamProxyType::Socks5, proxy)), "127.0.0.1", closed, Duration::from_secs(5)).unwrap_err();
        assert!(e.to_string().contains("connection refused"), "{e}");
    }

    #[test]
    fn unreachable_proxy_is_named_in_the_error() {
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let e = connect(Some(&route(UpstreamProxyType::HttpConnect, closed)), "a.test", 80, Duration::from_secs(5)).unwrap_err();
        assert!(e.to_string().contains(&format!("upstream proxy 127.0.0.1:{closed}")), "{e}");
    }

    #[test]
    fn http_connect_sends_basic_proxy_authorization() {
        let target = mock::hello_server();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_port = l.local_addr().unwrap().port();
        let expected_auth = format!("Basic {}", crate::codec::base64_encode(b"alice:s3cr3t", false, true));
        let exp = expected_auth.clone();
        std::thread::spawn(move || {
            for s in l.incoming().take(2).flatten() {
                let exp = exp.clone();
                std::thread::spawn(move || {
                    let mut s = s;
                    let mut head = Vec::new();
                    let mut b = [0u8; 1];
                    while !head.ends_with(b"\r\n\r\n") && s.read(&mut b).unwrap_or(0) == 1 {
                        head.push(b[0]);
                    }
                    let text = String::from_utf8_lossy(&head);
                    let authed = text.lines().any(|l| {
                        l.split_once(':')
                            .is_some_and(|(k, v)| k.eq_ignore_ascii_case("proxy-authorization") && v.trim() == exp)
                    });
                    if !authed {
                        let _ = s.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n");
                        return;
                    }
                    let dest = text.lines().next().unwrap_or("").split_whitespace().nth(1).unwrap_or("");
                    let Ok(mut up) = TcpStream::connect(dest) else { return };
                    let _ = s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n");
                    let _ = io::copy(&mut up, &mut s);
                });
            }
        });
        // Missing credentials -> 407
        let err = connect(Some(&route(UpstreamProxyType::HttpConnect, proxy_port)), "127.0.0.1", target, Duration::from_secs(5)).unwrap_err();
        assert!(err.to_string().contains("407"), "{err}");
        // Valid credentials -> tunnel succeeds
        let authed_route = Route {
            kind: UpstreamProxyType::HttpConnect,
            host: "127.0.0.1".into(),
            port: proxy_port,
            username: "alice".into(),
            password: "s3cr3t".into(),
        };
        let s = connect(Some(&authed_route), "127.0.0.1", target, Duration::from_secs(5)).unwrap();
        assert_eq!(read_all(s), "hello\n");
        assert!(ureq_proxy(&authed_route).is_ok());
    }

    #[test]
    fn socks5_authenticates_with_rfc1929_username_and_password() {
        let target = mock::hello_server();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in l.incoming().take(2).flatten() {
                std::thread::spawn(move || {
                    let mut s = s;
                    let mut g = [0u8; 2];
                    if s.read_exact(&mut g).is_err() { return; }
                    let mut methods = vec![0u8; g[1] as usize];
                    let _ = s.read_exact(&mut methods);
                    if !methods.contains(&2) {
                        let _ = s.write_all(&[5, 0xFF]);
                        return;
                    }
                    let _ = s.write_all(&[5, 2]);
                    let mut hdr = [0u8; 2];
                    if s.read_exact(&mut hdr).is_err() { return; }
                    let mut user = vec![0u8; hdr[1] as usize];
                    let _ = s.read_exact(&mut user);
                    let mut plen = [0u8; 1];
                    let _ = s.read_exact(&mut plen);
                    let mut pass = vec![0u8; plen[0] as usize];
                    let _ = s.read_exact(&mut pass);
                    if user != b"bob" || pass != b"p@ss" {
                        let _ = s.write_all(&[1, 1]);
                        return;
                    }
                    let _ = s.write_all(&[1, 0]);
                    let mut h = [0u8; 4];
                    if s.read_exact(&mut h).is_err() { return; }
                    let mut ip = [0u8; 4];
                    let _ = s.read_exact(&mut ip);
                    let mut p = [0u8; 2];
                    let _ = s.read_exact(&mut p);
                    let port = u16::from_be_bytes(p);
                    if let Ok(mut up) = TcpStream::connect((std::net::Ipv4Addr::from(ip), port)) {
                        let _ = s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
                        let _ = io::copy(&mut up, &mut s);
                    }
                });
            }
        });
        // Wrong password fails
        let bad = Route { kind: UpstreamProxyType::Socks5, host: "127.0.0.1".into(), port: proxy_port, username: "bob".into(), password: "wrong".into() };
        let err = connect(Some(&bad), "127.0.0.1", target, Duration::from_secs(5)).unwrap_err();
        assert!(err.to_string().contains("rejected"), "{err}");
        // Right credentials succeed
        let good = Route { kind: UpstreamProxyType::Socks5, host: "127.0.0.1".into(), port: proxy_port, username: "bob".into(), password: "p@ss".into() };
        let s = connect(Some(&good), "127.0.0.1", target, Duration::from_secs(5)).unwrap();
        assert_eq!(read_all(s), "hello\n");
    }

    #[test]
    fn per_host_routing_rules_override_default_proxy() {
        let cfg = UpstreamProxyConfig {
            enabled: true,
            proxy_type: UpstreamProxyType::HttpConnect,
            host: "default.proxy".into(),
            port: 8080,
            username: String::new(),
            password: String::new(),
            rules: vec![
                UpstreamRule {
                    enabled: true,
                    destination: "localhost".into(),
                    proxy_type: UpstreamProxyType::Direct,
                    ..Default::default()
                },
                UpstreamRule {
                    enabled: false,
                    destination: "*.corp.internal".into(),
                    proxy_type: UpstreamProxyType::Direct,
                    ..Default::default()
                },
                UpstreamRule {
                    enabled: true,
                    destination: "*.corp.internal".into(),
                    proxy_type: UpstreamProxyType::Socks5,
                    host: "socks.corp".into(),
                    port: 1080,
                    username: "u".into(),
                    password: "p".into(),
                },
            ],
        };
        assert_eq!(cfg.route_for("localhost").unwrap(), None, "Direct rule bypasses default proxy");
        let corp = cfg.route_for("api.corp.internal").unwrap().expect("wildcard rule matched");
        assert_eq!(corp.kind, UpstreamProxyType::Socks5);
        assert_eq!(corp.host, "socks.corp");
        assert_eq!(corp.username, "u");
        let ext = cfg.route_for("example.com").unwrap().expect("falls back to default proxy");
        assert_eq!(ext.host, "default.proxy");
    }

    #[test]
    fn direct_connect_sets_read_and_write_timeouts() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let accept = std::thread::spawn(move || {
            let _ = l.accept();
        });
        let s = connect(None, "127.0.0.1", port, Duration::from_millis(250)).unwrap();
        assert!(s.read_timeout().ok().flatten().is_some(), "direct connect must set read timeout");
        assert!(s.write_timeout().ok().flatten().is_some(), "direct connect must set write timeout");
        let _ = accept.join();
    }

    #[test]
    fn client_tls_config_caches_alpn_and_mtls_and_invalidates_on_cert_change() {
        // 1. H2 ALPN configs without client certs must reuse the same Arc (enabling session resumption).
        let a = client_tls_config_with_alpn(true, &[], "api.example.test", &[b"h2", b"http/1.1"]).unwrap();
        let b = client_tls_config_with_alpn(true, &[], "other.example.test", &[b"h2", b"http/1.1"]).unwrap();
        assert!(Arc::ptr_eq(&a, &b), "H2 verifying ClientConfig must be cached across calls");

        let ia = client_tls_config_with_alpn(false, &[], "api.example.test", &[b"h2", b"http/1.1"]).unwrap();
        let ib = client_tls_config_with_alpn(false, &[], "other.example.test", &[b"h2", b"http/1.1"]).unwrap();
        assert!(Arc::ptr_eq(&ia, &ib), "H2 insecure ClientConfig must be cached across calls");
        assert!(!Arc::ptr_eq(&a, &ia), "verify=true and verify=false must use distinct configs");

        // 2. Per-host mTLS client cert config must also be cached until the PEM file changes.
        let ca1 = crate::ca::CertificateAuthority::generate().unwrap();
        let dir = std::env::temp_dir().join(format!("forgeproxy-tls-cache-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pem_path = dir.join("client.pem");
        std::fs::write(&pem_path, format!("{}\n{}", ca1.ca_cert_pem, ca1.ca_key_pem)).unwrap();
        let rules = vec![crate::auth::ClientCertRule {
            enabled: true,
            host: "mtls.local".into(),
            cert_path: pem_path.to_string_lossy().into_owned(),
            key_path: String::new(),
        }];
        let m1 = client_tls_config_with_alpn(false, &rules, "mtls.local", &[b"h2", b"http/1.1"]).unwrap();
        let m2 = client_tls_config_with_alpn(false, &rules, "mtls.local", &[b"h2", b"http/1.1"]).unwrap();
        assert!(Arc::ptr_eq(&m1, &m2), "mTLS ClientConfig must be cached when PEM file is unchanged");
        assert!(!Arc::ptr_eq(&m1, &ia), "mTLS config must be distinct from no-client-cert config");

        // Rewrite PEM with a different key + extra newline to change size/mtime and verify cache invalidation.
        let ca2 = crate::ca::CertificateAuthority::generate().unwrap();
        std::fs::write(&pem_path, format!("{}\n{}\n\n", ca2.ca_cert_pem, ca2.ca_key_pem)).unwrap();
        let m3 = client_tls_config_with_alpn(false, &rules, "mtls.local", &[b"h2", b"http/1.1"]).unwrap();
        assert!(!Arc::ptr_eq(&m1, &m3), "mTLS ClientConfig must invalidate when PEM file changes");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
