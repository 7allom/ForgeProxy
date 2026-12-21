//! Transport-layer certificate and handshake inspection using `rustls` and `x509_parser`.
//! Reports expired, self-signed, hostname-mismatched, or weak-signature server certificates.

use crate::scan::{Confidence, Finding, Severity, TLS_CERT_ISSUE, TLS_LEGACY_PROTOCOL};
use std::io::Write;
use std::sync::Arc;
use x509_parser::prelude::*;

/// Weak signature algorithm OIDs (MD5-RSA, SHA1-RSA, SHA1-ECDSA, DSA-SHA1).
const WEAK_SIG_OIDS: &[&str] = &[
    "1.2.840.113549.1.1.4", // md5WithRSAEncryption
    "1.2.840.113549.1.1.5", // sha1WithRSAEncryption
    "1.2.840.10045.4.1",    // ecdsa-with-SHA1
    "1.2.840.10040.4.3",    // dsa-with-sha1
];

/// Inspect a DER-encoded leaf certificate against `host` and `chain_len`.
pub fn inspect_cert_der(
    host: &str,
    der: &[u8],
    chain_len: usize,
    protocol: Option<rustls::ProtocolVersion>,
) -> Vec<Finding> {
    let mut out = Vec::new();

    if let Some(ver) = protocol {
        if matches!(ver, rustls::ProtocolVersion::TLSv1_0 | rustls::ProtocolVersion::TLSv1_1) {
            out.push(Finding::new(
                TLS_LEGACY_PROTOCOL,
                Confidence::Certain,
                host,
                "/",
                &format!("The server negotiated legacy protocol {ver:?}. Disable TLS 1.0/1.1 and require TLS 1.2 or 1.3."),
            ));
        }
    }

    let Ok((_, cert)) = X509Certificate::from_der(der) else {
        return out;
    };

    let validity = cert.validity();
    if !validity.is_valid() {
        let mut f = Finding::new(
            TLS_CERT_ISSUE,
            Confidence::Certain,
            host,
            "/",
            &format!(
                "The TLS certificate for {host} is outside its validity window (notBefore={}, notAfter={}).",
                validity.not_before, validity.not_after
            ),
        );
        f.severity = Severity::Medium;
        out.push(f);
    } else if let Some(remaining) = validity.time_to_expiration() {
        if remaining.whole_days() < 30 {
            let mut f = Finding::new(
                TLS_CERT_ISSUE,
                Confidence::Certain,
                host,
                "/",
                &format!(
                    "The TLS certificate for {host} expires in {} day(s) (notAfter={}).",
                    remaining.whole_days(),
                    validity.not_after
                ),
            );
            f.severity = Severity::Info;
            out.push(f);
        }
    }

    if chain_len <= 1 && cert.subject() == cert.issuer() {
        out.push(Finding::new(
            TLS_CERT_ISSUE,
            Confidence::Firm,
            host,
            "/",
            &format!("The server presented a self-signed TLS certificate (subject: {}).", cert.subject()),
        ));
    }

    let sig_oid = cert.signature_algorithm.algorithm.to_id_string();
    if WEAK_SIG_OIDS.contains(&sig_oid.as_str()) {
        let mut f = Finding::new(
            TLS_CERT_ISSUE,
            Confidence::Certain,
            host,
            "/",
            &format!("The TLS certificate uses a deprecated signature algorithm (OID {sig_oid}). Reissue with SHA-256 or stronger."),
        );
        f.severity = Severity::Medium;
        out.push(f);
    }

    if !cert_matches_host(&cert, host) {
        let mut f = Finding::new(
            TLS_CERT_ISSUE,
            Confidence::Firm,
            host,
            "/",
            &format!("The TLS certificate SAN/CN entries do not match host '{host}'."),
        );
        f.severity = Severity::Medium;
        out.push(f);
    }

    out
}

/// Check whether `host` matches any Subject Alternative Name (DNS or IP) or fallback Common Name.
fn cert_matches_host(cert: &X509Certificate<'_>, host: &str) -> bool {
    let bare = host.trim().trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
    let host_ip: Option<std::net::IpAddr> = bare.parse().ok();

    if let Ok(Some(ext)) = cert.subject_alternative_name() {
        for name in &ext.value.general_names {
            match name {
                GeneralName::DNSName(dns) if host_matches_pattern(&bare, dns) => return true,
                GeneralName::IPAddress(bytes) => {
                    if let Some(ip) = host_ip {
                        let matched = match (ip, bytes.len()) {
                            (std::net::IpAddr::V4(v4), 4) => v4.octets() == *bytes,
                            (std::net::IpAddr::V6(v6), 16) => v6.octets() == *bytes,
                            _ => false,
                        };
                        if matched {
                            return true;
                        }
                    }
                }
                _ => {}
            }
        }
        return false;
    }

    for cn in cert.subject().iter_common_name() {
        if let Ok(s) = cn.as_str() {
            if host_matches_pattern(&bare, s) {
                return true;
            }
        }
    }
    false
}

fn host_matches_pattern(host: &str, pattern: &str) -> bool {
    let pat = pattern.trim().to_ascii_lowercase();
    if pat == host {
        return true;
    }
    if let Some(suffix) = pat.strip_prefix("*.") {
        if let Some(rest) = host.strip_suffix(suffix) {
            if let Some(label) = rest.strip_suffix('.') {
                return !label.is_empty() && !label.contains('.');
            }
        }
    }
    false
}

/// Build a minimal TLS 1.0/1.1 ClientHello without a `supported_versions` extension so
/// servers that only accept TLS 1.2/1.3 reject it instead of upgrading.
fn build_legacy_client_hello(version: [u8; 2], host: &str) -> Vec<u8> {
    let mut body = Vec::with_capacity(128);
    body.extend_from_slice(&version);
    body.extend_from_slice(&[0u8; 32]); // client random
    body.push(0); // session_id len
    const CIPHERS: &[[u8; 2]] = &[
        [0xc0, 0x13], // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
        [0xc0, 0x14], // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
        [0xc0, 0x09], // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
        [0x00, 0x2f], // TLS_RSA_WITH_AES_128_CBC_SHA
        [0x00, 0x35], // TLS_RSA_WITH_AES_256_CBC_SHA
        [0x00, 0x0a], // TLS_RSA_WITH_3DES_EDE_CBC_SHA
    ];
    let cipher_len = (CIPHERS.len() * 2) as u16;
    body.extend_from_slice(&cipher_len.to_be_bytes());
    for c in CIPHERS {
        body.extend_from_slice(c);
    }
    body.extend_from_slice(&[1, 0]); // compression methods: null

    let mut exts = Vec::new();
    if !host.is_empty() && host.parse::<std::net::IpAddr>().is_err() {
        let h = host.as_bytes();
        let entry_len = (1 + 2 + h.len()) as u16;
        let list_len = entry_len;
        exts.extend_from_slice(&[0x00, 0x00]); // server_name
        exts.extend_from_slice(&(2 + list_len).to_be_bytes());
        exts.extend_from_slice(&list_len.to_be_bytes());
        exts.push(0x00); // host_name
        exts.extend_from_slice(&(h.len() as u16).to_be_bytes());
        exts.extend_from_slice(h);
    }
    // supported_groups (secp256r1, secp384r1)
    exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x17, 0x00, 0x18]);
    // ec_point_formats (uncompressed)
    exts.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let hs_len = body.len();
    let mut handshake = Vec::with_capacity(4 + hs_len);
    handshake.push(0x01); // ClientHello
    handshake.push(((hs_len >> 16) & 0xff) as u8);
    handshake.push(((hs_len >> 8) & 0xff) as u8);
    handshake.push((hs_len & 0xff) as u8);
    handshake.extend_from_slice(&body);

    let mut record = Vec::with_capacity(5 + handshake.len());
    record.push(0x16); // Handshake record
    record.extend_from_slice(&version);
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

/// Extract the negotiated ServerHello legacy version from a TLS record prefix.
fn server_hello_version(buf: &[u8]) -> Option<[u8; 2]> {
    if buf.len() >= 11 && buf[0] == 0x16 && buf[1] == 0x03 && buf[5] == 0x02 {
        Some([buf[9], buf[10]])
    } else {
        None
    }
}

/// Send a single raw ClientHello for TLS 1.0 or 1.1 and return `true` if the server replies
/// with a ServerHello accepting that exact legacy version.
fn probe_legacy_tls_version(
    route: Option<&crate::upstream::Route>,
    clean_host: &str,
    port: u16,
    timeout: std::time::Duration,
    version: [u8; 2],
) -> bool {
    use std::io::Read;
    let Ok(mut tcp) = crate::upstream::connect(route, clean_host, port, timeout) else {
        return false;
    };
    let _ = tcp.set_read_timeout(Some(timeout));
    let _ = tcp.set_write_timeout(Some(timeout));
    let hello = build_legacy_client_hello(version, clean_host);
    if tcp.write_all(&hello).is_err() || tcp.flush().is_err() {
        return false;
    }
    let mut buf = [0u8; 64];
    let n = tcp.read(&mut buf).unwrap_or(0);
    server_hello_version(&buf[..n]) == Some(version)
}

/// Perform a read-only TLS handshake to `host:port` and inspect the presented certificate chain
/// plus legacy TLS 1.0/1.1 protocol support.
pub fn audit_tls_origin(
    host: &str,
    port: u16,
    opts: &crate::http::SendOptions,
) -> Vec<Finding> {
    audit_tls_origin_inner(host, port, opts, true, true)
}

fn audit_tls_origin_inner(
    host: &str,
    port: u16,
    opts: &crate::http::SendOptions,
    check_cert: bool,
    check_legacy: bool,
) -> Vec<Finding> {
    let clean_host = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(host);
    let Ok(route) = opts.net.upstream.route_for(clean_host) else {
        return Vec::new();
    };
    let mut out = Vec::new();

    if check_legacy {
        // rustls only negotiates TLS 1.2/1.3, so probe legacy versions directly via raw ClientHello.
        for (ver, label) in [([0x03, 0x01], "TLSv1_0"), ([0x03, 0x02], "TLSv1_1")] {
            if probe_legacy_tls_version(route.as_ref(), clean_host, port, opts.timeout, ver) {
                out.push(Finding::new(
                    TLS_LEGACY_PROTOCOL,
                    Confidence::Certain,
                    host,
                    "/",
                    &format!("The server negotiated legacy protocol {label}. Disable TLS 1.0/1.1 and require TLS 1.2 or 1.3."),
                ));
            }
        }
    }

    if !check_cert {
        return out;
    }

    let Ok(mut tcp) = crate::upstream::connect(route.as_ref(), clean_host, port, opts.timeout) else {
        return out;
    };
    let _ = tcp.set_read_timeout(Some(opts.timeout));
    let _ = tcp.set_write_timeout(Some(opts.timeout));

    let cfg: Arc<rustls::ClientConfig> = crate::upstream::insecure_client_config();
    let Ok(server_name) = rustls::pki_types::ServerName::try_from(clean_host.to_string()) else {
        return out;
    };
    let Ok(mut conn) = rustls::ClientConnection::new(cfg, server_name) else {
        return out;
    };
    let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
    if tls.flush().is_err() && conn.is_handshaking() {
        return out;
    }
    let certs = match conn.peer_certificates() {
        Some(c) if !c.is_empty() => c,
        _ => return out,
    };
    out.extend(inspect_cert_der(host, certs[0].as_ref(), certs.len(), conn.protocol_version()));
    out
}

/// Perform a read-only TLS handshake to `host:port` and inspect the presented certificate chain
/// and legacy TLS 1.0/1.1 support, honoring `disabled`, paced through `pool`, and responsive to
/// `stop`/`pause`.
pub fn audit_tls_origin_paced(
    host: &str,
    port: u16,
    opts: &crate::http::SendOptions,
    disabled: &std::collections::HashSet<String>,
    pool: &crate::pool::ResourcePool,
    stop: &std::sync::atomic::AtomicBool,
    pause: Option<&std::sync::atomic::AtomicBool>,
) -> Vec<Finding> {
    let check_cert = !disabled.contains(TLS_CERT_ISSUE.1);
    let check_legacy = !disabled.contains(TLS_LEGACY_PROTOCOL.1);
    if !check_cert && !check_legacy {
        return Vec::new();
    }
    pool.run_pausable(stop, pause, || audit_tls_origin_inner(host, port, opts, check_cert, check_legacy))
        .unwrap_or_default()
}

/// Verify whether a WebSocket endpoint validates the HTTP `Origin` header during the RFC 6455
/// upgrade handshake. Replays the upgrade with a distinct external `Origin` and reports a finding
/// if the server still responds with `101 Switching Protocols`.
pub fn audit_websocket_origin(
    base: &crate::insertion::BaseRequest,
    opts: &crate::http::SendOptions,
) -> Vec<Finding> {
    if !is_ws_request(base) {
        return Vec::new();
    }
    let never_stop = std::sync::atomic::AtomicBool::new(false);
    audit_websocket_origin_inner(base, opts, &never_stop)
}

/// WebSocket origin audit honoring `disabled` check names before opening any connection.
pub fn audit_websocket_origin_filtered(
    base: &crate::insertion::BaseRequest,
    opts: &crate::http::SendOptions,
    disabled: &std::collections::HashSet<String>,
) -> Vec<Finding> {
    if disabled.contains(crate::scan::CSWSH.1) || !is_ws_request(base) {
        return Vec::new();
    }
    let never_stop = std::sync::atomic::AtomicBool::new(false);
    audit_websocket_origin_inner(base, opts, &never_stop)
}

/// WebSocket origin audit paced through `pool` and responsive to `stop`/`pause`.
pub fn audit_websocket_origin_paced(
    base: &crate::insertion::BaseRequest,
    opts: &crate::http::SendOptions,
    disabled: &std::collections::HashSet<String>,
    pool: &crate::pool::ResourcePool,
    stop: &std::sync::atomic::AtomicBool,
    pause: Option<&std::sync::atomic::AtomicBool>,
) -> Vec<Finding> {
    if disabled.contains(crate::scan::CSWSH.1) || !is_ws_request(base) {
        return Vec::new();
    }
    pool.run_pausable(stop, pause, || audit_websocket_origin_inner(base, opts, stop))
        .unwrap_or_default()
}

fn is_ws_request(base: &crate::insertion::BaseRequest) -> bool {
    base.url.starts_with("ws://")
        || base.url.starts_with("wss://")
        || base
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("upgrade") && v.to_ascii_lowercase().contains("websocket"))
}

fn audit_websocket_origin_inner(
    base: &crate::insertion::BaseRequest,
    opts: &crate::http::SendOptions,
    stop: &std::sync::atomic::AtomicBool,
) -> Vec<Finding> {
    use std::sync::atomic::Ordering;
    if stop.load(Ordering::Relaxed) {
        return Vec::new();
    }
    let ws_url = if base.url.starts_with("https://") {
        format!("wss://{}", &base.url["https://".len()..])
    } else if base.url.starts_with("http://") {
        format!("ws://{}", &base.url["http://".len()..])
    } else {
        base.url.clone()
    };
    let external_origin = format!("https://{}.example", crate::insertion::nonce());
    let mut headers: Vec<(String, String)> = base
        .headers
        .iter()
        .filter(|(k, _)| {
            !k.eq_ignore_ascii_case("origin")
                && !k.eq_ignore_ascii_case("upgrade")
                && !k.eq_ignore_ascii_case("connection")
                && !k.eq_ignore_ascii_case("sec-websocket-key")
                && !k.eq_ignore_ascii_case("sec-websocket-version")
                && !k.eq_ignore_ascii_case("host")
        })
        .cloned()
        .collect();
    let has_cookie = headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("cookie"));
    headers.push(("Origin".into(), external_origin.clone()));

    let (tx, rx) = std::sync::mpsc::channel::<Result<String, String>>();
    let handle = match crate::websocket::connect_client(ws_url.clone(), headers, opts.clone(), move |ev| {
        match ev {
            crate::websocket::WsReplayEvent::Connected { status_line } => {
                let _ = tx.send(Ok(status_line));
            }
            crate::websocket::WsReplayEvent::Closed(reason) => {
                let _ = tx.send(Err(reason));
            }
            crate::websocket::WsReplayEvent::Message(_) => {}
        }
    }) {
        Ok(h) => h,
        Err(_) => return Vec::new(),
    };
    let timeout = opts.timeout.min(std::time::Duration::from_secs(5));
    let deadline = std::time::Instant::now() + timeout;
    let mut connected = None;
    while !stop.load(Ordering::Relaxed) {
        let Some(rem) = deadline.checked_duration_since(std::time::Instant::now()) else {
            break;
        };
        match rx.recv_timeout(rem.min(std::time::Duration::from_millis(50))) {
            Ok(Ok(status_line)) => {
                connected = Some(status_line);
                break;
            }
            Ok(Err(_)) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
        }
    }
    handle.close();

    if let Some(status_line) = connected {
        let (host, path) = crate::http::split_url(&base.url);
        let conf = if has_cookie { Confidence::Firm } else { Confidence::Tentative };
        let mut f = Finding::new(
            crate::scan::CSWSH,
            conf,
            &host,
            &path,
            &format!(
                "The WebSocket handshake accepted an external Origin header ({external_origin}) and \
                 upgraded with '{status_line}'. Enforce an allow-list on the Origin header during \
                 WebSocket upgrades."
            ),
        );
        f.point = "\"Origin\" header".into();
        f.payload = external_origin.clone();
        f.request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nOrigin: {external_origin}\r\n\r\n");
        f.response = format!("{status_line}\r\n");
        return vec![f];
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_pattern_matching_handles_exact_and_wildcard() {
        assert!(host_matches_pattern("api.example.com", "api.example.com"));
        assert!(host_matches_pattern("api.example.com", "*.example.com"));
        assert!(!host_matches_pattern("a.b.example.com", "*.example.com"));
        assert!(!host_matches_pattern("example.com", "*.example.com"));
    }

    #[test]
    fn self_signed_and_hostname_mismatch_detected() {
        let cert = rcgen::generate_simple_self_signed(vec!["other.example".into()]).unwrap();
        let findings = inspect_cert_der("api.example", cert.cert.der().as_ref(), 1, Some(rustls::ProtocolVersion::TLSv1_3));
        assert!(findings.iter().any(|f| f.detail.contains("self-signed")), "{findings:?}");
        assert!(findings.iter().any(|f| f.detail.contains("do not match host")), "{findings:?}");

        let matching = inspect_cert_der("other.example", cert.cert.der().as_ref(), 1, Some(rustls::ProtocolVersion::TLSv1_3));
        assert!(matching.iter().any(|f| f.detail.contains("self-signed")));
        assert!(!matching.iter().any(|f| f.detail.contains("do not match host")));
    }

    #[test]
    fn legacy_protocol_version_flagged() {
        let cert = rcgen::generate_simple_self_signed(vec!["legacy.test".into()]).unwrap();
        let findings = inspect_cert_der("legacy.test", cert.cert.der().as_ref(), 2, Some(rustls::ProtocolVersion::TLSv1_0));
        assert!(findings.iter().any(|f| f.name == TLS_LEGACY_PROTOCOL.1), "{findings:?}");
    }

    #[test]
    fn legacy_tls_client_hello_and_server_hello_detection() {
        let hello = build_legacy_client_hello([0x03, 0x01], "api.test");
        assert_eq!(hello[0], 0x16);
        assert_eq!(&hello[1..3], &[0x03, 0x01]);
        assert_eq!(hello[5], 0x01); // ClientHello
        assert!(hello.windows(8).any(|w| w == b"api.test"));

        // Minimal TLS ServerHello record prefixes for TLS 1.0, 1.1, 1.2, and Alert.
        let sh_10 = [0x16, 0x03, 0x01, 0x00, 0x06, 0x02, 0x00, 0x00, 0x02, 0x03, 0x01];
        let sh_11 = [0x16, 0x03, 0x02, 0x00, 0x06, 0x02, 0x00, 0x00, 0x02, 0x03, 0x02];
        let sh_12 = [0x16, 0x03, 0x03, 0x00, 0x06, 0x02, 0x00, 0x00, 0x02, 0x03, 0x03];
        let alert = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46];
        assert_eq!(server_hello_version(&sh_10), Some([0x03, 0x01]));
        assert_eq!(server_hello_version(&sh_11), Some([0x03, 0x02]));
        assert_eq!(server_hello_version(&sh_12), Some([0x03, 0x03]));
        assert_eq!(server_hello_version(&alert), None);
    }

    #[test]
    fn active_websocket_origin_check_distinguishes_permissive_vs_strict_servers() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        fn spawn_ws_server(allow_foreign: bool) -> u16 {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            std::thread::spawn(move || {
                if let Ok((mut s, _)) = listener.accept() {
                    let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(3)));
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if allow_foreign {
                        let key = req
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim().eq_ignore_ascii_case("sec-websocket-key").then(|| v.trim())
                            })
                            .unwrap_or("");
                        use sha1::{Digest, Sha1};
                        let mut h = Sha1::new();
                        h.update(key.as_bytes());
                        h.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
                        let accept = crate::codec::base64_encode(&h.finalize(), false, true);
                        let resp = format!(
                            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                        );
                        let _ = s.write_all(resp.as_bytes());
                        let _ = s.flush();
                        std::thread::sleep(std::time::Duration::from_millis(120));
                    } else {
                        let _ = s.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        let _ = s.flush();
                    }
                }
            });
            port
        }

        let opts = crate::http::SendOptions::default();

        let open_port = spawn_ws_server(true);
        let base_open = crate::insertion::BaseRequest {
            method: "GET".into(),
            url: format!("http://127.0.0.1:{open_port}/ws"),
            headers: vec![
                ("Upgrade".into(), "websocket".into()),
                ("Cookie".into(), "sid=abc".into()),
            ],
            body: String::new(),
            custom_points: Vec::new(),
        };
        let found = audit_websocket_origin(&base_open, &opts);
        assert_eq!(found.len(), 1, "permissive WS server should raise CSWSH: {found:?}");
        assert_eq!(found[0].cwe, crate::scan::CSWSH.0);
        assert_eq!(found[0].confidence, Confidence::Firm);

        let strict_port = spawn_ws_server(false);
        let base_strict = crate::insertion::BaseRequest {
            method: "GET".into(),
            url: format!("http://127.0.0.1:{strict_port}/ws"),
            headers: vec![("Upgrade".into(), "websocket".into())],
            body: String::new(),
            custom_points: Vec::new(),
        };
        let found_strict = audit_websocket_origin(&base_strict, &opts);
        assert!(found_strict.is_empty(), "strict WS server rejecting foreign Origin should not report: {found_strict:?}");
    }

    #[test]
    fn websocket_origin_paced_honors_stop_and_pause() {
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::{Duration, Instant};

        // Listener accepts and stalls without answering the upgrade handshake.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let _srv = std::thread::spawn(move || {
            if let Ok((_s, _)) = listener.accept() {
                std::thread::sleep(Duration::from_secs(5));
            }
        });

        let mut opts = crate::http::SendOptions::default();
        opts.timeout = Duration::from_secs(5);
        let pool = crate::pool::ResourcePool::new(crate::pool::PoolSettings::default());
        let stop = Arc::new(AtomicBool::new(false));
        let pause = Arc::new(AtomicBool::new(false));
        let base = crate::insertion::BaseRequest {
            method: "GET".into(),
            url: format!("http://127.0.0.1:{port}/ws"),
            headers: vec![("Upgrade".into(), "websocket".into())],
            body: String::new(),
            custom_points: Vec::new(),
        };
        let stop2 = Arc::clone(&stop);
        let killer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(120));
            stop2.store(true, Ordering::SeqCst);
        });
        let started = Instant::now();
        let disabled = std::collections::HashSet::new();
        let res = audit_websocket_origin_paced(&base, &opts, &disabled, &pool, &stop, Some(&pause));
        killer.join().unwrap();
        assert!(res.is_empty());
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "WS origin check should abort promptly on stop, took {:?}",
            started.elapsed()
        );
    }
}
