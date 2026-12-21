use super::*;

/// Where a request goes.
pub(super) struct Target {
    pub(super) https: bool,
    pub(super) host: String,
    pub(super) port: u16,
}

impl Target {
    pub(super) fn authority(&self) -> String {
        let default = if self.https { 443 } else { 80 };
        let host = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        if self.port == default { host } else { format!("{host}:{}", self.port) }
    }

    pub(super) fn url(&self, path: &str) -> String {
        let scheme = if self.https { "https" } else { "http" };
        format!("{scheme}://{}{path}", self.authority())
    }
}

/// Send `wire` to the target and read the whole response (the request says Connection: close).
/// Most of an upstream response the proxy holds in memory (32 MiB). Beyond that the rest is
/// streamed to the client as it arrives and the history entry is marked truncated.
pub const MAX_BUFFERED: u64 = 32 * 1024 * 1024;

/// An upstream response: all of it, or (when it's larger than `MAX_BUFFERED`) the first
/// `MAX_BUFFERED + 1` bytes and the connection the rest is still coming from.
pub(super) enum Upstream {
    Complete(Vec<u8>),
    Large(Vec<u8>, Box<dyn Read + Send>),
}

/// How long a response's body may keep arriving after its head before it is passed on as a
/// stream: server-sent events, long polling and streamed answers never end on their own, and
/// holding them back until they do freezes the page that asked for them.
const STREAM_AFTER: Duration = Duration::from_millis(1500);

/// How long one read waits while a response is being buffered, so the clock above is looked at.
const POLL_WAIT: Duration = Duration::from_millis(200);

/// Return `true` only when `body` holds a syntactically complete HTTP/1.1 chunked body
/// (all chunks through the terminating `0`-size chunk, optional trailers, and final `\r\n`).
fn chunked_body_complete(body: &[u8]) -> bool {
    let mut pos = 0usize;
    loop {
        let rest = &body[pos..];
        let Some(crlf) = rest.windows(2).position(|w| w == b"\r\n") else {
            return false;
        };
        let size_line = &rest[..crlf];
        let size_part = size_line.split(|&b| b == b';').next().unwrap_or(size_line);
        let Ok(size_str) = std::str::from_utf8(size_part) else {
            return false;
        };
        let trimmed = size_str.trim();
        if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        let Ok(size) = usize::from_str_radix(trimmed, 16) else {
            return false;
        };
        let Some(after_line) = pos.checked_add(crlf).and_then(|p| p.checked_add(2)) else {
            return false;
        };
        pos = after_line;
        if size == 0 {
            let mut tpos = pos;
            loop {
                let trest = &body[tpos..];
                let Some(tcrlf) = trest.windows(2).position(|w| w == b"\r\n") else {
                    return false;
                };
                if tcrlf == 0 {
                    return true;
                }
                let Some(next_tpos) = tpos.checked_add(tcrlf).and_then(|p| p.checked_add(2)) else {
                    return false;
                };
                tpos = next_tpos;
            }
        }
        let Some(data_end) = pos.checked_add(size) else {
            return false;
        };
        let Some(next_pos) = data_end.checked_add(2) else {
            return false;
        };
        if next_pos > body.len() || &body[data_end..next_pos] != b"\r\n" {
            return false;
        }
        pos = next_pos;
    }
}

/// Whether `buf` holds a whole response: its head, and then as much body as the head says
/// there is -- `Content-Length` bytes, a chunked body through its last chunk, or none for a
/// HEAD request and the statuses that never carry one. A response framed only by the
/// connection closing is never whole until it does.
pub(super) fn response_complete(buf: &[u8], head_request: bool) -> bool {
    let buf = crate::codec::skip_interim(buf);
    let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else { return false };
    let (head, _) = crate::codec::decode_header_bytes(&buf[..end]);
    let body = &buf[end + 4..];
    let code: u16 = head.lines().next().and_then(|l| l.split_whitespace().nth(1)).and_then(|c| c.parse().ok()).unwrap_or(0);
    if head_request || code == 204 || code == 304 || (100..200).contains(&code) {
        return true;
    }
    if header_has_token(&head, "transfer-encoding", "chunked") {
        return chunked_body_complete(body);
    }
    match header(&head, "content-length").and_then(|v| v.trim().parse::<usize>().ok()) {
        Some(n) => body.len() >= n,
        None => false,
    }
}

/// Read an upstream response. It comes back whole (`Complete`) when it ends -- by its own
/// framing or by the connection closing -- or as a prefix plus the connection the rest is still
/// coming on (`Large`) when it outgrows `MAX_BUFFERED`, or when its body is still arriving
/// `STREAM_AFTER` after its head, which is a stream to be passed on as it comes. `ctl` is the
/// TCP socket underneath `r`, through which the read timeout is set. A read error after some
/// data (many servers end TLS without close_notify) just ends the response.
/// `r` must already wait at most [`POLL_WAIT`] for each read (see `poll_reads`), so a quiet
/// moment is noticed and a slow stream is handed on rather than held.
fn read_response(mut r: impl Read + Send + 'static, at: &Target, idle: Duration, head_request: bool) -> Result<Upstream, String> {
    let mut buf = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];
    let mut head_seen: Option<std::time::Instant> = None;
    let mut last_data = std::time::Instant::now();
    // the reads keep their short wait: `stream_rest` sits out quiet stretches up to `idle`
    let into_stream = |buf: Vec<u8>, r| Ok(Upstream::Large(buf, Box::new(r)));
    loop {
        match r.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                last_data = std::time::Instant::now();
                if head_seen.is_none() && crate::codec::skip_interim(&buf).windows(4).any(|w| w == b"\r\n\r\n") {
                    head_seen = Some(std::time::Instant::now());
                }
                if response_complete(&buf, head_request) {
                    break;
                }
                if buf.len() as u64 > MAX_BUFFERED {
                    return into_stream(buf, r);
                }
            }
            Err(e) if is_timeout(&e) => {
                if head_seen.is_some_and(|h| h.elapsed() >= STREAM_AFTER) {
                    return into_stream(buf, r);
                }
                if last_data.elapsed() >= idle {
                    if buf.is_empty() {
                        return Err(format!("No response from {}:{}: timed out", at.host, at.port));
                    }
                    break;
                }
            }
            Err(e) => {
                if buf.is_empty() {
                    return Err(format!("No response from {}:{}: {e}", at.host, at.port));
                }
                break;
            }
        }
    }
    Ok(Upstream::Complete(buf))
}

/// Send `wire` upstream, applying any matching per-host platform authentication (Basic,
/// Bearer, Digest, or NTLMv2).
pub(super) fn send_upstream_authed(sh: &Shared, cfg: &ProxyConfig, at: &Target, wire: &[u8], method: &str, path: &str, head_request: bool) -> Result<Upstream, String> {
    let match_target = crate::upstream::authority(&at.host, at.port);
    let auth_rule = crate::auth::matching_auth_for(&cfg.platform_auth, &match_target, path).cloned();
    let wire_owned;
    let first_wire: &[u8] = if let Some((hdr_name, hdr_val)) = auth_rule.as_ref().and_then(crate::auth::preemptive_header_entry) {
        let only_if_absent = auth_rule.as_ref().is_none_or(|r| !r.overwrite_existing);
        if let Some(updated) = crate::auth::set_wire_header(wire, &hdr_name, &hdr_val, only_if_absent) {
            wire_owned = updated;
            &wire_owned
        } else {
            wire
        }
    } else {
        wire
    };
    let res = send_upstream(sh, cfg, at, first_wire, head_request)?;
    let Some(rule) = auth_rule else { return Ok(res) };
    let Upstream::Complete(ref raw_resp) = res else { return Ok(res) };
    let parsed = crate::codec::HttpResponse::parse(raw_resp);
    let status_code = parsed.status_line.split_whitespace().nth(1).and_then(|s| s.parse::<u16>().ok()).unwrap_or(0);
    if status_code != 401 {
        return Ok(res);
    }
    let challenges: Vec<&str> = parsed
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("www-authenticate"))
        .map(|(_, v)| v.as_str())
        .collect();
    match rule.scheme {
        crate::auth::AuthScheme::Digest => {
            let mut cur = res;
            for attempt in 1..=2u32 {
                let Upstream::Complete(ref raw_cur) = cur else { return Ok(cur) };
                let parsed_cur = crate::codec::HttpResponse::parse(raw_cur);
                let code = parsed_cur.status_line.split_whitespace().nth(1).and_then(|s| s.parse::<u16>().ok()).unwrap_or(0);
                if code != 401 {
                    return Ok(cur);
                }
                let ch = parsed_cur
                    .headers
                    .iter()
                    .filter(|(k, _)| k.eq_ignore_ascii_case("www-authenticate"))
                    .map(|(_, v)| v.as_str())
                    .find(|c| c.to_ascii_lowercase().contains("digest "));
                let Some(ch) = ch else { return Ok(cur) };
                if attempt == 2 && !crate::auth::digest_is_stale(ch) {
                    return Ok(cur);
                }
                let cnonce = crate::auth::random_cnonce();
                let Some(hdr) = crate::auth::digest_authorization(ch, method, path, &rule.username, &rule.password, &cnonce, attempt) else {
                    return Ok(cur);
                };
                let Some(retry_wire) = crate::auth::set_wire_header(wire, "Authorization", &hdr, false) else {
                    return Ok(cur);
                };
                cur = send_upstream(sh, cfg, at, &retry_wire, head_request)?;
            }
            Ok(cur)
        }
        crate::auth::AuthScheme::Ntlm => {
            if challenges.iter().any(|c| c.to_ascii_lowercase().starts_with("ntlm")) {
                if let Ok(ntlm_resp) = send_upstream_ntlm(sh, cfg, at, wire, &rule, head_request) {
                    return Ok(ntlm_resp);
                }
            }
            Ok(res)
        }
        _ => Ok(res),
    }
}

/// Perform NTLMv2 Type 1 -> Type 2 -> Type 3 over a single persistent upstream connection.
fn send_upstream_ntlm(sh: &Shared, cfg: &ProxyConfig, at: &Target, wire: &[u8], rule: &crate::auth::PlatformAuthRule, head_request: bool) -> Result<Upstream, String> {
    let idle = cfg.read_timeout();
    let tcp = sh.connect_target(cfg, &at.host, at.port).map_err(|e| format!("Could not connect to {}:{}: {e}", at.host, at.port))?;
    let _ = tcp.set_read_timeout(Some(idle));
    let _ = tcp.set_write_timeout(Some(idle));
    if at.https {
        let tls_cfg = sh.target_tls_for_h1(cfg, &at.host, at.port)?;
        let name = rustls_pki_types::ServerName::try_from(at.host.clone()).map_err(|_| format!("{} isn't a valid server name", at.host))?;
        let conn = rustls::ClientConnection::new(tls_cfg, name).map_err(|e| e.to_string())?;
        let tls = rustls::StreamOwned::new(conn, tcp);
        ntlm_on_stream(tls, at, wire, rule, idle, head_request)
    } else {
        ntlm_on_stream(tcp, at, wire, rule, idle, head_request)
    }
}

fn ntlm_on_stream<S: Read + Write + Send + 'static>(
    mut stream: S,
    at: &Target,
    wire: &[u8],
    rule: &crate::auth::PlatformAuthRule,
    idle: Duration,
    head_request: bool,
) -> Result<Upstream, String> {
    let t1_wire = crate::auth::set_wire_header(wire, "Connection", "keep-alive", false).unwrap_or_else(|| wire.to_vec());
    let t1_wire = crate::auth::set_wire_header(&t1_wire, "Authorization", &crate::auth::ntlm_type1(), false).unwrap_or(t1_wire);
    stream.write_all(&t1_wire).and_then(|()| stream.flush()).map_err(|e| e.to_string())?;
    // Read Type 2 challenge head + framed body so the connection stays synchronized for Type 3.
    let mut br = BufReader::new(stream);
    let head_bytes = read_head_bytes(&mut br).map_err(|_| "Upstream closed during NTLM Type 2".to_string())?;
    let (head_s, _) = crate::codec::decode_header_bytes(&head_bytes);
    if let Some(cl) = header(&head_s, "content-length").and_then(|v| v.trim().parse::<u64>().ok()) {
        let mut discard = Vec::new();
        let _ = br.by_ref().take(cl.min(MAX_BUFFERED)).read_to_end(&mut discard);
    } else if header_has_token(&head_s, "transfer-encoding", "chunked") {
        let _ = read_chunked_body(&mut br);
    }
    let ch = header(&head_s, "www-authenticate").ok_or_else(|| "Missing NTLM Type 2 challenge".to_string())?;
    let (cc, ft) = crate::auth::ntlm_now();
    let t3_hdr = crate::auth::ntlm_type3(ch, &rule.username, &rule.password, &rule.domain, crate::auth::ntlm_workstation(rule), cc, ft)
        .ok_or_else(|| "Invalid NTLM Type 2 challenge".to_string())?;
    let t3_wire = crate::auth::set_wire_header(wire, "Authorization", &t3_hdr, false).unwrap_or_else(|| wire.to_vec());
    let mut stream = br.into_inner();
    stream.write_all(&t3_wire).and_then(|()| stream.flush()).map_err(|e| e.to_string())?;
    read_response(stream, at, idle, head_request)
}

/// Send `wire` to the target and read its response (the request says Connection: close).
pub(super) fn send_upstream(sh: &Shared, cfg: &ProxyConfig, at: &Target, wire: &[u8], head_request: bool) -> Result<Upstream, String> {
    let idle = cfg.read_timeout();
    // plain HTTP through an HTTP upstream proxy is forwarded to it with an absolute URL, the
    // way browsers do (many proxies refuse CONNECT to ports other than 443); everything
    // else goes through a tunnel (CONNECT or SOCKS5) or directly
    let route = sh.route_for(cfg, &at.host).map_err(|e| format!("Could not connect to {}:{}: {e}", at.host, at.port))?;
    if let Some(r) = route.as_ref().filter(|r| !at.https && r.kind == crate::upstream::UpstreamProxyType::HttpConnect) {
        let proxy = crate::upstream::authority(&r.host, r.port);
        let mut tcp = crate::upstream::connect_tcp_timeout(&r.host, r.port, idle)
            .map_err(|e| format!("Could not connect to the upstream proxy {proxy}: {e}"))?;
        let _ = tcp.set_read_timeout(Some(idle));
        let _ = tcp.set_write_timeout(Some(idle));
        tcp.write_all(&absolute_form(wire, at, r.proxy_authorization().as_deref()))
            .map_err(|e| format!("Could not send to the upstream proxy {proxy}: {e}"))?;
        poll_reads(&tcp)?;
        return read_response(tcp, at, idle, head_request);
    }
    let tcp = sh.connect_target(cfg, &at.host, at.port).map_err(|e| format!("Could not connect to {}:{}: {e}", at.host, at.port))?;
    if at.https {
        let tls_cfg = sh.target_tls_for(cfg, &at.host, at.port)?;
        let name = rustls_pki_types::ServerName::try_from(at.host.clone()).map_err(|_| format!("{} isn't a valid server name", at.host))?;
        let mut conn = rustls::ClientConnection::new(tls_cfg, name).map_err(|e| e.to_string())?;
        let mut tcp = tcp;
        while conn.is_handshaking() {
            conn.complete_io(&mut tcp)
                .map_err(|e| format!("TLS connection to {}:{} failed: {e}", at.host, at.port))?;
        }
        if conn.alpn_protocol() == Some(b"h2") {
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            let (method, path, headers, body_bytes) = parse_wire_request_bytes(wire);
            let authority = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                .map(|(_, v)| v.clone())
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| {
                    if at.port == 443 { at.host.clone() } else { crate::upstream::authority(&at.host, at.port) }
                });
            let max_body = cfg.body_limit.max(MAX_BUFFERED as usize);
            let resp = crate::h2::exchange_client_stream(
                &mut tls,
                &method,
                "https",
                &authority,
                &path,
                &headers,
                body_bytes,
                max_body,
            )?;
            let mut buf = format!("HTTP/2 {}\r\n", resp.status_line()).into_bytes();
            for (k, v) in &resp.headers {
                buf.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
            }
            if !head_request && !resp.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("content-length")) {
                buf.extend_from_slice(format!("content-length: {}\r\n", resp.body.len()).as_bytes());
            }
            buf.extend_from_slice(b"\r\n");
            if !head_request {
                buf.extend_from_slice(&resp.body);
            }
            return Ok(Upstream::Complete(buf));
        }
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        tls.write_all(wire).map_err(|e| format!("TLS connection to {}:{} failed: {e}", at.host, at.port))?;
        poll_reads(&tls.sock)?;
        read_response(tls, at, idle, head_request)
    } else {
        let mut tcp = tcp;
        tcp.write_all(wire).map_err(|e| format!("Could not send to {}:{}: {e}", at.host, at.port))?;
        poll_reads(&tcp)?;
        read_response(tcp, at, idle, head_request)
    }
}

/// Make each read of the response wait at most [`POLL_WAIT`]. Set on the socket that is read
/// itself: on Windows a timeout set through a `try_clone` of it does not reach reads on the
/// original, and a response read that way waited for the server to close before any of a
/// stream (server-sent events, long polling) reached the browser.
fn poll_reads(tcp: &TcpStream) -> Result<(), String> {
    tcp.set_read_timeout(Some(POLL_WAIT)).map_err(|e| e.to_string())
}

/// The response as history keeps it: the head as sent to the client (with LF line endings) and
/// the body, de-chunked and decompressed when it was compressed -- with the head made to agree,
/// as the tools record their own responses -- and cut at `limit` bytes. A streamed response
/// keeps what arrived before it was handed on, and says so. The body is kept as bytes, so an
/// image or a protobuf message is recorded exactly as it came.
pub(super) fn recorded_response(final_head: &str, body: &[u8], streamed: bool, streamed_len: usize, limit: usize) -> (String, Vec<u8>) {
    let head = final_head.replace("\r\n", "\n").trim_end().to_string();
    let chunked = header_has_token(&head, "transfer-encoding", "chunked");
    let joined;
    let mut body = body;
    if streamed && chunked {
        joined = crate::http::dechunk(body);
        body = &joined;
    }
    let decoded = header(&head, "content-encoding").and_then(|ce| crate::http::unpack_body(ce, body));
    let (head, body): (String, &[u8]) = match &decoded {
        Some(plain) => {
            let lines: Vec<&str> = head
                .lines()
                .filter(|l| {
                    let k = l.split(':').next().unwrap_or("").trim().to_ascii_lowercase();
                    k != "content-encoding" && k != "content-length"
                })
                .collect();
            (format!("{}\nContent-Length: {}", lines.join("\n"), plain.len()), plain)
        }
        None => (head, body),
    };
    let mut text = body[..body.len().min(limit)].to_vec();
    if body.len() > limit {
        text.extend_from_slice(format!("\n\n[{} more bytes not kept: over the body limit in Settings > Proxy > Storage and limits]", body.len() - limit).as_bytes());
    }
    if streamed {
        text.extend_from_slice(format!("\n\n[Streamed to the client: {streamed_len} bytes in all; only what arrived before streaming began is kept here]").as_bytes());
    }
    (head, text)
}

/// Copy the rest of a large response to the client in 64 KiB pieces, without keeping it.
/// Returns how many bytes went through.
/// The reads wait a short while each; the stream ends when the server closes it or has been
/// quiet for `idle` (a stream may be quiet between events for that long).
pub(super) fn stream_rest(mut from: Box<dyn Read + Send>, to: &mut impl Write, idle: Duration) -> u64 {
    let mut chunk = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    let mut last_data = std::time::Instant::now();
    loop {
        match from.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if to.write_all(&chunk[..n]).is_err() || to.flush().is_err() {
                    break;
                }
                total += n as u64;
                last_data = std::time::Instant::now();
            }
            Err(e) if is_timeout(&e) && last_data.elapsed() < idle => continue,
            Err(_) => break,
        }
    }
    let _ = to.flush();
    total
}

/// `wire` with its request line's target made absolute ("GET /a" -> "GET http://host:81/a"),
/// for sending to an HTTP proxy.
pub(super) fn absolute_form(wire: &[u8], at: &Target, proxy_auth: Option<&str>) -> Vec<u8> {
    let end = wire.windows(2).position(|w| w == b"\r\n").unwrap_or(wire.len());
    let line = String::from_utf8_lossy(&wire[..end]);
    let mut parts = line.splitn(3, ' ');
    let (method, target, version) = (parts.next().unwrap_or(""), parts.next().unwrap_or("/"), parts.next().unwrap_or("HTTP/1.1"));
    let req_target = if target == "*" || target.starts_with("http://") || target.starts_with("https://") {
        target.to_string()
    } else {
        format!("http://{}{target}", crate::upstream::authority(&at.host, at.port))
    };
    let mut out = format!("{method} {req_target} {version}").into_bytes();
    if let Some(auth) = proxy_auth {
        out.extend_from_slice(format!("\r\nProxy-Authorization: {auth}").as_bytes());
    }
    out.extend_from_slice(&wire[end..]);
    out
}

/// Poll interval for opaque `CONNECT` tunnels so listener shutdown interrupts idle relays.
const TUNNEL_POLL: Duration = Duration::from_millis(200);

fn copy_until_stop(from: &mut TcpStream, to: &mut TcpStream, stop: &AtomicBool) {
    let mut buf = [0u8; 16 * 1024];
    loop {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        match from.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if to.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            Err(e) if is_timeout(&e) => continue,
            Err(_) => break,
        }
    }
}

/// Bidirectional opaque TCP relay with an optional `early` prefix (used by both CONNECT
/// tunnels and invisible TLS passthrough), cleanly interruptible by `stop`.
pub(super) fn relay_raw_tunnel(
    mut client: TcpStream,
    upstream: TcpStream,
    early: &[u8],
    write_to: Duration,
    stop: Arc<AtomicBool>,
) {
    let Ok(mut client_r) = client.try_clone() else { return };
    let _ = client_r.set_read_timeout(Some(TUNNEL_POLL));
    let _ = client.set_write_timeout(Some(write_to));
    let (Ok(mut up_r), Ok(mut up_w)) = (upstream.try_clone(), upstream.try_clone()) else { return };
    let _ = up_r.set_read_timeout(Some(TUNNEL_POLL));
    let _ = up_w.set_write_timeout(Some(write_to));
    if !early.is_empty() && up_w.write_all(early).is_err() {
        return;
    }
    let stop_bg = stop.clone();
    let t = std::thread::Builder::new().name("proxy-tunnel".into()).spawn(move || {
        copy_until_stop(&mut client_r, &mut up_w, &stop_bg);
        let _ = up_w.shutdown(Shutdown::Write);
    });
    copy_until_stop(&mut up_r, &mut client, &stop);
    let _ = client.shutdown(Shutdown::Write);
    if stop.load(Ordering::SeqCst) {
        let _ = client.shutdown(Shutdown::Both);
        let _ = up_r.shutdown(Shutdown::Both);
    }
    if let Ok(t) = t {
        let _ = t.join();
    }
}

/// HTTPS: relay bytes both ways without reading them.
pub(super) fn tunnel(sh: Shared, reader: BufReader<TcpStream>, mut client: TcpStream, target: String, stop: Arc<AtomicBool>) {
    let cfg = sh.config();
    let (h, port) = split_authority(&target);
    let host = h.clone();
    let url_host = if host.contains(':') { format!("[{host}]") } else { host.clone() };
    let url = if port == 443 { format!("https://{url_host}/") } else { format!("https://{url_host}:{port}/") };
    let upstream = match sh.connect_target(&cfg, &h, port) {
        Ok(u) => u,
        Err(e) => {
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
            log_error(&sh.events, format!("Tunnel to {target} failed: {e}"));
            // recorded without a status: the target never answered (the 502 is ours)
            sh.recorder().record(|id| HttpEntry {
                row: EntryRow {
                    id,
                    tool: "Proxy".into(),
                    method: "CONNECT".into(),
                    host: host.clone(),
                    path: String::new(),
                    status: crate::http::CONNECTION_FAILED.into(),
                    length: 0,
                    mime: String::new(),
                    url: url.clone(),
                    truncated: false,
                    time: crate::http::now_ms(),
                    // the connection failed: there was nothing to time
                    elapsed_ms: 0,
                    graphql: String::new(),
                    site_map_eligible: Some(true),
                    ..Default::default()
                },
                request: format!("CONNECT {target} HTTP/1.1\nHost: {target}").into(),
                response: format!("Could not connect to {target}: {e}\n\n(The browser was sent 502 Bad Gateway.)").into(),
            });
            return;
        }
    };
    if client.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").is_err() {
        return;
    }
    sh.recorder().record(|id| HttpEntry {
        row: EntryRow {
            id,
            tool: "Proxy".into(),
            method: "CONNECT".into(),
            host: host.clone(),
            path: String::new(),
            // the CONNECT handshake's answer; the HTTPS inside stays encrypted
            status: "200 (Tunnel)".into(),
            length: 0,
            mime: String::new(),
            url,
            truncated: false,
            time: crate::http::now_ms(),
            // the tunnel stays open after this: what it carries is not one exchange to time
            elapsed_ms: 0,
            graphql: String::new(),
            site_map_eligible: Some(true),
            ..Default::default()
        },
        request: format!("CONNECT {target} HTTP/1.1\nHost: {target}").into(),
        response: "HTTP/1.1 200 Connection established\n\nThe HTTPS traffic inside this tunnel is passed through unchanged.".into(),
    });
    let early = reader.buffer().to_vec();
    let mut client_r = reader.into_inner();
    let write_to = cfg.read_timeout();
    let _ = client_r.set_read_timeout(Some(TUNNEL_POLL));
    let _ = client.set_write_timeout(Some(write_to));
    let (Ok(mut up_r), Ok(mut up_w)) = (upstream.try_clone(), upstream.try_clone()) else { return };
    let _ = up_r.set_read_timeout(Some(TUNNEL_POLL));
    let _ = up_w.set_write_timeout(Some(write_to));
    if !early.is_empty() && up_w.write_all(&early).is_err() {
        return;
    }
    let stop_bg = stop.clone();
    let t = std::thread::Builder::new().name("proxy-tunnel".into()).spawn(move || {
        copy_until_stop(&mut client_r, &mut up_w, &stop_bg);
        let _ = up_w.shutdown(Shutdown::Write);
    });
    copy_until_stop(&mut up_r, &mut client, &stop);
    let _ = client.shutdown(Shutdown::Write);
    if stop.load(Ordering::SeqCst) {
        let _ = client.shutdown(Shutdown::Both);
        let _ = up_r.shutdown(Shutdown::Both);
    }
    if let Ok(t) = t {
        let _ = t.join();
    }
}

/// Split "http://host:port/path?q" into (host, port, origin-form path).
pub(super) fn split_target(target: &str) -> Option<(String, u16, String)> {
    let rest = if target.len() >= 7 && target[..7].eq_ignore_ascii_case("http://") {
        &target[7..]
    } else {
        return None;
    };
    let cut = rest.find(['/', '?']).unwrap_or(rest.len());
    let hostport = &rest[..cut];
    let path = if cut == rest.len() {
        "/".to_string()
    } else if rest.as_bytes()[cut] == b'?' {
        format!("/{}", &rest[cut..])
    } else {
        rest[cut..].to_string()
    };
    if hostport.is_empty() {
        return None;
    }
    let (host, port) = if let Some(v6) = hostport.strip_prefix('[') {
        let (h, tail) = v6.split_once(']')?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None if tail.is_empty() => 80,
            None => return None,
        };
        (h.to_string(), port)
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') => (h.to_string(), p.parse().ok()?),
            None => (hostport.to_string(), 80),
            _ => return None,
        }
    };
    if host.is_empty() {
        return None;
    }
    Some((host, port, path))
}

/// Does Intercept hold this request? Intercept is on, request interception is on, the request
/// rule allows it (unless rules are off) and, with "Only in scope", the URL is in scope.
/// Anything else is forwarded straight away (and still recorded).
#[cfg(test)]
pub(super) fn should_hold(sh: &Shared, path: &str, url: &str) -> bool {
    let cfg = sh.config();
    should_hold_with(sh, &cfg, path, url)
}

pub(super) fn should_hold_with(sh: &Shared, cfg: &ProxyConfig, path: &str, url: &str) -> bool {
    sh.intercept.load(Ordering::SeqCst)
        && cfg.intercept_requests
        && (!cfg.use_rules || rules::would_intercept(path, &cfg.skip_extensions))
        && (!cfg.intercept_only_in_scope || cfg.scope.is_in_scope(url))
}

/// Media and binary MIME types skipped by response interception when its rule is active.
fn is_media_mime(mime: &str) -> bool {
    let m = mime.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    m.starts_with("image/")
        || m.starts_with("font/")
        || m.starts_with("audio/")
        || m.starts_with("video/")
        || matches!(m.as_str(), "application/octet-stream" | "application/font-woff" | "application/font-woff2" | "application/wasm")
}

/// Does Intercept hold this HTTP response automatically?
pub(super) fn should_hold_response_with(sh: &Shared, cfg: &ProxyConfig, mime: &str, url: &str) -> bool {
    sh.intercept.load(Ordering::SeqCst)
        && cfg.intercept_responses
        && (!cfg.intercept_response_skip_media || !is_media_mime(mime))
        && (!cfg.intercept_only_in_scope || cfg.scope.is_in_scope(url))
}

/// Does Intercept hold WebSocket messages moving in `dir` on `url`?
pub(super) fn should_hold_ws(sh: &Shared, dir: crate::websocket::Direction, url: &str) -> bool {
    let cfg = sh.config();
    let dir_on = match dir {
        crate::websocket::Direction::ClientToServer => cfg.intercept_ws_c2s,
        crate::websocket::Direction::ServerToClient => cfg.intercept_ws_s2c,
    };
    sh.intercept.load(Ordering::SeqCst)
        && dir_on
        && (!cfg.intercept_only_in_scope || cfg.scope.is_in_scope(url))
}

/// Queue an item for Intercept and block until the user decides (or the listener stops).
pub(super) fn hold_item(sh: &Shared, kind: HeldKind, raw: String, url: String, note: String, stop: &AtomicBool) -> Option<Decision> {
    let held_id = next_held_id();
    let (tx, rx) = channel();
    sh.held
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(Held { id: held_id, kind, raw, url, note, reply: tx });
    sh.notify_ui();
    loop {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(d) => return Some(d),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if stop.load(Ordering::SeqCst) {
                    sh.held.lock().unwrap_or_else(|e| e.into_inner()).retain(|h| h.id != held_id);
                    sh.notify_ui();
                    return None;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return None,
        }
    }
}


/// Serve the built-in CA download portal (`http://forgeproxy/` or a direct GET to the proxy
/// listener on `/`, `/cert`, `/cert.der`, `/cert.pem`). Returns `true` when handled.
pub(super) fn try_serve_ca_portal(sh: &Shared, client: &mut impl Write, head: &str, method: &str, target: &str, opts: &ListenerOptions) -> bool {
    if !method.eq_ignore_ascii_case("GET") && !method.eq_ignore_ascii_case("HEAD") {
        return false;
    }
    let host_hdr = header(head, "host").unwrap_or("");
    let host_bare = host_hdr.split(':').next().unwrap_or("").trim().to_ascii_lowercase();
    let (is_portal_host, path) = if let Some((h, _, p)) = split_target(target) {
        (h.eq_ignore_ascii_case("forgeproxy"), p)
    } else if target.starts_with('/') {
        let direct_cert_hit = host_bare == "forgeproxy"
            || (!opts.invisible
                && matches!(target.split('?').next().unwrap_or(""), "/" | "/cert" | "/cert.der" | "/cacert.der" | "/cert.pem" | "/cacert.pem"));
        (direct_cert_hit, target.to_string())
    } else {
        return false;
    };
    if !is_portal_host {
        return false;
    }
    let clean_path = path.split('?').next().unwrap_or("/");
    let ca = sh.tls.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|c| c.ca().clone());
    let head_only = method.eq_ignore_ascii_case("HEAD");
    let send = |client: &mut dyn Write, status: &str, ctype: &str, extra: &str, body: &[u8]| {
        let _ = client.write_all(
            format!("HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n", body.len()).as_bytes(),
        );
        if !head_only {
            let _ = client.write_all(body);
        }
        let _ = client.flush();
    };
    let Some(ca) = ca else {
        send(client, "404 Not Found", "text/plain; charset=utf-8", "", b"ForgeProxy Root CA is not loaded.\n");
        return true;
    };
    match clean_path {
        "/cert" | "/cert.der" | "/cacert.der" => {
            send(
                client,
                "200 OK",
                "application/x-x509-ca-cert",
                "Content-Disposition: attachment; filename=\"forgeproxy-ca.der\"\r\n",
                &ca.ca_cert_der,
            );
        }
        "/cert.pem" | "/cacert.pem" => {
            send(
                client,
                "200 OK",
                "application/x-pem-file",
                "Content-Disposition: attachment; filename=\"forgeproxy-ca.pem\"\r\n",
                ca.ca_cert_pem.as_bytes(),
            );
        }
        _ => {
            let fp = ca.fingerprint();
            let html = format!(
                "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
                 <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
                 <title>ForgeProxy Root CA</title>\
                 <style>body{{font-family:system-ui,sans-serif;max-width:600px;margin:40px auto;padding:0 16px;background:#111418;color:#e6edf3;line-height:1.5}}\
                 a.btn{{display:inline-block;margin:8px 10px 8px 0;padding:10px 16px;border-radius:6px;background:#2f81f7;color:#fff;text-decoration:none;font-weight:600}}\
                 code{{background:#1c2128;padding:2px 6px;border-radius:4px;font-size:0.9em;word-break:break-all}}</style></head>\
                 <body><h1>ForgeProxy Root CA</h1>\
                 <p>Install this root certificate on your phone, tablet, or browser to inspect HTTPS traffic.</p>\
                 <p><a class=\"btn\" href=\"/cert.der\">Download CA Certificate (DER)</a>\
                 <a class=\"btn\" href=\"/cert.pem\">Download CA Certificate (PEM)</a></p>\
                 <p><strong>SHA-256 fingerprint:</strong><br><code>{fp}</code></p>\
                 <p>Remove this certificate from your device trust store once testing is complete.</p></body></html>"
            );
            send(client, "200 OK", "text/html; charset=utf-8", "", html.as_bytes());
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
pub(super) fn plain_with(sh: Shared, mut io: BufReader<TcpStream>, head: String, latin1: bool, method: String, target: String, opts: &ListenerOptions, stop: &AtomicBool) {
    if try_serve_ca_portal(&sh, io.get_mut(), &head, &method, &target, opts) {
        return;
    }
    let resolved = if let Some((host, port, path)) = split_target(&target) {
        Some((host, port, path, opts.force_tls))
    } else if opts.invisible && target.starts_with('/') {
        let default_port = if opts.force_tls { 443 } else { 80 };
        if !opts.redirect_host.is_empty() {
            let port = if opts.redirect_port != 0 { opts.redirect_port } else { default_port };
            Some((opts.redirect_host.clone(), port, target, opts.force_tls))
        } else if let Some(host_hdr) = header(&head, "host").filter(|h| !h.trim().is_empty()) {
            let (h, p) = crate::http::split_authority(host_hdr.trim());
            let host = h.trim_start_matches('[').trim_end_matches(']').to_string();
            let port = if opts.redirect_port != 0 { opts.redirect_port } else { p.unwrap_or(default_port) };
            Some((host, port, target, opts.force_tls))
        } else {
            None
        }
    } else {
        None
    };
    let Some((host, port, path, https)) = resolved else {
        let msg = "This proxy expects absolute http:// addresses (or enable Invisible mode in Settings > Proxy). Visit / to download the Root CA.";
        let _ = io.get_mut().write_all(format!("HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{msg}", msg.len()).as_bytes());
        return;
    };
    let at = Target { https, host, port };
    if wants_websocket(&head) {
        websocket_exchange(&sh, &mut io, &head, &path, &at, stop);
        return;
    }
    exchange(&sh, &mut io, &head, latin1, method, path, &at, false, stop);
}
