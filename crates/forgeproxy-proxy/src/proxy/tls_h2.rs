use super::*;

/// Maximum early TLS ClientHello bytes buffered while peeking SNI (handles hybrid PQ
/// ClientHellos such as X25519MLKEM768 across multiple TCP segments or TLS records).
const MAX_CLIENT_HELLO_BUF: usize = 32 * 1024;

/// Parse the Server Name Indication (SNI, extension type 0x0000) hostname out of a raw TLS
/// ClientHello handshake (RFC 5246 / RFC 8446), supporting both single-record and multi-record
/// TLS 1.3 ClientHellos (e.g. hybrid post-quantum key shares). Returns `None` if the bytes are
/// truncated or carry no DNS hostname SNI.
pub fn extract_tls_sni(buf: &[u8]) -> Option<String> {
    // TLS record header (5 bytes): type 0x16 (Handshake), version (2), length (2)
    if buf.len() < 5 || buf[0] != 0x16 {
        return None;
    }
    let first_rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let first_avail = (buf.len() - 5).min(first_rec_len);
    let first_rec = buf.get(5..5 + first_avail)?;
    if first_rec.len() < 4 || first_rec[0] != 0x01 {
        return None;
    }
    let hs_len = ((first_rec[1] as usize) << 16) | ((first_rec[2] as usize) << 8) | (first_rec[3] as usize);
    let total_hs_needed = 4usize.checked_add(hs_len)?;

    // Fast path: full ClientHello fits in the first TLS record (zero allocation).
    // Multi-record path: concatenate contiguous 0x16 Handshake record payloads.
    let assembled: Vec<u8>;
    let rec: &[u8] = if first_avail >= total_hs_needed || first_rec_len > first_avail {
        first_rec
    } else {
        let mut hs = Vec::with_capacity(total_hs_needed.min(MAX_CLIENT_HELLO_BUF));
        let mut pos = 0usize;
        while pos + 5 <= buf.len() && buf[pos] == 0x16 && hs.len() < total_hs_needed && hs.len() < MAX_CLIENT_HELLO_BUF {
            let rlen = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
            let start = pos + 5;
            let avail = (buf.len() - start).min(rlen);
            let take = avail.min(MAX_CLIENT_HELLO_BUF - hs.len());
            hs.extend_from_slice(&buf[start..start + take]);
            if avail < rlen {
                break;
            }
            pos = start + rlen;
        }
        assembled = hs;
        &assembled
    };

    if rec.len() < 4 || rec[0] != 0x01 {
        return None;
    }
    let mut i = 4usize;
    // client_version (2) + random (32)
    i = i.checked_add(34)?;
    // session_id (1-byte length prefix)
    let sid_len = *rec.get(i)? as usize;
    i = i.checked_add(1 + sid_len)?;
    // cipher_suites (2-byte length prefix)
    let cs_len = u16::from_be_bytes([*rec.get(i)?, *rec.get(i + 1)?]) as usize;
    i = i.checked_add(2 + cs_len)?;
    // compression_methods (1-byte length prefix)
    let cm_len = *rec.get(i)? as usize;
    i = i.checked_add(1 + cm_len)?;
    // extensions (2-byte total length)
    let ext_total = u16::from_be_bytes([*rec.get(i)?, *rec.get(i + 1)?]) as usize;
    i += 2;
    let ext_end = (i + ext_total).min(rec.len());
    while i + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([rec[i], rec[i + 1]]);
        let ext_len = u16::from_be_bytes([rec[i + 2], rec[i + 3]]) as usize;
        i += 4;
        if i + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            // server_name_list: 2-byte list len, then entries (1-byte type, 2-byte name len, bytes)
            let mut j = i + 2;
            let end = i + ext_len;
            while j + 3 <= end {
                let name_type = rec[j];
                let name_len = u16::from_be_bytes([rec[j + 1], rec[j + 2]]) as usize;
                j += 3;
                if j + name_len > end {
                    break;
                }
                if name_type == 0x00 {
                    return std::str::from_utf8(&rec[j..j + name_len]).ok().map(String::from);
                }
                j += name_len;
            }
        }
        i += ext_len;
    }
    None
}

/// True when `buf` holds enough TLS handshake bytes to inspect the entire ClientHello
/// (or is not a ClientHello record, or reached [`MAX_CLIENT_HELLO_BUF`]).
fn tls_client_hello_complete(buf: &[u8]) -> bool {
    if buf.len() >= MAX_CLIENT_HELLO_BUF {
        return true;
    }
    if buf.is_empty() {
        return false;
    }
    if buf[0] != 0x16 {
        return true;
    }
    if buf.len() < 5 {
        return false;
    }
    // Walk contiguous 0x16 TLS records, accumulating handshake payload bytes.
    let mut pos = 0usize;
    let mut hs_total = 0usize;
    let mut hs_header = [0u8; 4];
    let mut hs_header_len = 0usize;
    while pos + 5 <= buf.len() && buf[pos] == 0x16 {
        let rlen = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
        let start = pos + 5;
        let avail = (buf.len() - start).min(rlen);
        if hs_header_len < 4 {
            let need = (4 - hs_header_len).min(avail);
            hs_header[hs_header_len..hs_header_len + need].copy_from_slice(&buf[start..start + need]);
            hs_header_len += need;
        }
        hs_total += avail;
        if avail < rlen {
            // Current TLS record is still incomplete.
            return false;
        }
        pos = start + rlen;
        if hs_header_len == 4 {
            if hs_header[0] != 0x01 {
                return true;
            }
            let want = 4 + (((hs_header[1] as usize) << 16) | ((hs_header[2] as usize) << 8) | (hs_header[3] as usize));
            if hs_total >= want {
                return true;
            }
        }
    }
    false
}

/// Read additional TCP segments until a complete TLS ClientHello (including multi-packet PQ
/// ClientHellos) is buffered, bounded by [`MAX_CLIENT_HELLO_BUF`], `timeout`, and `stop`.
fn read_tls_client_hello(
    stream: &mut TcpStream,
    mut buf: Vec<u8>,
    timeout: Duration,
    stop: &AtomicBool,
) -> Vec<u8> {
    if tls_client_hello_complete(&buf) {
        return buf;
    }
    let _ = stream.set_read_timeout(Some(STOP_POLL));
    let started = std::time::Instant::now();
    let mut tmp = [0u8; 4096];
    while !tls_client_hello_complete(&buf) {
        if stop.load(Ordering::SeqCst) || started.elapsed() >= timeout {
            break;
        }
        let room = MAX_CLIENT_HELLO_BUF.saturating_sub(buf.len());
        if room == 0 {
            break;
        }
        let want = room.min(tmp.len());
        match stream.read(&mut tmp[..want]) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e) if is_timeout(&e) => continue,
            Err(_) => break,
        }
    }
    let _ = stream.set_read_timeout(Some(timeout));
    buf
}

/// Replay all pre-read ClientHello bytes into a `rustls::ServerConnection` in a loop so no
/// buffered bytes are dropped when `read_tls` consumes only a prefix per call.
fn feed_all_tls(conn: &mut rustls::ServerConnection, mut early: &[u8]) -> Result<(), String> {
    while !early.is_empty() {
        let before = early.len();
        let n = conn
            .read_tls(&mut early)
            .map_err(|e| format!("TLS early-byte replay failed: {e}"))?;
        conn.process_new_packets()
            .map_err(|e| format!("TLS handshake packet error: {e}"))?;
        if n == 0 && early.len() == before {
            return Err("TLS early-byte replay stalled before draining buffer".into());
        }
    }
    Ok(())
}

/// Configure both read and write timeouts on an accepted client socket.
pub(super) fn configure_client_timeouts(client: &TcpStream, timeout: Duration) {
    let _ = client.set_read_timeout(Some(timeout));
    let _ = client.set_write_timeout(Some(timeout));
}

/// Handle a direct TLS connection arriving on an invisible/transparent listener (no CONNECT).
fn invisible_tls(
    sh: Shared,
    mut client: TcpStream,
    opts: &ListenerOptions,
    sni: Option<String>,
    early: Vec<u8>,
    stop: Arc<AtomicBool>,
) {
    let cfg_snap = sh.config();
    let cert_host = sni
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| (!opts.redirect_host.is_empty()).then(|| opts.redirect_host.clone()));
    let dest_host = if !opts.redirect_host.is_empty() {
        opts.redirect_host.clone()
    } else {
        match &sni {
            Some(h) if !h.trim().is_empty() => h.clone(),
            _ => {
                log_warning(&sh.events, "Invisible TLS connection had no SNI and no redirect host; closing.");
                return;
            }
        }
    };
    let dest_port = if opts.redirect_port != 0 { opts.redirect_port } else { 443 };
    let Some(cert_host) = cert_host else { return };
    if !cfg_snap.decrypt_https
        || should_passthrough_tls(&cert_host, &cfg_snap.tls_passthrough)
        || should_passthrough_tls(&dest_host, &cfg_snap.tls_passthrough)
    {
        if !cfg_snap.decrypt_https {
            log(&sh.events, format!("Invisible TLS decryption disabled for {cert_host}; tunneling opaque TCP"));
        } else {
            log(&sh.events, format!("Invisible TLS passthrough enabled for {cert_host}; tunneling opaque TCP"));
        }
        if let Ok(upstream) = sh.connect_target(&cfg_snap, &dest_host, dest_port) {
            upstream_io::relay_raw_tunnel(client, upstream, &early, cfg_snap.read_timeout(), stop);
        } else {
            log_error(&sh.events, format!("Invisible TLS passthrough connect to {dest_host}:{dest_port} failed."));
        }
        return;
    }
    let tls_cache = sh.tls.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let Some(cache) = tls_cache else {
        log_error(&sh.events, format!("Invisible TLS to {dest_host}:{dest_port} requires a loaded root CA."));
        return;
    };
    let enable_h2 = cfg_snap.enable_http2;
    let cfg = match cache.get_server_config_alpn(&cert_host, enable_h2) {
        Ok(c) => c,
        Err(e) => {
            log_error(&sh.events, format!("No certificate for invisible TLS host {cert_host}: {e}"));
            return;
        }
    };
    let Ok(mut conn) = rustls::ServerConnection::new(cfg) else { return };
    if let Err(e) = feed_all_tls(&mut conn, &early) {
        log_error(&sh.events, format!("Invisible TLS handshake failed for {cert_host}: {e}"));
        return;
    }
    while conn.is_handshaking() {
        if let Err(e) = conn.complete_io(&mut client) {
            log_error(&sh.events, format!("Invisible TLS handshake failed for {cert_host}: {e}"));
            return;
        }
    }
    let at = Target { https: true, host: dest_host, port: dest_port };
    if conn.alpn_protocol() == Some(b"h2") {
        let mut tls = rustls::StreamOwned::new(conn, client);
        serve_h2_requests(&sh, &mut tls, &at, &stop);
        let _ = tls.flush();
        tls.conn.send_close_notify();
        let _ = tls.flush();
        return;
    }
    let mut io = BufReader::new(rustls::StreamOwned::new(conn, client));
    serve_requests(&sh, &mut io, &at, &stop);
    let _ = io.get_mut().flush();
    io.get_mut().conn.send_close_notify();
    let _ = io.get_mut().flush();
}

pub(super) fn handle_with(sh: Shared, mut client: TcpStream, opts: &ListenerOptions, stop: Arc<AtomicBool>) {
    let timeout = sh.read_timeout();
    configure_client_timeouts(&client, timeout);
    if opts.invisible {
        let _ = client.set_read_timeout(Some(STOP_POLL));
        let started = std::time::Instant::now();
        let mut first_byte = [0u8; 1];
        loop {
            if stop.load(Ordering::SeqCst) {
                return;
            }
            match client.peek(&mut first_byte) {
                Ok(n) => {
                    if n > 0 && first_byte[0] == 0x16 {
                        let early = read_tls_client_hello(&mut client, Vec::new(), timeout, &stop);
                        let sni = extract_tls_sni(&early);
                        invisible_tls(sh, client, opts, sni, early, stop);
                        return;
                    }
                    break;
                }
                Err(e) if is_timeout(&e) => {
                    if started.elapsed() >= timeout {
                        return;
                    }
                }
                Err(_) => return,
            }
        }
        let _ = client.set_read_timeout(Some(timeout));
    }
    let Ok(client_w) = client.try_clone() else { return };
    let _ = client_w.set_write_timeout(Some(timeout));
    let mut reader = BufReader::new(client);
    let head_bytes = match read_head_bytes_stoppable(&mut reader, timeout, &stop) {
        Ok(b) => b,
        Err(HeadError::TooLarge) => {
            let mut w = client_w;
            reject(&sh, &mut w, 431, "Request Header Fields Too Large", &format!("A header line is over {} KiB, or the head is over {} KiB.", MAX_HEADER_LINE >> 10, MAX_HEAD >> 10));
            return;
        }
        Err(HeadError::Closed) => return,
    };
    let (head, latin1) = crate::codec::decode_header_bytes(&head_bytes);
    let first = head.lines().next().unwrap_or("").to_string();
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    if method.eq_ignore_ascii_case("CONNECT") {
        let cfg = sh.config();
        let tls = sh.tls.lock().unwrap_or_else(|e| e.into_inner()).clone().filter(|_| cfg.decrypt_https);
        match tls {
            Some(cache) => {
                let (host, _) = split_authority(&target);
                if should_passthrough_tls(&host, &cfg.tls_passthrough) {
                    // no certificate, no handshake: the same opaque tunnel as with interception off
                    log(&sh.events, format!("TLS passthrough enabled for {host}; tunneling opaque TCP"));
                    tunnel(sh, reader, client_w, target, stop);
                } else {
                    mitm(sh, reader, client_w, target, cache, stop);
                }
            }
            None => tunnel(sh, reader, client_w, target, stop),
        }
    } else {
        drop(client_w);
        plain_with(sh, reader, head, latin1, method, target, opts, &stop);
    }
}

/// Is `host` on the TLS pass-through list? Rules are exact host names ("api.example.com"),
/// or "*.example.com" / ".example.com" for any subdomain (not example.com itself, as with
/// a wildcard certificate). Case-insensitive; a trailing dot and IPv6 brackets are ignored.
pub fn should_passthrough_tls(host: &str, rules: &[String]) -> bool {
    let norm = |s: &str| s.trim().trim_start_matches('[').trim_end_matches(']').trim_end_matches('.').to_ascii_lowercase();
    let host = norm(host);
    if host.is_empty() {
        return false;
    }
    rules.iter().any(|rule| {
        let rule = rule.trim().to_ascii_lowercase();
        match rule.strip_prefix("*.").or_else(|| rule.strip_prefix('.')) {
            Some(domain) => {
                let domain = norm(domain);
                !domain.is_empty() && host.len() > domain.len() + 1 && host.ends_with(&format!(".{domain}"))
            }
            None => !rule.is_empty() && norm(&rule) == host,
        }
    })
}

/// "host:443", "[::1]:8443" or "host" (port 443) → (host, port).
pub(super) fn split_authority(target: &str) -> (String, u16) {
    if let Some(rest) = target.strip_prefix('[') {
        if let Some((h, tail)) = rest.split_once(']') {
            return (h.to_string(), tail.strip_prefix(':').and_then(|p| p.parse().ok()).unwrap_or(443));
        }
    }
    match target.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (h.to_string(), p.parse().unwrap_or(443)),
        _ => (target.to_string(), 443),
    }
}

/// HTTPS, decrypted: TLS with the browser as `host` (certificate from the root CA), then
/// each request in turn through `exchange`, upstream over verified TLS, until either side
/// closes.
fn mitm(sh: Shared, reader: BufReader<TcpStream>, mut client: TcpStream, target: String, cache: Arc<crate::ca::TlsConfigCache>, stop: Arc<AtomicBool>) {
    let (host, port) = split_authority(&target);
    let enable_h2 = sh.config().enable_http2;
    let cfg = match cache.get_server_config_alpn(&host, enable_h2) {
        Ok(c) => c,
        Err(e) => {
            log_error(&sh.events, format!("No certificate for {host}: {e}"));
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            return;
        }
    };
    if client.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").is_err() {
        return;
    }
    // A tunnel is not always TLS: a client may CONNECT and then speak plain HTTP (or a plain
    // WebSocket) through it. Every TLS connection opens with a handshake record (0x16), so the
    // first byte says which; plain traffic is handled as the plain HTTP it is.
    let mut reader = reader;
    if reader.fill_buf().is_ok_and(|b| !b.is_empty() && b[0] != 0x16) {
        drop(client);
        let at = Target { https: false, host, port };
        serve_requests(&sh, &mut reader, &at, &stop);
        return;
    }
    // If the ClientHello carries a TLS SNI hostname that differs from the CONNECT authority
    // (for instance, CONNECT to a bare IP address with a virtual-host SNI), read the complete
    // ClientHello across TCP segments/records and mint a leaf cert for the SNI hostname.
    let initial = reader.buffer().to_vec();
    let mut sock = reader.into_inner();
    let early = read_tls_client_hello(&mut sock, initial, sh.read_timeout(), &stop);
    let mut cfg = cfg;
    if let Some(sni) = extract_tls_sni(&early) {
        if !sni.eq_ignore_ascii_case(&host) {
            if let Ok(sni_cfg) = cache.get_server_config_alpn(&sni, enable_h2) {
                cfg = sni_cfg;
            }
        }
    }
    let Ok(mut conn) = rustls::ServerConnection::new(cfg) else { return };
    if let Err(e) = feed_all_tls(&mut conn, &early) {
        log_error(&sh.events, format!("TLS handshake with the client failed for {host}: {e}"));
        return;
    }
    while conn.is_handshaking() {
        if let Err(e) = conn.complete_io(&mut sock) {
            log_error(&sh.events, format!("TLS handshake with the client failed for {host}: {e}. If the browser reported a certificate \
                error, it doesn't trust the ForgeProxy root CA (Settings > Proxy > Root CA certificate)."));
            return;
        }
    }
    let at = Target { https: true, host, port };
    if conn.alpn_protocol() == Some(b"h2") {
        let mut tls = rustls::StreamOwned::new(conn, sock);
        serve_h2_requests(&sh, &mut tls, &at, &stop);
        let _ = tls.flush();
        tls.conn.send_close_notify();
        let _ = tls.flush();
        return;
    }
    let mut io = BufReader::new(rustls::StreamOwned::new(conn, sock));
    serve_requests(&sh, &mut io, &at, &stop);
    let _ = io.get_mut().flush();
    io.get_mut().conn.send_close_notify();
    let _ = io.get_mut().flush();
}

/// Split a raw HTTP/1.1 wire request (`METHOD /path HTTP/1.1\r\n...\r\n\r\n<body>`) into its
/// components for forwarding over HTTP/2.
pub(super) fn parse_wire_request_bytes(wire: &[u8]) -> (String, String, Vec<(String, String)>, &[u8]) {
    let sep = wire
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| (i, 4usize))
        .or_else(|| wire.windows(2).position(|w| w == b"\n\n").map(|i| (i, 2usize)));
    let (head_bytes, body) = match sep {
        Some((i, s)) => (&wire[..i], &wire[i + s..]),
        None => (wire, &[][..]),
    };
    let head = String::from_utf8_lossy(head_bytes);
    let mut lines = head.lines();
    let first = lines.next().unwrap_or("GET / HTTP/1.1").trim_end_matches('\r');
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let path = parts.next().unwrap_or("/").to_string();
    let mut headers = Vec::new();
    for l in lines {
        let l = l.trim_end_matches('\r');
        if let Some((k, v)) = l.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    (method, path, headers, body)
}

/// Serve decrypted HTTP/2 streams on a TLS connection whose ALPN negotiated `h2`.
/// Delegates Match & Replace, Rhai hooks, Request/Response Intercept, Platform Auth, upstream
/// routing, and history recording to the unified [`pipeline`] module.
pub(super) fn serve_h2_requests<S: Read + Write + PollTimeout>(sh: &Shared, stream: &mut S, at: &Target, stop: &AtomicBool) {
    let mut h2 = match crate::h2::H2ServerConn::accept(stream, MAX_REQUEST_BODY as usize) {
        Ok(c) => c,
        Err(e) => {
            log_error(&sh.events, format!("HTTP/2 setup failed for {}: {e}", at.host));
            return;
        }
    };
    let idle = sh.read_timeout();
    h2.stream_mut().set_read_timeout_only(STOP_POLL);
    while !stop.load(Ordering::SeqCst) {
        let req = match h2.next_request_stoppable(idle, stop) {
            Ok(Some(r)) => r,
            Ok(None) => break,
            Err(e) => {
                log_warning(&sh.events, format!("HTTP/2 connection closed for {}: {e}", at.host));
                break;
            }
        };
        let sid = req.stream_id;
        let authority = if req.authority.is_empty() {
            if at.port == 443 {
                at.host.clone()
            } else {
                crate::upstream::authority(&at.host, at.port)
            }
        } else {
            req.authority
        };
        let mut lines = Vec::with_capacity(req.headers.len() + 2);
        lines.push(format!("Host: {authority}"));
        for (k, v) in &req.headers {
            if !k.eq_ignore_ascii_case("host") {
                lines.push(format!("{k}: {v}"));
            }
        }
        lines.push("Connection: close".into());

        let incoming = pipeline::IncomingRequest {
            proto: pipeline::ClientProto::Http2,
            method: req.method,
            path: req.path,
            headers_text: lines.join("\n"),
            body: req.body,
        };

        match pipeline::run_exchange(sh, at, incoming, stop) {
            pipeline::PipelineOutcome::DroppedRequest { method, path } => {
                log(&sh.events, format!("Dropped HTTP/2 {method} {}", at.url(&path)));
                let _ = h2.reset_stream(sid, crate::h2::ERR_CANCEL);
            }
            pipeline::PipelineOutcome::DroppedResponse { method, path } => {
                log(&sh.events, format!("Dropped HTTP/2 response to {method} {}", at.url(&path)));
                let _ = h2.reset_stream(sid, crate::h2::ERR_CANCEL);
            }
            pipeline::PipelineOutcome::Completed(resp) => {
                let h2_resp_headers: Vec<(String, String)> = resp
                    .kept_headers
                    .iter()
                    .filter_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        Some((k.trim().to_string(), v.trim().to_string()))
                    })
                    .collect();
                let send_body = if resp.is_bodyless() { &[][..] } else { resp.body.as_slice() };
                if let Err(e) = h2.send_response(sid, resp.status_code, &h2_resp_headers, send_body) {
                    log_warning(&sh.events, format!("HTTP/2 response write failed on stream {sid}: {e}"));
                }
                let final_head = if resp.kept_headers.is_empty() {
                    format!("HTTP/2 {}\r\n\r\n", resp.status)
                } else {
                    format!("HTTP/2 {}\r\n{}\r\n\r\n", resp.status, resp.kept_headers.join("\r\n"))
                };
                pipeline::record_completed(sh, at, resp, &final_head, true, 0);
            }
        }
    }
}

/// Each request arriving on a connection the proxy has taken over (a decrypted TLS session, or
/// a tunnel that turned out to carry plain HTTP), in turn, until either side closes.
pub(super) fn serve_requests<S: Read + Write + PollTimeout>(sh: &Shared, io: &mut BufReader<S>, at: &Target, stop: &AtomicBool) {
    let idle = sh.read_timeout();
    loop {
        let head_bytes = match read_head_bytes_stoppable(io, idle, stop) {
            Ok(b) => b,
            Err(HeadError::TooLarge) => {
                reject(sh, io.get_mut(), 431, "Request Header Fields Too Large", &format!("A header line is over {} KiB, or the head is over {} KiB.", MAX_HEADER_LINE >> 10, MAX_HEAD >> 10));
                break;
            }
            Err(HeadError::Closed) => break,
        };
        let (head, latin1) = crate::codec::decode_header_bytes(&head_bytes);
        let first = head.lines().next().unwrap_or("").to_string();
        let mut parts = first.split_whitespace();
        let method = parts.next().unwrap_or("").to_string();
        let raw_target = parts.next().unwrap_or("/").to_string();
        let version = parts.next().unwrap_or("HTTP/1.1").to_string();
        // origin-form normally; absolute-form ("https://host/p") is allowed too
        let path = match raw_target.find("://") {
            Some(i) => raw_target[i + 3..].find('/').map_or("/".to_string(), |j| raw_target[i + 3 + j..].to_string()),
            None => raw_target,
        };
        // an upgrade takes the connection over for good: there is no request after it
        if wants_websocket(&head) {
            websocket_exchange(sh, io, &head, &path, at, stop);
            break;
        }
        let wants_close = version == "HTTP/1.0" || header_has_token(&head, "connection", "close");
        if !exchange(sh, io, &head, latin1, method, path, at, !wants_close, stop) || wants_close {
            break;
        }
    }
    let _ = io.get_mut().flush();
}

