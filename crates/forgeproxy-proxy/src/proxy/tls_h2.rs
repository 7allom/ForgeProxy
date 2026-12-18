use super::*;

/// Parse the Server Name Indication (SNI, extension type 0x0000) hostname out of a raw TLS
/// ClientHello record (RFC 5246 / RFC 8446). Returns `None` if the bytes are truncated or
/// carry no DNS hostname SNI.
pub fn extract_tls_sni(buf: &[u8]) -> Option<String> {
    // TLS record header (5 bytes): type 0x16 (Handshake), version (2), length (2)
    if buf.len() < 5 || buf[0] != 0x16 {
        return None;
    }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let rec = buf.get(5..5 + rec_len.min(buf.len() - 5))?;
    // Handshake header (4 bytes): type 0x01 (ClientHello), length (3)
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

/// Configure both read and write timeouts on an accepted client socket.
pub(super) fn configure_client_timeouts(client: &TcpStream, timeout: Duration) {
    let _ = client.set_read_timeout(Some(timeout));
    let _ = client.set_write_timeout(Some(timeout));
}

/// Handle a direct TLS connection arriving on an invisible/transparent listener (no CONNECT).
fn invisible_tls(sh: Shared, mut client: TcpStream, opts: &ListenerOptions, sni: Option<String>, stop: Arc<AtomicBool>) {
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
    let tls_cache = sh.tls.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let Some(cache) = tls_cache else {
        log_error(&sh.events, format!("Invisible TLS to {dest_host}:{dest_port} requires a loaded root CA."));
        return;
    };
    let enable_h2 = sh.enable_http2.load(Ordering::SeqCst);
    let cfg = match cache.get_server_config_alpn(&cert_host, enable_h2) {
        Ok(c) => c,
        Err(e) => {
            log_error(&sh.events, format!("No certificate for invisible TLS host {cert_host}: {e}"));
            return;
        }
    };
    let Ok(mut conn) = rustls::ServerConnection::new(cfg) else { return };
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

pub(super) fn handle_with(sh: Shared, client: TcpStream, opts: &ListenerOptions, stop: Arc<AtomicBool>) {
    let timeout = sh.read_timeout();
    configure_client_timeouts(&client, timeout);
    if opts.invisible {
        let _ = client.set_read_timeout(Some(STOP_POLL));
        let started = std::time::Instant::now();
        let mut peek = [0u8; 4096];
        loop {
            if stop.load(Ordering::SeqCst) {
                return;
            }
            match client.peek(&mut peek) {
                Ok(n) => {
                    if n > 0 && peek[0] == 0x16 {
                        let _ = client.set_read_timeout(Some(timeout));
                        let sni = extract_tls_sni(&peek[..n]);
                        invisible_tls(sh, client, opts, sni, stop);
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
        let tls = sh.tls.lock().unwrap_or_else(|e| e.into_inner()).clone().filter(|_| sh.decrypt_https.load(Ordering::SeqCst));
        match tls {
            Some(cache) => {
                let (host, _) = split_authority(&target);
                if should_passthrough_tls(&host, &sh.tls_passthrough.lock().unwrap_or_else(|e| e.into_inner())) {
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
    let enable_h2 = sh.enable_http2.load(Ordering::SeqCst);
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
    // (for instance, CONNECT to a bare IP address with a virtual-host SNI), mint a leaf cert
    // for the SNI hostname so certificate verification succeeds cleanly.
    let early = reader.buffer().to_vec();
    let mut cfg = cfg;
    if let Some(sni) = extract_tls_sni(&early) {
        if !sni.eq_ignore_ascii_case(&host) {
            if let Ok(sni_cfg) = cache.get_server_config_alpn(&sni, enable_h2) {
                cfg = sni_cfg;
            }
        }
    }
    let Ok(mut conn) = rustls::ServerConnection::new(cfg) else { return };
    let mut sock = reader.into_inner();
    if !early.is_empty() && (conn.read_tls(&mut early.as_slice()).is_err() || conn.process_new_packets().is_err()) {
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
/// Applies Match & Replace, Request/Response Intercept, Platform Auth, upstream H2/H1.1
/// routing, and history recording (tagged `HTTP/2`).
pub(super) fn serve_h2_requests<S: Read + Write>(sh: &Shared, stream: &mut S, at: &Target, stop: &AtomicBool) {
    let mut h2 = match crate::h2::H2ServerConn::accept(stream, MAX_REQUEST_BODY as usize) {
        Ok(c) => c,
        Err(e) => {
            log_error(&sh.events, format!("HTTP/2 setup failed for {}: {e}", at.host));
            return;
        }
    };
    while !stop.load(Ordering::SeqCst) {
        let req = match h2.next_request() {
            Ok(Some(r)) => r,
            Ok(None) => break,
            Err(e) => {
                log_warning(&sh.events, format!("HTTP/2 connection closed for {}: {e}", at.host));
                break;
            }
        };
        let sid = req.stream_id;
        let mut method = req.method;
        let mut path = if req.path.is_empty() { "/".into() } else { req.path };
        let authority = if req.authority.is_empty() {
            if at.port == 443 { at.host.clone() } else { crate::upstream::authority(&at.host, at.port) }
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
        let headers_text = lines.join("\n");
        let text_body = std::str::from_utf8(&req.body).ok().map(String::from);
        let placeholder = format!("[binary request body: {} bytes, forwarded unchanged; edits here are ignored]", req.body.len());

        let req_url_for_scope = at.url(&path);
        let in_scope = sh.scope.lock().unwrap_or_else(|e| e.into_inner()).is_in_scope(&req_url_for_scope);
        let rules_all = sh.rules.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let rules_now = rewrite::filter_for_target(&rules_all, &at.host, in_scope);

        let (headers_text, body_text, req_warnings) = match &text_body {
            Some(t) => rewrite::apply_collecting(&rules_now, true, &headers_text, t),
            None => {
                let (h, _, w) = rewrite::apply_collecting(&rules_now, true, &headers_text, "");
                (h, placeholder.clone(), w)
            }
        };
        for w in &req_warnings {
            log_warning(&sh.events, format!("Match & Replace: {w} on {method} {}", at.url(&path)));
        }
        let scripts_now = sh.scripts.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let (headers_text, body_text) = if scripts_now.is_empty() {
            (headers_text, body_text)
        } else {
            let (h, b, script_msgs) = match &text_body {
                Some(_) => crate::script::run_request_hooks(
                    &scripts_now,
                    &req_url_for_scope,
                    in_scope,
                    &method,
                    &path,
                    &headers_text,
                    &body_text,
                ),
                None => {
                    let (h, _, m) = crate::script::run_request_hooks(
                        &scripts_now,
                        &req_url_for_scope,
                        in_scope,
                        &method,
                        &path,
                        &headers_text,
                        "",
                    );
                    (h, body_text, m)
                }
            };
            for msg in script_msgs {
                log(&sh.events, msg);
            }
            (h, b)
        };
        let first_line = rewrite::apply_first_line(&rules_now, &format!("{method} {path} HTTP/2"));
        let mut raw = format!("{first_line}\n{headers_text}\n\n{body_text}");
        if let Some(f) = crate::http::request_facts(&raw) {
            (method, path) = (f.method, f.path);
        }

        let mut intercept_this_response = false;
        if should_hold(sh, &path, &at.url(&path)) {
            let decision = hold_item(sh, HeldKind::Request, raw.clone(), at.url(&path), "HTTP/2".into(), stop);
            let forwarded = match decision {
                Some(Decision::Forward(edited)) => Some(edited),
                Some(Decision::ForwardAndInterceptResponse(edited)) => {
                    intercept_this_response = true;
                    Some(edited)
                }
                _ => None,
            };
            match forwarded {
                Some(edited) => {
                    raw = edited;
                    if let Some(f) = crate::http::request_facts(&raw) {
                        (method, path) = (f.method, f.path);
                    }
                }
                None => {
                    log(&sh.events, format!("Dropped HTTP/2 {method} {}", at.url(&path)));
                    let _ = h2.reset_stream(sid, 0x8); // CANCEL
                    continue;
                }
            }
        }

        let (edited_head, edited_body_str) = match (raw.find("\r\n\r\n"), raw.find("\n\n")) {
            (Some(a), Some(b)) if a <= b => (&raw[..a], &raw[a + 4..]),
            (Some(_), Some(b)) => (&raw[..b], &raw[b + 2..]),
            (Some(a), None) => (&raw[..a], &raw[a + 4..]),
            (None, Some(b)) => (&raw[..b], &raw[b + 2..]),
            (None, None) => (raw.as_str(), ""),
        };
        let out_body: Vec<u8> = if text_body.is_some() {
            edited_body_str.as_bytes().to_vec()
        } else {
            req.body.clone()
        };
        let mut out_lines: Vec<String> = edited_head
            .lines()
            .skip(1)
            .map(|l| l.trim_end_matches('\r'))
            .filter(|l| !l.to_ascii_lowercase().starts_with("content-length:"))
            .filter_map(sanitize_header_line)
            .collect();
        if !out_body.is_empty() {
            out_lines.push(format!("Content-Length: {}", out_body.len()));
        }
        let mut wire = format!("{method} {path} HTTP/1.1\r\n{}\r\n\r\n", out_lines.join("\r\n")).into_bytes();
        wire.extend_from_slice(&out_body);

        let host = header(edited_head, "host").map(str::to_string).unwrap_or_else(|| at.host.clone());
        let (send_host_str, edited_port) = crate::http::split_authority(&host);
        let send_at = Target { https: at.https, host: send_host_str.to_string(), port: edited_port.unwrap_or(at.port) };

        let describe_head = |head_s: &str| -> (String, String) {
            let line = head_s.lines().next().unwrap_or("");
            let status = line.split_once(' ').map(|(_, r)| r.trim().to_string()).unwrap_or_else(|| line.trim().to_string());
            let mime = header(head_s, "content-type").unwrap_or("").split(';').next().unwrap_or("").to_string();
            (status, mime)
        };

        let sent_at = std::time::Instant::now();
        let (mut status, resp_head, resp_body, mut mime, mut remainder) = match send_upstream_authed(
            sh,
            &send_at,
            &wire,
            &method,
            &path,
            method.eq_ignore_ascii_case("HEAD"),
        ) {
            Ok(Upstream::Complete(buf)) => {
                let mut res = crate::codec::normalize_response(crate::codec::HttpResponse::parse(&buf));
                let head_s0 = res.head_text();
                let (_, mime0) = describe_head(&head_s0);
                let body_rules = rules_now.iter().any(|r| r.enabled && !r.kind.is_request() && !r.kind.is_header() && !r.kind.is_first_line());
                let will_intercept_resp = intercept_this_response || should_hold_response(sh, &mime0, &at.url(&path));
                if body_rules || will_intercept_resp {
                    if let Some(plain) = res.header("content-encoding").and_then(|ce| crate::http::unpack_body(ce, &res.body)) {
                        res.headers.retain(|(k, _)| !k.eq_ignore_ascii_case("content-encoding") && !k.eq_ignore_ascii_case("content-length"));
                        res.headers.push(("Content-Length".into(), plain.len().to_string()));
                        res.body = plain;
                    }
                }
                let head_s = res.head_text();
                let (st, m) = describe_head(&head_s);
                (st, head_s, res.body, m, None)
            }
            Ok(Upstream::Large(buf, rest)) => {
                let prefix = crate::codec::skip_interim(&buf).to_vec();
                if let Some(i) = prefix.windows(4).position(|w| w == b"\r\n\r\n") {
                    let (head_s, _) = crate::codec::decode_header_bytes(&prefix[..i + 4]);
                    let (st, m) = describe_head(&head_s);
                    (st, head_s, prefix[i + 4..].to_vec(), m, Some(rest))
                } else {
                    let h = "HTTP/2 502 Bad Gateway\r\ncontent-type: text/plain\r\n".to_string();
                    (crate::http::CONNECTION_FAILED.to_string(), h, b"Response head too large".to_vec(), "text/plain".to_string(), None)
                }
            }
            Err(msg) => {
                log_error(&sh.events, format!("Upstream error on HTTP/2 {method} {}: {msg}", at.url(&path)));
                let h = "HTTP/2 502 Bad Gateway\r\ncontent-type: text/plain\r\n".to_string();
                (crate::http::CONNECTION_FAILED.to_string(), h, msg.into_bytes(), "text/plain".to_string(), None)
            }
        };
        // If upstream returned a streamed/large body, read up to body_limit into memory for H2 framing.
        let mut resp_body = resp_body;
        let truncated = if let Some(rem) = remainder.take() {
            let cap = sh.body_limit.load(Ordering::Relaxed).max(MAX_BUFFERED as usize);
            let mut extra = Vec::new();
            let _ = rem.take(cap.saturating_sub(resp_body.len()) as u64).read_to_end(&mut extra);
            resp_body.extend_from_slice(&extra);
            resp_body.len() >= cap
        } else {
            false
        };

        let resp_head_lf = resp_head.replace("\r\n", "\n");
        let (first_resp, rest_resp) = resp_head_lf.trim_end().split_once('\n').unwrap_or((resp_head_lf.trim_end(), ""));
        let text_or_bytes = if !truncated {
            String::from_utf8(resp_body).map_err(|e| e.into_bytes())
        } else {
            Err(resp_body)
        };
        let (rest2, mut resp_body) = match text_or_bytes {
            Ok(text) => {
                let (h, b, warns) = rewrite::apply_collecting(&rules_now, false, rest_resp, &text);
                for w in &warns {
                    log_warning(&sh.events, format!("Match & Replace: {w} on HTTP/2 response to {method} {}", at.url(&path)));
                }
                let (h, b) = if scripts_now.is_empty() {
                    (h, b)
                } else {
                    let (sh_h, sh_b, script_msgs) = crate::script::run_response_hooks(
                        &scripts_now,
                        &req_url_for_scope,
                        in_scope,
                        first_resp,
                        &h,
                        &b,
                    );
                    for msg in script_msgs {
                        log(&sh.events, msg);
                    }
                    (sh_h, sh_b)
                };
                (h, b.into_bytes())
            }
            Err(resp_body) => {
                let (h, _, warns) = rewrite::apply_collecting(&rules_now, false, rest_resp, "");
                for w in &warns {
                    log_warning(&sh.events, format!("Match & Replace: {w} on HTTP/2 response to {method} {}", at.url(&path)));
                }
                let h = if scripts_now.is_empty() {
                    h
                } else {
                    let (sh_h, _, script_msgs) = crate::script::run_response_hooks(
                        &scripts_now,
                        &req_url_for_scope,
                        in_scope,
                        first_resp,
                        &h,
                        "",
                    );
                    for msg in script_msgs {
                        log(&sh.events, msg);
                    }
                    sh_h
                };
                (h, resp_body)
            }
        };
        let mut first = first_resp.to_string();
        let mut kept_resp: Vec<String> = rest2
            .lines()
            .filter_map(|l| sanitize_header_line(l.trim_end_matches('\r')))
            .collect();

        if !truncated && (intercept_this_response || should_hold_response(sh, &mime, &at.url(&path))) {
            let resp_text = std::str::from_utf8(&resp_body).ok().map(String::from);
            let resp_placeholder = format!("[binary response body: {} bytes, forwarded unchanged; edits here are ignored]", resp_body.len());
            let body_shown = resp_text.as_deref().unwrap_or(&resp_placeholder);
            let resp_raw = if kept_resp.is_empty() {
                format!("{}\n\n{body_shown}", strip_controls(&first))
            } else {
                format!("{}\n{}\n\n{body_shown}", strip_controls(&first), kept_resp.join("\n"))
            };
            match hold_item(sh, HeldKind::Response, resp_raw, at.url(&path), format!("HTTP/2 {method} {path}"), stop) {
                Some(Decision::Forward(edited)) | Some(Decision::ForwardAndInterceptResponse(edited)) => {
                    let (ehead, ebody) = match (edited.find("\r\n\r\n"), edited.find("\n\n")) {
                        (Some(a), Some(b)) if a <= b => (&edited[..a], &edited[a + 4..]),
                        (Some(_), Some(b)) => (&edited[..b], &edited[b + 2..]),
                        (Some(a), None) => (&edited[..a], &edited[a + 4..]),
                        (None, Some(b)) => (&edited[..b], &edited[b + 2..]),
                        (None, None) => (edited.as_str(), ""),
                    };
                    let mut elines = ehead.lines().map(|l| l.trim_end_matches('\r'));
                    if let Some(nf) = elines.next().filter(|s| !s.trim().is_empty()) {
                        first = strip_controls(nf);
                    }
                    if resp_text.is_some() {
                        resp_body = ebody.as_bytes().to_vec();
                    }
                    kept_resp = elines.filter_map(sanitize_header_line).collect();
                    let rebuilt = format!("{first}\n{}", kept_resp.join("\n"));
                    let (ns, nm) = describe_head(&rebuilt);
                    status = ns;
                    mime = nm;
                }
                _ => {
                    log(&sh.events, format!("Dropped HTTP/2 response to {method} {}", at.url(&path)));
                    let _ = h2.reset_stream(sid, 0x8);
                    continue;
                }
            }
        }

        let status_code: u16 = status
            .split_whitespace()
            .next()
            .and_then(|c| c.parse().ok())
            .unwrap_or(502);
        let h2_resp_headers: Vec<(String, String)> = kept_resp
            .iter()
            .filter_map(|l| {
                let (k, v) = l.split_once(':')?;
                Some((k.trim().to_string(), v.trim().to_string()))
            })
            .collect();
        let send_body = if method.eq_ignore_ascii_case("HEAD") || status_code == 204 || status_code == 304 {
            &[][..]
        } else {
            resp_body.as_slice()
        };
        let _ = h2.send_response(sid, status_code, &h2_resp_headers, send_body);

        let final_head = if kept_resp.is_empty() {
            format!("HTTP/2 {}\r\n\r\n", status)
        } else {
            format!("HTTP/2 {}\r\n{}\r\n\r\n", status, kept_resp.join("\r\n"))
        };
        let limit = sh.body_limit.load(Ordering::Relaxed).max(1);
        let length = resp_body.len();
        let (shown_head, shown_body) = recorded_response(&final_head, &resp_body, truncated, length, limit);
        let url = if host == at.host && edited_port.is_none() {
            at.url(&path)
        } else {
            Target { https: at.https, host: host.clone(), port: edited_port.unwrap_or(at.port) }.url(&path)
        };
        let elapsed_ms = sent_at.elapsed().as_millis() as u64;
        let graphql = crate::graphql::operation_label(&raw);
        let recorded_request: crate::http::Message = match &text_body {
            Some(_) => raw.into(),
            None => match raw.strip_suffix(placeholder.as_str()) {
                Some(h) => [h.as_bytes(), &req.body].concat().into(),
                None => raw.into(),
            },
        };
        sh.recorder().record(|id| HttpEntry {
            row: EntryRow {
                id,
                tool: "Proxy".into(),
                method,
                host,
                path,
                status,
                length,
                mime,
                url,
                truncated,
                time: crate::http::now_ms(),
                elapsed_ms,
                graphql,
                protocol: "HTTP/2".into(),
                ..Default::default()
            },
            request: recorded_request,
            response: [format!("{shown_head}\n\n").into_bytes(), shown_body].concat().into(),
        });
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

