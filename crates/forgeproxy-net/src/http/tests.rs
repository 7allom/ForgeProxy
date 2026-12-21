use super::*;

#[cfg(test)]
#[allow(clippy::module_inception)]
mod tests {
    use super::*;

    /// A body is read through `read_body`: ureq's panic while setting a body up (it happens on
    /// macOS when the server has already closed) comes back as an error, a read cut short keeps
    /// what arrived, and a whole one is held to the cap.
    #[test]
    fn a_body_read_never_takes_the_thread_down() {
        struct Broken(Vec<u8>);
        impl std::io::Read for Broken {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.0.is_empty() {
                    return Err(std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset"));
                }
                let n = self.0.len().min(buf.len());
                buf[..n].copy_from_slice(&self.0[..n]);
                self.0.drain(..n);
                Ok(n)
            }
        }
        let panicked = read_body(|| -> std::io::Cursor<Vec<u8>> { panic!("returning stream to pool") }, 10);
        assert!(matches!(panicked, Err(BodyError::Lost(ref note)) if note.contains("closed")));
        #[allow(clippy::result_large_err)]
        let call_panicked = call_ureq(|| panic!("failed to read exact buffer length from stream"));
        assert!(matches!(call_panicked, Err(ref note) if note.contains("closed")));
        assert!(matches!(read_body(|| Broken(b"half".to_vec()), 10), Err(BodyError::Partial(ref got)) if got == b"half"));
        assert!(matches!(read_body(|| std::io::Cursor::new(b"0123456789abc".to_vec()), 10), Ok(ref got) if got == b"0123456789"));
    }
    use crate::test_utils::{assert_table, HttpFixture};
    use std::io::Write;

    /// What a request held by Intercept says about itself once the user has edited it. The
    /// method, path and host recorded in history all come from here, so a tampered request
    /// line or Host header has to come back out intact.
    #[test]
    fn a_request_describes_itself_matrix() {
        type Case<'a> = (&'a str, &'a str, Option<(&'a str, &'a str, &'a str)>);
        let cases: [Case<'_>; 10] = [
            ("origin form with a Host header",
                "GET /cart?id=2 HTTP/1.1\nHost: shop.test\nAccept: */*\n\n", Some(("GET", "/cart?id=2", "shop.test"))),
            ("an edited method and path",
                "DELETE /admin/users/7 HTTP/1.1\nHost: shop.test\n\n", Some(("DELETE", "/admin/users/7", "shop.test"))),
            ("an edited Host header",
                "GET / HTTP/1.1\nHost: internal.test:8080\n\n", Some(("GET", "/", "internal.test:8080"))),
            ("CRLF line endings",
                "POST /pay HTTP/1.1\r\nHost: shop.test\r\n\r\namount=1", Some(("POST", "/pay", "shop.test"))),
            // the form a browser sends a proxy: its own authority is what the request is for
            ("absolute form outranks the Host header",
                "GET http://real.test/a?b=1 HTTP/1.1\nHost: stale.test\n\n", Some(("GET", "/a?b=1", "real.test"))),
            ("absolute form with no path at all",
                "GET https://real.test HTTP/1.1\n\n", Some(("GET", "/", "real.test"))),
            ("no Host header leaves the host to the caller",
                "GET /x HTTP/1.0\n\n", Some(("GET", "/x", ""))),
            // a Host line below the blank line is body text, not a header
            ("a Host written in the body is not a header",
                "POST /echo HTTP/1.1\nHost: shop.test\n\nHost: body.test\n", Some(("POST", "/echo", "shop.test"))),
            ("a first line with no target is not a request line", "GET\nHost: shop.test\n\n", None),
            ("and neither is an empty buffer", "", None),
        ];
        assert_table!(cases, |idx, (what, raw, want)| {
            let got = request_facts(raw);
            let want = want.map(|(method, path, host)| RequestFacts {
                method: method.into(), path: path.into(), host: host.into(),
            });
            assert_eq!(got, want, "case #{idx} ({what})");
        });
    }

    #[test]
    fn an_authority_splits_into_host_and_port_matrix() {
        type Case<'a> = (&'a str, &'a str, (&'a str, Option<u16>));
        let cases: [Case<'_>; 6] = [
            ("a bare name", "shop.test", ("shop.test", None)),
            ("a name and a port", "shop.test:8080", ("shop.test", Some(8080))),
            ("an IPv4 address and a port", "127.0.0.1:3000", ("127.0.0.1", Some(3000))),
            ("an IPv6 literal keeps its colons", "[::1]", ("[::1]", None)),
            ("an IPv6 literal with a port", "[::1]:443", ("[::1]", Some(443))),
            ("something that is not a port is part of the host", "shop.test:api", ("shop.test:api", None)),
        ];
        assert_table!(cases, |idx, (what, authority, want)| {
            assert_eq!(split_authority(authority), want, "case #{idx} ({what})");
        });
    }

    /// An edited body leaves the recorded request's own Content-Length stale, which is what
    /// this corrects. The header is only ever corrected, never added or removed.
    #[test]
    fn content_length_follows_an_edited_body_matrix() {
        type Case<'a> = (&'a str, &'a str, &'a str);
        let cases: [Case<'_>; 5] = [
            ("a body edited longer", "POST /p HTTP/1.1\nContent-Length: 2\n\nhello", "POST /p HTTP/1.1\nContent-Length: 5\n\nhello"),
            ("a body edited away", "POST /p HTTP/1.1\nContent-Length: 9\n\n", "POST /p HTTP/1.1\nContent-Length: 0\n\n"),
            ("CRLF endings are kept", "POST /p HTTP/1.1\r\nContent-Length: 1\r\n\r\nabc", "POST /p HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc"),
            ("a request with no such header gains none", "GET /p HTTP/1.1\nHost: a\n\n", "GET /p HTTP/1.1\nHost: a\n\n"),
            ("a request with no body at all is left alone", "GET /p HTTP/1.1\nContent-Length: 4", "GET /p HTTP/1.1\nContent-Length: 4"),
        ];
        assert_table!(cases, |idx, (what, raw, want)| {
            assert_eq!(sync_content_length(raw.to_string()), want, "case #{idx} ({what})");
        });
    }

    #[test]
    fn request_response_parsing_matrix() {
        // 1. Raw HTTP request parsing across HTTP/1.0 and HTTP/1.1
        type ReqCase<'a> = (&'a str, &'a str, &'a str, &'a str, Vec<(&'a str, &'a str)>, &'a str);
        let req_cases: [ReqCase<'_>; 4] = [
            (
                "HTTP/1.1 GET with headers and empty body",
                "GET /v1/items?limit=10 HTTP/1.1\nHost: api.example.com\nAccept: application/json\n\n",
                "GET",
                "/v1/items?limit=10",
                vec![("Accept", "application/json")],
                "",
            ),
            (
                "HTTP/1.0 POST with form body and Content-Length stripped from extra headers",
                "POST /submit HTTP/1.0\nHost: legacy.example.com\nContent-Type: text/plain\nContent-Length: 9\n\nuser=root",
                "POST",
                "/submit",
                vec![("Content-Type", "text/plain")],
                "user=root",
            ),
            (
                "HTTP/1.1 PUT with custom headers and JSON body",
                "PUT /items/42 HTTP/1.1\nHost: internal.corp:8080\nX-Trace: abc\nX-Mode: fast\n\n{\"ok\":true}",
                "PUT",
                "/items/42",
                vec![("X-Trace", "abc"), ("X-Mode", "fast")],
                "{\"ok\":true}",
            ),
            (
                "request without blank line separator treats entire input as head",
                "DELETE /session HTTP/1.1\nX-Token: t1",
                "DELETE",
                "/session",
                vec![("X-Token", "t1")],
                "",
            ),
        ];

        assert_table!(req_cases, |idx, (name, raw, exp_method, exp_path, exp_headers, exp_body)| {
            let (method, path, headers, body) = parse_raw_request(raw);
            assert_eq!(method, exp_method, "req case #{idx} ({name}) method");
            assert_eq!(path, exp_path, "req case #{idx} ({name}) path");
            let exp_h: Vec<(String, String)> = exp_headers.into_iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
            assert_eq!(headers, exp_h, "req case #{idx} ({name}) headers");
            assert_eq!(body, exp_body, "req case #{idx} ({name}) body");
        });

        // Raw request line containing spaces in the target must not be silently truncated
        let raw_with_space = "GET /rest/products/search?q=', '))-- HTTP/1.1\nHost: shop.test\n\n";
        let (m, p, _, _) = parse_raw_request(raw_with_space);
        assert_eq!(m, "GET");
        assert_eq!(p, "/rest/products/search?q=', '))--");
        assert_eq!(request_target(raw_with_space).as_deref(), Some("/rest/products/search?q=', '))--"));
        assert_eq!(
            set_request_target(raw_with_space, "/clean"),
            "GET /clean HTTP/1.1\nHost: shop.test\n\n"
        );

        // Sending a raw-mode URL with unencoded spaces via send_with must transmit the full
        // request line verbatim on the wire (neither truncating nor silently percent-encoding).
        {
            use std::io::{Read, Write};
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                while let Ok(n) = stream.read(&mut tmp) {
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbad");
                String::from_utf8_lossy(&buf).into_owned()
            });
            let opts = SendOptions::default();
            let ag = agent(false, &opts).unwrap();
            let url = format!("http://{addr}/rest/products/search?q=', '))--");
            let res = send_with(&ag, "GET", &url, &[], "", true, &opts);
            let wire = server.join().unwrap();
            let first_line = wire.lines().next().unwrap_or("");
            assert_eq!(first_line, "GET /rest/products/search?q=', '))-- HTTP/1.1");
            assert_eq!(res.status, "400 Bad Request");
        }

        // Control characters in the request line are still rejected explicitly.
        let opts = SendOptions::default();
        let ag = agent(false, &opts).unwrap();
        let res = send_with(&ag, "GET", "http://127.0.0.1:1/bad\r\nX-Injected: 1", &[], "", true, &opts);
        assert!(
            res.error.as_deref().is_some_and(|e| e.contains("control")),
            "expected control-character error, got status={:?} error={:?}",
            res.status,
            res.error
        );

        // 2. Raw HTTP response parsing across HTTP/1.0 and HTTP/1.1 (CRLF and LF)
        type RespCase<'a> = (&'a str, &'a [u8], &'a str, Option<u16>, Vec<(&'a str, &'a str)>, &'a [u8]);
        let resp_cases: [RespCase<'_>; 4] = [
            (
                "HTTP/1.1 200 OK with CRLF line endings",
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Id: 7\r\n\r\nhello world",
                "HTTP/1.1 200 OK",
                Some(200),
                vec![("Content-Type", "text/plain"), ("X-Id", "7")],
                b"hello world",
            ),
            (
                "HTTP/1.0 302 Found with LF line endings",
                b"HTTP/1.0 302 Found\nLocation: /login\n\nredirecting",
                "HTTP/1.0 302 Found",
                Some(302),
                vec![("Location", "/login")],
                b"redirecting",
            ),
            (
                "HTTP/1.1 204 No Content with empty body",
                b"HTTP/1.1 204 No Content\r\nServer: edge\r\n\r\n",
                "HTTP/1.1 204 No Content",
                Some(204),
                vec![("Server", "edge")],
                b"",
            ),
            (
                "Legacy tunnel status string maps to status_code 200",
                b"Tunnel (encrypted)\r\n\r\n",
                "Tunnel (encrypted)",
                Some(200),
                vec![],
                b"",
            ),
        ];

        assert_table!(resp_cases, |idx, (name, raw, exp_status_line, exp_code, exp_headers, exp_body)| {
            let parsed = crate::codec::HttpResponse::parse(raw);
            assert_eq!(parsed.status_line, exp_status_line, "resp case #{idx} ({name}) status_line");
            let exp_h: Vec<(String, String)> = exp_headers.into_iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
            assert_eq!(parsed.headers, exp_h, "resp case #{idx} ({name}) headers");
            assert_eq!(parsed.body, exp_body, "resp case #{idx} ({name}) body");

            let mut entry = HttpFixture::get("example.com", "/").into_history_entry(idx + 1, "Proxy");
            entry.status = exp_status_line.strip_prefix("HTTP/1.1 ").or_else(|| exp_status_line.strip_prefix("HTTP/1.0 ")).unwrap_or(exp_status_line).to_string();
            assert_eq!(entry.status_code(), exp_code, "resp case #{idx} ({name}) status_code");
        });

        // 3. URL splitting & Content-Encoding decompression table
        let url_cases = [
            ("https://example.com/a/b?c=1", ("example.com", "/a/b?c=1")),
            ("http://127.0.0.1:8080", ("127.0.0.1:8080", "/")),
            ("bare.host/path", ("bare.host", "/path")),
        ];
        assert_table!(url_cases, |idx, (url, (exp_host, exp_path))| {
            assert_eq!(split_url(url), (exp_host.to_string(), exp_path.to_string()), "url case #{idx}");
        });

        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(b"hello gzip").unwrap();
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(b"hello zlib").unwrap();
        let mut d = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        d.write_all(b"raw deflate").unwrap();

        type UnpackCase<'a> = (&'a str, &'a str, Vec<u8>, Option<&'a [u8]>);
        let unpack_cases: Vec<UnpackCase<'_>> = vec![
            ("gzip stream", "gzip", gz.finish().unwrap(), Some(b"hello gzip")),
            ("x-gzip stream", "x-gzip", {
                let mut g = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
                g.write_all(b"x-gzip").unwrap();
                g.finish().unwrap()
            }, Some(b"x-gzip")),
            ("zlib-wrapped deflate", "deflate", z.finish().unwrap(), Some(b"hello zlib")),
            ("raw deflate stream", "deflate", d.finish().unwrap(), Some(b"raw deflate")),
            ("unsupported br encoding", "br", b"x".to_vec(), None),
            ("corrupt gzip bytes", "gzip", b"not gzip".to_vec(), None),
        ];
        assert_table!(unpack_cases, |idx, (name, enc, data, expected)| {
            assert_eq!(unpack_body(enc, &data).as_deref(), expected, "unpack case #{idx} ({name})");
        });

        assert_eq!(super::USER_AGENT, format!("ForgeProxy/{}", env!("CARGO_PKG_VERSION")));
        assert!(DEFAULT_REP_REQUEST.contains(&format!("\nUser-Agent: {}\n", super::USER_AGENT)));
    }

    fn gzip_of_zeros(n: usize) -> Vec<u8> {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let chunk = vec![0u8; 1 << 20];
        let mut left = n;
        while left > 0 {
            let k = left.min(chunk.len());
            gz.write_all(&chunk[..k]).unwrap();
            left -= k;
        }
        gz.finish().unwrap()
    }

    #[test]
    fn edge_cases_and_malformed_inputs_matrix() {
        // 1. Malformed start lines, missing headers, CRLF vs LF, and status_code edge cases
        type MalformedCase<'a> = (&'a str, &'a [u8], &'a str, usize, &'a [u8], Option<u16>);
        let malformed_cases: [MalformedCase<'_>; 6] = [
            ("empty byte slice", b"", "", 0, b"", None),
            ("start line only without CRLF", b"GET /only", "GET /only", 0, b"", None),
            ("header line without colon is ignored", b"HTTP/1.1 200 OK\r\nMalformedHeaderLine\r\nX-Ok: 1\r\n\r\nhi", "HTTP/1.1 200 OK", 1, b"hi", Some(200)),
            ("mixed LF blank line with colons in JSON body", b"HTTP/1.1 400 Bad Request\nContent-Type: application/json\n\n{\"err\":\"bad:colon\"}", "HTTP/1.1 400 Bad Request", 1, b"{\"err\":\"bad:colon\"}", Some(400)),
            ("connection failed status has no numeric status code", b"\xE2\x80\x94 (connection failed)\r\n\r\n", "— (connection failed)", 0, b"", None),
            ("2-digit number is not a valid 3-digit HTTP status code", b"99 Invalid\r\n\r\n", "99 Invalid", 0, b"", None),
        ];

        assert_table!(malformed_cases, |idx, (name, raw, exp_status_line, exp_hdr_count, exp_body, exp_code)| {
            let parsed = crate::codec::HttpResponse::parse(raw);
            assert_eq!(parsed.status_line, exp_status_line, "case #{idx} ({name}) status_line");
            assert_eq!(parsed.headers.len(), exp_hdr_count, "case #{idx} ({name}) header count");
            assert_eq!(parsed.body, exp_body, "case #{idx} ({name}) body");
            let mut e = HttpFixture::get("h.test", "/").into_history_entry(1, "Proxy");
            e.status = exp_status_line.strip_prefix("HTTP/1.1 ").unwrap_or(exp_status_line).to_string();
            assert_eq!(e.status_code(), exp_code, "case #{idx} ({name}) status_code");
        });

        // 2. Decompression ceiling boundary matrix
        let small = gzip_of_zeros(1000);
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
        z.write_all(&[7u8; 5000]).unwrap();
        let z_bytes = z.finish().unwrap();
        let bomb = gzip_of_zeros(MAX_DECODED as usize + 1024 * 1024);
        assert!(bomb.len() < 200 * 1024);
        let legit_4mb = gzip_of_zeros(4 * 1024 * 1024);

        type CapCase<'a> = (&'a str, &'a str, &'a [u8], u64, Option<usize>);
        let cap_cases: [CapCase<'_>; 5] = [
            ("gzip exact cap (1000 == 1000) succeeds", "gzip", &small, 1000, Some(1000)),
            ("gzip 1 byte over cap (1000 > 999) refused", "gzip", &small, 999, None),
            ("deflate 1 byte over cap (5000 > 4999) refused on both zlib and raw paths", "deflate", &z_bytes, 4999, None),
            ("33 MiB gzip bomb over MAX_DECODED refused", "gzip", &bomb, MAX_DECODED, None),
            ("4 MiB gzip payload under MAX_DECODED unpacks", "gzip", &legit_4mb, MAX_DECODED, Some(4 * 1024 * 1024)),
        ];
        assert_table!(cap_cases, |idx, (name, enc, data, cap, expected_len)| {
            assert_eq!(unpack_body_capped(enc, data, cap).map(|v| v.len()), expected_len, "cap case #{idx} ({name})");
        });
    }

    #[test]
    fn header_manipulation_matrix() {
        // Case-insensitive lookup, insertion, update, and removal preserving raw header order
        let raw_resp = b"HTTP/1.1 200 OK\r\nX-First: 1\r\nContent-Type: text/html; charset=utf-8\r\nX-Last: 9\r\n\r\nbody";
        let res = crate::codec::HttpResponse::parse(raw_resp);

        let lookup_cases = [
            ("exact case match", "Content-Type", Some("text/html; charset=utf-8")),
            ("lowercase match", "content-type", Some("text/html; charset=utf-8")),
            ("uppercase match", "X-FIRST", Some("1")),
            ("missing header", "X-Missing", None),
        ];
        assert_table!(lookup_cases, |idx, (name, key, expected)| {
            assert_eq!(res.header(key), expected, "lookup case #{idx} ({name})");
        });

        // Host header insertion, update, and order preservation
        let host_cases: [(&str, &str, &str, &str); 3] = [
            (
                "updates existing Host header in-place preserving order and body",
                "GET / HTTP/1.1\nAccept: */*\nHost: old.test:8080\nX-After: 1\n\nhost: body",
                "new.test:9000",
                "GET / HTTP/1.1\nAccept: */*\nHost: new.test:9000\nX-After: 1\n\nhost: body",
            ),
            (
                "inserts Host header immediately after request line when absent (CRLF kept)",
                "GET / HTTP/1.1\r\nAccept: */*\r\nX-After: 1\r\n\r\n",
                "added.test",
                "GET / HTTP/1.1\r\nHost: added.test\r\nAccept: */*\r\nX-After: 1\r\n\r\n",
            ),
            (
                "replaces only the first Host header when multiple exist",
                "GET / HTTP/1.1\nHost: first.test\nX-Mid: 1\n\n",
                "updated.test",
                "GET / HTTP/1.1\nHost: updated.test\nX-Mid: 1\n\n",
            ),
        ];
        assert_table!(host_cases, |idx, (name, raw, new_host, expected)| {
            let updated = set_host_header(raw, new_host);
            assert_eq!(updated, expected, "host case #{idx} ({name})");
            assert_eq!(host_header(&updated).as_deref(), Some(new_host), "host case #{idx} ({name}) readback");
        });
    }
}

#[cfg(test)]
mod client_tests {
    use super::*;
    use crate::test_utils::assert_table;
    use crate::upstream::{mock, NetConfig, UpstreamProxyConfig, UpstreamProxyType};
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    /// Plain HTTP server: records each request line, answers "ok".
    fn http_server() -> (u16, Arc<Mutex<Vec<String>>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let lines = Arc::new(Mutex::new(Vec::new()));
        let seen = lines.clone();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut first = String::new();
                let _ = r.read_line(&mut first);
                let mut line = String::new();
                while r.read_line(&mut line).is_ok_and(|n| n > 2) { line.clear(); }
                seen.lock().unwrap().push(first.trim_end().to_string());
                let mut s = s;
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            }
        });
        (port, lines)
    }

    /// HTTPS server with a certificate from a CA nobody trusts; answers "secure".
    fn untrusted_https_server() -> u16 {
        let ca = Arc::new(crate::ca::CertificateAuthority::generate().unwrap());
        let cfg = crate::ca::TlsConfigCache::new(ca).get_server_config("127.0.0.1").unwrap();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let Ok(conn) = rustls::ServerConnection::new(cfg.clone()) else { continue };
                let mut tls = rustls::StreamOwned::new(conn, s);
                let mut r = BufReader::new(&mut tls);
                let mut line = String::new();
                while r.read_line(&mut line).is_ok_and(|n| n > 2) { line.clear(); }
                let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nsecure");
                tls.conn.send_close_notify();
                let _ = tls.flush();
            }
        });
        port
    }

    fn opts(verify_tls: bool, upstream: UpstreamProxyConfig) -> SendOptions {
        SendOptions { timeout: Duration::from_secs(5), net: NetConfig { upstream, verify_tls, ..Default::default() }, ..Default::default() }
    }

    fn proxy(kind: UpstreamProxyType, port: u16) -> UpstreamProxyConfig {
        UpstreamProxyConfig { enabled: true, proxy_type: kind, host: "127.0.0.1".into(), port, ..Default::default() }
    }

    #[test]
    fn requests_are_http_1_1() {
        let (port, lines) = http_server();
        let r = send("GET", &format!("http://127.0.0.1:{port}/v"), &[], "", false, false, &opts(true, Default::default()));
        assert_eq!((r.status.as_str(), r.body.as_str()), ("200 OK", "ok"));
        assert_eq!(*lines.lock().unwrap(), ["GET /v HTTP/1.1"]);
    }

    #[test]
    fn certificate_checking_switch() {
        let port = untrusted_https_server();
        let url = format!("https://127.0.0.1:{port}/");
        let off = send("GET", &url, &[], "", false, false, &opts(false, Default::default()));
        assert_eq!((off.error, off.body.as_str()), (None, "secure"), "off: any certificate is accepted");
        let on = send("GET", &url, &[], "", false, false, &opts(true, Default::default()));
        let err = on.error.expect("on: an untrusted certificate is refused");
        assert!(err.to_lowercase().contains("certificate") || err.to_lowercase().contains("issuer"), "{err}");
    }

    #[test]
    fn requests_go_through_an_http_connect_proxy() {
        let (port, lines) = http_server();
        let (pp, targets) = mock::http_proxy();
        let r = send("GET", &format!("http://127.0.0.1:{port}/via"), &[], "", false, false, &opts(true, proxy(UpstreamProxyType::HttpConnect, pp)));
        assert_eq!(r.body, "ok", "{:?} {} {:?}", r.error, r.status, targets.lock().unwrap());
        // plain HTTP is forwarded to the proxy with an absolute URL (no CONNECT)
        assert_eq!(*targets.lock().unwrap(), [format!("http://127.0.0.1:{port}/via")]);
        assert_eq!(*lines.lock().unwrap(), ["GET /via HTTP/1.1"]);
        // and HTTPS (with checking off: the test server's certificate isn't trusted)
        let tls = untrusted_https_server();
        let r = send("GET", &format!("https://127.0.0.1:{tls}/"), &[], "", false, false, &opts(false, proxy(UpstreamProxyType::HttpConnect, pp)));
        assert_eq!(r.body, "secure", "{:?}", r.error);
        assert_eq!(targets.lock().unwrap().last().unwrap(), &format!("127.0.0.1:{tls}"));
    }

    #[test]
    fn requests_go_through_a_socks5_proxy() {
        let (port, lines) = http_server();
        let (pp, targets) = mock::socks5_proxy();
        let r = send("GET", &format!("http://127.0.0.1:{port}/socks"), &[], "", false, false, &opts(true, proxy(UpstreamProxyType::Socks5, pp)));
        assert_eq!(r.body, "ok", "{:?}", r.error);
        assert_eq!(*targets.lock().unwrap(), [format!("127.0.0.1:{port}")]);
        assert_eq!(*lines.lock().unwrap(), ["GET /socks HTTP/1.1"]);
    }

    #[test]
    fn an_unusable_upstream_proxy_sends_nothing() {
        let (port, lines) = http_server();
        let broken = UpstreamProxyConfig { enabled: true, host: String::new(), ..Default::default() };
        assert!(agent(false, &opts(true, broken.clone())).is_err());
        let r = send("GET", &format!("http://127.0.0.1:{port}/"), &[], "", false, false, &opts(true, broken));
        assert!(r.error.unwrap().contains("no host"));
        std::thread::sleep(Duration::from_millis(100));
        assert!(lines.lock().unwrap().is_empty(), "not sent directly instead");
        // proxy off, or "Direct": a plain agent
        assert!(agent(false, &opts(true, UpstreamProxyConfig { enabled: true, proxy_type: UpstreamProxyType::Direct, ..Default::default() })).is_ok());
    }

    /// Answers every request with exactly these bytes, whatever they are. It is the only way
    /// to put a response of a chosen shape in front of the client: a version of its own, a
    /// body framed in chunks, a header block with or without a length.
    fn raw_response_server(response: &'static str) -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut line = String::new();
                while r.read_line(&mut line).is_ok_and(|n| n > 2) {
                    line.clear();
                }
                let mut s = s;
                let _ = s.write_all(response.as_bytes());
            }
        });
        port
    }

    /// The value of one header of a reconstructed message's head, and how many lines name it.
    fn header_of(head: &str, name: &str) -> (Option<String>, usize) {
        let named: Vec<String> = head
            .lines()
            .skip(1) // the status line
            .filter_map(|l| l.split_once(':'))
            .filter(|(k, _)| k.trim().eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim().to_string())
            .collect();
        (named.first().cloned(), named.len())
    }

    /// A reconstructed response has to read as an HTTP message. Its first line is a status
    /// line naming the version the response gave itself, and its header block describes the
    /// body printed under it -- which is the body as it was read, not as it was framed. The
    /// client reads a chunked body whole and de-chunks it on the way in, so a
    /// `transfer-encoding: chunked` left in the block would frame chunks that are no longer
    /// there and leave the message with no length at all; an accurate `content-length` takes
    /// its place.
    #[test]
    fn a_reconstructed_response_reads_as_an_http_message_matrix() {
        struct Case {
            name: &'static str,
            /// The response the server puts on the wire, byte for byte.
            response: &'static str,
            first_line: &'static str,
            body: &'static str,
        }
        let cases = [
            Case {
                name: "a chunked body is de-chunked and given a length of its own",
                response: "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n\
                           5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
                first_line: "HTTP/1.1 200 OK",
                body: "hello world",
            },
            Case {
                name: "an error response says so on its status line",
                response: "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot there",
                first_line: "HTTP/1.1 404 Not Found",
                body: "not there",
            },
            Case {
                name: "the version is the response's own, not one assumed for it",
                response: "HTTP/1.0 203 Non-Authoritative Information\r\nContent-Length: 4\r\nConnection: close\r\n\r\nmeh!",
                first_line: "HTTP/1.0 203 Non-Authoritative Information",
                body: "meh!",
            },
            Case {
                name: "a chunked response with nothing in it still gets a length",
                response: "HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
                first_line: "HTTP/1.1 204 No Content",
                body: "",
            },
        ];
        assert_table!(cases, |idx, case| {
            let port = raw_response_server(case.response);
            let r = send("GET", &format!("http://127.0.0.1:{port}/p"), &[], "", false, true, &opts(true, Default::default()));
            let message = r.raw_response();
            let what = format!("case #{idx} ({})", case.name);
            assert_eq!(r.error, None, "{what}: {message:?}");

            assert_eq!(message.lines().next(), Some(case.first_line), "{what}: the status line ({message:?})");
            let (head, body) = message.split_once("\n\n").unwrap_or_else(|| panic!("{what}: head and body are separated by a blank line ({message:?})"));
            assert_eq!(body, case.body, "{what}: the body ({message:?})");

            assert_eq!(header_of(head, "transfer-encoding").0, None, "{what}: the chunked framing is gone ({head:?})");
            assert_eq!(
                header_of(head, "content-length"),
                (Some(case.body.len().to_string()), 1),
                "{what}: one accurate length, counting the body that is there ({head:?})"
            );

            // and what the rest of the app reads of the same response is unchanged: the
            // status without its version, for the tables and for `status_code`
            assert_eq!(r.status, case.first_line.split_once(' ').map(|(_, rest)| rest).unwrap_or_default(), "{what}: the status field");
            assert_eq!(r.version, case.first_line.split_once(' ').map(|(v, _)| v).unwrap_or_default(), "{what}: the version field");
            assert_eq!(r.length, case.body.len(), "{what}: the recorded byte count");
            assert_eq!(status_code(&r.status), Some(case.first_line.split_whitespace().nth(1).unwrap().parse().unwrap()), "{what}: and the code read back out of it");
        });
    }

    /// A request that never got a response has no status line to print and no headers to
    /// print either: what stands in its place is the note saying what went wrong, on its own
    /// first line, with the detail under it.
    #[test]
    fn a_failed_connection_reconstructs_as_the_note_in_its_place() {
        // a port nothing is listening on: bound, read for its number, then dropped
        let dead = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let r = send("GET", &format!("http://127.0.0.1:{dead}/p"), &[], "", false, true, &opts(true, Default::default()));
        assert!(r.error.is_some(), "the connection failed");
        let message = r.raw_response();
        assert!(!message.starts_with("HTTP/"), "no version is invented for a response that never came: {message:?}");
        let (head, body) = message.split_once("\n\n").expect("head and body are still separated");
        assert_eq!(head, "— (transport error)", "the head is the note alone, with no empty header line under it");
        assert!(body.starts_with("Request failed:"), "and the detail is the body: {body:?}");
    }

    /// A raw server that answers with exactly the bytes it is given, so a test can say what
    /// goes on the wire down to the capitalisation.
    fn raw_server(reply: &'static [u8]) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let _ = crate::test_utils::read_http_request(&stream);
                let mut stream = stream;
                let _ = std::io::Write::write_all(&mut stream, reply);
            }
        });
        origin
    }

    /// The response is recorded with its header names spelled as the server spelled them.
    ///
    /// Read back through a client that normalises, `Content-Length` came out `content-length`
    /// and `X-Frame-Options` came out `x-frame-options`, so the same response read one way in
    /// Proxy history and another in Repeater. Casing is evidence in its own right -- which
    /// header a server echoes, and how, is often the whole finding -- so a pane labelled Raw
    /// has to show what arrived.
    #[test]
    fn a_raw_send_keeps_the_header_names_the_server_wrote() {
        let origin = raw_server(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Frame-Options: DENY\r\n\
              Set-Cookie: a=b\r\nSeRvEr: odd/1.0\r\n\r\nok",
        );
        let opts = SendOptions::default();
        let r = send_raw("GET", &format!("{origin}/x"), &[], "", false, true, &opts);
        assert_eq!(r.error, None, "the request went out: {:?}", r.error);
        assert_eq!(r.status, "200 OK");
        assert!(r.headers.contains("Content-Length: 2"), "casing kept: {:?}", r.headers);
        assert!(r.headers.contains("X-Frame-Options: DENY"), "casing kept: {:?}", r.headers);
        assert!(r.headers.contains("SeRvEr: odd/1.0"), "even odd casing is kept: {:?}", r.headers);
        assert_eq!(r.body, "ok");
    }

    /// A chunked body is joined up and given a length that matches it, as the recorded message
    /// has to describe the body it actually carries.
    #[test]
    fn a_raw_send_joins_a_chunked_body_and_relabels_it() {
        let origin = raw_server(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n\
              4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n",
        );
        let opts = SendOptions::default();
        let r = send_raw("GET", &format!("{origin}/c"), &[], "", false, true, &opts);
        assert_eq!(r.body, "Wikipedia", "the chunks are joined: {:?}", r.body);
        assert!(!r.headers.to_lowercase().contains("transfer-encoding"),
            "the framing that no longer applies is gone: {:?}", r.headers);
        assert!(r.headers.contains("Content-Length: 9"), "and a length that matches: {:?}", r.headers);
    }

    /// Redirects are followed only when asked, so a 302 can be read as a 302.
    #[test]
    fn a_raw_send_follows_a_redirect_only_when_told_to() {
        let origin = raw_server(b"HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\n\r\n");
        let opts = SendOptions::default();
        let r = send_raw("GET", &format!("{origin}/go"), &[], "", false, true, &opts);
        assert_eq!(r.status, "302 Found", "left alone, the redirect is the response");
        assert!(r.headers.contains("Location: /next"), "and its Location is readable: {:?}", r.headers);
    }

    #[test]
    fn platform_auth_digest_and_ntlm_handshake() {
        use std::io::{BufRead, Write};
        // 1. Digest server: 401 with challenge, then 200 if Authorization: Digest carries username="u"
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in l.incoming().take(2).flatten() {
                let mut s = s;
                let mut br = std::io::BufReader::new(s.try_clone().unwrap());
                let mut req = String::new();
                loop {
                    let mut line = String::new();
                    if br.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" || line == "\n" {
                        break;
                    }
                    req.push_str(&line);
                }
                if req.contains("Authorization: Digest ") && req.contains("username=\"alice\"") {
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\ndigest-ok!");
                } else {
                    let _ = s.write_all(
                        b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"corp\", qop=\"auth\", nonce=\"abc123\"\r\nContent-Length: 0\r\n\r\n",
                    );
                }
            }
        });
        let mut opts = SendOptions::default();
        opts.net.platform_auth.push(crate::auth::PlatformAuthRule {
            enabled: true,
            host: "127.0.0.1".into(),
            scheme: crate::auth::AuthScheme::Digest,
            username: "alice".into(),
            password: "pw".into(),
            ..Default::default()
        });
        let r = send_raw("GET", &format!("http://127.0.0.1:{port}/api"), &[], "", false, true, &opts);
        assert_eq!(r.status, "200 OK", "{:?}", r.error);
        assert_eq!(r.body, "digest-ok!");

        // 2. NTLM server: initial 401 NTLM, then on persistent connection Type 1 -> Type 2 -> Type 3 -> 200 OK
        let l2 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port2 = l2.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in l2.incoming().take(2).flatten() {
                let mut s = s;
                let mut br = std::io::BufReader::new(s.try_clone().unwrap());
                loop {
                    let mut req = String::new();
                    loop {
                        let mut line = String::new();
                        if br.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" || line == "\n" {
                            break;
                        }
                        req.push_str(&line);
                    }
                    if req.is_empty() {
                        break;
                    }
                    let auth_tok = req.lines().find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim().eq_ignore_ascii_case("authorization").then(|| v.trim().to_string())
                    });
                    match auth_tok.as_deref().and_then(|v| v.strip_prefix("NTLM ")) {
                        None => {
                            let _ = s.write_all(b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                            break;
                        }
                        Some(b64) => {
                            let raw = crate::codec::base64_decode(b64);
                            let kind = if raw.len() >= 12 { u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) } else { 0 };
                            if kind == 1 {
                                let mut t2 = vec![0u8; 48];
                                t2[0..8].copy_from_slice(b"NTLMSSP\0");
                                t2[8..12].copy_from_slice(&2u32.to_le_bytes());
                                t2[24..32].copy_from_slice(&[7; 8]);
                                let ch = crate::codec::base64_encode(&t2, false, true);
                                let _ = s.write_all(format!("HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM {ch}\r\nContent-Length: 0\r\n\r\n").as_bytes());
                            } else if kind == 3 {
                                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nntlm-ok!");
                                break;
                            } else {
                                break;
                            }
                        }
                    }
                }
            }
        });
        let mut opts2 = SendOptions::default();
        opts2.net.platform_auth.push(crate::auth::PlatformAuthRule {
            enabled: true,
            host: "127.0.0.1".into(),
            scheme: crate::auth::AuthScheme::Ntlm,
            username: "bob".into(),
            password: "pw".into(),
            domain: "CORP".into(),
            ..Default::default()
        });
        let r2 = send_raw("GET", &format!("http://127.0.0.1:{port2}/sec"), &[], "", false, true, &opts2);
        assert_eq!(r2.status, "200 OK", "{:?}", r2.error);
        assert_eq!(r2.body, "ntlm-ok!");
    }

    #[test]
    fn mtls_client_certificate_handshake() {
        use std::io::{Read, Write};
        let ca = crate::ca::CertificateAuthority::generate().unwrap();
        let (srv_cert, srv_key) = ca.mint_leaf_cert("127.0.0.1").unwrap();
        let mut client_roots = rustls::RootCertStore::empty();
        client_roots.add(rustls_pki_types::CertificateDer::from(ca.ca_cert_der.clone())).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(client_roots), provider.clone())
            .build()
            .unwrap();
        let srv_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_client_cert_verifier(verifier)
                .with_single_cert(vec![srv_cert], srv_key)
                .unwrap(),
        );

        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in l.incoming().take(1).flatten() {
                let conn = rustls::ServerConnection::new(srv_cfg.clone()).unwrap();
                let mut tls = rustls::StreamOwned::new(conn, s);
                let mut buf = [0u8; 1024];
                if tls.read(&mut buf).is_ok() {
                    let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nmtls-ok");
                }
            }
        });

        let dir = std::env::temp_dir().join(format!("forgeproxy-mtls-http-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_file = dir.join("client.pem");
        // Issue a proper client leaf certificate signed by `ca` with ClientAuth EKU.
        let ca_key = rcgen::KeyPair::from_pem(&ca.ca_key_pem).unwrap();
        let issuer = rcgen::Issuer::from_ca_cert_pem(&ca.ca_cert_pem, ca_key).unwrap();
        let client_key = rcgen::KeyPair::generate().unwrap();
        let mut client_params = rcgen::CertificateParams::new(vec!["client.test".into()]).unwrap();
        client_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let client_cert = client_params.signed_by(&client_key, &issuer).unwrap();
        std::fs::write(&cert_file, format!("{}\n{}", client_cert.pem(), client_key.serialize_pem())).unwrap();

        let mut opts = SendOptions::default();
        opts.net.verify_tls = false;
        opts.net.client_certs.push(crate::auth::ClientCertRule {
            enabled: true,
            host: "127.0.0.1".into(),
            cert_path: cert_file.to_string_lossy().into_owned(),
            key_path: String::new(),
        });
        let r = send_raw("GET", &format!("https://127.0.0.1:{port}/mtls"), &[], "", false, true, &opts);
        assert_eq!(r.status, "200 OK", "mTLS succeeded: {:?}", r.error);
        assert_eq!(r.body, "mtls-ok");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn send_with_applies_platform_auth_api_key_path_prefix_and_overwrite() {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut s in l.incoming().take(3).flatten() {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    req.len(),
                    req
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });

        let mut opts = SendOptions::default();
        opts.net.platform_auth.push(crate::auth::PlatformAuthRule {
            enabled: true,
            host: "127.0.0.1".into(),
            path_prefix: "/api".into(),
            scheme: crate::auth::AuthScheme::ApiKey,
            header_name: "X-API-Key".into(),
            token: "secret-key".into(),
            overwrite_existing: true,
            ..Default::default()
        });
        let a = agent(false, &opts).unwrap();

        // 1. Matching path gets X-API-Key injected on pooled send_with
        let r1 = send_with(&a, "GET", &format!("http://127.0.0.1:{port}/api/items"), &[], "", true, &opts);
        assert!(r1.body.to_ascii_lowercase().contains("x-api-key: secret-key"), "expected injected API key: {}", r1.body);

        // 2. Existing header is overwritten when overwrite_existing = true
        let r2 = send_with(
            &a,
            "GET",
            &format!("http://127.0.0.1:{port}/api/items"),
            &[("X-API-Key".into(), "stale".into())],
            "",
            true,
            &opts,
        );
        assert!(r2.body.to_ascii_lowercase().contains("x-api-key: secret-key"), "expected overwritten API key: {}", r2.body);
        assert!(!r2.body.contains("stale"), "old header should be replaced: {}", r2.body);

        // 3. Non-matching path does not receive the header
        let r3 = send_with(&a, "GET", &format!("http://127.0.0.1:{port}/public"), &[], "", true, &opts);
        assert!(!r3.body.to_ascii_lowercase().contains("x-api-key"), "non-matching path should not get key: {}", r3.body);
    }

    #[test]
    fn entry_row_serializes_numeric_status_code_and_round_trips() {
        let cases: [(&str, Option<u64>); 4] = [
            ("200 OK", Some(200)),
            ("404 Not Found", Some(404)),
            ("Tunnel (encrypted)", Some(200)),
            (CONNECTION_FAILED, None),
        ];
        for (status, want_code) in cases {
            let row = EntryRow {
                id: 1,
                tool: "Proxy".into(),
                method: "GET".into(),
                host: "app.test".into(),
                path: "/".into(),
                status: status.into(),
                ..Default::default()
            };
            let v: serde_json::Value = serde_json::to_value(&row).expect("serialize row");
            assert_eq!(v["status"], status);
            assert_eq!(v.get("status_code").and_then(|c| c.as_u64()), want_code, "status={status:?} json={v}");
            assert!(v.get("status_code").is_some(), "status_code key must be present: {v}");
            let back: EntryRow = serde_json::from_value(v).expect("deserialize row");
            assert_eq!(back.status, status);
            assert_eq!(back.status_code(), want_code.map(|c| c as u16));
        }

        // Flattened HttpEntry also carries status_code and round-trips.
        let entry = HttpEntry {
            row: EntryRow {
                id: 7,
                tool: "Scanner".into(),
                method: "POST".into(),
                host: "api.test".into(),
                path: "/items".into(),
                status: "201 Created".into(),
                ..Default::default()
            },
            request: "POST /items HTTP/1.1\r\nHost: api.test\r\n\r\n".into(),
            response: "HTTP/1.1 201 Created\r\n\r\n".into(),
        };
        let ev: serde_json::Value = serde_json::to_value(&entry).expect("serialize entry");
        assert_eq!(ev["status"], "201 Created");
        assert_eq!(ev["status_code"], 201);
        let back: HttpEntry = serde_json::from_value(ev).expect("deserialize entry");
        assert_eq!(back.status_code(), Some(201));

        // Legacy JSON without status_code still deserializes.
        let legacy = serde_json::json!({
            "id": 2,
            "tool": "Proxy",
            "method": "GET",
            "host": "old.test",
            "path": "/missing",
            "status": "404 Not Found",
            "length": 0,
            "mime": ""
        });
        let legacy_row: EntryRow = serde_json::from_value(legacy).expect("deserialize legacy");
        assert_eq!(legacy_row.status_code(), Some(404));

        // Numeric-only status_code with empty status string is accepted.
        let numeric_only = serde_json::json!({
            "id": 3,
            "tool": "Proxy",
            "method": "GET",
            "host": "num.test",
            "path": "/err",
            "status": "",
            "status_code": 503,
            "length": 0,
            "mime": ""
        });
        let num_row: EntryRow = serde_json::from_value(numeric_only).expect("deserialize numeric_only");
        assert_eq!(num_row.status_code(), Some(503));
    }

    #[test]
    fn send_raw_honors_http11_framing_on_keep_alive_servers_without_hanging() {
        use std::io::{BufRead, Write};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        // Server that deliberately keeps the TCP socket open after sending a framed response
        // (ignoring `Connection: close`) until the test drops `release`.
        let spawn_keepalive = |response: &'static [u8]| -> (String, Arc<AtomicBool>, std::thread::JoinHandle<()>) {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = l.local_addr().unwrap().port();
            let release = Arc::new(AtomicBool::new(false));
            let rel = release.clone();
            let h = std::thread::spawn(move || {
                if let Ok((mut s, _)) = l.accept() {
                    let mut br = std::io::BufReader::new(s.try_clone().unwrap());
                    loop {
                        let mut line = String::new();
                        if br.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" || line == "\n" {
                            break;
                        }
                    }
                    let _ = s.write_all(response);
                    let _ = s.flush();
                    // Hold connection open up to 5s unless released early.
                    let start = std::time::Instant::now();
                    while !rel.load(Ordering::SeqCst) && start.elapsed() < Duration::from_secs(5) {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                }
            });
            (format!("http://127.0.0.1:{port}"), release, h)
        };

        let opts = SendOptions { timeout: Duration::from_secs(3), ..Default::default() };

        // 1. Content-Length framed response returns immediately without waiting for timeout/EOF.
        let (origin_cl, rel1, h1) = spawn_keepalive(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nhello",
        );
        let t0 = std::time::Instant::now();
        let r1 = send_raw("GET", &format!("{origin_cl}/cl"), &[], "", false, true, &opts);
        let elapsed1 = t0.elapsed();
        rel1.store(true, Ordering::SeqCst);
        h1.join().unwrap();
        assert_eq!(r1.error, None);
        assert_eq!(r1.body, "hello");
        assert!(elapsed1 < Duration::from_secs(2), "Content-Length keep-alive must not wait for timeout ({elapsed1:?})");

        // 2. Chunked response with chunk extension + trailer returns immediately without waiting for EOF.
        let (origin_ch, rel2, h2) = spawn_keepalive(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n5;ext=1\r\nchunk\r\n0;last=yes\r\nX-Trailer: done\r\n\r\n",
        );
        let t1 = std::time::Instant::now();
        let r2 = send_raw("GET", &format!("{origin_ch}/chunked"), &[], "", false, true, &opts);
        let elapsed2 = t1.elapsed();
        rel2.store(true, Ordering::SeqCst);
        h2.join().unwrap();
        assert_eq!(r2.error, None);
        assert_eq!(r2.body, "chunk");
        assert!(elapsed2 < Duration::from_secs(2), "Chunked keep-alive must not wait for timeout ({elapsed2:?})");

        // 3. HEAD request with non-zero Content-Length returns immediately and preserves Content-Length.
        let (origin_hd, rel3, h3) = spawn_keepalive(
            b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nConnection: keep-alive\r\n\r\n",
        );
        let t2 = std::time::Instant::now();
        let r3 = send_raw("HEAD", &format!("{origin_hd}/head"), &[], "", false, true, &opts);
        let elapsed3 = t2.elapsed();
        rel3.store(true, Ordering::SeqCst);
        h3.join().unwrap();
        assert_eq!(r3.error, None);
        assert!(r3.body.is_empty());
        assert!(r3.headers.contains("Content-Length: 4096"), "HEAD must preserve advertised Content-Length: {:?}", r3.headers);
        assert!(elapsed3 < Duration::from_secs(2), "HEAD keep-alive must not wait for timeout ({elapsed3:?})");

        // 4. 204 No Content returns immediately without waiting for EOF.
        let (origin_204, rel4, h4) = spawn_keepalive(
            b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n",
        );
        let t3 = std::time::Instant::now();
        let r4 = send_raw("DELETE", &format!("{origin_204}/item"), &[], "", false, true, &opts);
        let elapsed4 = t3.elapsed();
        rel4.store(true, Ordering::SeqCst);
        h4.join().unwrap();
        assert_eq!(r4.error, None);
        assert_eq!(r4.status, "204 No Content");
        assert!(elapsed4 < Duration::from_secs(2), "204 keep-alive must not wait for timeout ({elapsed4:?})");
    }

    #[test]
    fn send_raw_strips_content_encoding_and_aligns_length_when_unpacked() {
        use flate2::{write::GzEncoder, Compression};
        use std::io::Write;
        let plain = b"hello uncompressed gzip payload!";
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(plain).unwrap();
        let compressed = gz.finish().unwrap();
        let mut raw_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            compressed.len()
        )
        .into_bytes();
        raw_resp.extend_from_slice(&compressed);
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let srv = std::thread::spawn(move || {
            if let Ok((mut s, _)) = l.accept() {
                use std::io::BufRead;
                let mut br = std::io::BufReader::new(s.try_clone().unwrap());
                loop {
                    let mut line = String::new();
                    if br.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" || line == "\n" {
                        break;
                    }
                }
                let _ = s.write_all(&raw_resp);
            }
        });
        let r = send_raw("GET", &format!("http://127.0.0.1:{port}/gz"), &[], "", false, true, &SendOptions::default());
        srv.join().unwrap();
        assert_eq!(r.error, None);
        assert_eq!(r.body, "hello uncompressed gzip payload!");
        assert_eq!(r.length, plain.len(), "length must match unpacked body length");
        assert!(
            !r.headers.to_ascii_lowercase().contains("content-encoding"),
            "Content-Encoding must be stripped after decompression: {:?}",
            r.headers
        );
        assert!(r.headers.contains(&format!("Content-Length: {}", plain.len())), "{:?}", r.headers);
    }

    #[test]
    fn ntlm_exchange_drains_chunked_401_challenge_body() {
        use std::io::{BufRead, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in l.incoming().take(2).flatten() {
                let mut s = s;
                let mut br = std::io::BufReader::new(s.try_clone().unwrap());
                loop {
                    let mut req = String::new();
                    loop {
                        let mut line = String::new();
                        if br.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" || line == "\n" {
                            break;
                        }
                        req.push_str(&line);
                    }
                    if req.is_empty() {
                        break;
                    }
                    let auth_tok = req.lines().find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim().eq_ignore_ascii_case("authorization").then(|| v.trim().to_string())
                    });
                    match auth_tok.as_deref().and_then(|v| v.strip_prefix("NTLM ")) {
                        None => {
                            let _ = s.write_all(b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                            break;
                        }
                        Some(b64) => {
                            let raw = crate::codec::base64_decode(b64);
                            let kind = if raw.len() >= 12 { u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) } else { 0 };
                            if kind == 1 {
                                let mut t2 = vec![0u8; 48];
                                t2[0..8].copy_from_slice(b"NTLMSSP\0");
                                t2[8..12].copy_from_slice(&2u32.to_le_bytes());
                                t2[24..32].copy_from_slice(&[5; 8]);
                                let ch = crate::codec::base64_encode(&t2, false, true);
                                // Large (>12 KiB, larger than BufReader's 8 KiB buffer) chunked 401 Type 2 body
                                // — must be fully drained before reading Type 3's 200 OK!
                                let big_chunk = "A".repeat(12 * 1024);
                                let _ = s.write_all(
                                    format!(
                                        "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM {ch}\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{big_chunk}\r\n0\r\n\r\n",
                                        big_chunk.len()
                                    )
                                    .as_bytes(),
                                );
                            } else if kind == 3 {
                                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nntlm-ch-ok");
                                break;
                            } else {
                                break;
                            }
                        }
                    }
                }
            }
        });
        let mut opts = SendOptions { timeout: Duration::from_secs(3), ..Default::default() };
        opts.net.platform_auth.push(crate::auth::PlatformAuthRule {
            enabled: true,
            host: "127.0.0.1".into(),
            scheme: crate::auth::AuthScheme::Ntlm,
            username: "bob".into(),
            password: "pw".into(),
            domain: "CORP".into(),
            ..Default::default()
        });
        let r = send_raw("GET", &format!("http://127.0.0.1:{port}/secure"), &[], "", false, true, &opts);
        assert_eq!(r.status, "200 OK", "{:?}", r.error);
        assert_eq!(r.body, "ntlm-ch-ok");
    }

    #[test]
    fn host_agent_pool_honors_per_host_upstream_routing_rules() {
        use std::io::{BufRead, Write};
        // Two local servers: one reached via mock HTTP proxy (matched by rule for `localhost`),
        // and one reached directly (default direct / rule for `127.0.0.1`).
        let spawn_ok = |tag: &'static str| -> u16 {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = l.local_addr().unwrap().port();
            std::thread::spawn(move || {
                if let Ok((mut s, _)) = l.accept() {
                    let mut br = std::io::BufReader::new(s.try_clone().unwrap());
                    loop {
                        let mut line = String::new();
                        if br.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" || line == "\n" {
                            break;
                        }
                    }
                    let _ = s.write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{tag}",
                            tag.len()
                        )
                        .as_bytes(),
                    );
                }
            });
            port
        };
        let direct_port = spawn_ok("direct-ok");
        let proxied_port = spawn_ok("proxied-ok");
        let (proxy_port, seen_via_proxy) = crate::upstream::mock::http_proxy();

        let mut opts = SendOptions::default();
        opts.net.upstream = crate::upstream::UpstreamProxyConfig {
            enabled: false,
            rules: vec![crate::upstream::UpstreamRule {
                enabled: true,
                destination: "localhost".into(),
                proxy_type: crate::upstream::UpstreamProxyType::HttpConnect,
                host: "127.0.0.1".into(),
                port: proxy_port,
                username: String::new(),
                password: String::new(),
            }],
            ..Default::default()
        };

        let pool = HostAgentPool::new(false, opts);
        let r_direct = pool.send("GET", &format!("http://127.0.0.1:{direct_port}/d"), &[], "", true);
        assert_eq!(r_direct.error, None);
        assert_eq!(r_direct.body, "direct-ok");
        assert!(seen_via_proxy.lock().unwrap().is_empty(), "127.0.0.1 must bypass localhost proxy rule");

        let r_proxied = pool.send("GET", &format!("http://localhost:{proxied_port}/p"), &[], "", true);
        assert_eq!(r_proxied.error, None);
        assert_eq!(r_proxied.body, "proxied-ok");
        assert!(
            seen_via_proxy.lock().unwrap().iter().any(|t| t.contains(&proxied_port.to_string())),
            "localhost must route through per-host upstream proxy rule: {:?}",
            seen_via_proxy.lock().unwrap()
        );
    }

    #[test]
    fn send_raw_bytes_preserves_binary_body_and_custom_content_length() {
        use std::io::{Read, Write};
        use std::sync::{Arc, Mutex};
        let received = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let rec_srv = received.clone();
        let srv = std::thread::spawn(move || {
            for s in l.incoming().take(2).flatten() {
                let mut s = s;
                let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                while let Ok(n) = s.read(&mut tmp) {
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some((i, sep)) = find_head_body_sep(&buf) {
                        if buf.len() >= i + sep.len() + 6 {
                            break;
                        }
                    }
                }
                rec_srv.lock().unwrap().push(buf);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            }
        });

        let binary = vec![0x89, 0x50, 0x4e, 0x47, 0x00, 0xff];
        let hdrs = vec![
            ("Content-Type".into(), "application/octet-stream".into()),
            ("Content-Length".into(), "99".into()),
        ];
        // 1. With preserve_content_length = true: sends exact Content-Length: 99 and exact binary bytes.
        let r1 = send_raw_bytes(
            "POST",
            &format!("http://127.0.0.1:{port}/bin"),
            &hdrs,
            &binary,
            RawSendConfig {
                follow_redirects: false,
                unpack: true,
                preserve_content_length: true,
                cancel: None,
            },
            &SendOptions::default(),
        );
        assert_eq!(r1.error, None);
        // 2. With preserve_content_length = false: recomputes Content-Length: 6 and keeps binary bytes.
        let r2 = send_raw_bytes(
            "POST",
            &format!("http://127.0.0.1:{port}/bin"),
            &hdrs,
            &binary,
            RawSendConfig {
                follow_redirects: false,
                unpack: true,
                preserve_content_length: false,
                cancel: None,
            },
            &SendOptions::default(),
        );
        assert_eq!(r2.error, None);
        srv.join().unwrap();

        let got = received.lock().unwrap();
        assert_eq!(got.len(), 2);
        let (h1, b1) = split_head_body_bytes(&got[0]);
        assert!(String::from_utf8_lossy(h1).contains("Content-Length: 99\r\n"), "custom CL kept: {}", String::from_utf8_lossy(h1));
        assert_eq!(b1, binary.as_slice(), "binary body preserved byte-for-byte");
        let (h2, b2) = split_head_body_bytes(&got[1]);
        assert!(String::from_utf8_lossy(h2).contains("Content-Length: 6\r\n"), "CL recomputed: {}", String::from_utf8_lossy(h2));
        assert_eq!(b2, binary.as_slice());
    }

    #[test]
    fn send_raw_bytes_cancels_in_flight_slow_server_promptly() {
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        };
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let release = Arc::new(AtomicBool::new(false));
        let rel_srv = release.clone();
        let srv = std::thread::spawn(move || {
            if let Ok((_s, _)) = l.accept() {
                while !rel_srv.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        });

        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_bg = cancel.clone();
        let kicker = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(120));
            cancel_bg.store(true, Ordering::SeqCst);
        });
        let opts = SendOptions { timeout: Duration::from_secs(10), ..Default::default() };
        let started = std::time::Instant::now();
        let r = send_raw_bytes(
            "GET",
            &format!("http://127.0.0.1:{port}/hang"),
            &[],
            b"",
            RawSendConfig {
                follow_redirects: false,
                unpack: true,
                preserve_content_length: false,
                cancel: Some(&cancel),
            },
            &opts,
        );
        let elapsed = started.elapsed();
        release.store(true, Ordering::SeqCst);
        kicker.join().unwrap();
        srv.join().unwrap();
        assert_eq!(r.error.as_deref(), Some("Cancelled"));
        assert!(elapsed < Duration::from_secs(2), "cancel must abort promptly instead of waiting for 10s timeout: {elapsed:?}");
    }

    #[test]
    fn parse_raw_request_bytes_preserves_binary_body_and_framing() {
        let mut raw = b"POST /upload HTTP/1.1\r\nHost: bin.test\r\nContent-Length: 42\r\nX-Test: yes\r\n\r\n".to_vec();
        raw.extend_from_slice(&[0x00, 0xfe, 0xff, 0x0d, 0x0a, 0x89]);
        let parts = parse_raw_request_bytes(&raw);
        assert_eq!(parts.method, "POST");
        assert_eq!(parts.path, "/upload");
        assert_eq!(parts.host.as_deref(), Some("bin.test"));
        assert_eq!(parts.content_length.as_deref(), Some("42"));
        assert_eq!(parts.headers, vec![("X-Test".into(), "yes".into())]);
        assert_eq!(parts.body, vec![0x00, 0xfe, 0xff, 0x0d, 0x0a, 0x89]);
    }

    #[test]
    fn space_url_does_not_bypass_upstream_or_tls_options() {
        let srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let target_port = srv.local_addr().unwrap().port();
        srv.set_nonblocking(true).unwrap();

        let agent = ureq::AgentBuilder::new().build();
        let direct = send_with_limit(
            &agent,
            "GET",
            &format!("http://127.0.0.1:{target_port}/a b"),
            &[],
            "",
            true,
            1024,
        );
        assert!(direct.error.is_some(), "send_with_limit must fail closed on space URLs");
        assert!(
            srv.accept().is_err(),
            "send_with_limit must not connect directly on space URLs"
        );

        let mut opts = SendOptions { timeout: Duration::from_secs(2), ..Default::default() };
        opts.net.upstream = crate::upstream::UpstreamProxyConfig {
            rules: vec![crate::upstream::UpstreamRule {
                enabled: true,
                destination: "*".into(),
                proxy_type: crate::upstream::UpstreamProxyType::HttpConnect,
                host: "127.0.0.1".into(),
                port: 1,
                ..Default::default()
            }],
            ..Default::default()
        };
        let pool = HostAgentPool::new(false, opts);
        let pooled = pool.send_without_auth(
            "GET",
            &format!("http://127.0.0.1:{target_port}/a b"),
            &[],
            "",
            true,
        );
        assert!(pooled.error.is_some(), "pooled send with unreachable upstream must fail");
        assert!(
            srv.accept().is_err(),
            "HostAgentPool::send_without_auth must not bypass upstream proxy on space URLs"
        );
    }
}
