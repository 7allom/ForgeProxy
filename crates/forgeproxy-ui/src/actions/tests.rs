use super::*;

#[cfg(test)]
#[allow(clippy::module_inception)]
mod tests {
    use super::*;
    use crate::test_utils::assert_table;

    const REQ: &str = "GET /a?b=1 HTTP/1.1\nHost: shop.test:8080\nAccept: */*\n\nbody: not a header";

    #[test]
    fn url_parts_splits() {
        assert_eq!(url_parts("https://ex.com"), ("https".into(), "ex.com".into(), "/".into()));
        assert_eq!(url_parts("http://h:81/p/q?x=1#f"), ("http".into(), "h:81".into(), "/p/q?x=1".into()));
        assert_eq!(url_parts("h.test?x"), ("".into(), "h.test".into(), "/?x".into()));
    }

    #[test]
    fn host_header_read_and_write() {
        assert_eq!(host_header(REQ).as_deref(), Some("shop.test:8080"));
        let r = set_host_header(REQ, "other.test");
        assert_eq!(host_header(&r).as_deref(), Some("other.test"));
        assert!(r.ends_with("\n\nbody: not a header"));
        // no Host header: added straight after the request line, CRLF kept
        let r = set_host_header("GET / HTTP/1.1\r\nAccept: */*\r\n\r\n", "n.test");
        assert_eq!(r, "GET / HTTP/1.1\r\nHost: n.test\r\nAccept: */*\r\n\r\n");
        // a "host:" line in the body is not a header
        assert_eq!(host_header("GET / HTTP/1.1\n\nHost: body.test"), None);

        // the port is sent only when it is not the scheme's default (RFC 9110 7.2)
        let port_cases: [(&str, &str, &str); 8] = [
            ("http", "shop.test", "shop.test"),
            ("http", "shop.test:80", "shop.test"),
            ("http", "shop.test:8080", "shop.test:8080"),
            ("https", "shop.test:443", "shop.test"),
            ("https", "shop.test:8443", "shop.test:8443"),
            ("https", "shop.test:80", "shop.test:80"),
            ("", "shop.test:80", "shop.test:80"),
            ("https", "[::1]:443", "[::1]"),
        ];
        assert_table!(port_cases, |idx, (scheme, authority, want)| {
            assert_eq!(host_header_value(scheme, authority), want, "case #{idx} ({scheme} {authority})");
        });
    }

    #[test]
    fn request_target_read_and_write() {
        assert_eq!(request_target(REQ).as_deref(), Some("/a?b=1"));
        let r = set_request_target(REQ, "/z");
        assert!(r.starts_with("GET /z HTTP/1.1\nHost: shop.test:8080\n"));
        assert_eq!(set_request_target("garbage", "/z"), "garbage");
    }

    #[test]
    fn request_method_read_and_write() {
        assert_eq!(request_method(REQ).as_deref(), Some("GET"));
        let r = set_request_method(REQ, "POST");
        assert!(r.starts_with("POST /a?b=1 HTTP/1.1\nHost: shop.test:8080\n"));
        assert!(r.ends_with("\n\nbody: not a header"));
        // CRLF kept, lone method replaced, empty request gets one
        assert_eq!(set_request_method("GET / HTTP/1.1\r\nHost: x\r\n", "PUT"), "PUT / HTTP/1.1\r\nHost: x\r\n");
        assert_eq!(set_request_method("GET", "HEAD"), "HEAD");
        assert_eq!(set_request_method("", "GET"), "GET");
        assert_eq!(request_method(""), None);
    }

    #[test]
    fn repeater_target_follows_the_request() {
        // the untouched example address gives way to the Host header
        assert_eq!(repeater_target(REQ, "https://example.com/"), "https://shop.test:8080/a?b=1");
        // a real address bar decides where the connection goes, whatever the Host header says
        assert_eq!(repeater_target(REQ, "https://real.test/"), "https://real.test/a?b=1");
        // an empty bar takes the Host header
        assert_eq!(repeater_target(REQ, ""), "http://shop.test:8080/a?b=1");
        // request line "/" means "/", not the address bar's path
        assert_eq!(repeater_target("GET / HTTP/1.1\nHost: h.test\n\n", "http://h.test/old/path"), "http://h.test/");
        // well-known ports pick the scheme when the Host header is what names the target
        assert_eq!(repeater_target("GET /x HTTP/1.1\nHost: h.test:443\n\n", ""), "https://h.test:443/x");
        // no Host header: the address bar's host
        assert_eq!(repeater_target("GET /x HTTP/1.1\n\n", "https://bar.test/"), "https://bar.test/x");
        // absolute-form request line
        assert_eq!(repeater_target("GET http://abs.test/p HTTP/1.1\nHost: x\n\n", "https://bar.test/"), "http://abs.test/p");
        // CONNECT entries from the proxy keep the address bar's path
        assert_eq!(repeater_target("CONNECT t.test:443 HTTP/1.1\nHost: t.test:443", "https://t.test/"), "https://t.test/");
    }

    // ---- Intruder runner (thread pool over the lazy plan) ----

    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Mutex;

    /// A minimal HTTP/1.1 server that records each request line and answers "ok". Handles
    /// connections concurrently, so a pooled attack is served in parallel.
    fn test_http_server() -> (u16, Arc<Mutex<Vec<String>>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let log = log.clone();
                std::thread::spawn(move || {
                    let mut s = s;
                    let mut buf = Vec::new();
                    let mut byte = [0u8; 1];
                    while !buf.ends_with(b"\r\n\r\n") && s.read(&mut byte).unwrap_or(0) == 1 {
                        buf.push(byte[0]);
                    }
                    let head = String::from_utf8_lossy(&buf);
                    let content_len: usize = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse().ok())?
                        })
                        .unwrap_or(0);
                    if content_len > 0 {
                        let mut sink = vec![0u8; content_len.min(65536)];
                        let _ = s.read_exact(&mut sink);
                    }
                    let first = head.lines().next().unwrap_or("").to_string();
                    log.lock().unwrap().push(first);
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                    let _ = s.flush();
                    // Let the client finish reading and close its end before tearing down the socket:
                    // closing immediately races with ureq 2's macOS setsockopt timeout reset (EINVAL).
                    let _ = s.set_read_timeout(Some(std::time::Duration::from_millis(200)));
                    let mut drain = [0u8; 64];
                    while matches!(s.read(&mut drain), Ok(n) if n > 0) {}
                });
            }
        });
        (port, seen)
    }

    fn test_app() -> (egui::Context, App) {
        crate::test_utils::MockAppBuilder::new().build_with_ctx()
    }

    /// Run update frames until the attack finishes (or a generous timeout).
    fn drain_attack(ctx: &egui::Context, app: &mut App, expected: usize) {
        for _ in 0..600 {
            let _ = ctx.run(egui::RawInput::default(), |ctx| eframe::App::update(app, ctx, &mut eframe::Frame::_new_kittest()));
            if app.int_results.len() >= expected && !app.int_running {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    fn payloads_hit(seen: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
        let mut v: Vec<String> = seen.lock().unwrap().iter()
            .filter_map(|l| l.split("x=").nth(1).and_then(|s| s.split_whitespace().next()).map(str::to_string))
            .collect();
        v.sort();
        v
    }

    #[test]
    fn pool_runs_every_planned_request_once() {
        let (port, seen) = test_http_server();
        let (ctx, mut app) = test_app();
        app.int_target = format!("http://127.0.0.1:{port}");
        app.int_template = "GET /p?x=§v§ HTTP/1.1\nHost: 127.0.0.1\n\n".into();
        app.int_attack = intruder::AttackType::Sniper;
        app.int_payloads = "a\nb\nc\nd\ne".into();
        app.global.int_concurrency = 3;
        app.global.int_delay_ms = 0;
        start_attack(&mut app);
        assert_eq!(app.int_total, 5);
        assert!(app.int_running);
        drain_attack(&ctx, &mut app, 5);
        assert_eq!(app.int_results.len(), 5, "every request produced a result");
        assert!(!app.int_running, "the pool finished");
        assert_eq!(payloads_hit(&seen), ["a", "b", "c", "d", "e"], "each payload reached the server once");
    }

    #[test]
    fn result_stores_the_full_substituted_request() {
        let (port, _seen) = test_http_server();
        let (ctx, mut app) = test_app();
        app.int_target = format!("http://127.0.0.1:{port}");
        app.int_template = "POST /p HTTP/1.1\nHost: 127.0.0.1\nX-Marker: keepme\n\nbody=§v§".into();
        app.int_attack = intruder::AttackType::Sniper;
        app.int_payloads = "alpha\nbeta".into();
        app.global.int_concurrency = 1;
        app.global.int_delay_ms = 0;
        start_attack(&mut app);
        drain_attack(&ctx, &mut app, 2);
        assert_eq!(app.int_results.len(), 2);

        // the recorded history entry holds the full raw request: request line, the custom
        // header, and the substituted body (not just "METHOD url")
        let hist = app.global.history.entries();
        let mut requests: Vec<String> = app
            .int_results
            .iter()
            .map(|res| hist.iter().find(|e| e.id == res.history_id).unwrap().request.text().into_owned())
            .collect();
        requests.sort();
        assert!(requests[0].starts_with("POST /p HTTP/1.1"), "{}", requests[0]);
        assert!(requests.iter().all(|r| r.contains("X-Marker: keepme")), "custom header kept: {requests:?}");
        assert!(requests[0].contains("body=alpha") && requests[1].contains("body=beta"), "bodies substituted: {requests:?}");
    }

    #[test]
    fn throttle_delay_still_sends_all_requests() {
        let (port, seen) = test_http_server();
        let (ctx, mut app) = test_app();
        app.int_target = format!("http://127.0.0.1:{port}");
        app.int_template = "GET /p?x=§v§ HTTP/1.1\nHost: 127.0.0.1\n\n".into();
        app.int_attack = intruder::AttackType::Sniper;
        app.int_payloads = "1\n2\n3".into();
        app.global.int_concurrency = 1; // single worker so the delay actually paces it
        app.global.int_delay_ms = 10;
        let start = std::time::Instant::now();
        start_attack(&mut app);
        drain_attack(&ctx, &mut app, 3);
        assert_eq!(app.int_results.len(), 3);
        assert_eq!(payloads_hit(&seen), ["1", "2", "3"]);
        // a per-request delay means the whole run took at least a couple of delays
        assert!(start.elapsed() >= std::time::Duration::from_millis(20), "the delay paced the requests");
    }

    #[test]
    fn the_delay_paces_the_attack_not_each_worker() {
        let (port, _seen) = test_http_server();
        let (ctx, mut app) = test_app();
        app.int_target = format!("http://127.0.0.1:{port}");
        app.int_template = "GET /p?x=§v§ HTTP/1.1\nHost: 127.0.0.1\n\n".into();
        app.int_attack = intruder::AttackType::Sniper;
        app.int_payloads = "1\n2\n3\n4".into();
        app.global.int_concurrency = 4; // four workers, but one pace between them
        app.global.int_delay_ms = 60;
        let start = std::time::Instant::now();
        start_attack(&mut app);
        drain_attack(&ctx, &mut app, 4);
        assert_eq!(app.int_results.len(), 4);
        // four requests a delay apart span three delays, however many workers send them
        assert!(start.elapsed() >= std::time::Duration::from_millis(180), "took {:?}", start.elapsed());
    }

    #[test]
    fn stopping_halts_the_pool_early() {
        let (port, _seen) = test_http_server();
        let (ctx, mut app) = test_app();
        app.int_target = format!("http://127.0.0.1:{port}");
        app.int_template = "GET /p?x=§v§ HTTP/1.1\nHost: 127.0.0.1\n\n".into();
        app.int_attack = intruder::AttackType::Sniper;
        app.int_payloads = (0..500).map(|n| n.to_string()).collect::<Vec<_>>().join("\n");
        app.global.int_concurrency = 2;
        start_attack(&mut app);
        assert_eq!(app.int_total, 500);
        app.int_stop.store(true, std::sync::atomic::Ordering::SeqCst);
        drain_attack(&ctx, &mut app, 500);
        assert!(!app.int_running, "stopped");
        assert!(app.int_results.len() < 500, "not every request ran after Stop");
    }

    #[test]
    fn http_target_parse_or_infer_matrix() {
        use crate::assert_table;

        struct Case<'a> {
            desc: &'a str,
            url: &'a str,
            raw_http: &'a [u8],
            fallback: Option<HttpTarget>,
            expected: HttpTarget,
            expected_url: &'a str,
        }

        let cases = [
            Case {
                desc: "explicit http URL with custom port",
                url: "http://127.0.0.1:8888/login",
                raw_http: b"POST /login HTTP/1.1\nHost: 127.0.0.1:8888\n\nuser=admin",
                fallback: None,
                expected: HttpTarget { is_tls: false, host: "127.0.0.1".into(), port: 8888 },
                expected_url: "http://127.0.0.1:8888",
            },
            Case {
                desc: "explicit https URL on custom port",
                url: "https://127.0.0.1:8888/login",
                raw_http: b"POST /login HTTP/1.1\nHost: 127.0.0.1:8888\n\nuser=admin",
                fallback: None,
                expected: HttpTarget { is_tls: true, host: "127.0.0.1".into(), port: 8888 },
                expected_url: "https://127.0.0.1:8888",
            },
            Case {
                desc: "explicit https URL on default port 443 omits port in to_url",
                url: "https://example.com/api",
                raw_http: b"",
                fallback: None,
                expected: HttpTarget { is_tls: true, host: "example.com".into(), port: 443 },
                expected_url: "https://example.com",
            },
            Case {
                desc: "explicit http URL on default port 80 omits port in to_url",
                url: "http://example.com/api",
                raw_http: b"",
                fallback: None,
                expected: HttpTarget { is_tls: false, host: "example.com".into(), port: 80 },
                expected_url: "http://example.com",
            },
            Case {
                desc: "explicit http scheme on port 443 is preserved",
                url: "http://target.local:443/",
                raw_http: b"GET / HTTP/1.1\nHost: target.local:443\n\n",
                fallback: None,
                expected: HttpTarget { is_tls: false, host: "target.local".into(), port: 443 },
                expected_url: "http://target.local:443",
            },
            Case {
                desc: "port-inferred https from schemeless authority :443",
                url: "api.internal:443/v1",
                raw_http: b"",
                fallback: None,
                expected: HttpTarget { is_tls: true, host: "api.internal".into(), port: 443 },
                expected_url: "https://api.internal",
            },
            Case {
                desc: "port-inferred http from schemeless authority :8080",
                url: "api.internal:8080/v1",
                raw_http: b"",
                fallback: None,
                expected: HttpTarget { is_tls: false, host: "api.internal".into(), port: 8080 },
                expected_url: "http://api.internal:8080",
            },
            Case {
                desc: "raw HTTP bytes with Host: 127.0.0.1:8888 and empty URL infers http",
                url: "",
                raw_http: b"POST /login HTTP/1.1\nHost: 127.0.0.1:8888\n\nuser=admin",
                fallback: None,
                expected: HttpTarget { is_tls: false, host: "127.0.0.1".into(), port: 8888 },
                expected_url: "http://127.0.0.1:8888",
            },
            Case {
                desc: "raw HTTP bytes with custom port Host: internal.corp:8443 and TLS fallback on same host",
                url: "",
                raw_http: b"GET /admin HTTP/1.1\nHost: internal.corp:8443\n\n",
                fallback: Some(HttpTarget { is_tls: true, host: "internal.corp".into(), port: 8443 }),
                expected: HttpTarget { is_tls: true, host: "internal.corp".into(), port: 8443 },
                expected_url: "https://internal.corp:8443",
            },
            Case {
                desc: "raw HTTP bytes with Host header without port inherits fallback scheme and port on same host",
                url: "",
                raw_http: b"POST /login HTTP/1.1\nHost: 127.0.0.1\n\nuser=admin",
                fallback: Some(HttpTarget { is_tls: true, host: "127.0.0.1".into(), port: 8888 }),
                expected: HttpTarget { is_tls: true, host: "127.0.0.1".into(), port: 8888 },
                expected_url: "https://127.0.0.1:8888",
            },
            Case {
                desc: "untouched DEFAULT_REP_URL does not force https onto pasted local HTTP request",
                url: crate::state::DEFAULT_REP_URL,
                raw_http: b"POST /login HTTP/1.1\nHost: 127.0.0.1:8888\n\nuser=admin",
                fallback: Some(HttpTarget { is_tls: true, host: "example.com".into(), port: 443 }),
                expected: HttpTarget { is_tls: false, host: "127.0.0.1".into(), port: 8888 },
                expected_url: "http://127.0.0.1:8888",
            },
            Case {
                desc: "IPv6 host and port in raw Host header",
                url: "",
                raw_http: b"GET /ipv6 HTTP/1.1\nHost: [::1]:8888\n\n",
                fallback: None,
                expected: HttpTarget { is_tls: false, host: "::1".into(), port: 8888 },
                expected_url: "http://[::1]:8888",
            },
            Case {
                desc: "absolute-form request line overrides stale URL bar",
                url: "https://stale.example.com/",
                raw_http: b"GET http://abs.local:9000/p HTTP/1.1\nHost: abs.local:9000\n\n",
                fallback: None,
                expected: HttpTarget { is_tls: false, host: "abs.local".into(), port: 9000 },
                expected_url: "http://abs.local:9000",
            },
        ];

        assert_table!(cases, |idx, case| {
            let got = HttpTarget::parse_or_infer(case.url, case.raw_http, case.fallback.as_ref());
            assert_eq!(got, case.expected, "case #{idx} ({}) target mismatch", case.desc);
            assert_eq!(got.to_url(), case.expected_url, "case #{idx} ({}) to_url mismatch", case.desc);
        });
    }

    #[test]
    fn inter_tool_routing_preserves_target_and_payload_matrix() {
        use crate::assert_table;
        use crate::state::Tab;
        use crate::test_utils::{HttpFixture, MockAppBuilder};

        let fixtures = [
            (
                "plaintext localhost:8888 POST",
                HttpFixture::post("127.0.0.1", "/login", "user=admin&pass=secret").with_port(8888),
            ),
            (
                "TLS default port 443 GET",
                HttpFixture::get("auth.example.com", "/session?id=42").with_tls(true),
            ),
            (
                "plaintext custom port 8080 PUT",
                HttpFixture::post("internal.corp", "/api/v1/items", "{\"k\":\"v\"}")
                    .with_method("PUT")
                    .with_port(8080),
            ),
            (
                "TLS custom port 8443 POST",
                HttpFixture::post("secure.corp", "/token", "grant=client").with_tls(true).with_port(8443),
            ),
        ];

        assert_table!(fixtures, |idx, (desc, fx)| {
            let expected_origin = fx.origin();
            let expected_url = fx.url();
            let raw_req = fx.raw_request();
            let entry = fx.clone().into_history_entry(idx + 1, "Proxy");

            // 1. Send to Intruder (direct & via send_to)
            let mut app = MockAppBuilder::new().build();
            send_to_intruder(&mut app, &expected_url, &raw_req);
            assert_eq!(app.global.tab, Tab::Intruder, "case #{idx} ({desc}): Intruder tab");
            assert_eq!(app.int_target, expected_origin, "case #{idx} ({desc}): Intruder target");
            assert_eq!(app.int_template, raw_req, "case #{idx} ({desc}): Intruder payload bit-for-bit");

            // 2. Send to Repeater
            let mut app = MockAppBuilder::new().build();
            send_to(&mut app, &entry, SendTo::Repeater);
            assert_eq!(app.global.tab, Tab::Repeater, "case #{idx} ({desc}): Repeater tab");
            let rep = app.repeater_tabs.last().expect("Repeater tab created");
            assert_eq!(rep.method, fx.method, "case #{idx} ({desc}): Repeater method");
            assert_eq!(rep.url, expected_url, "case #{idx} ({desc}): Repeater url");
            assert_eq!(rep.request, raw_req, "case #{idx} ({desc}): Repeater payload bit-for-bit");

            // 3. Send to Sequencer
            let mut app = MockAppBuilder::new().build();
            app.seq_samples = vec!["stale_tok".into()];
            send_to(&mut app, &entry, SendTo::Sequencer);
            assert_eq!(app.global.tab, Tab::Sequencer, "case #{idx} ({desc}): Sequencer tab");
            assert_eq!(app.seq_origin, expected_origin, "case #{idx} ({desc}): Sequencer origin");
            assert_eq!(app.seq_template, raw_req, "case #{idx} ({desc}): Sequencer payload bit-for-bit");
            assert!(app.seq_samples.is_empty(), "case #{idx} ({desc}): Sequencer samples cleared");

            // 4. Send to Organizer
            let mut app = MockAppBuilder::new().build();
            send_to(&mut app, &entry, SendTo::Organizer);
            let org = app.organizer.last().expect("Organizer item created");
            assert_eq!(org.method, fx.method, "case #{idx} ({desc}): Organizer method");
            assert_eq!(org.url, expected_url, "case #{idx} ({desc}): Organizer url");
            assert_eq!(org.request, raw_req, "case #{idx} ({desc}): Organizer request bit-for-bit");
            assert_eq!(org.response, entry.response.text(), "case #{idx} ({desc}): Organizer response bit-for-bit");

            // 5. Send to Decoder
            let mut app = MockAppBuilder::new().build();
            send_to(&mut app, &entry, SendTo::Decoder);
            assert_eq!(app.global.tab, Tab::Decoder, "case #{idx} ({desc}): Decoder tab");
            assert_eq!(app.dec_blocks[0].text, raw_req, "case #{idx} ({desc}): Decoder text bit-for-bit");
            assert_eq!(app.dec_raw[0], raw_req.as_bytes(), "case #{idx} ({desc}): Decoder raw bytes bit-for-bit");

            // 6. Send to Comparer (Request)
            let mut app = MockAppBuilder::new().build();
            send_to(&mut app, &entry, SendTo::ComparerRequest);
            assert_eq!(app.global.tab, Tab::Comparer, "case #{idx} ({desc}): Comparer tab");
            let comp = app.comparer_items.last().expect("Comparer item created");
            assert_eq!(comp.data, raw_req.as_bytes(), "case #{idx} ({desc}): Comparer bytes bit-for-bit");
        });
    }

    #[test]
    fn context_menu_targets_filter_calling_tool() {
        use crate::assert_table;
        use crate::state::Tab;

        let cases = [
            (Tab::Repeater, 6, Some("Send to Repeater")),
            (Tab::Intruder, 6, Some("Send to Intruder")),
            (Tab::Sequencer, 6, Some("Send to Sequencer")),
            (Tab::Comparer, 6, Some("Send to Comparer")),
            (Tab::Decoder, 6, Some("Send to Decoder")),
            (Tab::Organizer, 6, Some("Send to Organizer")),
            (Tab::Dashboard, 6, Some("Scan this request")),
            (Tab::Proxy, 7, None),
            (Tab::Target, 7, None),
        ];

        assert_table!(cases, |idx, (tab, expected_len, hidden_label)| {
            let targets = crate::ui_tools::traffic_context_menu_targets(tab);
            assert_eq!(targets.len(), expected_len, "case #{idx} ({tab:?}): target count");
            if let Some(hidden) = hidden_label {
                assert!(
                    targets.iter().all(|(l, _)| *l != hidden),
                    "case #{idx} ({tab:?}): self-link {hidden:?} must be hidden"
                );
            }
        });
    }

    // ---- Sequencer live capture: what it sends is recorded ----

    /// A minimal HTTP/1.1 server that answers every request with `head` (its status line and
    /// header lines, CRLF separated) after waiting `delay`, and counts what it has served.
    /// `{n}` anywhere in `head` becomes the number of requests served so far, so each answer
    /// can carry a token of its own.
    fn canned_server(head: &'static str, delay: Duration) -> (u16, Arc<Mutex<usize>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let served = Arc::new(Mutex::new(0usize));
        let count = served.clone();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let count = count.clone();
                std::thread::spawn(move || {
                    let mut s = s;
                    let mut buf = Vec::new();
                    let mut byte = [0u8; 1];
                    while !buf.ends_with(b"\r\n\r\n") && s.read(&mut byte).unwrap_or(0) == 1 {
                        buf.push(byte[0]);
                    }
                    let n = {
                        let mut c = count.lock().unwrap();
                        *c += 1;
                        *c
                    };
                    std::thread::sleep(delay);
                    let body = "page body";
                    let head = head.replace("{n}", &n.to_string());
                    let _ = s.write_all(
                        format!("{head}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes(),
                    );
                });
            }
        });
        (port, served)
    }

    /// An app set up to capture `samples` tokens from a local server, one thread at a time so
    /// what is recorded is exactly what was asked for.
    fn capture_app(port: u16, samples: usize) -> (egui::Context, App) {
        let (ctx, mut app) = test_app();
        app.seq_origin = format!("http://127.0.0.1:{port}");
        app.seq_template = format!("GET /login HTTP/1.1\nHost: 127.0.0.1:{port}\nAccept: */*\n\n");
        app.seq_location = crate::sequencer::TokenLocation::Cookie("sid".into());
        app.seq_target_samples = samples;
        app.global.sequencer_threads = 1;
        (ctx, app)
    }

    /// Run update frames until the capture has finished (or a generous timeout).
    fn drain_capture(ctx: &egui::Context, app: &mut App) {
        for _ in 0..600 {
            let _ = ctx.run(egui::RawInput::default(), |ctx| eframe::App::update(app, ctx, &mut eframe::Frame::_new_kittest()));
            if !app.seq_running {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    /// The recorded entries, in the order they were recorded.
    fn recorded(app: &App) -> Vec<HttpEntry> {
        app.global.history.entries()
    }

    /// Recorded entries as one line each, for an assertion that fails to say what it found.
    fn summary(log: &[HttpEntry]) -> Vec<String> {
        log.iter().map(|e| format!("#{} {} {} {} -- {}", e.id, e.tool, e.method, e.url, e.status)).collect()
    }

    /// Live capture records every request it sends under its own name, whether or not the
    /// response turned out to hold a token: a response the token is not in is the one the
    /// user most needs to read afterwards.
    #[test]
    fn live_capture_records_what_it_sends_matrix() {
        struct Case {
            name: &'static str,
            head: &'static str,
            status: &'static str,
            /// Tokens the capture should come away with.
            tokens: usize,
        }
        let cases = [
            Case {
                name: "a response the token is read from",
                head: "HTTP/1.1 200 OK\r\nSet-Cookie: sid=token{n}; Path=/",
                status: "200 OK",
                tokens: 2,
            },
            Case {
                name: "a response with no token in it at all",
                head: "HTTP/1.1 404 Not Found",
                status: "404 Not Found",
                tokens: 0,
            },
        ];
        assert_table!(cases, |idx, case| {
            // answered slowly enough that the recorded duration cannot be mistaken for zero
            let (port, served) = canned_server(case.head, Duration::from_millis(12));
            let (ctx, mut app) = capture_app(port, 2);
            start_sequencer(&mut app);
            drain_capture(&ctx, &mut app);
            let what = format!("case #{idx} ({})", case.name);

            assert_eq!(app.seq_samples.len(), case.tokens, "{what}: tokens collected");
            let sent = *served.lock().unwrap();
            assert!(sent > 0, "{what}: the capture sent nothing");
            let log = recorded(&app);
            assert_eq!(log.len(), sent, "{what}: every request it sent was recorded ({:?})", summary(&log));

            let e = log.first().expect("an entry");
            assert_eq!(e.tool, "Sequencer", "{what}: recorded under its own name");
            assert_eq!(e.method, "GET", "{what}: method");
            assert_eq!(e.host, format!("127.0.0.1:{port}"), "{what}: host");
            assert_eq!(e.path, "/login", "{what}: path");
            assert_eq!(e.url, format!("http://127.0.0.1:{port}/login"), "{what}: url");
            assert_eq!(e.status, case.status, "{what}: status");
            assert_eq!(e.length, "page body".len(), "{what}: response length");
            assert_eq!(e.request, http::Message::from(&app.seq_template), "{what}: the raw request it sent");
            assert_eq!(
                e.response.text().lines().next(),
                Some(format!("HTTP/1.1 {}", case.status).as_str()),
                "{what}: the recorded response opens with a wire-format status line ({:?})",
                e.response
            );
            assert!(e.response.text().ends_with("page body"), "{what}: the response body ({:?})", e.response);
            assert!(e.time > 0, "{what}: recorded with the time it happened");
            assert!(
                (10..60_000).contains(&e.elapsed_ms),
                "{what}: the exchange took {}ms, and the server waited 12ms before answering",
                e.elapsed_ms
            );
            if case.tokens > 0 {
                let tokens: Vec<&str> = app.seq_samples.iter().map(String::as_str).collect();
                assert_eq!(tokens, ["token1", "token2"], "{what}: the tokens are the ones the responses carried");
            } else {
                assert!(app.seq_message.contains("No token found"), "{what}: the miss is reported ({})", app.seq_message);
            }
        });
    }

    #[test]
    fn multithreaded_sequencer_capture_does_not_overshoot_target_samples() {
        let (port, served) = canned_server("HTTP/1.1 200 OK\r\nSet-Cookie: sid=token1", Duration::from_millis(15));
        let (ctx, mut app) = capture_app(port, 6);
        app.global.sequencer_threads = 8;
        start_sequencer(&mut app);
        drain_capture(&ctx, &mut app);
        assert_eq!(app.seq_samples.len(), 6, "multi-threaded capture must not overshoot target sample size");
        assert_eq!(*served.lock().unwrap(), 6, "multi-threaded capture must not send extra requests past target");
    }

    /// The audit worker records what it sends too, under its own name: the page it fetches
    /// and the marker probe that follows it. This is the other background sender that reaches
    /// a target of its own, and it must not be the one tool whose traffic goes unrecorded.
    #[test]
    fn the_audit_worker_records_the_requests_it_sends() {
        let (port, served) = canned_server("HTTP/1.1 200 OK", Duration::ZERO);
        let (ctx, mut app) = test_app();
        // the task the scan is given, after the live passive one a project starts with
        let task = app.tasks.len();
        start_scan(&mut app, format!("http://127.0.0.1:{port}/shop"), false);
        for _ in 0..600 {
            let _ = ctx.run(egui::RawInput::default(), |ctx| eframe::App::update(&mut app, ctx, &mut eframe::Frame::_new_kittest()));
            if !app.tasks[task].running {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(!app.tasks[task].running, "the audit finished ({:?})", app.tasks[task].log);
        let log = recorded(&app);
        assert_eq!(log.len(), *served.lock().unwrap(), "every request it sent was recorded ({:?})", summary(&log));
        assert!(log.iter().all(|e| e.tool == "Scanner"), "recorded under its own name ({:?})", summary(&log));
        assert!(log.iter().any(|e| e.path == "/shop"), "the page it audited ({:?})", summary(&log));
        assert!(log.iter().any(|e| e.path.contains("?q=")), "and the marker probe ({:?})", summary(&log));
    }

    /// Pausing capture stops the record and nothing else: the tool goes on sending and goes on
    /// collecting its tokens, and recording picks up again the moment capture is resumed.
    #[test]
    fn pausing_capture_stops_the_record_and_not_the_sequencer() {
        let (port, served) = canned_server("HTTP/1.1 200 OK\r\nSet-Cookie: sid=token{n}; Path=/", Duration::ZERO);
        let (ctx, mut app) = capture_app(port, 3);
        app.global.capture_paused.store(true, std::sync::atomic::Ordering::Relaxed);
        start_sequencer(&mut app);
        drain_capture(&ctx, &mut app);
        assert_eq!(app.seq_samples.len(), 3, "the capture ran to the end while paused");
        assert_eq!(*served.lock().unwrap(), 3, "and the requests really were sent");
        assert!(recorded(&app).is_empty(), "nothing was recorded while capture was paused");
        assert_eq!(*app.global.next_id.lock().unwrap(), 0, "and no entry id was spent");

        // resumed: the next capture is recorded as usual
        app.global.capture_paused.store(false, std::sync::atomic::Ordering::Relaxed);
        app.seq_samples.clear();
        app.seq_target_samples = 2;
        start_sequencer(&mut app);
        drain_capture(&ctx, &mut app);
        let log = recorded(&app);
        assert_eq!(log.len(), 2, "recording picked up again ({:?})", summary(&log));
        assert!(log.iter().all(|e| e.tool == "Sequencer"), "under the Sequencer's name");
    }

    /// Stopping a capture part way through keeps what it has already sent.
    #[test]
    fn stopping_a_capture_keeps_the_requests_it_already_sent() {
        let (port, _served) = canned_server("HTTP/1.1 200 OK\r\nSet-Cookie: sid=token{n}; Path=/", Duration::from_millis(20));
        let (ctx, mut app) = capture_app(port, 50);
        start_sequencer(&mut app);
        // one frame at a time until the first token is in, then stop as the Stop button does
        for _ in 0..600 {
            let _ = ctx.run(egui::RawInput::default(), |ctx| eframe::App::update(&mut app, ctx, &mut eframe::Frame::_new_kittest()));
            if !app.seq_samples.is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        app.seq_stop.store(true, std::sync::atomic::Ordering::SeqCst);
        drain_capture(&ctx, &mut app);
        let log = recorded(&app);
        assert!(!log.is_empty(), "the requests sent before the stop are still recorded");
        assert!(log.len() < 50, "and the capture did stop early ({} recorded)", log.len());
        assert!(log.iter().all(|e| e.tool == "Sequencer" && e.status == "200 OK"), "{:?}", summary(&log));
    }

    /// A registered program is reachable through the same dispatch every other destination
    /// uses, so a menu does not need to know whether a target is built in or added by hand.
    #[test]
    fn send_to_routes_a_message_to_a_registered_program() {
        let (_ctx, mut app) = crate::test_utils::MockAppBuilder::new().build_with_ctx();
        // a program that exists and succeeds, so the dispatch path runs end to end
        app.global.settings.external_tools = vec![crate::tooling::ExternalTool {
            name: "probe".into(),
            command: "true".into(),
            args: "--target {url}".into(),
            stdin_mode: crate::tooling::ToolStdinMode::RawRequest,
            ..Default::default()
        }];
        let e = crate::http::HttpEntry {
            row: crate::http::EntryRow {
                id: 1, tool: "Proxy".into(), method: "GET".into(), host: "shop.test".into(), path: "/cart".into(),
                status: "200 OK".into(), length: 2, mime: "text/html".into(),
                url: "http://shop.test/cart".into(), truncated: false, time: 0, elapsed_ms: 0, graphql: String::new(),
                ..Default::default()
            },
            request: "GET /cart HTTP/1.1\r\nHost: shop.test\r\n\r\n".into(),
            response: "HTTP/1.1 200 OK\r\n\r\nok".into(),
        };
        // routed by index; the work happens on a thread, so what is checked here is that the
        // dispatch accepts it and leaves the app alone (no tab change, nothing recorded)
        let before = app.global.tab;
        send_to(&mut app, &e, SendTo::External(0));
        assert_eq!(app.global.tab, before, "running a program does not move the user somewhere else");

        // an index with no tool behind it, and an unfinished tool, are both no-ops
        send_to(&mut app, &e, SendTo::External(9));
        app.global.settings.external_tools[0].command.clear();
        send_to(&mut app, &e, SendTo::External(0));
        assert_eq!(app.global.tab, before);
    }

    /// Findings a program reported reach the issue store through the same consolidation the
    /// audit engine uses: a repeat of one already there is merged rather than listed twice,
    /// and what is really new is counted on the run that found it.
    #[test]
    fn imported_findings_reach_the_issue_store_deduplicated() {
        let (_ctx, mut app) = crate::test_utils::MockAppBuilder::new().build_with_ctx();
        let ctx = crate::tooling::ToolContext {
            url: "https://shop.test/cart".into(),
            request: "GET /cart HTTP/1.1\r\nHost: shop.test\r\n\r\n".into(),
            response: "HTTP/1.1 200 OK\r\n\r\nok".into(),
            ..Default::default()
        };
        let doc = r#"{"findings":[
            {"title":"Reflected input","severity":"medium"},
            {"title":"Reflected input","severity":"medium"},
            {"title":"Directory listing","severity":"low","url":"https://shop.test/files/"}
        ]}"#;
        let parsed = crate::tooling::parse_findings(doc, &ctx).expect("it reads");
        assert_eq!(parsed.len(), 3, "the document named three");

        // left on a run, as a worker thread leaves them, and taken from there
        let id = app.runs.begin(
            "reporter",
            crate::tooling::RunOrigin::Program("reporter".into()),
            &ctx,
        );
        app.runs.offer_findings(id, parsed);
        drain_tool_findings(&mut app);

        assert_eq!(app.findings.len(), 2, "the repeat was merged: {:?}", app.findings);
        let names: Vec<&str> = app.findings.iter().map(|f| f.name.as_str()).collect();
        assert!(names.contains(&"Reflected input") && names.contains(&"Directory listing"), "{names:?}");
        assert_eq!(app.findings[0].severity, crate::scan::Severity::Medium, "highest severity first");
        let run = app.runs.get(id).expect("the run was recorded");
        assert_eq!(run.imported_count, 2, "and the run counted what it put there");
        assert_eq!(run.imported.len(), 3, "while listing every one it reported");
        assert!(run.imported[0].contains("Reflected input"), "{:?}", run.imported);

        // the same document again adds nothing, and says so
        let again = crate::tooling::parse_findings(doc, &ctx).expect("it reads");
        let id2 = app.runs.begin("reporter", crate::tooling::RunOrigin::Program("reporter".into()), &ctx);
        app.runs.offer_findings(id2, again);
        drain_tool_findings(&mut app);
        assert_eq!(app.findings.len(), 2, "nothing new the second time");
        assert_eq!(app.runs.get(id2).expect("recorded").imported_count, 0);

        // a project with imported issues in it is a project worth saving
        assert!(app.has_project_data(), "the issues are project data");
    }

    /// The Automation tab's target bar stands for a whole exchange: the one it was picked
    /// from, or the most recent recorded one for the address, or the address alone.
    #[test]
    fn the_automation_target_resolves_to_an_exchange_matrix() {
        let fixture = crate::test_utils::HttpFixture::get("shop.test", "/cart").with_response("200 OK", "cart");
        let url = fixture.url();
        let entry = fixture.into_history_entry(7, "Proxy");
        let request = entry.request.text().into_owned();

        struct Case {
            name: &'static str,
            open: fn(&mut App),
            url: &'static str,
            has_request: bool,
        }
        let cases = [
            Case {
                name: "picked from the history",
                open: |app| {
                    app.automation_source = Some(7);
                    app.automation_target = "http://shop.test/cart".into();
                },
                url: "http://shop.test/cart",
                has_request: true,
            },
            Case {
                name: "typed, and matching a recorded exchange",
                open: |app| {
                    app.automation_source = None;
                    app.automation_target = "http://shop.test/cart".into();
                },
                url: "http://shop.test/cart",
                has_request: true,
            },
            Case {
                name: "typed, matching nothing recorded",
                open: |app| {
                    app.automation_source = None;
                    app.automation_target = "https://other.test/x".into();
                },
                url: "https://other.test/x",
                has_request: false,
            },
            Case {
                name: "nothing given at all",
                open: |app| {
                    app.automation_source = None;
                    app.automation_target.clear();
                },
                url: "",
                has_request: false,
            },
        ];
        assert_table!(cases, |idx, case| {
            let (_ctx, mut app) = crate::test_utils::MockAppBuilder::new()
                .with_history_entry(entry.clone())
                .build_with_ctx();
            assert_eq!(url, "http://shop.test/cart", "the fixture's address");
            (case.open)(&mut app);
            let ctx = automation_context(&app);
            assert_eq!(ctx.url, case.url, "case #{idx} ({})", case.name);
            assert_eq!(
                !ctx.request.is_empty(),
                case.has_request,
                "case #{idx} ({}): the exchange {}",
                case.name,
                if case.has_request { "came with it" } else { "is not there to find" }
            );
            if case.has_request {
                assert_eq!(ctx.request, request, "case #{idx} ({}): and it is the right one", case.name);
                assert_eq!(ctx.method, "GET", "case #{idx} ({})", case.name);
                assert_eq!(ctx.host, "shop.test", "case #{idx} ({})", case.name);
                assert_eq!(ctx.port, "80", "case #{idx} ({})", case.name);
            }
        });
    }

    /// Running with nothing selected, or with an unfinished program selected, says why rather
    /// than starting something: the run history stays as it was.
    #[test]
    fn running_without_something_to_run_says_why_matrix() {
        use crate::ui_automation::AutomationSel;
        struct Case {
            name: &'static str,
            open: fn(&mut App),
            says: &'static str,
        }
        let cases = [
            Case { name: "no target", open: |app| { app.automation_target.clear(); }, says: "target address" },
            Case {
                name: "nothing selected",
                open: |app| {
                    app.automation_target = "http://h.test/".into();
                    app.global.automation_sel = AutomationSel::None;
                },
                says: "Choose a program",
            },
            Case {
                name: "an unfinished program",
                open: |app| {
                    app.automation_target = "http://h.test/".into();
                    app.global.settings.external_tools = vec![crate::tooling::ExternalTool::default()];
                    app.global.automation_sel = AutomationSel::Program(0);
                },
                says: "menu label",
            },
        ];
        assert_table!(cases, |idx, case| {
            let (_ctx, mut app) = crate::test_utils::MockAppBuilder::new().build_with_ctx();
            (case.open)(&mut app);
            run_automation_selection(&mut app);
            assert!(
                app.automation_msg.contains(case.says),
                "case #{idx} ({}): expected {:?} in {:?}",
                case.name,
                case.says,
                app.automation_msg
            );
            assert!(app.runs.snapshot().is_empty(), "case #{idx} ({}): nothing was started", case.name);
        });
    }

    /// A run started from the Automation tab, and one started from a "Send to" menu, both
    /// appear in the run history -- the one place a run's output can be read.
    #[test]
    fn every_way_of_starting_a_program_is_recorded_matrix() {
        use crate::ui_automation::AutomationSel;
        let tool = crate::tooling::ExternalTool {
            name: "probe".into(),
            command: "true".into(),
            args: "--target {url}".into(),
            ..Default::default()
        };
        type Case = (&'static str, fn(&mut App));
        let cases: [Case; 2] = [
            ("the Automation tab's Run button", |app| {
                app.automation_target = "http://shop.test/cart".into();
                app.global.automation_sel = AutomationSel::Program(0);
                run_automation_selection(app);
            }),
            ("a \"Send to\" menu", |app| {
                send_message_to(
                    app,
                    SendTo::External(0),
                    "http://shop.test/cart",
                    "GET /cart HTTP/1.1\r\nHost: shop.test\r\n\r\n",
                    "HTTP/1.1 200 OK\r\n\r\nok",
                );
            }),
        ];
        assert_table!(cases, |idx, (what, start)| {
            let (_ctx, mut app) = crate::test_utils::MockAppBuilder::new().build_with_ctx();
            app.global.settings.external_tools = vec![tool.clone()];
            let before = app.global.tab;
            start(&mut app);
            assert_eq!(app.global.tab, before, "case #{idx} ({what}): running does not move the user");
            let runs = app.runs.snapshot();
            assert_eq!(runs.len(), 1, "case #{idx} ({what}): the run was recorded");
            assert_eq!(runs[0].label, "probe", "case #{idx} ({what})");
            assert_eq!(runs[0].target_url, "http://shop.test/cart", "case #{idx} ({what})");
            assert_eq!(
                runs[0].origin,
                crate::tooling::RunOrigin::Program("probe".into()),
                "case #{idx} ({what}): and it knows what to start again"
            );
        });
    }

    /// Starting a recorded run again runs the same thing on the same message; one whose
    /// program has since been removed says so instead of running something else.
    #[test]
    fn a_recorded_run_can_be_started_again() {
        let (_ctx, mut app) = crate::test_utils::MockAppBuilder::new().build_with_ctx();
        app.global.settings.external_tools = vec![crate::tooling::ExternalTool {
            name: "probe".into(),
            command: "true".into(),
            ..Default::default()
        }];
        let ctx = crate::tooling::ToolContext {
            url: "http://shop.test/cart".into(),
            request: "GET /cart HTTP/1.1\r\nHost: shop.test\r\n\r\n".into(),
            ..Default::default()
        };
        let first = app.runs.begin("probe", crate::tooling::RunOrigin::Program("probe".into()), &ctx);
        app.runs.finish(first, crate::tooling::RunStatus::Succeeded, Some(0), 5);

        rerun_automation(&mut app, first);
        let runs = app.runs.snapshot();
        assert_eq!(runs.len(), 2, "a second run was opened");
        assert_eq!(runs[1].target_url, ctx.url, "on the same message as the first");
        assert_eq!(runs[1].context.request, ctx.request);
        assert_eq!(app.automation_run_sel, Some(runs[1].id), "and it is the one being watched");

        // the program it ran is gone: nothing is started, and the reason is on screen
        app.global.settings.external_tools.clear();
        rerun_automation(&mut app, first);
        assert_eq!(app.runs.snapshot().len(), 2, "nothing further was started");
        assert!(app.automation_msg.contains("probe"), "{:?}", app.automation_msg);

        // and a run id that is not there at all is simply no-op
        rerun_automation(&mut app, 9999);
        assert_eq!(app.runs.snapshot().len(), 2);
    }

    #[test]
    fn run_external_tool_selects_new_run_and_queues_toast() {
        let mut app = crate::test_utils::MockAppBuilder::new().build();
        app.global.settings.external_tools = vec![crate::tooling::ExternalTool {
            name: "QuickProbe".into(),
            command: "forgeproxy-no-such-bin-toast-test".into(),
            args: "{url}".into(),
            ..Default::default()
        }];
        assert_eq!(app.automation_run_sel, None);

        run_external_tool(&mut app, 0, "https://target.test/a", "", "");

        let selected = app.automation_run_sel.expect("newly started run should be selected");
        assert!(
            app.runs.get(selected).is_some(),
            "selected run id must exist in RunLog"
        );
        let (kind, msg) = app.global.pending_toasts.last().expect("status toast queued");
        assert_eq!(*kind, crate::theme::NoticeKind::Info);
        assert!(
            msg.contains("QuickProbe"),
            "toast should mention the tool name: {msg:?}"
        );
    }

    #[test]
    fn open_docs_success_toasts_info() {
        let mut app = crate::test_utils::MockAppBuilder::new().build();
        open_docs_with(&mut app, |_url| Ok(()));
        let (kind, msg) = app.global.pending_toasts.last().expect("expected info toast");
        assert_eq!(*kind, crate::theme::NoticeKind::Info);
        assert_eq!(msg, "Documentation opened in your browser");
    }

    #[test]
    fn open_docs_failure_toasts_the_path() {
        let mut app = crate::test_utils::MockAppBuilder::new().build();
        open_docs_with(&mut app, |_url| {
            Err(std::io::Error::new(std::io::ErrorKind::NotFound, "no browser"))
        });
        let (kind, msg) = app.global.pending_toasts.last().expect("expected warning toast");
        assert_eq!(*kind, crate::theme::NoticeKind::Warning);
        assert!(msg.contains("no browser"), "missing error reason: {msg}");
        assert!(msg.contains("index.html"), "missing manual path: {msg}");
    }

    #[test]
    fn every_tool_tab_has_a_manual_page() {
        for tab in crate::state::Tab::ALL {
            let slug = tab.label().to_lowercase();
            assert!(
                forgeproxy_manual::page(&slug).is_some(),
                "manual is missing page for tab {} (expected {slug}.html)",
                tab.label()
            );
        }
    }

    #[test]
    fn sync_site_map_filters_duplicate_soft_404_probe_paths() {
        let spa_shell = format!(
            "<!doctype html><html><head><title>App</title></head><body><app-root></app-root><!-- {} --></body></html>",
            "x".repeat(300)
        );
        let login_json = r#"{"authentication":{"token":"eyJabc123","umail":"user@example.test","bid":1},"status":"ok","role":"customer"}"#;
        let real_file = format!("backup_config_v2\n{}\n", "entry=value\n".repeat(25));

        let make_entry = |id: usize, tool: &str, path: &str, mime: &str, body: &str| {
            let mut e = crate::test_utils::HttpFixture::get("127.0.0.1:3000", path)
                .with_response("200 OK", body)
                .into_history_entry(id, tool);
            e.row.mime = mime.to_string();
            e.row.length = body.len();
            e
        };

        let mut app = crate::test_utils::MockAppBuilder::new().build();
        // Phase 1: baseline root + real API route
        app.global.history.push(make_entry(1, "Proxy", "/", "text/html", &spa_shell));
        app.global.history.push(make_entry(2, "Proxy", "/rest/user/login", "application/json", login_json));
        sync_site_map(&mut app);

        // Phase 2: incremental sync with duplicate SPA fallback probes + one real discovered route + repeat hit on known route
        app.global.history.push(make_entry(3, "Scanner", "/%22%3cprobe%3e/user/login", "text/html", &spa_shell));
        app.global.history.push(make_entry(4, "Scanner", "/.env", "text/html", &spa_shell));
        app.global.history.push(make_entry(5, "Scanner", "/fpznxtvd22ay.txt", "text/html", &spa_shell));
        app.global.history.push(make_entry(6, "Scanner", "/ftp/backup.txt", "text/plain", &real_file));
        app.global.history.push(make_entry(7, "Scanner", "/rest/user/login", "application/json", login_json));
        sync_site_map(&mut app);

        let origin = app.site_map.roots.keys().next().expect("origin root present").clone();
        assert_eq!(
            app.site_map.collect_history_ids(&format!("{origin}/rest/user/login")),
            vec![2, 7],
            "real API route kept with repeat request attached"
        );
        assert_eq!(
            app.site_map.collect_history_ids(&format!("{origin}/ftp/backup.txt")),
            vec![6],
            "distinct scanner discovery kept"
        );
        assert!(
            app.site_map.collect_history_ids(&format!("{origin}/.env")).is_empty(),
            "duplicate SPA fallback /.env filtered"
        );
        assert!(
            app.site_map.collect_history_ids(&format!("{origin}/fpznxtvd22ay.txt")).is_empty(),
            "duplicate SPA fallback probe filtered"
        );
        assert!(
            app.site_map.collect_history_ids(&format!("{origin}/%22%3cprobe%3e/user/login")).is_empty(),
            "duplicate SPA fallback mutated path filtered"
        );
    }

    #[test]
    fn sync_site_map_preserves_proxy_repeater_spa_routes_and_excludes_intruder_and_probes() {
        let spa_shell = format!(
            "<!doctype html><html><head><title>SPA</title></head><body><app-root></app-root><!-- {} --></body></html>",
            "z".repeat(300)
        );
        let make_entry = |id: usize, tool: &str, path: &str, status: &str, mime: &str, body: &str, eligible: Option<bool>| {
            let mut e = crate::test_utils::HttpFixture::get("127.0.0.1:4000", path)
                .with_response(status, body)
                .into_history_entry(id, tool);
            e.row.mime = mime.to_string();
            e.row.length = body.len();
            e.row.site_map_eligible = eligible;
            e
        };

        let mut app = crate::test_utils::MockAppBuilder::new().build();
        app.global.history.push(make_entry(1, "Proxy", "/", "200 OK", "text/html", &spa_shell, Some(true)));
        app.global.history.push(make_entry(2, "Proxy", "/dashboard", "200 OK", "text/html", &spa_shell, Some(true)));
        app.global.history.push(make_entry(3, "Repeater", "/profile", "200 OK", "text/html", &spa_shell, Some(true)));
        app.global.history.push(make_entry(4, "Intruder", "/fuzz-payload", "200 OK", "text/plain", "ok", Some(false)));
        app.global.history.push(make_entry(5, "Scanner", "/.env", "404 Not Found", "text/plain", "nope", Some(false)));
        app.global.history.push(make_entry(6, "Scanner", "/.git/HEAD", "200 OK", "text/plain", "ref: refs/heads/main\n", Some(false)));
        sync_site_map(&mut app);

        let origin = app.site_map.roots.keys().next().expect("origin root present").clone();
        assert!(app.site_map.contains_url(&format!("{origin}/dashboard")), "Proxy SPA route preserved");
        assert!(app.site_map.contains_url(&format!("{origin}/profile")), "Repeater SPA route preserved");
        assert!(!app.site_map.contains_url(&format!("{origin}/fuzz-payload")), "Intruder excluded");
        assert!(!app.site_map.contains_url(&format!("{origin}/.env")), "404 Scanner probe excluded");
        assert!(!app.site_map.contains_url(&format!("{origin}/.git/HEAD")), "unpromoted active probe excluded");

        // Promoting confirmed hit + resetting cursor (as Job::ScanDone does) adds it to Site Map.
        assert!(app.global.history.set_site_map_eligible(6, Some(true)));
        app.project.site_map_cursor = 0;
        sync_site_map(&mut app);
        assert!(app.site_map.contains_url(&format!("{origin}/.git/HEAD")), "promoted active hit included");
        assert!(!app.site_map.contains_url(&format!("{origin}/.env")), "failed probe stays excluded");
        assert_eq!(app.global.history.len(), 6, "all requests remain in HTTP history");
    }

    #[test]
    fn drain_tool_findings_tags_new_vs_merged_and_matches_imported_count() {
        let mut app = crate::test_utils::MockAppBuilder::new().build();
        let existing = crate::scan::Finding {
            cwe: 79,
            name: "Reflected XSS".into(),
            severity: crate::scan::Severity::High,
            confidence: crate::scan::Confidence::Firm,
            host: "shop.test".into(),
            path: "/search".into(),
            detail: "prior".into(),
            ..Default::default()
        };
        app.findings.push(existing.clone());

        let fresh = crate::scan::Finding {
            cwe: 1004,
            name: "Missing HttpOnly".into(),
            severity: crate::scan::Severity::Medium,
            confidence: crate::scan::Confidence::Certain,
            host: "shop.test".into(),
            path: "/login".into(),
            detail: "cookie".into(),
            ..Default::default()
        };
        let dup_fresh = fresh.clone();

        let ctx = crate::tooling::tool_context("https://shop.test/login", "", "");
        let id = app.runs.begin(
            "nuclei",
            crate::tooling::RunOrigin::Program("nuclei".into()),
            &ctx,
        );
        app.runs.offer_findings(id, vec![fresh, dup_fresh, existing]);

        drain_tool_findings(&mut app);

        let run = app.runs.get(id).expect("run present");
        assert_eq!(run.imported_count, 1, "only one net-new finding added to store");
        assert_eq!(run.imported.len(), 3, "every reported finding has a tagged line");
        assert!(
            run.imported[0].starts_with("[new] [Medium] Missing HttpOnly"),
            "first unique finding tagged [new]: {:?}",
            run.imported
        );
        assert!(
            run.imported[1].starts_with("[merged] [Medium] Missing HttpOnly"),
            "in-batch duplicate tagged [merged]: {:?}",
            run.imported
        );
        assert!(
            run.imported[2].starts_with("[merged] [High] Reflected XSS"),
            "already-known finding tagged [merged]: {:?}",
            run.imported
        );
        let new_lines = run.imported.iter().filter(|l| l.starts_with("[new] ")).count();
        assert_eq!(
            new_lines, run.imported_count,
            "count of [new] lines must match run.imported_count"
        );
    }

    #[test]
    fn automation_context_populates_proxy_url_when_listener_is_running() {
        let mut app = crate::test_utils::MockAppBuilder::new().build();
        app.automation_target = "https://shop.test:8443/api".into();
        app.global.proxy_host = "0.0.0.0".into();
        app.global.proxy_port = "8085".into();

        app.global.proxy.running.store(false, std::sync::atomic::Ordering::SeqCst);
        let stopped = automation_context(&app);
        assert_eq!(stopped.proxy_url, "", "stopped listener leaves proxy_url empty");
        assert_eq!(stopped.origin, "https://shop.test:8443");

        app.global.proxy.running.store(true, std::sync::atomic::Ordering::SeqCst);
        let running = automation_context(&app);
        assert_eq!(
            running.proxy_url, "http://127.0.0.1:8085",
            "wildcard bind normalizes to loopback for tool proxy routing"
        );
    }

    #[test]
    fn run_automation_and_right_click_dispatch_respect_tool_launch_mode() {
        let mut app = crate::test_utils::MockAppBuilder::new().build();
        app.automation_target = "https://shop.test/api".into();
        app.global.settings.external_tools = vec![
            crate::tooling::ExternalTool {
                name: "ConsoleProbe".into(),
                command: "forgeproxy-missing-console-bin".into(),
                args: "-u {url}".into(),
                launch_mode: crate::tooling::ToolLaunchMode::Console,
                ..Default::default()
            },
            crate::tooling::ExternalTool {
                name: "TermProbe".into(),
                command: "ffuf".into(),
                args: "-u \"{origin}/FUZZ".into(), // unclosed quote stops before OS spawn
                launch_mode: crate::tooling::ToolLaunchMode::Terminal,
                ..Default::default()
            },
        ];

        // 1. Single Run button in Console mode starts a tracked console run.
        app.global.automation_sel = crate::ui_automation::AutomationSel::Program(0);
        run_automation_selection(&mut app);
        assert_eq!(app.automation_msg, "Running ConsoleProbe.");
        let console_id = app.automation_run_sel.expect("console run selected");
        assert!(app.runs.get(console_id).is_some());

        // 2. Single Run button in Terminal mode dispatches to launch_in_system_terminal.
        app.global.automation_sel = crate::ui_automation::AutomationSel::Program(1);
        app.automation_run_sel = None;
        run_automation_selection(&mut app);
        assert!(
            app.automation_msg.starts_with("TermProbe: Unclosed"),
            "Terminal launch_mode should dispatch to launch_in_system_terminal: {:?}",
            app.automation_msg
        );
        assert!(app.automation_run_sel.is_none());

        // 3. Right-click Send to -> <Tool> respects Console launch_mode.
        app.global.pending_toasts.clear();
        run_external_tool(&mut app, 0, "https://shop.test/api", "", "");
        assert!(app.automation_run_sel.is_some());
        assert!(
            app.global.pending_toasts
                .iter()
                .any(|(k, m)| *k == crate::theme::NoticeKind::Info && m.contains("Running ConsoleProbe")),
            "expected Console toast, got {:?}",
            app.global.pending_toasts
        );

        // 4. Right-click Send to -> <Tool> respects Terminal launch_mode.
        app.global.pending_toasts.clear();
        app.automation_run_sel = None;
        run_external_tool(&mut app, 1, "https://shop.test/api", "", "");
        assert!(app.automation_run_sel.is_none());
        assert!(
            app.global.pending_toasts.iter().any(|(k, m)| {
                *k == crate::theme::NoticeKind::Warning && m.starts_with("TermProbe: Unclosed")
            }),
            "expected Terminal dispatch warning toast, got {:?}",
            app.global.pending_toasts
        );
    }

    #[test]
    fn intruder_pause_resume_and_sqlite_persistence_work_through_shared_engine() {
        let (port, seen) = test_http_server();
        let (ctx, mut app) = test_app();
        app.int_target = format!("http://127.0.0.1:{port}");
        app.int_template = "GET /p?x=§v§ HTTP/1.1\nHost: 127.0.0.1\n\n".into();
        app.int_attack = intruder::AttackType::Sniper;
        app.int_payloads = (1..=6).map(|n| n.to_string()).collect::<Vec<_>>().join("\n");
        app.global.int_concurrency = 1;
        app.global.int_delay_ms = 20;
        start_attack(&mut app);
        let attack_id = app.int_attack_id;
        toggle_pause_attack(&mut app);
        assert!(app.intruder_paused());
        std::thread::sleep(std::time::Duration::from_millis(80));
        let paused_seen = seen.lock().unwrap().len();
        std::thread::sleep(std::time::Duration::from_millis(120));
        assert!(
            seen.lock().unwrap().len() <= paused_seen + 1,
            "paused attack should not keep advancing ({paused_seen} -> {})",
            seen.lock().unwrap().len()
        );
        toggle_pause_attack(&mut app);
        assert!(!app.intruder_paused());
        drain_attack(&ctx, &mut app, 6);
        assert_eq!(app.intruder_done_count(), 6);
        assert_eq!(app.global.history.intruder_result_counts(attack_id), (6, 0));
    }

    #[test]
    fn repeater_cancel_aborts_in_flight_socket_and_skips_history_recording() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let release = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let rel_srv = release.clone();
        let srv = std::thread::spawn(move || {
            if let Ok((_s, _)) = l.accept() {
                while !rel_srv.load(std::sync::atomic::Ordering::SeqCst) {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
            }
        });

        let (_ctx, mut app) = test_app();
        app.repeater_tabs[0].url = format!("http://127.0.0.1:{port}/hang");
        app.repeater_tabs[0].request = format!("GET /hang HTTP/1.1\nHost: 127.0.0.1:{port}\n\n");
        send_repeater(&mut app);
        assert!(app.repeater_tabs[0].waiting);
        std::thread::sleep(std::time::Duration::from_millis(80));
        app.repeater_tabs[0].cancel_send();
        assert!(!app.repeater_tabs[0].waiting);
        assert_eq!(app.repeater_tabs[0].status_text, "Cancelled");
        // Give the worker thread time to wake from CANCEL_POLL and exit cleanly.
        std::thread::sleep(std::time::Duration::from_millis(220));
        release.store(true, std::sync::atomic::Ordering::SeqCst);
        srv.join().unwrap();
        assert_eq!(app.global.history.len(), 0, "cancelled Repeater request must not write to SQLite history");
    }

    #[test]
    fn intruder_switches_to_bounded_sqlite_pages_past_in_memory_cap() {
        let (ctx, mut app) = test_app();
        app.int_attack_id = 9;
        app.int_total = crate::state::MAX_IN_MEMORY_INT_RESULTS + 5;
        app.int_store_backed = true;
        app.int_running = true;
        for i in 1..=(crate::state::MAX_IN_MEMORY_INT_RESULTS + 5) {
            let r = crate::intruder::IntResult {
                request: i,
                payload: format!("p{i}"),
                status: "200 OK".into(),
                length: 10,
                elapsed_ms: 1,
                history_id: 0,
                ..Default::default()
            };
            app.global.history.insert_intruder_result(r.to_stored(9));
            let _ = app.global.tx.send(Job::Intruder { attack: 9, result: r });
        }
        let _ = app.global.tx.send(Job::IntruderDone { attack: 9 });
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            eframe::App::update(&mut app, ctx, &mut eframe::Frame::_new_kittest());
        });
        assert_eq!(app.intruder_done_count(), crate::state::MAX_IN_MEMORY_INT_RESULTS + 5);
        assert!(app.intruder_using_sqlite_pages());
        assert!(app.int_results.is_empty(), "in-memory Vec must clear once past RAM cap");
        assert_eq!(
            app.global.history.intruder_result_counts(9),
            (crate::state::MAX_IN_MEMORY_INT_RESULTS + 5, 0)
        );
    }

    #[test]
    fn attack_problem_cached_avoids_repeated_file_reads_and_invalidates_on_edit() {
        let dir = std::env::temp_dir().join(format!("fp_atk_cache_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let wl = dir.join("words.txt");
        std::fs::write(&wl, "alpha\nbeta\n").expect("write wordlist");

        let mut app = crate::test_utils::MockAppBuilder::new().build();
        app.int_target = "https://target.test".into();
        app.int_template = "GET /items/§1§ HTTP/1.1\nHost: target.test\n\n".into();
        app.int_source_a = crate::intruder::InputSource::File { path: wl.to_string_lossy().into_owned() };

        assert!(attack_problem_cached(&app).is_none());
        let evals_after_first = app.int_problem_cache.lock().unwrap().evaluations;
        assert_eq!(evals_after_first, 1);

        // Repeated per-frame calls must hit the cache without re-evaluating.
        for _ in 0..5 {
            assert!(attack_problem_cached(&app).is_none());
        }
        assert_eq!(app.int_problem_cache.lock().unwrap().evaluations, 1);

        // Editing target or bumping script_revision invalidates immediately.
        app.int_target = "not-a-url".into();
        assert!(attack_problem_cached(&app).is_some());
        assert_eq!(app.int_problem_cache.lock().unwrap().evaluations, 2);

        app.int_target = "https://target.test".into();
        app.global.script_revision += 1;
        assert!(attack_problem_cached(&app).is_none());
        assert_eq!(app.int_problem_cache.lock().unwrap().evaluations, 3);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ws_replay_hex_validation_and_can_send_matrix() {
        assert!(ws_replay_hex_error("01 ff 0a").is_none());
        assert!(ws_replay_hex_error("deadbeef").is_none());
        assert!(ws_replay_hex_error("").is_some());
        assert!(ws_replay_hex_error("   ").is_some());
        assert!(ws_replay_hex_error("0a1").is_some());
        assert!(ws_replay_hex_error("zz").is_some());

        let mut app = crate::test_utils::MockAppBuilder::new().build();
        app.ws_rep_connected = true;
        app.ws_rep_binary = true;
        app.ws_rep_draft = "not-hex".into();
        assert!(!ws_replay_can_send(&app), "invalid hex must disable Send in binary mode");

        app.ws_rep_draft = "de ad be ef".into();
        assert!(ws_replay_can_send(&app), "valid hex enables Send in binary mode");

        app.ws_rep_binary = false;
        app.ws_rep_draft = "hello".into();
        assert!(ws_replay_can_send(&app), "plain text enables Send in text mode");
    }

    #[test]
    fn sync_proxy_session_advances_cursor_and_syncs_only_in_scope_proxy_entries() {
        let mut app = crate::test_utils::MockAppBuilder::new().build();
        app.project.target_scope.add("app.test");

        let proxy_entry = |id: usize, host: &str, tool: &str, auth: &str, cookie: &str| {
            let mut e = crate::test_utils::HttpFixture::get(host, "/api")
                .with_response("200 OK", "{}")
                .into_history_entry(id, tool);
            e.request = format!("GET /api HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {auth}\r\n\r\n").into();
            e.response = format!("HTTP/1.1 200 OK\r\nSet-Cookie: sid={cookie}; Path=/\r\n\r\n{{}}").into();
            e
        };

        // Pre-existing row while disabled must advance cursor without being ingested later.
        app.global.history.push(proxy_entry(1, "app.test", "Proxy", "stale_jwt", "stale_sid"));
        sync_proxy_session(&mut app);
        assert!(app.session.lock().unwrap().cookie_jar.entries.is_empty());

        // Enable sync and push a non-Proxy entry + out-of-scope Proxy entry + in-scope Proxy entry.
        {
            let mut mgr = app.session.lock().unwrap();
            mgr.proxy_sync.enabled = true;
            mgr.proxy_sync.bearer_var = "jwt".into();
        }
        app.global.history.push(proxy_entry(2, "app.test", "Repeater", "rep_jwt", "rep_sid"));
        app.global.history.push(proxy_entry(3, "other.test", "Proxy", "other_jwt", "other_sid"));
        app.global.history.push(proxy_entry(4, "app.test", "Proxy", "live_jwt", "live_sid"));
        sync_proxy_session(&mut app);

        let mgr = app.session.lock().unwrap();
        assert_eq!(mgr.cookie_jar.entries.len(), 1);
        assert_eq!(mgr.cookie_jar.entries[0].value, "live_sid");
        assert_eq!(mgr.vars.get("jwt").map(String::as_str), Some("live_jwt"));
    }
}
