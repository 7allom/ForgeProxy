use super::*;

#[cfg(test)]
#[allow(clippy::module_inception)]
mod tests {
    use super::*;
    use crate::events::MAX_EVENTS;
    use crate::upstream::client_config_with;
    use crate::test_utils::assert_table;

    fn shared() -> Shared {
        Shared {
            history: crate::store::Store::temporary(),
            next_id: Arc::new(Mutex::new(0)),
            capture_paused: Arc::new(AtomicBool::new(false)),
            entry_limit: Arc::new(std::sync::atomic::AtomicUsize::new(crate::rules::MAX_RECORDED_REQUESTS)),
            pause_when_full: Arc::new(AtomicBool::new(false)),
            intercept: Arc::new(AtomicBool::new(false)),
            held: Arc::new(Mutex::new(Vec::new())),
            events: Arc::new(Mutex::new(Default::default())),
            running: Arc::new(AtomicBool::new(false)),
            stop: Arc::new(AtomicBool::new(false)),
            config: Arc::new(RwLock::new(Arc::new(ProxyConfig {
                // strict in tests, so certificate failures stay visible (the app's default is off)
                verify_upstream_tls: true,
                ..ProxyConfig::default()
            }))),
            tls: Arc::new(Mutex::new(None)),
            upstream_tls: upstream_client_config(),
            ws_messages: Arc::new(Mutex::new(Vec::new())),
            ws_next_id: Arc::new(Mutex::new(0)),
            ws_live: Arc::new(Mutex::new(Vec::new())),
            on_activity: None,
        }
    }

    #[test]
    fn interception_decision_matrix() {
        struct HoldCase {
            name: &'static str,
            intercept: bool,
            use_rules: bool,
            skip_ext: Vec<&'static str>,
            only_in_scope: bool,
            scope_include: Vec<&'static str>,
            path: &'static str,
            url: &'static str,
            expected_hold: bool,
        }

        let default_skip: Vec<&'static str> = vec!["png", "js", "css"];
        let cases = [
            HoldCase {
                name: "master intercept off never holds",
                intercept: false,
                use_rules: true,
                skip_ext: default_skip.clone(),
                only_in_scope: false,
                scope_include: vec![],
                path: "/api/login",
                url: "http://shop.test/api/login",
                expected_hold: false,
            },
            HoldCase {
                name: "intercept on holds standard API endpoint",
                intercept: true,
                use_rules: true,
                skip_ext: default_skip.clone(),
                only_in_scope: false,
                scope_include: vec![],
                path: "/api/login",
                url: "http://shop.test/api/login",
                expected_hold: true,
            },
            HoldCase {
                name: "intercept on with use_rules true skips static .png extension",
                intercept: true,
                use_rules: true,
                skip_ext: default_skip.clone(),
                only_in_scope: false,
                scope_include: vec![],
                path: "/logo.png",
                url: "http://shop.test/logo.png",
                expected_hold: false,
            },
            HoldCase {
                name: "intercept on with use_rules false holds static .png extension",
                intercept: true,
                use_rules: false,
                skip_ext: default_skip.clone(),
                only_in_scope: false,
                scope_include: vec![],
                path: "/logo.png",
                url: "http://shop.test/logo.png",
                expected_hold: true,
            },
            HoldCase {
                name: "custom skip list skips .json and holds .png",
                intercept: true,
                use_rules: true,
                skip_ext: vec!["json"],
                only_in_scope: false,
                scope_include: vec![],
                path: "/data.json",
                url: "http://shop.test/data.json",
                expected_hold: false,
            },
            HoldCase {
                name: "custom skip list without png holds .png",
                intercept: true,
                use_rules: true,
                skip_ext: vec!["json"],
                only_in_scope: false,
                scope_include: vec![],
                path: "/logo.png",
                url: "http://shop.test/logo.png",
                expected_hold: true,
            },
            HoldCase {
                name: "only_in_scope holds matching in-scope URL",
                intercept: true,
                use_rules: true,
                skip_ext: default_skip.clone(),
                only_in_scope: true,
                scope_include: vec!["http://shop.test/in"],
                path: "/in/page",
                url: "http://shop.test/in/page",
                expected_hold: true,
            },
            HoldCase {
                name: "only_in_scope forwards out-of-scope URL without holding",
                intercept: true,
                use_rules: true,
                skip_ext: default_skip.clone(),
                only_in_scope: true,
                scope_include: vec!["http://shop.test/in"],
                path: "/out",
                url: "http://shop.test/out",
                expected_hold: false,
            },
            HoldCase {
                name: "only_in_scope disabled holds out-of-scope URL",
                intercept: true,
                use_rules: true,
                skip_ext: default_skip.clone(),
                only_in_scope: false,
                scope_include: vec!["http://shop.test/in"],
                path: "/out",
                url: "http://shop.test/out",
                expected_hold: true,
            },
            HoldCase {
                name: "only_in_scope with empty scope holds everything",
                intercept: true,
                use_rules: true,
                skip_ext: default_skip.clone(),
                only_in_scope: true,
                scope_include: vec![],
                path: "/anything",
                url: "http://shop.test/anything",
                expected_hold: true,
            },
        ];

        assert_table!(cases, |case| {
            let sh = shared();
            sh.intercept.store(case.intercept, Ordering::SeqCst);
            sh.update_config(|c| {
                c.use_rules = case.use_rules;
                c.skip_extensions = case.skip_ext.iter().map(|s| s.to_string()).collect();
                c.intercept_only_in_scope = case.only_in_scope;
                for rule in &case.scope_include {
                    c.scope.include.push(crate::scope::ScopeRule::new(*rule));
                }
            });
            assert_eq!(
                should_hold(&sh, case.path, case.url),
                case.expected_hold,
                "case '{}'",
                case.name
            );
        });
    }

    /// One-shot upstream server that echoes the request line back in the body.
    fn upstream() -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in l.incoming().take(2) {
                let mut s = s.unwrap();
                let mut r = BufReader::new(s.try_clone().unwrap());
                let head = read_head(&mut r).unwrap_or_default();
                let first = head.lines().next().unwrap_or("").to_string();
                let body = format!("got {first}");
                let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nSet-Cookie: a=1\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes());
            }
        });
        port
    }

    fn free_port() -> u16 {
        TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    fn through_proxy(proxy_port: u16, target: &str) -> String {
        let mut c = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
        c.write_all(format!("GET {target} HTTP/1.1\r\nHost: x\r\nProxy-Connection: keep-alive\r\n\r\n").as_bytes()).unwrap();
        let mut out = String::new();
        let _ = c.read_to_string(&mut out);
        out
    }

    #[test]
    fn forwards_and_records_traffic() {
        let up = upstream();
        let sh = shared();
        sh.update_config(|c| c.rules.push(crate::rewrite::Rule {
            enabled: true, case_sensitive: true, kind: crate::rewrite::RuleType::ResponseHeader, regex: true,
            match_text: "^Set-Cookie.*$".into(), replace_text: String::new(), comment: String::new(),
            ..Default::default()
        }));
        let pp = free_port();
        start(sh.clone(), format!("127.0.0.1:{pp}")).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let resp = through_proxy(pp, &format!("http://127.0.0.1:{up}/hello?x=1"));
        assert!(resp.contains("got GET /hello?x=1 HTTP/1.1"), "{resp}");
        assert!(!resp.contains("Set-Cookie"), "response rule should remove the cookie header");
        let h = sh.history.entries();
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].status, "200 OK");
        assert_eq!(h[0].path, "/hello?x=1");
        assert!(!h[0].request.text().to_ascii_lowercase().contains("proxy-connection"));
        sh.stop.store(true, Ordering::SeqCst);
    }

    /// Logger's capture switch holds for the proxy as it does for the tools: while it is on,
    /// traffic is forwarded exactly as before and none of it is recorded. `upstream` answers
    /// two requests, which is one paused and one recorded.
    #[test]
    fn paused_capture_forwards_traffic_without_recording_it() {
        let up = upstream();
        let sh = shared();
        sh.capture_paused.store(true, Ordering::SeqCst);
        let pp = free_port();
        start(sh.clone(), format!("127.0.0.1:{pp}")).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let resp = through_proxy(pp, &format!("http://127.0.0.1:{up}/while-paused"));
        assert!(resp.contains("got GET /while-paused HTTP/1.1"), "the browser still got its response: {resp}");
        assert!(sh.history.entries().is_empty(), "and nothing was recorded");
        assert_eq!(*sh.next_id.lock().unwrap(), 0, "nor was an entry id spent");

        sh.capture_paused.store(false, Ordering::SeqCst);
        let resp = through_proxy(pp, &format!("http://127.0.0.1:{up}/after-resuming"));
        assert!(resp.contains("got GET /after-resuming HTTP/1.1"), "{resp}");
        let h = sh.history.entries();
        assert_eq!(h.len(), 1, "recording picked up again");
        assert_eq!(h[0].path, "/after-resuming");
        drop(h);
        sh.stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn intercept_holds_then_forwards_edited_request() {
        let up = upstream();
        let sh = shared();
        sh.intercept.store(true, Ordering::SeqCst);
        let pp = free_port();
        start(sh.clone(), format!("127.0.0.1:{pp}")).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let target = format!("http://127.0.0.1:{up}/original");
        let t = std::thread::spawn(move || through_proxy(pp, &target));
        let mut waited = 0;
        while sh.held.lock().unwrap().is_empty() && waited < 200 {
            std::thread::sleep(Duration::from_millis(20));
            waited += 1;
        }
        let h = sh.held.lock().unwrap().remove(0);
        assert_eq!(h.url, format!("http://127.0.0.1:{up}/original"));
        let edited = h.raw.replace("/original", "/edited");
        h.reply.send(Decision::Forward(edited)).unwrap();
        let resp = t.join().unwrap();
        assert!(resp.contains("got GET /edited HTTP/1.1"), "{resp}");
        sh.stop.store(true, Ordering::SeqCst);
    }

    /// An upstream that keeps the whole request it was sent, head and body, so a test can see
    /// exactly what the proxy put on the wire.
    fn recording_upstream() -> (u16, Arc<Mutex<String>>) {
        let seen = Arc::new(Mutex::new(String::new()));
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let out = seen.clone();
        std::thread::spawn(move || {
            for s in l.incoming().take(2) {
                let mut s = s.unwrap();
                let mut r = BufReader::new(s.try_clone().unwrap());
                let head = read_head(&mut r).unwrap_or_default();
                let len: usize = header(&head, "content-length").and_then(|v| v.trim().parse().ok()).unwrap_or(0);
                let mut body = vec![0u8; len];
                let _ = r.read_exact(&mut body);
                *out.lock().unwrap_or_else(|e| e.into_inner()) = format!("{head}\n{}", String::from_utf8_lossy(&body));
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok");
            }
        });
        (port, seen)
    }

    /// Hold `request` for Intercept, hand `edit` the held text and forward what it returns.
    /// Gives back the recorded history entry.
    fn forward_edited(request: impl FnOnce(u16, u16) -> std::thread::JoinHandle<String>, edit: impl FnOnce(String) -> String, up: u16) -> HttpEntry {
        let sh = shared();
        sh.intercept.store(true, Ordering::SeqCst);
        let pp = free_port();
        start(sh.clone(), format!("127.0.0.1:{pp}")).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let t = request(pp, up);
        assert!(gets_held(&sh), "the request was held");
        let h = sh.held.lock().unwrap().remove(0);
        h.reply.send(Decision::Forward(edit(h.raw))).unwrap();
        let _ = t.join().unwrap();
        sh.stop.store(true, Ordering::SeqCst);
        let entry = sh.history.entries().into_iter().next();
        entry.expect("the forwarded request was recorded")
    }

    /// A request rewritten while it was held is recorded as it was sent, not as it arrived:
    /// the history table, the site map and the entry's URL all follow the edited request line
    /// and Host header. Before this, a request tampered into `/admin` still read `/original`.
    #[test]
    fn forwarding_an_edited_request_records_its_new_method_path_and_host() {
        let up = upstream();
        let entry = forward_edited(
            |pp, up| send_async(pp, up, "/original"),
            |raw| raw.replace("GET /original HTTP/1.1", "DELETE /admin/users/7?force=1 HTTP/1.1").replace("Host: x", "Host: shop.internal:8080"),
            up,
        );
        assert_eq!(entry.method, "DELETE", "the method the table shows");
        assert_eq!(entry.path, "/admin/users/7?force=1", "the path the table shows");
        assert_eq!(entry.host, "shop.internal", "the host the table and the site map group it under");
        assert_eq!(entry.url, "http://shop.internal:8080/admin/users/7?force=1", "and the URL built from both");
    }

    /// An edited body goes upstream with a Content-Length that matches it, and the request
    /// kept in history says the same thing rather than the length the browser first sent.
    #[test]
    fn forwarding_an_edited_body_corrects_content_length_on_the_wire_and_in_history() {
        let (up, seen) = recording_upstream();
        let longer = "the body this request was edited to carry";
        let entry = forward_edited(
            |pp, up| {
                let target = format!("http://127.0.0.1:{up}/pay");
                let body = "short".to_string();
                std::thread::spawn(move || post_through_proxy(pp, &target, &body))
            },
            |raw| raw.replace("short", longer),
            up,
        );
        let want = format!("Content-Length: {}", longer.len());
        let sent = seen.lock().unwrap().clone();
        assert!(sent.contains(&want), "the wire carries the corrected length: {sent:?}");
        assert!(sent.ends_with(longer), "and the edited body in full: {sent:?}");
        assert!(entry.request.text().contains(&want), "history agrees with it: {:?}", entry.request);
        assert!(entry.request.text().ends_with(longer), "and keeps the edited body: {:?}", entry.request);
    }

    /// POST `body` to `target` through the proxy on another thread.
    fn post_through_proxy(proxy_port: u16, target: &str, body: &str) -> String {
        let mut c = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
        let head = format!("POST {target} HTTP/1.1\r\nHost: x\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n", body.len());
        c.write_all(head.as_bytes()).unwrap();
        c.write_all(body.as_bytes()).unwrap();
        let mut out = String::new();
        let _ = c.read_to_string(&mut out);
        out
    }

    /// A recorded response has to be a message: head, blank line, body. Everything that reads
    /// one back finds the body by that blank line -- the Pretty view, the Inspector's body
    /// parameters, the Sequencer's token extraction -- so a response recorded without it reads
    /// as one long head with no body at all, and Pretty leaves it exactly as it found it.
    #[test]
    fn a_recorded_response_keeps_the_blank_line_before_its_body() {
        let body = r#"{"order":8821,"items":[{"sku":"A-1"}]}"#;
        let up = json_upstream(body);
        let sh = shared();
        let pp = free_port();
        start(sh.clone(), format!("127.0.0.1:{pp}")).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let _ = through_proxy(pp, &format!("http://127.0.0.1:{up}/v1/orders"));
        let entry = sh.history.entries().first().cloned().expect("the exchange was recorded");
        sh.stop.store(true, Ordering::SeqCst);

        let response = entry.response.text();
        let (head, found) = response.split_once("\n\n").expect("head and body are separated");
        assert!(head.starts_with("HTTP/1.1 200 OK"), "the head is the response head: {head:?}");
        assert_eq!(found, body, "and the body is the body");
        // body is valid JSON so Pretty can parse and indent it
        let parsed: serde_json::Value = serde_json::from_str(found).expect("recorded body is valid JSON");
        assert_eq!(parsed["order"], 8821);
        // the request side has always been a whole message; it stays one
        assert!(entry.request.text().contains("\n\n"), "the request too: {:?}", entry.request);
    }

    /// An upstream that answers every request with the same JSON body.
    fn json_upstream(body: &'static str) -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in l.incoming().take(2) {
                let mut s = s.unwrap();
                let mut r = BufReader::new(s.try_clone().unwrap());
                let _ = read_head(&mut r);
                let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes());
            }
        });
        port
    }

    /// A "Request first line" rule rewrites the line that goes upstream, and the history row
    /// and site map follow it: the entry's method, path and URL are re-read from the request
    /// as the rule left it, not as the browser sent it.
    #[test]
    fn a_first_line_rule_rewrites_the_wire_and_the_recorded_metadata() {
        let (up, seen) = recording_upstream();
        let sh = shared();
        sh.update_config(|c| c.rules.push(crate::rewrite::Rule {
            enabled: true, case_sensitive: true, kind: crate::rewrite::RuleType::RequestFirstLine,
            regex: true, match_text: "^GET /api/v1/".into(), replace_text: "POST /api/v2/".into(),
            comment: String::new(),
            ..Default::default()
        }));
        let pp = free_port();
        start(sh.clone(), format!("127.0.0.1:{pp}")).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let _ = through_proxy(pp, &format!("http://127.0.0.1:{up}/api/v1/users?page=2"));
        let entry = sh.history.entries().first().cloned().expect("the exchange was recorded");
        sh.stop.store(true, Ordering::SeqCst);

        let sent = seen.lock().unwrap().clone();
        assert!(sent.starts_with("POST /api/v2/users?page=2 HTTP/1.1"), "the wire carries the rewritten line: {sent:?}");
        // `through_proxy` sends "Host: x"; the rule had no business touching it
        assert!(sent.contains("\r\nHost: x\r\n"), "and the headers it always had: {sent:?}");
        assert_eq!(entry.method, "POST", "the table shows the method the rule produced");
        assert_eq!(entry.path, "/api/v2/users?page=2", "and the path");
        assert_eq!(entry.url, format!("http://127.0.0.1:{up}/api/v2/users?page=2"), "and the URL built from it");
        assert!(entry.request.text().starts_with("POST /api/v2/users?page=2 HTTP/1.1"), "as does the request kept with it");
    }

    /// Send `path` through the proxy on another thread; returns its join handle.
    fn send_async(pp: u16, up: u16, path: &str) -> std::thread::JoinHandle<String> {
        let target = format!("http://127.0.0.1:{up}{path}");
        std::thread::spawn(move || through_proxy(pp, &target))
    }

    /// Wait up to ~1s for a request to be held; true if one was.
    fn gets_held(sh: &Shared) -> bool {
        for _ in 0..50 {
            if !sh.held.lock().unwrap().is_empty() { return true; }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }

    fn intercepting_proxy(only_in_scope: bool, include: Option<String>) -> (Shared, u16) {
        let sh = shared();
        sh.intercept.store(true, Ordering::SeqCst);
        sh.update_config(|c| {
            c.intercept_only_in_scope = only_in_scope;
            if let Some(prefix) = include {
                c.scope.include.push(crate::scope::ScopeRule::new(prefix));
            }
        });
        let pp = free_port();
        start(sh.clone(), format!("127.0.0.1:{pp}")).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        (sh, pp)
    }

    #[test]
    fn only_in_scope_holds_in_scope_and_forwards_the_rest() {
        let up = upstream();
        let (sh, pp) = intercepting_proxy(true, Some(format!("http://127.0.0.1:{}/in", up)));
        // out of scope: answered without being held, and still recorded
        let out = send_async(pp, up, "/out");
        assert!(!gets_held(&sh), "an out-of-scope request must not be held");
        assert!(out.join().unwrap().contains("got GET /out HTTP/1.1"));
        // in scope: held until forwarded
        let inside = send_async(pp, up, "/in/page");
        assert!(gets_held(&sh), "an in-scope request is held");
        let h = sh.held.lock().unwrap().remove(0);
        assert!(h.raw.starts_with("GET /in/page HTTP/1.1"));
        h.reply.send(Decision::Forward(h.raw.clone())).unwrap();
        assert!(inside.join().unwrap().contains("got GET /in/page HTTP/1.1"));
        let paths: Vec<String> = sh.history.entries().iter().map(|e| e.path.clone()).collect();
        assert_eq!(paths, ["/out", "/in/page"]);
        sh.stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn without_only_in_scope_everything_is_held() {
        let up = upstream();
        let (sh, pp) = intercepting_proxy(false, Some(format!("http://127.0.0.1:{}/in", up)));
        let out = send_async(pp, up, "/out");
        assert!(gets_held(&sh), "out of scope, but the switch is off: held");
        let h = sh.held.lock().unwrap().remove(0);
        h.reply.send(Decision::Forward(h.raw.clone())).unwrap();
        assert!(out.join().unwrap().contains("got GET /out"));
        sh.stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn only_in_scope_with_an_empty_scope_holds_everything() {
        let up = upstream();
        let (sh, pp) = intercepting_proxy(true, None);
        let any = send_async(pp, up, "/anything");
        assert!(gets_held(&sh), "an empty scope includes everything");
        let h = sh.held.lock().unwrap().remove(0);
        h.reply.send(Decision::Drop).unwrap();
        assert!(any.join().unwrap().starts_with("HTTP/1.1 403"));
        sh.stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn interception_rules_switch() {
        let up = upstream();
        let sh = shared();
        sh.intercept.store(true, Ordering::SeqCst);
        let pp = free_port();
        start(sh.clone(), format!("127.0.0.1:{pp}")).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        // rules on: an image passes straight through
        let resp = through_proxy(pp, &format!("http://127.0.0.1:{up}/logo.png"));
        assert!(resp.contains("got GET /logo.png"), "{resp}");
        assert!(sh.held.lock().unwrap().is_empty());
        // rules off: the same request is held
        sh.update_config(|c| c.use_rules = false);
        let target = format!("http://127.0.0.1:{up}/logo.png");
        let t = std::thread::spawn(move || through_proxy(pp, &target));
        let mut waited = 0;
        while sh.held.lock().unwrap().is_empty() && waited < 200 {
            std::thread::sleep(Duration::from_millis(20));
            waited += 1;
        }
        let h = sh.held.lock().unwrap().remove(0);
        h.reply.send(Decision::Forward(h.raw.clone())).unwrap();
        assert!(t.join().unwrap().contains("got GET /logo.png"));
        sh.stop.store(true, Ordering::SeqCst);
    }

    /// Upstream that answers with the Content-Length header it received.
    fn length_echo() -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in l.incoming().take(2) {
                let mut s = s.unwrap();
                let mut r = BufReader::new(s.try_clone().unwrap());
                let head = read_head(&mut r).unwrap_or_default();
                let body = format!("len={}", header(&head, "content-length").unwrap_or("none"));
                let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes());
            }
        });
        port
    }

    #[test]
    fn content_length_switch() {
        let up = length_echo();
        let sh = shared();
        sh.intercept.store(true, Ordering::SeqCst);
        sh.update_config(|c| c.use_rules = false);
        let pp = free_port();
        start(sh.clone(), format!("127.0.0.1:{pp}")).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        // the held request's body is edited from "ab" to "abcd" while its header still says 2
        let send = |sh: &Shared| {
            let target = format!("http://127.0.0.1:{up}/p");
            let t = std::thread::spawn(move || {
                let mut c = TcpStream::connect(("127.0.0.1", pp)).unwrap();
                c.write_all(format!("POST {target} HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\nab").as_bytes()).unwrap();
                let mut out = String::new();
                let _ = c.read_to_string(&mut out);
                out
            });
            let mut waited = 0;
            while sh.held.lock().unwrap().is_empty() && waited < 200 {
                std::thread::sleep(Duration::from_millis(20));
                waited += 1;
            }
            let h = sh.held.lock().unwrap().remove(0);
            let edited = h.raw.replace("\n\nab", "\n\nabcd");
            h.reply.send(Decision::Forward(edited)).unwrap();
            t.join().unwrap()
        };
        assert!(send(&sh).contains("len=4"), "on: recalculated from the edited body");
        sh.update_config(|c| c.fix_length = false);
        assert!(send(&sh).contains("len=2"), "off: the header goes out as written");
        sh.stop.store(true, Ordering::SeqCst);
    }

    /// Send `head` through the proxy and return what came back.
    fn raw_through(proxy_port: u16, head: &str) -> String {
        let mut c = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        c.write_all(head.as_bytes()).unwrap();
        let mut buf = [0u8; 256];
        let n = c.read(&mut buf).unwrap_or(0);
        String::from_utf8_lossy(&buf[..n]).into_owned()
    }

    #[test]
    fn connect_tunnels_record_their_200() {
        let target = TcpListener::bind("127.0.0.1:0").unwrap();
        let tport = target.local_addr().unwrap().port();
        let sh = shared();
        let pp = free_port();
        start(sh.clone(), format!("127.0.0.1:{pp}")).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let reply = raw_through(pp, &format!("CONNECT 127.0.0.1:{tport} HTTP/1.1\r\nHost: 127.0.0.1:{tport}\r\n\r\n"));
        assert!(reply.starts_with("HTTP/1.1 200 Connection established"), "{reply}");
        let mut waited = 0;
        while sh.history.entries().is_empty() && waited < 100 {
            std::thread::sleep(Duration::from_millis(20));
            waited += 1;
        }
        let h = sh.history.entries();
        assert_eq!(h[0].method, "CONNECT");
        assert_eq!(h[0].status, "200 (Tunnel)");
        assert_eq!(h[0].status_code(), Some(200));
        drop(h);
        drop(target);
        sh.stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn failed_connections_record_no_status() {
        let dead = free_port(); // nothing listens here
        let sh = shared();
        let pp = free_port();
        start(sh.clone(), format!("127.0.0.1:{pp}")).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        // the browser still gets a 502 from the proxy...
        let reply = raw_through(pp, &format!("CONNECT 127.0.0.1:{dead} HTTP/1.1\r\nHost: 127.0.0.1:{dead}\r\n\r\n"));
        assert!(reply.starts_with("HTTP/1.1 502"), "{reply}");
        let resp = through_proxy(pp, &format!("http://127.0.0.1:{dead}/x"));
        assert!(resp.starts_with("HTTP/1.1 502"), "{resp}");
        // ...but history records that the target never answered
        let mut waited = 0;
        while sh.history.entries().len() < 2 && waited < 100 {
            std::thread::sleep(Duration::from_millis(20));
            waited += 1;
        }
        let h = sh.history.entries();
        assert_eq!(h.len(), 2);
        for e in h.iter() {
            assert_eq!(e.status, crate::http::CONNECTION_FAILED, "{} {}", e.method, e.url);
            assert_eq!(e.status_code(), None);
        }
        drop(h);
        sh.stop.store(true, Ordering::SeqCst);
    }

    // ---- HTTPS interception ----

    use crate::ca::{CertificateAuthority, TlsConfigCache};

    /// A local HTTPS server (certificate for 127.0.0.1 from `ca`) answering each request
    /// with "got <request line>" and closing, without Content-Length: the proxy must frame it.
    fn mock_https(ca: Arc<CertificateAuthority>, connections: usize) -> u16 {
        mock_https_with(ca, connections, false)
    }

    /// `mock_https`, optionally answering with a chunked body.
    fn mock_https_with(ca: Arc<CertificateAuthority>, connections: usize, chunked: bool) -> u16 {
        let cfg = TlsConfigCache::new(ca).get_server_config("127.0.0.1").unwrap();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in l.incoming().take(connections) {
                let Ok(s) = s else { continue };
                let conn = rustls::ServerConnection::new(cfg.clone()).unwrap();
                let mut io = BufReader::new(rustls::StreamOwned::new(conn, s));
                let Some(head) = read_head(&mut io) else { continue };
                let len: usize = header(&head, "content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
                let mut body = vec![0u8; len];
                let _ = io.read_exact(&mut body);
                let first = head.lines().next().unwrap_or("").to_string();
                let reply = format!("got {first} body={}", String::from_utf8_lossy(&body));
                let tls = io.get_mut();
                let resp = if chunked {
                    let (a, b) = reply.split_at(reply.len() / 2);
                    format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x};ext=1\r\n{a}\r\n{:x}\r\n{b}\r\n0\r\n\r\n", a.len(), b.len())
                } else {
                    format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n{reply}")
                };
                let _ = tls.write_all(resp.as_bytes());
                tls.conn.send_close_notify();
                let _ = tls.flush();
            }
        });
        port
    }

    /// CONNECT through the proxy, then TLS as `name` with a client trusting only `root`.
    fn https_client(proxy_port: u16, target: &str, name: &str, root: &CertificateAuthority) -> Result<rustls::StreamOwned<rustls::ClientConnection, TcpStream>, String> {
        let mut c = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        c.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes()).unwrap();
        // read exactly the CONNECT reply, byte by byte, so no TLS bytes are swallowed
        let mut reply = Vec::new();
        let mut b = [0u8; 1];
        while !reply.ends_with(b"\r\n\r\n") {
            if c.read(&mut b).unwrap_or(0) == 0 { return Err("proxy closed".into()); }
            reply.push(b[0]);
        }
        assert!(reply.starts_with(b"HTTP/1.1 200 Connection established"), "{}", String::from_utf8_lossy(&reply));
        let mut roots = rustls::RootCertStore::empty();
        roots.add(rustls_pki_types::CertificateDer::from(root.ca_cert_der.clone())).unwrap();
        let conn = rustls::ClientConnection::new(client_config_with(roots), rustls_pki_types::ServerName::try_from(name.to_string()).unwrap()).unwrap();
        let mut tls = rustls::StreamOwned::new(conn, c);
        while tls.conn.is_handshaking() {
            tls.conn.complete_io(&mut tls.sock).map_err(|e| e.to_string())?;
        }
        Ok(tls)
    }

    /// Send one request over `tls` and read one Content-Length-framed response.
    fn https_round_trip(tls: &mut BufReader<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>, req: &str) -> (String, String) {
        tls.get_mut().write_all(req.as_bytes()).unwrap();
        tls.get_mut().flush().unwrap();
        let head = read_head(tls).expect("response head");
        let len: usize = header(&head, "content-length").and_then(|v| v.parse().ok()).expect("framed with Content-Length");
        let mut body = vec![0u8; len];
        tls.read_exact(&mut body).unwrap();
        (head, String::from_utf8(body).unwrap())
    }

    fn wait_for(cond: impl Fn() -> bool) {
        for _ in 0..250 {
            if cond() { return; }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("timed out");
    }

    /// A proxy that intercepts HTTPS with `ca`, trusting `upstream_root` for real servers.
    fn mitm_proxy(ca: Arc<CertificateAuthority>, upstream_root: Option<&CertificateAuthority>) -> (Shared, u16) {
        let mut sh = shared();
        sh.update_config(|c| c.decrypt_https = true);
        *sh.tls.lock().unwrap() = Some(Arc::new(TlsConfigCache::new(ca)));
        if let Some(root) = upstream_root {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(rustls_pki_types::CertificateDer::from(root.ca_cert_der.clone())).unwrap();
            sh.upstream_tls = client_config_with(roots);
        }
        let pp = free_port();
        start(sh.clone(), format!("127.0.0.1:{pp}")).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        (sh, pp)
    }

    /// A WebSocket target that speaks TLS: the same mock, behind a certificate.
    fn ws_target_https(ca: Arc<CertificateAuthority>) -> (u16, std::sync::mpsc::Receiver<Vec<u8>>) {
        let cfg = TlsConfigCache::new(ca).get_server_config("127.0.0.1").unwrap();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let Some(Ok(s)) = l.incoming().next() else { return };
            let Ok(conn) = rustls::ServerConnection::new(cfg) else { return };
            let mut io = BufReader::new(rustls::StreamOwned::new(conn, s));
            let Some(head) = read_head(&mut io) else { return };
            let _ = tx.send(head.clone().into_bytes());
            let key = head
                .lines()
                .find_map(|l| l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case("sec-websocket-key")))
                .map(|(_, v)| v.trim().to_string())
                .unwrap_or_default();
            let accept = crate::websocket::accept_key(&key);
            let tls = io.get_mut();
            let _ = tls.write_all(
                format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").as_bytes(),
            );
            let _ = tls.write_all(&ws_frame(0x1, b"over tls", None));
            let _ = tls.flush();
            let mut buf = [0u8; 1024];
            loop {
                match io.get_mut().read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tx.send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        (port, rx)
    }

    /// The same upgrade, inside a decrypted tunnel. A TLS connection cannot be split between
    /// two threads, so this is the path the relay's one-thread design exists for.
    #[test]
    fn a_websocket_upgrade_inside_a_decrypted_tunnel_is_relayed_and_recorded() {
        let proxy_ca = Arc::new(CertificateAuthority::generate().unwrap());
        let server_ca = Arc::new(CertificateAuthority::generate().unwrap());
        let (target, received) = ws_target_https(server_ca.clone());
        let (sh, pp) = mitm_proxy(proxy_ca.clone(), Some(&server_ca));

        let mut tls = https_client(pp, &format!("127.0.0.1:{target}"), "127.0.0.1", &proxy_ca).expect("tunnel");
        tls.write_all(
            format!(
                "GET /socket HTTP/1.1\r\nHost: 127.0.0.1:{target}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n                 Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
        tls.flush().unwrap();

        let mut head = Vec::new();
        let mut one = [0u8; 1];
        while tls.read_exact(&mut one).is_ok() {
            head.push(one[0]);
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 101"), "{:?}", String::from_utf8_lossy(&head));

        let mut buf = [0u8; 64];
        let n = tls.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], ws_frame(0x1, b"over tls", None).as_slice(), "the target's frame came through the tunnel byte for byte");

        let client_frame = ws_frame(0x1, b"browser inside tls", Some([4, 3, 2, 1]));
        tls.write_all(&client_frame).unwrap();
        tls.flush().unwrap();
        let _handshake = received.recv_timeout(Duration::from_secs(5)).unwrap();
        let got = received.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(got, client_frame, "and the browser's went the other way, mask and all");

        wait_for(|| sh.ws_messages.lock().unwrap().len() >= 2);
        let payloads: Vec<String> = sh.ws_messages.lock().unwrap().iter().map(|m| m.payload.clone()).collect();
        assert!(payloads.contains(&"over tls".to_string()), "{payloads:?}");
        assert!(payloads.contains(&"browser inside tls".to_string()), "{payloads:?}");
        let hist = sh.history.entries().clone();
        assert!(hist.iter().any(|e| e.status.starts_with("101") && e.url.starts_with("https://")), "recorded as an https handshake");
        sh.stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn https_is_decrypted_forwarded_and_recorded() {
        let proxy_ca = Arc::new(CertificateAuthority::generate().unwrap());
        let server_ca = Arc::new(CertificateAuthority::generate().unwrap());
        let up = mock_https(server_ca.clone(), 2);
        let (sh, pp) = mitm_proxy(proxy_ca.clone(), Some(&server_ca));
        // a request rule: add a header to every request
        sh.update_config(|c| c.rules.push(crate::rewrite::Rule {
            enabled: true, case_sensitive: true, kind: crate::rewrite::RuleType::RequestHeader, regex: false,
            match_text: String::new(), replace_text: "X-Forge: yes".into(), comment: String::new(),
            ..Default::default()
        }));
        let tls = https_client(pp, &format!("127.0.0.1:{up}"), "127.0.0.1", &proxy_ca).expect("client trusts the proxy's certificate");
        let mut io = BufReader::new(tls);
        // two requests on one connection (keep-alive through the proxy)
        let (h1, b1) = https_round_trip(&mut io, &format!("GET /one?x=1 HTTP/1.1\r\nHost: 127.0.0.1:{up}\r\n\r\n"));
        assert!(h1.starts_with("HTTP/1.1 200 OK"), "{h1}");
        assert!(h1.to_ascii_lowercase().contains("connection: keep-alive"));
        assert_eq!(b1, "got GET /one?x=1 HTTP/1.1 body=");
        let (_, b2) = https_round_trip(&mut io, &format!("POST /two HTTP/1.1\r\nHost: 127.0.0.1:{up}\r\nContent-Length: 5\r\n\r\nhello"));
        assert_eq!(b2, "got POST /two HTTP/1.1 body=hello");
        wait_for(|| sh.history.entries().len() == 2);
        let h = sh.history.entries();
        assert_eq!(h[0].url, format!("https://127.0.0.1:{up}/one?x=1"));
        assert_eq!((h[0].method.as_str(), h[0].status.as_str(), h[0].mime.as_str()), ("GET", "200 OK", "text/plain"));
        assert_eq!(h[1].url, format!("https://127.0.0.1:{up}/two"));
        assert_eq!(h[1].length, b2.len());
        assert!(h[1].request.text().contains("hello"), "decrypted body recorded");
        assert!(h[0].request.text().contains("X-Forge: yes"), "request rules apply to HTTPS too");
        assert!(h.iter().all(|e| e.method != "CONNECT"), "no opaque tunnel entry");
        drop(h);
        sh.stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn chunked_https_responses_are_dechunked() {
        let proxy_ca = Arc::new(CertificateAuthority::generate().unwrap());
        let server_ca = Arc::new(CertificateAuthority::generate().unwrap());
        let up = mock_https_with(server_ca.clone(), 2, true);
        let (sh, pp) = mitm_proxy(proxy_ca.clone(), Some(&server_ca));
        let mut io = BufReader::new(https_client(pp, &format!("127.0.0.1:{up}"), "127.0.0.1", &proxy_ca).unwrap());
        // two requests on the kept-alive connection: each answer is framed by Content-Length
        for path in ["/a", "/b"] {
            let (head, body) = https_round_trip(&mut io, &format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"));
            assert!(!head.to_ascii_lowercase().contains("transfer-encoding"), "{head}");
            assert_eq!(body, format!("got GET {path} HTTP/1.1 body="));
        }
        wait_for(|| sh.history.entries().len() == 2);
        let h = sh.history.entries();
        assert!(h[0].response.text().ends_with("got GET /a HTTP/1.1 body="), "history keeps the plain body: {:?}", h[0].response);
        assert_eq!(h[0].length, "got GET /a HTTP/1.1 body=".len());
        drop(h);
        sh.stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn chunked_http_responses_are_dechunked() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let up = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Some(Ok(mut s)) = l.incoming().next() {
                let mut r = BufReader::new(s.try_clone().unwrap());
                let _ = read_head(&mut r);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n");
            }
        });
        let sh = shared();
        let pp = free_port();
        start(sh.clone(), format!("127.0.0.1:{pp}")).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let resp = through_proxy(pp, &format!("http://127.0.0.1:{up}/w"));
        assert!(resp.contains("Content-Length: 9\r\n") && resp.ends_with("\r\n\r\nWikipedia"), "{resp}");
        assert!(!resp.to_ascii_lowercase().contains("transfer-encoding"));
        wait_for(|| !sh.history.entries().is_empty());
        let h = sh.history.entries();
        assert_eq!(h[0].length, 9);
        assert!(h[0].response.text().ends_with("\nWikipedia"));
        drop(h);
        sh.stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn held_https_requests_show_their_https_url() {
        let proxy_ca = Arc::new(CertificateAuthority::generate().unwrap());
        let server_ca = Arc::new(CertificateAuthority::generate().unwrap());
        let up = mock_https(server_ca.clone(), 1);
        let (sh, pp) = mitm_proxy(proxy_ca.clone(), Some(&server_ca));
        sh.intercept.store(true, Ordering::SeqCst);
        let t = std::thread::spawn(move || {
            let mut io = BufReader::new(https_client(pp, &format!("127.0.0.1:{up}"), "127.0.0.1", &proxy_ca).unwrap());
            https_round_trip(&mut io, "GET /account?id=7 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").1
        });
        wait_for(|| !sh.held.lock().unwrap().is_empty());
        let h = sh.held.lock().unwrap().remove(0);
        assert_eq!(h.url, format!("https://127.0.0.1:{up}/account?id=7"), "the decrypted request's real scheme");
        h.reply.send(Decision::Forward(h.raw.clone())).unwrap();
        assert!(t.join().unwrap().starts_with("got GET /account?id=7"));
        // and on the default port the port is left out
        assert_eq!(Target { https: true, host: "shop.test".into(), port: 443 }.url("/cart"), "https://shop.test/cart");
        sh.stop.store(true, Ordering::SeqCst);
    }

    /// A response body of `n` bytes of a repeating pattern (so corruption would show).
    fn pattern(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn huge_responses_are_streamed_not_buffered() {
        let size = MAX_BUFFERED as usize + 8 * 1024 * 1024;
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let up = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Some(Ok(mut s)) = l.incoming().next() {
                let _ = read_head(&mut BufReader::new(s.try_clone().unwrap()));
                let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {size}\r\n\r\n").as_bytes());
                let _ = s.write_all(&pattern(size));
            }
        });
        let sh = shared();
        let pp = free_port();
        start(sh.clone(), format!("127.0.0.1:{pp}")).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let mut c = TcpStream::connect(("127.0.0.1", pp)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        c.write_all(format!("GET http://127.0.0.1:{up}/big HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes()).unwrap();
        let mut got = Vec::new();
        c.read_to_end(&mut got).unwrap();
        let split = got.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let head = String::from_utf8_lossy(&got[..split]).to_ascii_lowercase();
        assert!(head.contains(&format!("content-length: {size}")) && head.contains("connection: close"), "{head}");
        assert!(got[split..] == pattern(size)[..], "every byte arrives, in order");
        wait_for(|| !sh.history.entries().is_empty());
        let h = sh.history.entries();
        assert!(h[0].truncated);
        assert_eq!(h[0].length, size);
        let limit = sh.config().body_limit;
        assert!(h[0].response.text().contains("[Streamed to the client:") && h[0].response.bytes().len() < limit + 4096, "history keeps at most the body limit, and says it was streamed");
        drop(h);
        sh.stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn huge_https_response_ends_the_kept_alive_connection() {
        let size = MAX_BUFFERED as usize + 1024 * 1024;
        let proxy_ca = Arc::new(CertificateAuthority::generate().unwrap());
        let server_ca = Arc::new(CertificateAuthority::generate().unwrap());
        let cfg = TlsConfigCache::new(server_ca.clone()).get_server_config("127.0.0.1").unwrap();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let up = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Some(Ok(s)) = l.incoming().next() {
                let conn = rustls::ServerConnection::new(cfg).unwrap();
                let mut io = BufReader::new(rustls::StreamOwned::new(conn, s));
                let _ = read_head(&mut io);
                // close-delimited: no Content-Length
                let tls = io.get_mut();
                let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n");
                let _ = tls.write_all(&pattern(size));
                tls.conn.send_close_notify();
                let _ = tls.flush();
            }
        });
        let (sh, pp) = mitm_proxy(proxy_ca.clone(), Some(&server_ca));
        let mut tls = https_client(pp, &format!("127.0.0.1:{up}"), "127.0.0.1", &proxy_ca).unwrap();
        tls.sock.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        tls.write_all(b"GET /big HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").unwrap();
        let mut got = Vec::new();
        // the proxy ends the connection after the stream (with or without close_notify)
        let _ = tls.read_to_end(&mut got);
        let split = got.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        assert!(String::from_utf8_lossy(&got[..split]).to_ascii_lowercase().contains("connection: close"));
        assert_eq!(got.len() - split, size);
        assert!(got[split..] == pattern(size)[..]);
        wait_for(|| !sh.history.entries().is_empty());
        assert!(sh.history.entries()[0].truncated);
        sh.stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn untrusted_proxy_certificate_is_logged() {
        let proxy_ca = Arc::new(CertificateAuthority::generate().unwrap());
        let other = CertificateAuthority::generate().unwrap();
        let (sh, pp) = mitm_proxy(proxy_ca, None);
        // the client trusts a different root: it rejects the proxy's certificate
        assert!(https_client(pp, "127.0.0.1:9", "127.0.0.1", &other).is_err());
        wait_for(|| sh.events.lock().unwrap().iter().any(|e| e.level == Level::Error && e.message.contains("TLS handshake with the client failed")));
        assert!(sh.history.entries().is_empty());
        sh.stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn unverifiable_server_gets_502() {
        let proxy_ca = Arc::new(CertificateAuthority::generate().unwrap());
        let server_ca = Arc::new(CertificateAuthority::generate().unwrap());
        let up = mock_https(server_ca, 1);
        // the proxy verifies servers with the real web roots, which don't include server_ca
        let (sh, pp) = mitm_proxy(proxy_ca.clone(), None);
        let tls = https_client(pp, &format!("127.0.0.1:{up}"), "127.0.0.1", &proxy_ca).unwrap();
        let mut io = BufReader::new(tls);
        let (head, body) = https_round_trip(&mut io, "GET /x HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(head.starts_with("HTTP/1.1 502 Bad Gateway"), "{head}");
        assert!(body.contains("TLS connection to 127.0.0.1"), "{body}");
        wait_for(|| sh.history.entries().len() == 1);
        assert_eq!(sh.history.entries()[0].status, crate::http::CONNECTION_FAILED);
        assert!(sh.events.lock().unwrap().iter().any(|e| e.level == Level::Error && e.message.contains("TLS connection to")));
        sh.stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn https_passes_through_when_interception_is_off() {
        let target = TcpListener::bind("127.0.0.1:0").unwrap();
        let tport = target.local_addr().unwrap().port();
        let (sh, pp) = mitm_proxy(Arc::new(CertificateAuthority::generate().unwrap()), None);
        sh.update_config(|c| c.decrypt_https = false);
        let reply = raw_through(pp, &format!("CONNECT 127.0.0.1:{tport} HTTP/1.1\r\nHost: 127.0.0.1:{tport}\r\n\r\n"));
        assert!(reply.starts_with("HTTP/1.1 200 Connection established"));
        wait_for(|| !sh.history.entries().is_empty());
        assert_eq!(sh.history.entries()[0].status, "200 (Tunnel)");
        drop(target);
        sh.stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn connect_and_tunneling_matrix() {
        // 1. CONNECT Authority Extraction & Target URL Formatting Matrix
        struct AuthorityCase {
            name: &'static str,
            raw_authority: &'static str,
            https: bool,
            path: &'static str,
            expected_host: &'static str,
            expected_port: u16,
            expected_url: &'static str,
        }

        let auth_cases = [
            AuthorityCase {
                name: "explicit non-standard HTTPS port",
                raw_authority: "shop.test:8443",
                https: true,
                path: "/",
                expected_host: "shop.test",
                expected_port: 8443,
                expected_url: "https://shop.test:8443/",
            },
            AuthorityCase {
                name: "implicit default HTTPS port 443 omitted in URL",
                raw_authority: "shop.test",
                https: true,
                path: "/cart",
                expected_host: "shop.test",
                expected_port: 443,
                expected_url: "https://shop.test/cart",
            },
            AuthorityCase {
                name: "IPv6 authority with explicit port",
                raw_authority: "[::1]:9000",
                https: true,
                path: "/a",
                expected_host: "::1",
                expected_port: 9000,
                expected_url: "https://[::1]:9000/a",
            },
            AuthorityCase {
                name: "IPv6 authority on default HTTPS port 443",
                raw_authority: "[::1]:443",
                https: true,
                path: "/a",
                expected_host: "::1",
                expected_port: 443,
                expected_url: "https://[::1]/a",
            },
        ];

        assert_table!(auth_cases, |case| {
            let (host, port) = split_authority(case.raw_authority);
            assert_eq!(host, case.expected_host, "case '{}' host", case.name);
            assert_eq!(port, case.expected_port, "case '{}' port", case.name);
            let target = Target { https: case.https, host, port };
            assert_eq!(target.url(case.path), case.expected_url, "case '{}' url", case.name);
        });

        // 2. Absolute HTTP Target Splitting & Upstream Absolute-Form Rewriting Matrix
        let split_cases = [
            ("explicit port and query", "http://a.test:8000/x?y=1", Some(("a.test".into(), 8000u16, "/x?y=1".into()))),
            ("default port 80 and bare host", "http://a.test", Some(("a.test".into(), 80u16, "/".into()))),
            ("relative origin-form path returns None", "/relative", None),
        ];
        assert_table!(split_cases, |(name, input, expected)| {
            assert_eq!(split_target(input), expected, "{name}");
        });

        let abs_cases = [
            (
                "IPv4 target rewrites origin-form GET into absolute-form for upstream proxy",
                Target { https: false, host: "a.test".into(), port: 8081 },
                &b"GET /x?y=1 HTTP/1.1\r\nHost: a.test\r\n\r\n"[..],
                &b"GET http://a.test:8081/x?y=1 HTTP/1.1\r\nHost: a.test\r\n\r\n"[..],
            ),
            (
                "IPv6 target wraps host in brackets in absolute-form request line",
                Target { https: false, host: "::1".into(), port: 80 },
                &b"POST / HTTP/1.1\r\n\r\nbody"[..],
                &b"POST http://[::1]:80/ HTTP/1.1\r\n\r\nbody"[..],
            ),
        ];
        assert_table!(abs_cases, |(name, target, wire, expected)| {
            assert_eq!(absolute_form(wire, &target, None), expected, "{name}");
        });

        // 3. TLS Passthrough Host Matching Matrix
        let std_rules: Vec<String> = ["api.example.com", "*.pinned.test", ".bank.test", "  Mixed.Case.Test "]
            .iter()
            .map(|s| s.to_string())
            .collect();

        let passthrough_cases = [
            ("exact host match", "api.example.com", std_rules.clone(), true),
            ("case-insensitive host match", "API.Example.COM", std_rules.clone(), true),
            ("trailing DNS dot normalized", "api.example.com.", std_rules.clone(), true),
            ("trimmed mixed-case rule match", "mixed.case.test", std_rules.clone(), true),
            ("unlisted sibling subdomain does not match exact rule", "www.example.com", std_rules.clone(), false),
            ("parent apex domain does not match subdomain rule", "example.com", std_rules.clone(), false),
            ("prefix lookalike host does not match", "xapi.example.com", std_rules.clone(), false),
            ("single-level subdomain matches *.wildcard", "a.pinned.test", std_rules.clone(), true),
            ("multi-level nested subdomain matches *.wildcard", "deep.a.pinned.test", std_rules.clone(), true),
            ("subdomain matches leading-dot .bank.test rule", "x.bank.test", std_rules.clone(), true),
            ("bare domain does not match *.pinned.test", "pinned.test", std_rules.clone(), false),
            ("bare domain does not match .bank.test", "bank.test", std_rules.clone(), false),
            ("prefix lookalike does not match wildcard", "evilpinned.test", std_rules.clone(), false),
            ("suffix lookalike does not match wildcard", "pinned.test.evil", std_rules.clone(), false),
            ("IPv6 bracketed host matches unbracketed rule", "[::1]", vec!["::1".to_string()], true),
            ("degenerate empty or bare-wildcard rules never match", "a.test", vec!["".into(), "*.".into(), ".".into()], false),
            ("empty host never matches", "", std_rules.clone(), false),
            ("empty rule list never matches", "a.test", vec![], false),
        ];

        assert_table!(passthrough_cases, |(name, host, rules, expected)| {
            assert_eq!(should_passthrough_tls(host, &rules), expected, "{name}");
        });
    }

    /// A plain TCP server that echoes the first bytes it receives.
    fn tcp_echo() -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Some(Ok(mut s)) = l.incoming().next() {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf) {
                    let _ = s.write_all(&buf[..n]);
                }
            }
        });
        port
    }

    #[test]
    fn passthrough_hosts_are_tunnelled_even_with_interception_on() {
        let (sh, pp) = mitm_proxy(Arc::new(CertificateAuthority::generate().unwrap()), None);
        sh.update_config(|c| c.tls_passthrough = vec!["127.0.0.1".to_string()]);
        let echo = tcp_echo();
        let mut c = TcpStream::connect(("127.0.0.1", pp)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        c.write_all(format!("CONNECT 127.0.0.1:{echo} HTTP/1.1\r\nHost: 127.0.0.1:{echo}\r\n\r\n").as_bytes()).unwrap();
        let mut reply = Vec::new();
        let mut b = [0u8; 1];
        while !reply.ends_with(b"\r\n\r\n") {
            assert_eq!(c.read(&mut b).unwrap(), 1);
            reply.push(b[0]);
        }
        assert!(reply.starts_with(b"HTTP/1.1 200 Connection established"));
        // raw, non-TLS bytes come back unchanged: nothing terminated TLS in between
        c.write_all(b"not a TLS record").unwrap();
        let mut echoed = [0u8; 16];
        c.read_exact(&mut echoed).unwrap();
        assert_eq!(&echoed, b"not a TLS record");
        wait_for(|| !sh.history.entries().is_empty());
        assert_eq!(sh.history.entries()[0].status, "200 (Tunnel)");
        assert!(sh.events.lock().unwrap().iter().any(|e| e.level == Level::Info && e.message == "TLS passthrough enabled for 127.0.0.1; tunneling opaque TCP"));
        assert!(sh.tls.lock().unwrap().as_ref().unwrap().is_empty(), "no certificate was issued");
        sh.stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn unlisted_hosts_are_still_decrypted() {
        let proxy_ca = Arc::new(CertificateAuthority::generate().unwrap());
        let (sh, pp) = mitm_proxy(proxy_ca.clone(), None);
        sh.update_config(|c| c.tls_passthrough = vec!["*.example.com".to_string(), "other.test".to_string()]);
        assert!(https_client(pp, "127.0.0.1:9", "127.0.0.1", &proxy_ca).is_ok(), "127.0.0.1 isn't listed: the proxy completes TLS itself");
        sh.stop.store(true, Ordering::SeqCst);
    }

    // ---- Batch 2: request framing, byte-exact bodies, header checks ----

    /// Upstream that records each request exactly as received (head bytes + Content-Length
    /// body) and answers with `response`.
    fn capture_upstream(response: Vec<u8>) -> (u16, std::sync::mpsc::Receiver<Vec<u8>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            for s in l.incoming().take(4) {
                let mut s = s.unwrap();
                let mut r = BufReader::new(s.try_clone().unwrap());
                let Ok(head) = read_head_bytes(&mut r) else { continue };
                let text = crate::codec::decode_header_bytes(&head).0;
                let n: u64 = header(&text, "content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
                let mut req = head;
                req.extend_from_slice(b"\r\n");
                let _ = r.by_ref().take(n).read_to_end(&mut req);
                let _ = tx.send(req);
                let _ = s.write_all(&response);
            }
        });
        (port, rx)
    }

    /// Build one frame the way a peer would send it.
    fn ws_frame(opcode: u8, payload: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
        let mut out = vec![0x80 | opcode];
        let masked = u8::from(mask.is_some()) << 7;
        assert!(payload.len() <= 125, "the test frames are small on purpose");
        out.push(masked | payload.len() as u8);
        match mask {
            Some(key) => {
                out.extend_from_slice(&key);
                out.extend(payload.iter().enumerate().map(|(i, b)| b ^ key[i % 4]));
            }
            None => out.extend_from_slice(payload),
        }
        out
    }

    /// A target that accepts one upgrade, reports every byte it then receives, and sends one
    /// frame of its own. Returns its port and the channel the received bytes arrive on.
    fn ws_target() -> (u16, std::sync::mpsc::Receiver<Vec<u8>>) {
        ws_target_with(false, true)
    }

    /// `pipelined`: send the answer and the first frame in one write, so the proxy's buffered
    /// reader takes the frame along with the head. `upgrade`: answer 101, or refuse.
    fn ws_target_with(pipelined: bool, upgrade: bool) -> (u16, std::sync::mpsc::Receiver<Vec<u8>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let Some(Ok(mut s)) = l.incoming().next() else { return };
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            // the handshake head, read byte by byte so no frame bytes are swallowed with it
            let mut head = Vec::new();
            let mut one = [0u8; 1];
            while s.read_exact(&mut one).is_ok() {
                head.push(one[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let head_text = String::from_utf8_lossy(&head).into_owned();
            let _ = tx.send(head.clone());
            let key = head_text
                .lines()
                .find_map(|l| l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case("sec-websocket-key")))
                .map(|(_, v)| v.trim().to_string())
                .unwrap_or_default();
            let accept = crate::websocket::accept_key(&key);
            if !upgrade {
                let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno");
                return;
            }
            let answer = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            let first = ws_frame(0x1, b"from the target", None);
            if pipelined {
                // one write, so the two land in the proxy's reader together
                let mut both = answer.into_bytes();
                both.extend_from_slice(&first);
                let _ = s.write_all(&both);
            } else {
                let _ = s.write_all(answer.as_bytes());
                let _ = s.write_all(&first);
            }
            let mut buf = [0u8; 1024];
            while let Ok(n) = s.read(&mut buf) {
                if n == 0 {
                    break;
                }
                if tx.send(buf[..n].to_vec()).is_err() {
                    break;
                }
            }
        });
        (port, rx)
    }

    /// The client half of an upgrade through the proxy: the handshake, then the 101 head read
    /// one byte at a time so none of the frames behind it are consumed with it.
    fn ws_through_proxy(pp: u16, target_port: u16) -> (TcpStream, String) {
        let mut c = TcpStream::connect(("127.0.0.1", pp)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        c.write_all(
            format!(
                "GET http://127.0.0.1:{target_port}/socket HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n                 Upgrade: websocket\r\nConnection: Upgrade\r\n                 Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
        let mut head = Vec::new();
        let mut one = [0u8; 1];
        while c.read_exact(&mut one).is_ok() {
            head.push(one[0]);
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        (c, String::from_utf8_lossy(&head).into_owned())
    }

    /// An upgrade has to reach the target with its handshake headers intact, the answer has to
    /// reach the browser, and the frames that follow have to go both ways byte for byte while
    /// a readable copy of each is recorded.
    #[test]
    fn a_websocket_upgrade_is_relayed_and_its_messages_recorded() {
        let sh = shared();
        let (target, received) = ws_target();
        let pp = running_proxy(&sh);
        let (mut c, head) = ws_through_proxy(pp, target);
        assert!(head.starts_with("HTTP/1.1 101"), "the browser was told the upgrade happened: {head:?}");
        assert!(head.to_lowercase().contains("upgrade: websocket"), "{head:?}");

        // what the target was sent: the handshake, with the headers that make it one
        let sent_head = String::from_utf8_lossy(&received.recv_timeout(Duration::from_secs(5)).unwrap()).into_owned();
        let low = sent_head.to_lowercase();
        assert!(low.contains("upgrade: websocket"), "the upgrade header survived: {sent_head:?}");
        assert!(low.contains("connection: upgrade"), "and so did the connection header: {sent_head:?}");
        assert!(!low.contains("connection: close"), "the proxy did not force the connection shut: {sent_head:?}");
        assert!(low.contains("sec-websocket-key: dghlihnhbxbszsbub25jzq=="), "the key was passed through: {sent_head:?}");

        // the target's own frame reaches the browser
        let mut buf = [0u8; 64];
        let n = c.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], ws_frame(0x1, b"from the target", None).as_slice(), "byte for byte");

        // and the browser's frame reaches the target, mask and all
        let client_frame = ws_frame(0x1, b"from the browser", Some([0x37, 0xfa, 0x21, 0x3d]));
        c.write_all(&client_frame).unwrap();
        let got = received.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(got, client_frame, "the frame was forwarded exactly, mask included");

        // both directions were recorded, readable
        wait_for(|| sh.ws_messages.lock().unwrap().len() >= 2);
        let kept = sh.ws_messages.lock().unwrap().clone();
        let payloads: Vec<(crate::websocket::Direction, String)> =
            kept.iter().map(|m| (m.direction, m.payload.clone())).collect();
        assert!(
            payloads.contains(&(crate::websocket::Direction::ServerToClient, "from the target".to_string())),
            "{payloads:?}"
        );
        assert!(
            payloads.contains(&(crate::websocket::Direction::ClientToServer, "from the browser".to_string())),
            "the client's payload was unmasked for reading: {payloads:?}"
        );

        // and the handshake itself is in history, so the connection can be found
        let hist = sh.history.entries().clone();
        assert_eq!(hist.len(), 1, "one entry for the handshake");
        assert!(hist[0].status.starts_with("101"), "{:?}", hist[0].status);
        assert_eq!(kept[0].entry_id, hist[0].id, "the messages point back at it");
        assert_eq!(kept[0].host, format!("127.0.0.1:{target}"), "non-default port is preserved in WsMessage host");
        assert_eq!(kept[0].tls, Some(false), "plaintext HTTP upgrade records tls = Some(false)");

        sh.stop.store(true, Ordering::SeqCst);
    }

    /// A buffered reader takes whatever arrived with the head it was asked for, so the first
    /// frames of a connection are routinely already off the socket by the time the handshake
    /// is done with. They have to be forwarded from there: no later read will return them.
    /// This is the bug an opaque tunnel has, and it is why this is its own test.
    #[test]
    fn frames_arriving_with_the_handshake_are_not_lost() {
        let sh = shared();
        let (target, received) = ws_target_with(true, true);
        let pp = running_proxy(&sh);

        // the browser's first frame goes out in the same write as its handshake
        let mut c = TcpStream::connect(("127.0.0.1", pp)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut request = format!(
            "GET http://127.0.0.1:{target}/socket HTTP/1.1\r\nHost: 127.0.0.1:{target}\r\n             Upgrade: websocket\r\nConnection: Upgrade\r\n             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        )
        .into_bytes();
        let early = ws_frame(0x1, b"early", Some([9, 8, 7, 6]));
        request.extend_from_slice(&early);
        c.write_all(&request).unwrap();

        // the head, then the target's frame, which came in the same write as the answer
        let mut head = Vec::new();
        let mut one = [0u8; 1];
        while c.read_exact(&mut one).is_ok() {
            head.push(one[0]);
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 101"));
        let mut buf = [0u8; 64];
        let n = c.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], ws_frame(0x1, b"from the target", None).as_slice(), "the target's first frame was not dropped");

        // and the browser's first frame reached the target
        let _handshake = received.recv_timeout(Duration::from_secs(5)).unwrap();
        let got = received.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(got, early, "the browser's first frame was not dropped either");

        wait_for(|| sh.ws_messages.lock().unwrap().len() >= 2);
        let payloads: Vec<String> = sh.ws_messages.lock().unwrap().iter().map(|m| m.payload.clone()).collect();
        assert!(payloads.contains(&"early".to_string()), "and both were read: {payloads:?}");
        assert!(payloads.contains(&"from the target".to_string()), "{payloads:?}");
        sh.stop.store(true, Ordering::SeqCst);
    }

    /// A WebSocket that says nothing for a while is ordinary -- that is what they are for.
    /// The read timeout that bounds an HTTP exchange must not be allowed to end one.
    #[test]
    fn a_quiet_connection_outlives_the_read_timeout() {
        let sh = shared();
        // far shorter than the wait below, so a connection bounded by it would be gone
        sh.update_config(|c| c.read_timeout_secs = 1);
        let (target, received) = ws_target();
        let pp = running_proxy(&sh);
        let (mut c, head) = ws_through_proxy(pp, target);
        assert!(head.starts_with("HTTP/1.1 101"));
        let mut buf = [0u8; 64];
        let _ = c.read(&mut buf).unwrap();
        let _handshake = received.recv_timeout(Duration::from_secs(5)).unwrap();

        std::thread::sleep(Duration::from_millis(2500));

        let late = ws_frame(0x1, b"still here", Some([1, 1, 1, 1]));
        c.write_all(&late).unwrap();
        let got = received.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(got, late, "the connection was still carrying frames after the timeout had passed");
        sh.stop.store(true, Ordering::SeqCst);
    }

    /// A server is free to refuse an upgrade. The browser has to be told what it said, and the
    /// exchange belongs in the history like any other.
    #[test]
    fn a_refused_upgrade_is_passed_back_and_recorded() {
        let sh = shared();
        let (target, _received) = ws_target_with(false, false);
        let pp = running_proxy(&sh);
        let (mut c, head) = ws_through_proxy(pp, target);
        assert!(head.starts_with("HTTP/1.1 400"), "the browser was told: {head:?}");
        // a head promising a body and then nothing is a network error to the browser, and
        // the server's reason for refusing is exactly what the reader needs
        let mut body = Vec::new();
        let _ = c.read_to_end(&mut body);
        assert_eq!(String::from_utf8_lossy(&body), "no", "the refusal's body reached the browser");

        wait_for(|| !sh.history.entries().is_empty());
        let hist = sh.history.entries().clone();
        assert_eq!(hist[0].status, "400 Bad Request");
        assert!(hist[0].response.text().ends_with("no"), "and was recorded with it: {:?}", hist[0].response);
        assert_eq!(hist[0].length, 2, "with the length of what came back");
        assert!(sh.ws_messages.lock().unwrap().is_empty(), "and nothing was captured for a connection that never opened");
        sh.stop.store(true, Ordering::SeqCst);
    }

    /// A message composed in the app has to reach a connection that is still open, go out as
    /// a client frame (masked, as the protocol requires of one), and be recorded like any
    /// other so the stream shows what was sent.
    #[test]
    fn a_composed_message_is_sent_on_a_live_connection_and_recorded() {
        let sh = shared();
        let (target, received) = ws_target();
        let pp = running_proxy(&sh);
        let (mut c, head) = ws_through_proxy(pp, target);
        assert!(head.starts_with("HTTP/1.1 101"));
        let mut buf = [0u8; 64];
        let _ = c.read(&mut buf).unwrap();
        let _handshake = received.recv_timeout(Duration::from_secs(5)).unwrap();

        // the open connection is listed, with the handshake it belongs to
        wait_for(|| !sh.ws_live.lock().unwrap().is_empty());
        let link = sh.ws_live.lock().unwrap().first().cloned().expect("a live connection");
        assert_eq!(
            (link.host.as_str(), link.path.as_str()),
            (format!("127.0.0.1:{target}").as_str(), "/socket")
        );

        let composed = crate::websocket::encode(
            crate::websocket::Opcode::Text,
            b"composed",
            Some(crate::websocket::masking_key()),
        );
        link.send.send(composed.clone()).expect("the connection takes it");

        let got = received.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(got, composed, "it went out exactly as built, masked");

        wait_for(|| sh.ws_messages.lock().unwrap().iter().any(|m| m.payload == "composed"));
        let sent = sh.ws_messages.lock().unwrap().iter().find(|m| m.payload == "composed").cloned().expect("recorded");
        assert_eq!(sent.direction, crate::websocket::Direction::ClientToServer, "recorded as going out");

        // and once the connection is gone it is no longer offered
        drop(c);
        wait_for(|| sh.ws_live.lock().unwrap().is_empty());
        sh.stop.store(true, Ordering::SeqCst);
    }

    /// A connection that agreed to compress its payloads: the relay has to read what the
    /// handshake settled and inflate with it, or the stream is unreadable hex.
    #[test]
    fn a_compressed_connection_is_recorded_readable() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let target = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let Some(Ok(mut s)) = l.incoming().next() else { return };
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            let mut head = Vec::new();
            let mut one = [0u8; 1];
            while s.read_exact(&mut one).is_ok() {
                head.push(one[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&head).into_owned();
            let key = text
                .lines()
                .find_map(|l| l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case("sec-websocket-key")))
                .map(|(_, v)| v.trim().to_string())
                .unwrap_or_default();
            let accept = crate::websocket::accept_key(&key);
            let _ = s.write_all(
                format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n                     Sec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n"
                )
                .as_bytes(),
            );
            // one compressed message, framed with RSV1 set
            let mut deflater = flate2::Compress::new(flate2::Compression::default(), false);
            let body = b"{\"ticks\":[1,2,3,4,5]}";
            let mut squashed = Vec::with_capacity(body.len() + 64);
            deflater.compress_vec(body, &mut squashed, flate2::FlushCompress::Sync).unwrap();
            squashed.truncate(squashed.len() - 4);
            let mut frame = vec![0xC1, squashed.len() as u8]; // FIN + RSV1 + text
            frame.extend_from_slice(&squashed);
            let _ = s.write_all(&frame);
            std::thread::sleep(Duration::from_secs(2));
        });

        let sh = shared();
        let pp = running_proxy(&sh);
        let (_c, head) = ws_through_proxy(pp, target);
        assert!(head.starts_with("HTTP/1.1 101"), "{head:?}");

        wait_for(|| !sh.ws_messages.lock().unwrap().is_empty());
        let m = sh.ws_messages.lock().unwrap()[0].clone();
        assert_eq!(m.payload, "{\"ticks\":[1,2,3,4,5]}", "the compressed payload was inflated for reading");
        assert!(m.compressed, "and it still says it arrived compressed");
        sh.stop.store(true, Ordering::SeqCst);
    }

    /// A busy connection must not be rate-limited by the interval the relay polls a quiet
    /// side at. Reading one buffer per poll would hold a stream to a few hundred KB a second,
    /// which is no use for anything that actually sends data.
    #[test]
    fn a_one_way_stream_is_not_held_back_by_the_poll_interval() {
        const FRAMES: usize = 40;
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let target = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let Some(Ok(mut s)) = l.incoming().next() else { return };
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            let mut head = Vec::new();
            let mut one = [0u8; 1];
            while s.read_exact(&mut one).is_ok() {
                head.push(one[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&head).into_owned();
            let key = text
                .lines()
                .find_map(|l| l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case("sec-websocket-key")))
                .map(|(_, v)| v.trim().to_string())
                .unwrap_or_default();
            let accept = crate::websocket::accept_key(&key);
            let _ = s.write_all(
                format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").as_bytes(),
            );
            // one burst, all at once
            let payload = vec![b'x'; 8192];
            let mut burst = Vec::new();
            for _ in 0..FRAMES {
                burst.extend_from_slice(&[0x82, 126]);
                burst.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                burst.extend_from_slice(&payload);
            }
            let _ = s.write_all(&burst);
            std::thread::sleep(Duration::from_secs(3));
        });

        let sh = shared();
        let pp = running_proxy(&sh);
        let (mut c, head) = ws_through_proxy(pp, target);
        assert!(head.starts_with("HTTP/1.1 101"), "{head:?}");

        let want = FRAMES * (4 + 8192);
        let started = std::time::Instant::now();
        let mut got = 0usize;
        let mut buf = vec![0u8; 64 * 1024];
        while got < want {
            match c.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => got += n,
            }
        }
        let took = started.elapsed();
        assert_eq!(got, want, "all of it arrived");
        // one read per poll would need FRAMES * WS_POLL, two seconds of it; draining a side
        // that has more ready costs a fraction of that
        assert!(
            took < Duration::from_millis(600),
            "{} KB took {took:?}: the relay is reading one buffer per poll instead of draining what is ready",
            want / 1024,
        );
        sh.stop.store(true, Ordering::SeqCst);
    }

    /// A frame the browser is still in the middle of sending has already had its first bytes
    /// forwarded. Putting a composed frame out at that moment would splice it into the middle
    /// of the browser's payload: the target would read the composed bytes as payload and the
    /// rest of the browser's payload as frame headers, and never recover. Anything composed
    /// has to wait for the boundary.
    #[test]
    fn a_composed_message_never_cuts_into_a_frame_still_arriving() {
        let sh = shared();
        let (target, received) = ws_target();
        let pp = running_proxy(&sh);
        let (mut c, head) = ws_through_proxy(pp, target);
        assert!(head.starts_with("HTTP/1.1 101"));
        let mut buf = [0u8; 64];
        let _ = c.read(&mut buf).unwrap();
        let handshake = received.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(handshake.starts_with(b"GET "), "the first thing through is the handshake");

        wait_for(|| !sh.ws_live.lock().unwrap().is_empty());
        let link = sh.ws_live.lock().unwrap().first().cloned().expect("a live connection");

        // half a frame, so the relay has forwarded its start and is waiting for the rest
        let partial = ws_frame(0x1, b"the browser is still talking", Some([5, 6, 7, 8]));
        let (first, second) = partial.split_at(10);
        c.write_all(first).unwrap();
        std::thread::sleep(Duration::from_millis(150));

        // composed while that frame is half-sent
        let composed = crate::websocket::encode(
            crate::websocket::Opcode::Text,
            b"composed",
            Some(crate::websocket::masking_key()),
        );
        link.send.send(composed.clone()).expect("taken");
        std::thread::sleep(Duration::from_millis(150));

        c.write_all(second).unwrap();

        // everything the target was sent after the handshake, in order
        let mut stream = Vec::new();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while stream.len() < partial.len() + composed.len() && std::time::Instant::now() < deadline {
            if let Ok(chunk) = received.recv_timeout(Duration::from_millis(200)) {
                stream.extend_from_slice(&chunk);
            }
        }
        let mut want = partial.clone();
        want.extend_from_slice(&composed);
        assert_eq!(
            stream, want,
            "the browser's frame went out whole and the composed one followed it, rather than being cut into it",
        );
        sh.stop.store(true, Ordering::SeqCst);
    }

    /// A frame too large to read leaves the rest of its payload in the stream. Carrying on
    /// decoding would read that payload as frame headers: invented messages for the rest of
    /// the connection, each one evicting a real one, and a buffer that grows to whatever a
    /// length field happens to claim. Once a direction cannot be followed, it is left alone.
    #[test]
    fn a_direction_that_cannot_be_followed_stops_being_decoded() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let target = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let Some(Ok(mut s)) = l.incoming().next() else { return };
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            let mut head = Vec::new();
            let mut one = [0u8; 1];
            while s.read_exact(&mut one).is_ok() {
                head.push(one[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&head).into_owned();
            let key = text
                .lines()
                .find_map(|l| l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case("sec-websocket-key")))
                .map(|(_, v)| v.trim().to_string())
                .unwrap_or_default();
            let accept = crate::websocket::accept_key(&key);
            let _ = s.write_all(
                format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").as_bytes(),
            );
            // a frame declaring far more than this build will read, then a lot of payload
            let mut header = vec![0x82u8, 127];
            header.extend_from_slice(&(64u64 * 1024 * 1024).to_be_bytes());
            let _ = s.write_all(&header);
            let chunk = vec![0x81u8; 32 * 1024]; // bytes that look like frame headers
            for _ in 0..8 {
                if s.write_all(&chunk).is_err() {
                    break;
                }
            }
            std::thread::sleep(Duration::from_secs(2));
        });

        let sh = shared();
        let pp = running_proxy(&sh);
        let (mut c, head) = ws_through_proxy(pp, target);
        assert!(head.starts_with("HTTP/1.1 101"), "{head:?}");

        // let the payload flow through
        let mut sink = vec![0u8; 64 * 1024];
        let deadline = std::time::Instant::now() + Duration::from_millis(1500);
        let mut seen = 0usize;
        while std::time::Instant::now() < deadline {
            match c.read(&mut sink) {
                Ok(0) | Err(_) => break,
                Ok(n) => seen += n,
            }
        }
        assert!(seen > 100_000, "the connection kept carrying traffic ({seen} bytes)");
        assert!(
            sh.ws_messages.lock().unwrap().is_empty(),
            "nothing was invented out of a payload that could not be followed: {:?}",
            sh.ws_messages.lock().unwrap().iter().map(|m| m.length).collect::<Vec<_>>(),
        );
        sh.stop.store(true, Ordering::SeqCst);
    }

    /// Intercept holds requests; a handshake is not one of them, and is forwarded whatever
    /// Intercept says. Somebody watching a held queue that never fills needs to be told why.
    #[test]
    fn an_upgrade_forwarded_past_intercept_says_so_in_the_event_log() {
        let sh = shared();
        sh.intercept.store(true, Ordering::SeqCst);
        let (target, _received) = ws_target();
        let pp = running_proxy(&sh);
        let (_c, head) = ws_through_proxy(pp, target);
        assert!(head.starts_with("HTTP/1.1 101"), "it was forwarded rather than held: {head:?}");
        assert!(sh.held.lock().unwrap().is_empty(), "and nothing is waiting to be let through");

        wait_for(|| {
            sh.events.lock().unwrap().iter().any(|e| e.message.contains("without being held"))
        });
        sh.stop.store(true, Ordering::SeqCst);
    }

    fn running_proxy(sh: &Shared) -> u16 {
        let pp = free_port();
        start(sh.clone(), format!("127.0.0.1:{pp}")).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        pp
    }

    /// Send raw bytes through the proxy; everything that comes back until it closes.
    fn bytes_through(pp: u16, req: &[u8]) -> Vec<u8> {
        let mut c = TcpStream::connect(("127.0.0.1", pp)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        c.write_all(req).unwrap();
        let mut out = Vec::new();
        let _ = c.read_to_end(&mut out);
        out
    }

    fn ok_response() -> Vec<u8> {
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()
    }

    fn body_rule(from: &str, to: &str) -> crate::rewrite::Rule {
        crate::rewrite::Rule {
            enabled: true, case_sensitive: true, kind: crate::rewrite::RuleType::RequestBody, regex: false,
            match_text: from.into(), replace_text: to.into(), comment: String::new(),
            ..Default::default()
        }
    }

    #[test]
    fn binary_request_bodies_are_forwarded_byte_exact() {
        let (up, got) = capture_upstream(ok_response());
        let sh = shared();
        // a rule that would match the body's text if it were decoded lossily
        sh.update_config(|c| c.rules.push(body_rule("A", "B")));
        let pp = running_proxy(&sh);
        let body: Vec<u8> = vec![0x00, 0xff, b'A', 0xfe, 0x80, b'\r', b'\n', b'A', 0xc3];
        let mut req = format!("POST http://127.0.0.1:{up}/up HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        req.extend_from_slice(&body);
        let resp = bytes_through(pp, &req);
        assert!(resp.starts_with(b"HTTP/1.1 200 OK"), "{}", String::from_utf8_lossy(&resp));
        let sent = got.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(sent.ends_with(&body), "body changed in transit");
        let text = String::from_utf8_lossy(&sent);
        assert!(text.contains(&format!("Content-Length: {}\r\n", body.len())), "{text}");
        // history keeps the body that went out, not the note Intercept shows in its place
        let recorded = sh.history.entries()[0].request.clone();
        assert!(recorded.bytes().ends_with(&body), "history keeps the bytes: {recorded:?}");
        assert!(recorded.bytes().starts_with(b"POST /up HTTP/1.1\n"), "{recorded:?}");
        assert!(!recorded.text().contains("[binary body"), "{recorded:?}");
        sh.stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn binary_responses_are_recorded_byte_exact() {
        let body: Vec<u8> = vec![0x89, b'P', b'N', b'G', 0x00, 0xff, 0xfe, 0x80, 0xc3];
        let mut resp = format!("HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        resp.extend_from_slice(&body);
        let (up, _got) = capture_upstream(resp);
        let sh = shared();
        let pp = running_proxy(&sh);
        let got = bytes_through(pp, format!("GET http://127.0.0.1:{up}/logo.png HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes());
        assert!(got.ends_with(&body), "the client gets the image unchanged");
        let recorded = sh.history.entries()[0].response.clone();
        assert!(recorded.bytes().ends_with(&[b"\n\n".as_slice(), &body].concat()), "history keeps the image's bytes: {recorded:?}");
        assert!(std::str::from_utf8(recorded.bytes()).is_err());
        sh.stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn text_request_bodies_still_get_rules() {
        let (up, got) = capture_upstream(ok_response());
        let sh = shared();
        sh.update_config(|c| c.rules.push(body_rule("cat", "lion")));
        let pp = running_proxy(&sh);
        let req = format!("POST http://127.0.0.1:{up}/ HTTP/1.1\r\nHost: x\r\nContent-Length: 9\r\n\r\ncat=café");
        bytes_through(pp, req.as_bytes());
        let sent = got.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(sent.ends_with("lion=café".as_bytes()), "{}", String::from_utf8_lossy(&sent));
        assert!(String::from_utf8_lossy(&sent).contains("Content-Length: 10\r\n"));
        sh.stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn binary_body_survives_an_intercept_edit_of_the_head() {
        let (up, got) = capture_upstream(ok_response());
        let sh = shared();
        sh.intercept.store(true, Ordering::SeqCst);
        let pp = running_proxy(&sh);
        let body = vec![0xffu8, 0x00, 0xfe];
        let mut req = format!("POST http://127.0.0.1:{up}/a HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\n").into_bytes();
        req.extend_from_slice(&body);
        let t = std::thread::spawn(move || bytes_through(pp, &req));
        assert!(gets_held(&sh));
        let h = sh.held.lock().unwrap().remove(0);
        assert!(h.raw.contains("[binary body: 3 bytes"), "{}", h.raw);
        h.reply.send(Decision::Forward(h.raw.replace("POST /a", "POST /b") + "typed over")).unwrap();
        t.join().unwrap();
        let sent = got.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(sent.starts_with(b"POST /b HTTP/1.1\r\n"));
        assert!(sent.ends_with(b"\r\n\r\n\xff\x00\xfe"), "{:?}", String::from_utf8_lossy(&sent));
        sh.stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn non_utf8_header_bytes_pass_both_ways() {
        let resp = b"HTTP/1.1 200 OK\r\nContent-Disposition: attachment; filename=r\xe9sum\xe9.pdf\r\nContent-Length: 2\r\n\r\nok".to_vec();
        let (up, got) = capture_upstream(resp);
        let sh = shared();
        let pp = running_proxy(&sh);
        let mut req = format!("GET http://127.0.0.1:{up}/ HTTP/1.1\r\nHost: x\r\n").into_bytes();
        req.extend_from_slice(b"X-Name: Jos\xe9\r\n\r\n");
        let back = bytes_through(pp, &req);
        let sent = got.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(sent.windows(14).any(|w| w == b"X-Name: Jos\xe9\r\n"), "{:?}", String::from_utf8_lossy(&sent));
        assert!(back.windows(19).any(|w| w == b"filename=r\xe9sum\xe9.pdf"), "{:?}", String::from_utf8_lossy(&back));
        assert!(back.ends_with(b"\r\n\r\nok"));
        sh.stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn proxy_framing_and_sanitization_matrix() {
        // 1. Request Body Framing & Smuggling Guard Matrix
        let framing_cases: Vec<(&str, String, Result<BodyLen, u16>)> = vec![
            ("no Content-Length defaults to 0", "Host: x\r\n".into(), Ok(BodyLen::Fixed(0))),
            ("valid Content-Length parsed", "Content-Length: 12\r\n".into(), Ok(BodyLen::Fixed(12))),
            ("case-insensitive trimmed Content-Length: 0", "content-length:  0 \r\n".into(), Ok(BodyLen::Fixed(0))),
            ("leading plus sign rejected with 400", "Content-Length: +5\r\n".into(), Err(400)),
            ("negative Content-Length rejected with 400", "Content-Length: -1\r\n".into(), Err(400)),
            ("comma-separated Content-Length rejected with 400", "Content-Length: 5, 5\r\n".into(), Err(400)),
            ("hex Content-Length rejected with 400", "Content-Length: 0x10\r\n".into(), Err(400)),
            ("alphabetic Content-Length rejected with 400", "Content-Length: abc\r\n".into(), Err(400)),
            ("empty Content-Length rejected with 400", "Content-Length: \r\n".into(), Err(400)),
            ("space-separated digits rejected with 400", "Content-Length: 1 2\r\n".into(), Err(400)),
            ("u64 overflow Content-Length rejected with 400", "Content-Length: 99999999999999999999\r\n".into(), Err(400)),
            ("duplicate Content-Length headers rejected with 400", "Content-Length: 3\r\nContent-Length: 3\r\n".into(), Err(400)),
            ("CL + Transfer-Encoding smuggling attempt rejected with 400", "Content-Length: 3\r\nTransfer-Encoding: chunked\r\n".into(), Err(400)),
            ("chunked request body without CL is read chunk by chunk", "Transfer-Encoding: chunked\r\n".into(), Ok(BodyLen::Chunked)),
            ("an unsupported transfer coding is refused with 501", "Transfer-Encoding: gzip, chunked\r\n".into(), Err(501)),
            ("exact MAX_REQUEST_BODY boundary accepted", format!("Content-Length: {}\r\n", MAX_REQUEST_BODY), Ok(BodyLen::Fixed(MAX_REQUEST_BODY))),
            ("MAX_REQUEST_BODY + 1 rejected with 413", format!("Content-Length: {}\r\n", MAX_REQUEST_BODY + 1), Err(413)),
        ];

        assert_table!(framing_cases, |(name, headers, expected)| {
            let actual = request_body_length(&format!("POST / HTTP/1.1\r\n{headers}")).map_err(|e| e.0);
            assert_eq!(actual, expected, "{name}");
        });

        // 2. Head Reading Size & Line Limit Matrix
        let mut endless = b"GET / HTTP/1.1\r\nX: ".to_vec();
        endless.extend(std::iter::repeat_n(b'a', 10 * 1024 * 1024));

        let head_cases: Vec<(&str, Vec<u8>, Result<(), HeadError>)> = vec![
            (
                "200 KiB request-line URL within total head limit succeeds",
                format!("GET /{} HTTP/1.1\r\nHost: x\r\n\r\n", "a".repeat(200 * 1024)).into_bytes(),
                Ok(()),
            ),
            (
                "single header line exceeding 64 KiB MAX_HEADER_LINE returns TooLarge",
                format!("GET / HTTP/1.1\r\nX: {}\r\n\r\n", "a".repeat(MAX_HEADER_LINE)).into_bytes(),
                Err(HeadError::TooLarge),
            ),
            (
                "unterminated 10 MiB header line cuts off at limit with TooLarge",
                endless,
                Err(HeadError::TooLarge),
            ),
            (
                "many valid lines exceeding total MAX_HEAD block limit returns TooLarge",
                format!("GET / HTTP/1.1\r\n{}\r\n", format!("X: {}\r\n", "a".repeat(1000)).repeat(300)).into_bytes(),
                Err(HeadError::TooLarge),
            ),
            (
                "empty stream returns HeadError::Closed",
                Vec::new(),
                Err(HeadError::Closed),
            ),
        ];

        assert_table!(head_cases, |(name, bytes, expected)| {
            let res = read_head_bytes(&mut BufReader::new(std::io::Cursor::new(bytes))).map(|_| ());
            assert_eq!(res, expected, "{name}");
        });

        // 3. Header Line Sanitization Matrix
        let sanitize_cases: [(&str, &str, Option<&str>); 11] = [
            ("tab in value preserved", "X-A: b\tc", Some("X-A: b\tc")),
            ("bare CR in value stripped to prevent header injection", "X-A: b\rInjected: 1", Some("X-A: bInjected: 1")),
            ("NUL and DEL control chars stripped from value", "X-A: \u{0}b\u{7f}", Some("X-A: b")),
            ("non-ASCII obs-text in value preserved", "X-A: caf\u{e9}", Some("X-A: caf\u{e9}")),
            ("line without colon rejected", "no colon", None),
            ("empty header name rejected", ": empty name", None),
            ("space inside header name rejected", "Bad Name: x", None),
            ("trailing space after header name rejected", "X-A : x", None),
            ("obs-fold leading space rejected", " folded: x", None),
            ("CR inside header name rejected", "Na\rme: x", None),
            ("non-ASCII character in header name rejected", "Ünï: x", None),
        ];

        assert_table!(sanitize_cases, |(name, line, expected)| {
            assert_eq!(sanitize_header_line(line).as_deref(), expected, "{name}");
        });

        // 4. Loopback Interface Classification Matrix
        let loopback_cases = [
            ("IPv4 loopback 127.0.0.1", "127.0.0.1", true),
            ("trimmed IPv4 loopback", " 127.0.0.1 ", true),
            ("127.0.0.0/8 subnet address", "127.1.2.3", true),
            ("IPv6 loopback ::1", "::1", true),
            ("bracketed IPv6 loopback [::1]", "[::1]", true),
            ("localhost lowercase", "localhost", true),
            ("LOCALHOST uppercase", "LOCALHOST", true),
            ("all-interfaces IPv4 0.0.0.0 is not loopback", "0.0.0.0", false),
            ("unspecified IPv6 :: is not loopback", "::", false),
            ("bracketed unspecified IPv6 [::] is not loopback", "[::]", false),
            ("LAN IPv4 192.168.1.5 is not loopback", "192.168.1.5", false),
            ("private IPv4 10.0.0.1 is not loopback", "10.0.0.1", false),
            ("external hostname is not loopback", "example.com", false),
            ("empty host is not loopback", "", false),
            ("lookalike hostname 127.0.0.1.evil is not loopback", "127.0.0.1.evil", false),
        ];

        assert_table!(loopback_cases, |(name, host, expected)| {
            assert_eq!(is_loopback_interface(host), expected, "{name}");
        });

        // 5. Event Log Ring Buffer & Poisoned Lock Resilience
        let events: Events = Default::default();
        for i in 0..(MAX_EVENTS + 25) {
            log(&events, format!("event {i}"));
        }
        {
            let guard = events.lock().unwrap();
            assert_eq!(guard.len(), MAX_EVENTS);
            assert_eq!(guard.front().unwrap().message, "event 25");
            assert_eq!(guard.back().unwrap().message, format!("event {}", MAX_EVENTS + 24));
        }

        let poisoned: Events = Default::default();
        let p2 = poisoned.clone();
        let _ = std::thread::spawn(move || {
            let _guard = p2.lock().unwrap();
            panic!("a thread dies holding the log");
        })
        .join();
        assert!(poisoned.is_poisoned());
        log(&poisoned, "still works");
        assert_eq!(
            poisoned.lock().unwrap_or_else(|e| e.into_inner()).back().unwrap().message,
            "still works"
        );
    }

    #[test]
    fn badly_framed_requests_are_refused_and_never_forwarded() {
        let (up, got) = capture_upstream(ok_response());
        let sh = shared();
        let pp = running_proxy(&sh);
        let cases = [
            ("Content-Length: 4\r\nTransfer-Encoding: chunked\r\n", "400 Bad Request"),
            ("Content-Length: 4\r\nContent-Length: 5\r\n", "400 Bad Request"),
            ("Content-Length: +4\r\n", "400 Bad Request"),
            ("Transfer-Encoding: gzip, chunked\r\n", "501 Not Implemented"),
            ("Content-Length: 999999999999\r\n", "413 Payload Too Large"),
        ];
        for (headers, status) in cases {
            let req = format!("POST http://127.0.0.1:{up}/ HTTP/1.1\r\nHost: x\r\n{headers}\r\n4\r\nbody\r\n0\r\n\r\n");
            let resp = String::from_utf8_lossy(&bytes_through(pp, req.as_bytes())).into_owned();
            assert!(resp.starts_with(&format!("HTTP/1.1 {status}\r\n")), "{headers:?}: {resp}");
            assert!(resp.contains("Connection: close\r\n"));
        }
        assert!(got.recv_timeout(Duration::from_millis(300)).is_err(), "nothing reaches the server");
        assert!(sh.history.entries().is_empty());
        sh.stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn oversized_header_lines_get_431() {
        let sh = shared();
        let pp = running_proxy(&sh);
        let req = format!("GET http://127.0.0.1:1/ HTTP/1.1\r\nX-Big: {}\r\n\r\n", "a".repeat(MAX_HEADER_LINE + 10));
        let resp = String::from_utf8_lossy(&bytes_through(pp, req.as_bytes())).into_owned();
        assert!(resp.starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n"), "{resp}");
        sh.stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn intercept_edits_cannot_inject_header_lines() {
        let (up, got) = capture_upstream(ok_response());
        let sh = shared();
        sh.intercept.store(true, Ordering::SeqCst);
        let pp = running_proxy(&sh);
        let req = format!("GET http://127.0.0.1:{up}/ HTTP/1.1\r\nHost: x\r\n\r\n").into_bytes();
        let t = std::thread::spawn(move || bytes_through(pp, &req));
        assert!(gets_held(&sh));
        let h = sh.held.lock().unwrap().remove(0);
        let edited = h.raw.replacen("Host: x", "Host: x\nX-Note: a\rX-Evil: 1\nBad Header: 2\nX-Ok: 3", 1);
        h.reply.send(Decision::Forward(edited)).unwrap();
        t.join().unwrap();
        let sent = String::from_utf8_lossy(&got.recv_timeout(Duration::from_secs(5)).unwrap()).into_owned();
        assert!(sent.contains("\r\nX-Note: aX-Evil: 1\r\n"), "{sent:?}");
        assert!(!sent.contains("\r\nX-Evil"), "{sent:?}");
        assert!(!sent.contains("Bad Header"), "{sent:?}");
        assert!(sent.contains("\r\nX-Ok: 3\r\n"), "{sent:?}");
        assert!(!sent.replace("\r\n", "").contains('\r'), "no bare CR: {sent:?}");
        sh.stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn edited_skip_list_changes_what_is_held() {
        let up = upstream();
        let sh = shared();
        sh.intercept.store(true, Ordering::SeqCst);
        // .png is no longer skipped; .json now is
        sh.update_config(|c| c.skip_extensions = vec!["json".into()]);
        let pp = running_proxy(&sh);
        let resp = through_proxy(pp, &format!("http://127.0.0.1:{up}/data.json"));
        assert!(resp.contains("got GET /data.json"), "{resp}");
        assert!(sh.held.lock().unwrap().is_empty());
        let t = send_async(pp, up, "/logo.png");
        assert!(gets_held(&sh), "png is held now");
        let h = sh.held.lock().unwrap().remove(0);
        h.reply.send(Decision::Forward(h.raw.clone())).unwrap();
        assert!(t.join().unwrap().contains("got GET /logo.png"));
        sh.stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn unchecked_certificates_are_accepted_when_verification_is_off() {
        let proxy_ca = Arc::new(CertificateAuthority::generate().unwrap());
        let server_ca = Arc::new(CertificateAuthority::generate().unwrap());
        let up = mock_https(server_ca, 1);
        let (sh, pp) = mitm_proxy(proxy_ca.clone(), None);
        sh.update_config(|c| c.verify_upstream_tls = false);
        let tls = https_client(pp, &format!("127.0.0.1:{up}"), "127.0.0.1", &proxy_ca).unwrap();
        let mut io = BufReader::new(tls);
        let (head, body) = https_round_trip(&mut io, "GET /x HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(head.starts_with("HTTP/1.1 200 OK"), "{head}");
        assert!(body.contains("got GET /x"), "{body}");
        sh.stop.store(true, Ordering::SeqCst);
    }

    fn via(kind: crate::upstream::UpstreamProxyType, port: u16) -> crate::upstream::UpstreamProxyConfig {
        crate::upstream::UpstreamProxyConfig { enabled: true, proxy_type: kind, host: "127.0.0.1".into(), port, ..Default::default() }
    }

    #[test]
    fn plain_http_goes_through_the_upstream_proxy() {
        let up = upstream();
        let (http_proxy, targets) = crate::upstream::mock::http_proxy();
        let sh = shared();
        sh.update_config(|c| c.upstream_proxy = via(crate::upstream::UpstreamProxyType::HttpConnect, http_proxy));
        let pp = running_proxy(&sh);
        let resp = through_proxy(pp, &format!("http://127.0.0.1:{up}/routed"));
        assert!(resp.contains("got GET /routed"), "{resp}");
        // forwarded with an absolute URL, as the tools do (no CONNECT for plain HTTP)
        assert_eq!(*targets.lock().unwrap(), [format!("http://127.0.0.1:{up}/routed")]);
        sh.stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn decrypted_https_goes_through_a_socks5_upstream() {
        let proxy_ca = Arc::new(CertificateAuthority::generate().unwrap());
        let server_ca = Arc::new(CertificateAuthority::generate().unwrap());
        let up = mock_https(server_ca.clone(), 1);
        let (socks, targets) = crate::upstream::mock::socks5_proxy();
        let (sh, pp) = mitm_proxy(proxy_ca.clone(), Some(&server_ca));
        sh.update_config(|c| c.upstream_proxy = via(crate::upstream::UpstreamProxyType::Socks5, socks));
        let tls = https_client(pp, &format!("127.0.0.1:{up}"), "127.0.0.1", &proxy_ca).unwrap();
        let mut io = BufReader::new(tls);
        let (head, body) = https_round_trip(&mut io, "GET /s HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(head.starts_with("HTTP/1.1 200 OK"), "{head}");
        assert!(body.contains("got GET /s"), "{body}");
        assert_eq!(*targets.lock().unwrap(), [format!("127.0.0.1:{up}")]);
        sh.stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn opaque_tunnels_go_through_the_upstream_proxy() {
        let echo = tcp_echo();
        let (http_proxy, targets) = crate::upstream::mock::http_proxy();
        let sh = shared();
        sh.update_config(|c| {
            c.decrypt_https = false;
            c.upstream_proxy = via(crate::upstream::UpstreamProxyType::HttpConnect, http_proxy);
        });
        let pp = running_proxy(&sh);
        let mut c = TcpStream::connect(("127.0.0.1", pp)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        c.write_all(format!("CONNECT 127.0.0.1:{echo} HTTP/1.1\r\nHost: 127.0.0.1:{echo}\r\n\r\n").as_bytes()).unwrap();
        let mut r = BufReader::new(c.try_clone().unwrap());
        let head = read_head(&mut r).unwrap();
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        c.write_all(b"ping").unwrap();
        let mut buf = [0u8; 4];
        r.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ping");
        assert_eq!(*targets.lock().unwrap(), [format!("127.0.0.1:{echo}")]);
        sh.stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn a_misconfigured_upstream_proxy_never_connects_directly() {
        let (up, got) = capture_upstream(ok_response());
        let sh = shared();
        sh.update_config(|c| c.upstream_proxy = crate::upstream::UpstreamProxyConfig { enabled: true, host: String::new(), ..Default::default() });
        let pp = running_proxy(&sh);
        let resp = String::from_utf8_lossy(&bytes_through(pp, format!("GET http://127.0.0.1:{up}/ HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())).into_owned();
        assert!(resp.starts_with("HTTP/1.1 502"), "{resp}");
        assert!(resp.contains("no host"), "{resp}");
        assert!(got.recv_timeout(Duration::from_millis(300)).is_err(), "the target was never contacted");
        sh.stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn a_chunked_request_body_is_joined_and_sent_with_a_length() {
        let (up, got) = capture_upstream(ok_response());
        let sh = shared();
        let pp = running_proxy(&sh);
        let req = format!("POST http://127.0.0.1:{up}/ HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n4\r\nbody\r\n3\r\n123\r\n0\r\n\r\n");
        let resp = String::from_utf8_lossy(&bytes_through(pp, req.as_bytes())).into_owned();
        assert!(resp.starts_with("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200"), "{resp}");
        let sent = String::from_utf8_lossy(&got.recv_timeout(Duration::from_secs(5)).expect("forwarded")).into_owned();
        assert!(sent.contains("Content-Length: 7\r\n") && sent.ends_with("body123"), "{sent}");
        assert!(!sent.to_ascii_lowercase().contains("transfer-encoding") && !sent.to_ascii_lowercase().contains("expect:"), "{sent}");
        sh.stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn a_compressed_response_is_kept_readable_in_history() {
        use std::io::Write as _;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(b"<p>hello secret page</p>").unwrap();
        let body = gz.finish().unwrap();
        let (head, text) = recorded_response(
            &format!("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n", body.len()),
            &body,
            false,
            body.len(),
            1024,
        );
        assert_eq!(text, b"<p>hello secret page</p>");
        assert!(!head.to_ascii_lowercase().contains("content-encoding") && head.contains("Content-Length: 24"), "{head}");
    }

    #[test]
    fn a_response_is_whole_by_its_own_framing() {
        assert!(response_complete(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", false));
        assert!(!response_complete(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok", false));
        assert!(response_complete(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n", false));
        assert!(response_complete(b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n", true), "a HEAD answer has no body");
        assert!(!response_complete(b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n", false), "an interim head is not the response");
        assert!(!response_complete(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: 1\n\n", false));
    }

    #[test]
    fn an_event_stream_reaches_the_client_before_it_ends() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let up = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Some(Ok(mut s)) = l.incoming().next() {
                let _ = read_head(&mut BufReader::new(s.try_clone().unwrap()));
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: first\n\n");
                // the stream stays open well past the point the client must already have data
                std::thread::sleep(Duration::from_secs(6));
            }
        });
        let sh = shared();
        let pp = running_proxy(&sh);
        let mut c = TcpStream::connect(("127.0.0.1", pp)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        c.write_all(format!("GET http://127.0.0.1:{up}/events HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes()).unwrap();
        let started = std::time::Instant::now();
        let mut buf = vec![0u8; 4096];
        let mut got = Vec::new();
        while !String::from_utf8_lossy(&got).contains("data: first") {
            let n = c.read(&mut buf).expect("the event arrives while the stream is still open");
            assert!(n > 0, "the stream closed before the event came through");
            got.extend_from_slice(&buf[..n]);
        }
        assert!(started.elapsed() < Duration::from_secs(4), "streamed, not held until the server closed");
        sh.stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn response_interception_holds_edits_and_recalculates_length() {
        let up = upstream();
        let sh = shared();
        sh.intercept.store(true, Ordering::SeqCst);
        sh.update_config(|c| {
            c.intercept_requests = false;
            c.intercept_responses = true;
        });
        let pp = running_proxy(&sh);
        let t = std::thread::spawn(move || through_proxy(pp, &format!("http://127.0.0.1:{up}/profile")));
        let mut waited = 0;
        while sh.held.lock().unwrap().is_empty() && waited < 200 {
            std::thread::sleep(Duration::from_millis(10));
            waited += 1;
        }
        let h = sh.held.lock().unwrap().remove(0);
        assert_eq!(h.kind, HeldKind::Response);
        assert!(h.note.contains("GET /profile"), "response note names request: {}", h.note);
        assert!(h.raw.contains("got GET /profile"), "{}", h.raw);
        let edited = h.raw.replace("got GET /profile HTTP/1.1", "edited-response-body-12345");
        h.reply.send(Decision::Forward(edited)).unwrap();
        let resp = t.join().unwrap();
        assert!(resp.contains("edited-response-body-12345"), "{resp}");
        assert!(resp.contains("Content-Length: 26"), "length updated from edit: {resp}");
        // History records the edited response too
        let entries = sh.history.entries();
        assert!(entries.last().unwrap().response.text().contains("edited-response-body-12345"));
        sh.stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn response_interception_skips_media_unless_rule_is_off() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let up = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in l.incoming().take(2).flatten() {
                let mut s = s;
                let _ = read_head(&mut BufReader::new(s.try_clone().unwrap()));
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: 4\r\n\r\nPNG!");
            }
        });
        let sh = shared();
        sh.intercept.store(true, Ordering::SeqCst);
        sh.update_config(|c| {
            c.intercept_requests = false;
            c.intercept_responses = true;
            c.intercept_response_skip_media = true;
        });
        let pp = running_proxy(&sh);
        // With skip_media on, image/png passes straight through without holding
        let resp = through_proxy(pp, &format!("http://127.0.0.1:{up}/img.png"));
        assert!(resp.contains("PNG!"), "{resp}");
        assert!(sh.held.lock().unwrap().is_empty());

        // With skip_media off, image/png IS held
        sh.update_config(|c| c.intercept_response_skip_media = false);
        let t = std::thread::spawn(move || through_proxy(pp, &format!("http://127.0.0.1:{up}/img.png")));
        let mut waited = 0;
        while sh.held.lock().unwrap().is_empty() && waited < 200 {
            std::thread::sleep(Duration::from_millis(10));
            waited += 1;
        }
        let h = sh.held.lock().unwrap().remove(0);
        assert_eq!(h.kind, HeldKind::Response);
        h.reply.send(Decision::Forward(h.raw.clone())).unwrap();
        assert!(t.join().unwrap().contains("PNG!"));
        sh.stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn forward_and_intercept_response_holds_even_when_auto_response_is_off() {
        let up = upstream();
        let sh = shared();
        sh.intercept.store(true, Ordering::SeqCst);
        sh.update_config(|c| {
            c.intercept_requests = true;
            c.intercept_responses = false;
        });
        let pp = running_proxy(&sh);
        let t = std::thread::spawn(move || through_proxy(pp, &format!("http://127.0.0.1:{up}/once")));
        let mut waited = 0;
        while sh.held.lock().unwrap().is_empty() && waited < 200 {
            std::thread::sleep(Duration::from_millis(10));
            waited += 1;
        }
        let req = sh.held.lock().unwrap().remove(0);
        assert_eq!(req.kind, HeldKind::Request);
        req.reply.send(Decision::ForwardAndInterceptResponse(req.raw.clone())).unwrap();

        waited = 0;
        while sh.held.lock().unwrap().is_empty() && waited < 200 {
            std::thread::sleep(Duration::from_millis(10));
            waited += 1;
        }
        let resp_held = sh.held.lock().unwrap().remove(0);
        assert_eq!(resp_held.kind, HeldKind::Response);
        let edited = resp_held.raw.replace("got GET /once", "intercepted-once");
        resp_held.reply.send(Decision::Forward(edited)).unwrap();
        assert!(t.join().unwrap().contains("intercepted-once"));
        sh.stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn dropping_an_intercepted_response_withholds_it_from_client() {
        let up = upstream();
        let sh = shared();
        sh.intercept.store(true, Ordering::SeqCst);
        sh.update_config(|c| {
            c.intercept_requests = false;
            c.intercept_responses = true;
        });
        let pp = running_proxy(&sh);
        let t = std::thread::spawn(move || through_proxy(pp, &format!("http://127.0.0.1:{up}/secret")));
        let mut waited = 0;
        while sh.held.lock().unwrap().is_empty() && waited < 200 {
            std::thread::sleep(Duration::from_millis(10));
            waited += 1;
        }
        let h = sh.held.lock().unwrap().remove(0);
        assert_eq!(h.kind, HeldKind::Response);
        h.reply.send(Decision::Drop).unwrap();
        let got = t.join().unwrap();
        assert!(!got.contains("got GET /secret"), "dropped response body must not reach client: {got:?}");
        sh.stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn websocket_interception_holds_edits_and_drops_messages() {
        // Minimal WebSocket echo server: upgrades and echoes back each text message prefixed with "echo:".
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let up = l.local_addr().unwrap().port();
        let server_saw: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let saw_c = server_saw.clone();
        std::thread::spawn(move || {
            let Ok((mut s, _)) = l.accept() else { return };
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            let mut br = BufReader::new(s.try_clone().unwrap());
            let Some(head) = read_head(&mut br) else { return };
            let key = header(&head, "sec-websocket-key").unwrap_or("").to_string();
            let accept = crate::websocket::accept_key(&key);
            let _ = s.write_all(
                format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n")
                    .as_bytes(),
            );
            let mut pending = br.buffer().to_vec();
            let mut buf = [0u8; 4096];
            loop {
                while let Ok(Some((f, used))) = crate::websocket::next_frame(&pending) {
                    pending.drain(..used);
                    if f.opcode == crate::websocket::Opcode::Text {
                        let txt = String::from_utf8_lossy(&f.payload).into_owned();
                        saw_c.lock().unwrap().push(txt.clone());
                        let reply = crate::websocket::encode(
                            crate::websocket::Opcode::Text,
                            format!("echo:{txt}").as_bytes(),
                            None,
                        );
                        if s.write_all(&reply).is_err() {
                            return;
                        }
                    } else if f.opcode == crate::websocket::Opcode::Close {
                        return;
                    }
                }
                match s.read(&mut buf) {
                    Ok(0) | Err(_) => return,
                    Ok(n) => pending.extend_from_slice(&buf[..n]),
                }
            }
        });

        let sh = shared();
        sh.intercept.store(true, Ordering::SeqCst);
        sh.update_config(|c| {
            c.intercept_ws_c2s = true;
            c.intercept_ws_s2c = true;
        });
        let pp = running_proxy(&sh);

        let mut c = TcpStream::connect(("127.0.0.1", pp)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let req = format!(
            "GET http://127.0.0.1:{up}/ws HTTP/1.1\r\nHost: 127.0.0.1:{up}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        c.write_all(req.as_bytes()).unwrap();
        let mut cr = BufReader::new(c.try_clone().unwrap());
        let ans = read_head(&mut cr).unwrap();
        assert!(ans.starts_with("HTTP/1.1 101"), "{ans}");

        // 1. Send a client message -> hold C2S, edit "hello" -> "edited", hold S2C echo, edit -> "final"
        let frame1 = crate::websocket::encode(crate::websocket::Opcode::Text, b"hello", Some([1, 2, 3, 4]));
        c.write_all(&frame1).unwrap();
        let mut waited = 0;
        while sh.held.lock().unwrap().is_empty() && waited < 300 {
            std::thread::sleep(Duration::from_millis(10));
            waited += 1;
        }
        let h_c2s = sh.held.lock().unwrap().remove(0);
        assert_eq!(h_c2s.kind, HeldKind::WebSocket(crate::websocket::Direction::ClientToServer));
        assert_eq!(h_c2s.raw, "hello");
        h_c2s.reply.send(Decision::Forward("edited".into())).unwrap();

        // Wait for server echo to be held S2C
        waited = 0;
        while sh.held.lock().unwrap().is_empty() && waited < 300 {
            std::thread::sleep(Duration::from_millis(10));
            waited += 1;
        }
        let h_s2c = sh.held.lock().unwrap().remove(0);
        assert_eq!(h_s2c.kind, HeldKind::WebSocket(crate::websocket::Direction::ServerToClient));
        assert_eq!(h_s2c.raw, "echo:edited");
        h_s2c.reply.send(Decision::Forward("final-to-client".into())).unwrap();

        // Client reads the edited server frame
        let mut cbuf = cr.buffer().to_vec();
        let mut tmp = [0u8; 4096];
        let got_frame = loop {
            if let Ok(Some((f, _))) = crate::websocket::next_frame(&cbuf) {
                break f;
            }
            let n = c.read(&mut tmp).unwrap();
            assert!(n > 0);
            cbuf.extend_from_slice(&tmp[..n]);
        };
        assert_eq!(String::from_utf8_lossy(&got_frame.payload), "final-to-client");

        // 2. Send a second client message and DROP it -> server never sees it
        let frame2 = crate::websocket::encode(crate::websocket::Opcode::Text, b"drop-me", Some([5, 6, 7, 8]));
        c.write_all(&frame2).unwrap();
        waited = 0;
        while sh.held.lock().unwrap().is_empty() && waited < 300 {
            std::thread::sleep(Duration::from_millis(10));
            waited += 1;
        }
        let h_drop = sh.held.lock().unwrap().remove(0);
        assert_eq!(h_drop.raw, "drop-me");
        h_drop.reply.send(Decision::Drop).unwrap();
        std::thread::sleep(Duration::from_millis(80));
        assert_eq!(*server_saw.lock().unwrap(), vec!["edited".to_string()], "dropped message never reached server");

        sh.stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn ca_download_portal_serves_html_der_and_pem() {
        let ca = Arc::new(CertificateAuthority::generate().unwrap());
        let (sh, pp) = mitm_proxy(ca.clone(), None);
        // 1. HTML portal via http://forgeproxy/
        let html = through_proxy(pp, "http://forgeproxy/");
        assert!(html.starts_with("HTTP/1.1 200 OK"), "{html}");
        assert!(html.contains(&ca.fingerprint()), "portal shows CA fingerprint: {html}");
        assert!(html.contains("/cert.der") && html.contains("/cert.pem"), "{html}");

        // 2. Direct GET /cert.der (as a phone/browser hitting the listener directly)
        let der_resp = bytes_through(pp, b"GET /cert.der HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        let split = der_resp.windows(4).position(|w| w == b"\r\n\r\n").expect("head/body");
        let head = String::from_utf8_lossy(&der_resp[..split]);
        assert!(head.contains("application/x-x509-ca-cert"), "{head}");
        assert_eq!(&der_resp[split + 4..], ca.ca_cert_der.as_slice());

        // 3. Direct GET /cert.pem
        let pem_resp = String::from_utf8_lossy(&bytes_through(pp, b"GET /cert.pem HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")).into_owned();
        assert!(pem_resp.contains("application/x-pem-file"), "{pem_resp}");
        assert!(pem_resp.ends_with(&ca.ca_cert_pem), "exact PEM returned");
        assert!(sh.history.is_empty(), "CA portal hits do not pollute target history");
        sh.stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn invisible_mode_proxies_origin_form_http_and_direct_tls_sni() {
        // 1. Plain HTTP origin-form routed via Host header
        let up = upstream();
        let ca = Arc::new(CertificateAuthority::generate().unwrap());
        let server_ca = Arc::new(CertificateAuthority::generate().unwrap());
        let https_up = mock_https(server_ca.clone(), 1);
        let sh = shared();
        *sh.tls.lock().unwrap() = Some(Arc::new(TlsConfigCache::new(ca.clone())));
        sh.update_config(|c| c.verify_upstream_tls = false);

        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let running = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let opts = ListenerOptions { invisible: true, ..Default::default() };
        let listener = listen_with(sh.clone(), format!("127.0.0.1:{port}"), opts, running.clone(), stop.clone()).unwrap();
        let raw = format!("GET /invisible-http HTTP/1.1\r\nHost: 127.0.0.1:{up}\r\n\r\n");
        let resp = String::from_utf8_lossy(&bytes_through(port, raw.as_bytes())).into_owned();
        assert!(resp.contains("got GET /invisible-http"), "{resp}");
        assert_eq!(listener.shutdown(Duration::from_secs(2)), 0);

        // 2. Direct TLS (no CONNECT) with SNI "app.invisible.test" redirected to https_up
        let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let port2 = l2.local_addr().unwrap().port();
        drop(l2);
        let running2 = Arc::new(AtomicBool::new(false));
        let stop2 = Arc::new(AtomicBool::new(false));
        let opts2 = ListenerOptions {
            invisible: true,
            redirect_host: "127.0.0.1".into(),
            redirect_port: https_up,
            force_tls: false,
        };
        let listener2 = listen_with(sh.clone(), format!("127.0.0.1:{port2}"), opts2, running2, stop2).unwrap();

        let mut roots = rustls::RootCertStore::empty();
        roots.add(rustls_pki_types::CertificateDer::from(ca.ca_cert_der.clone())).unwrap();
        let cfg = client_config_with(roots);
        let sni = rustls_pki_types::ServerName::try_from("app.invisible.test".to_string()).unwrap();
        let conn = rustls::ClientConnection::new(cfg, sni).unwrap();
        let tcp = TcpStream::connect(("127.0.0.1", port2)).unwrap();
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
        let tls = rustls::StreamOwned::new(conn, tcp);
        let mut io = BufReader::new(tls);
        let (head, body) = https_round_trip(&mut io, "GET /invisible-tls HTTP/1.1\r\nHost: app.invisible.test\r\n\r\n");
        assert!(head.starts_with("HTTP/1.1 200 OK"), "{head}");
        assert!(body.contains("got GET /invisible-tls"), "{body}");
        drop(io);
        assert_eq!(listener2.shutdown(Duration::from_secs(2)), 0);
        assert_eq!(sh.history.len(), 2, "both invisible exchanges recorded");
    }

    #[test]
    fn multiple_listeners_share_one_store_and_stop_independently() {
        let up = upstream();
        let up2 = upstream();
        let sh = shared();
        let pick_port = || {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let p1 = pick_port();
        let p2 = pick_port();
        let r1 = Arc::new(AtomicBool::new(false));
        let s1 = Arc::new(AtomicBool::new(false));
        let r2 = Arc::new(AtomicBool::new(false));
        let s2 = Arc::new(AtomicBool::new(false));
        let l1 = listen_with(sh.clone(), format!("127.0.0.1:{p1}"), ListenerOptions::default(), r1.clone(), s1.clone()).unwrap();
        let l2 = listen_with(sh.clone(), format!("127.0.0.1:{p2}"), ListenerOptions::default(), r2.clone(), s2.clone()).unwrap();

        assert!(through_proxy(p1, &format!("http://127.0.0.1:{up}/one")).contains("got GET /one"));
        assert!(through_proxy(p2, &format!("http://127.0.0.1:{up}/two")).contains("got GET /two"));

        // Stopping listener 2 leaves listener 1 running and serving
        assert_eq!(l2.shutdown(Duration::from_secs(2)), 0);
        assert!(!r2.load(Ordering::SeqCst));
        assert!(r1.load(Ordering::SeqCst));
        assert!(through_proxy(p1, &format!("http://127.0.0.1:{up2}/three")).contains("got GET /three"));
        assert_eq!(sh.history.len(), 3);
        assert_eq!(l1.shutdown(Duration::from_secs(2)), 0);
    }

    #[test]
    fn http2_proxy_both_directions_and_direct_client_end_to_end() {
        use crate::ca::{CertificateAuthority, TlsConfigCache};
        let server_ca = Arc::new(CertificateAuthority::generate().unwrap());
        let server_tls = TlsConfigCache::new(server_ca.clone())
            .get_server_config_alpn("127.0.0.1", true)
            .unwrap();

        // Spawn a real TLS + ALPN h2 upstream server handling 2 connections (1 proxied, 1 direct).
        let up_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_port = up_listener.local_addr().unwrap().port();
        let up_handle = std::thread::spawn(move || {
            for _ in 0..2 {
                let Ok((mut tcp, _)) = up_listener.accept() else { break };
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                let mut conn = rustls::ServerConnection::new(server_tls.clone()).unwrap();
                while conn.is_handshaking() {
                    conn.complete_io(&mut tcp).unwrap();
                }
                assert_eq!(conn.alpn_protocol(), Some(b"h2".as_slice()), "upstream must negotiate ALPN h2");
                let tls = rustls::StreamOwned::new(conn, tcp);
                let mut h2 = crate::h2::H2ServerConn::accept(tls, 1024 * 1024).unwrap();
                if let Ok(Some(req)) = h2.next_request() {
                    let injected = req
                        .headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("x-mr-h2"))
                        .map(|(_, v)| v.as_str())
                        .unwrap_or("none");
                    let body = format!("h2-ok method={} path={} mr={} body={}", req.method, req.path, injected, String::from_utf8_lossy(&req.body));
                    h2.send_response(
                        req.stream_id,
                        200,
                        &[("content-type".into(), "text/plain".into()), ("x-upstream-proto".into(), "h2".into())],
                        body.as_bytes(),
                    )
                    .unwrap();
                }
                let mut tls = h2.into_inner();
                let _ = tls.flush();
                tls.conn.send_close_notify();
                let _ = tls.flush();
                let _ = tls.sock.shutdown(std::net::Shutdown::Write);
                let mut drain = [0u8; 256];
                while tls.sock.read(&mut drain).unwrap_or(0) > 0 {}
            }
        });

        // 1. Start MITM proxy with HTTP/2 enabled and a Match & Replace rule adding X-MR-H2.
        let proxy_ca = Arc::new(CertificateAuthority::generate().unwrap());
        let sh = shared();
        *sh.tls.lock().unwrap() = Some(Arc::new(TlsConfigCache::new(proxy_ca.clone())));
        let mut mr = crate::rewrite::Rule::new(crate::rewrite::RuleType::RequestHeader);
        mr.replace_text = "X-MR-H2: rewritten".into();
        sh.update_config(|c| {
            c.verify_upstream_tls = false;
            c.enable_http2 = true;
            c.rules.push(mr);
        });

        let pp = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let running = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let listener = listen_with(sh.clone(), format!("127.0.0.1:{pp}"), ListenerOptions::default(), running, stop).unwrap();

        // Client CONNECTs through proxy and negotiates ALPN h2 with the MITM proxy.
        let mut sock = TcpStream::connect(("127.0.0.1", pp)).unwrap();
        let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = sock.set_write_timeout(Some(Duration::from_secs(5)));
        sock.write_all(format!("CONNECT 127.0.0.1:{up_port} HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\n\r\n").as_bytes())
            .unwrap();
        let mut connect_head = Vec::new();
        let mut byte = [0u8; 1];
        while !connect_head.ends_with(b"\r\n\r\n") {
            sock.read_exact(&mut byte).unwrap();
            connect_head.push(byte[0]);
        }
        assert!(String::from_utf8_lossy(&connect_head).starts_with("HTTP/1.1 200"), "CONNECT succeeded");

        let mut roots = rustls::RootCertStore::empty();
        roots.add(rustls_pki_types::CertificateDer::from(proxy_ca.ca_cert_der.clone())).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut ccfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        ccfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let sni = rustls_pki_types::ServerName::try_from("127.0.0.1".to_string()).unwrap();
        let mut cconn = rustls::ClientConnection::new(Arc::new(ccfg), sni).unwrap();
        while cconn.is_handshaking() {
            cconn.complete_io(&mut sock).unwrap();
        }
        assert_eq!(cconn.alpn_protocol(), Some(b"h2".as_slice()), "browser leg negotiated ALPN h2 with proxy");

        let mut ctls = rustls::StreamOwned::new(cconn, sock);
        let resp = crate::h2::exchange_client_stream(
            &mut ctls,
            "POST",
            "https",
            &format!("127.0.0.1:{up_port}"),
            "/h2-test",
            &[("content-type".into(), "application/json".into())],
            b"{\"v\":2}",
            1024 * 1024,
        )
        .unwrap();
        assert_eq!(resp.status_code, 200);
        assert_eq!(resp.header_value("x-upstream-proto"), Some("h2"));
        assert_eq!(
            String::from_utf8_lossy(&resp.body),
            "h2-ok method=POST path=/h2-test mr=rewritten body={\"v\":2}"
        );
        drop(ctls);
        assert_eq!(listener.shutdown(Duration::from_secs(2)), 0);

        let entries = sh.history.entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].protocol_label(), "HTTP/2");
        assert_eq!(entries[0].protocol_short(), "H2");
        // Filter expression matches `proto:HTTP/2`
        let expr = crate::query::CompiledQuery::compile("proto:HTTP/2", &[], &[]).unwrap();
        assert!(expr.matches_row(&entries[0]));
        let expr_h1 = crate::query::CompiledQuery::compile("proto:HTTP/1.1", &[], &[]).unwrap();
        assert!(!expr_h1.matches_row(&entries[0]));

        // 2. Direct client (`h2::send_http2_request`, used by Repeater HTTP/2 & CLI --http2)
        let mut opts = crate::http::SendOptions::default();
        opts.net.verify_tls = false;
        let direct = crate::h2::send_http2_request(
            "GET",
            &format!("https://127.0.0.1:{up_port}/direct-h2"),
            &[],
            "",
            true,
            false,
            &opts,
        );
        assert!(direct.error.is_none(), "{:?}", direct.error);
        assert_eq!(direct.version, "HTTP/2");
        assert_eq!(direct.status, "200 OK");
        assert!(direct.body.contains("h2-ok method=GET path=/direct-h2"), "{}", direct.body);

        up_handle.join().unwrap();
    }

    #[test]
    fn held_kind_labels_are_ascii_and_match_ws_direction() {
        let cases = [
            (HeldKind::Request, "Request"),
            (HeldKind::Response, "Response"),
            (HeldKind::WebSocket(crate::websocket::Direction::ClientToServer), "WS -> Server"),
            (HeldKind::WebSocket(crate::websocket::Direction::ServerToClient), "WS -> Client"),
        ];
        for (kind, expected) in cases {
            let label = kind.label();
            assert!(label.is_ascii(), "label must be ASCII for bundled font: {label:?}");
            assert_eq!(label, expected);
        }
    }

    #[test]
    fn read_chunked_body_rejects_overflow_bad_crlf_and_excess_trailers() {
        let mut first_overflow = std::io::Cursor::new(format!("{:x}\r\n", usize::MAX).into_bytes());
        assert_eq!(read_chunked_body(&mut first_overflow), None);

        let mut second_overflow = std::io::Cursor::new(format!("1\r\na\r\n{:x}\r\n", usize::MAX).into_bytes());
        assert_eq!(read_chunked_body(&mut second_overflow), None);

        let mut bad_crlf = std::io::Cursor::new(b"4\r\nbodyXX0\r\n\r\n".to_vec());
        assert_eq!(read_chunked_body(&mut bad_crlf), None);

        let mut many_trailers = Vec::from(&b"1\r\na\r\n0\r\n"[..]);
        for i in 0..130 {
            many_trailers.extend_from_slice(format!("X-T{i}: v\r\n").as_bytes());
        }
        many_trailers.extend_from_slice(b"\r\n");
        let mut cursor_trailers = std::io::Cursor::new(many_trailers);
        assert_eq!(read_chunked_body(&mut cursor_trailers), None);

        let mut valid = std::io::Cursor::new(b"2;ext=1\r\nhi\r\n3\r\n!\r\n\r\n0;last=yes\r\nX-Checksum: 123\r\n\r\n".to_vec());
        assert_eq!(read_chunked_body(&mut valid).as_deref(), Some(&b"hi!\r\n"[..]));
    }

    #[test]
    fn chunked_request_usize_max_returns_400_without_panic() {
        let up = upstream();
        let sh = shared();
        let pp = free_port();
        let listener = listen_with(
            sh.clone(),
            format!("127.0.0.1:{pp}"),
            ListenerOptions::default(),
            sh.running.clone(),
            sh.stop.clone(),
        )
        .unwrap();

        let mut c = TcpStream::connect(("127.0.0.1", pp)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req = format!(
            "POST http://127.0.0.1:{up}/overflow HTTP/1.1\r\nHost: 127.0.0.1:{up}\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n{:x}\r\n",
            usize::MAX
        );
        c.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        let _ = c.read_to_string(&mut resp);
        assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "unexpected response: {resp}");
        assert_eq!(listener.shutdown(Duration::from_secs(2)), 0);
    }

    #[test]
    fn response_complete_handles_trailers_extensions_and_embedded_terminator() {
        // Embedded `0\r\n\r\n` inside a chunk payload must not falsely complete the response.
        assert!(!response_complete(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7\r\nab0\r\n\r\n",
            false
        ));
        assert!(!response_complete(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7\r\nab0\r\n\r\n\r\n",
            false
        ));
        assert!(response_complete(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7\r\nab0\r\n\r\n\r\n0\r\n\r\n",
            false
        ));

        // Chunk extensions and leading zeros on the terminating chunk.
        assert!(response_complete(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2;foo=1\r\nok\r\n0;bar=2\r\n\r\n",
            false
        ));
        assert!(response_complete(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n00\r\n\r\n",
            false
        ));

        // Trailers must be terminated by the final empty CRLF line.
        assert!(!response_complete(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nX-Checksum: abc\r\n",
            false
        ));
        assert!(response_complete(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nX-Checksum: abc\r\n\r\n",
            false
        ));
    }

    #[test]
    fn chunked_response_with_embedded_terminator_and_trailers_does_not_stall_or_truncate() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let up = l.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            if let Some(Ok(mut s)) = l.incoming().next() {
                let _ = read_head(&mut BufReader::new(s.try_clone().unwrap()));
                let chunk1 = b"prefix-0\r\n\r\n";
                let chunk2 = b"-after";
                let resp = [
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n".as_slice(),
                    format!("{:x}\r\n", chunk1.len()).as_bytes(),
                    chunk1,
                    b"\r\n",
                    format!("{:x};ext=val\r\n", chunk2.len()).as_bytes(),
                    chunk2,
                    b"\r\n0;end=1\r\nX-Digest: sha256\r\n\r\n",
                ]
                .concat();
                let _ = s.write_all(&resp);
                let _ = s.flush();
                // Keep socket open well past STREAM_AFTER (1500 ms) so naive response_complete would stall.
                std::thread::sleep(Duration::from_secs(3));
            }
        });

        let sh = shared();
        let pp = free_port();
        let listener = listen_with(
            sh.clone(),
            format!("127.0.0.1:{pp}"),
            ListenerOptions::default(),
            sh.running.clone(),
            sh.stop.clone(),
        )
        .unwrap();

        let started = std::time::Instant::now();
        let mut c = TcpStream::connect(("127.0.0.1", pp)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        c.write_all(format!("GET http://127.0.0.1:{up}/chunked HTTP/1.1\r\nHost: 127.0.0.1:{up}\r\n\r\n").as_bytes())
            .unwrap();
        let mut raw = Vec::new();
        let _ = c.read_to_end(&mut raw);
        let elapsed = started.elapsed();

        let text = String::from_utf8_lossy(&raw);
        assert!(elapsed < Duration::from_secs(1), "chunked response stalled for {elapsed:?}");
        assert!(text.contains("prefix-0\r\n\r\n-after"), "response body was truncated or corrupted: {text}");
        let entries = sh.history.entries();
        assert_eq!(entries.len(), 1);
        assert!(!entries[0].row.truncated, "history entry should not be marked truncated");
        let resp_body = entries[0].response.text();
        assert!(resp_body.contains("prefix-0\r\n\r\n-after"), "recorded body missing full payload: {resp_body}");

        assert_eq!(listener.shutdown(Duration::from_secs(2)), 0);
        let _ = server.join();
    }

    #[test]
    fn direct_upstream_read_timeout_returns_502_promptly() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let up = l.local_addr().unwrap().port();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            if let Some(Ok(_s)) = l.incoming().next() {
                let _ = done_rx.recv_timeout(Duration::from_secs(10));
            }
        });

        let sh = shared();
        sh.update_config(|c| c.read_timeout_secs = 1);
        let pp = free_port();
        let listener = listen_with(
            sh.clone(),
            format!("127.0.0.1:{pp}"),
            ListenerOptions::default(),
            sh.running.clone(),
            sh.stop.clone(),
        )
        .unwrap();

        let started = std::time::Instant::now();
        let mut c = TcpStream::connect(("127.0.0.1", pp)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
        c.write_all(format!("GET http://127.0.0.1:{up}/hang HTTP/1.1\r\nHost: 127.0.0.1:{up}\r\n\r\n").as_bytes())
            .unwrap();
        let mut resp = String::new();
        let _ = c.read_to_string(&mut resp);
        let elapsed = started.elapsed();

        assert!(resp.starts_with("HTTP/1.1 502 Bad Gateway"), "expected 502 on silent upstream, got: {resp}");
        assert!(elapsed < Duration::from_secs(3), "upstream read timed out too slowly: {elapsed:?}");

        let _ = done_tx.send(());
        assert_eq!(listener.shutdown(Duration::from_secs(2)), 0);
        let _ = server.join();
    }

    #[test]
    fn connect_tunnel_shuts_down_cleanly_without_leaking_threads() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let up = l.local_addr().unwrap().port();
        let (close_tx, close_rx) = std::sync::mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            if let Some(Ok(mut s)) = l.incoming().next() {
                let mut buf = [0u8; 4];
                if s.read_exact(&mut buf).is_ok() {
                    let _ = s.write_all(b"pong");
                }
                let _ = close_rx.recv_timeout(Duration::from_secs(10));
            }
        });

        let sh = shared();
        sh.update_config(|c| c.decrypt_https = false);
        let pp = free_port();
        let listener = listen_with(
            sh.clone(),
            format!("127.0.0.1:{pp}"),
            ListenerOptions::default(),
            sh.running.clone(),
            sh.stop.clone(),
        )
        .unwrap();

        let mut c = TcpStream::connect(("127.0.0.1", pp)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        c.write_all(format!("CONNECT 127.0.0.1:{up} HTTP/1.1\r\nHost: 127.0.0.1:{up}\r\n\r\n").as_bytes())
            .unwrap();
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            c.read_exact(&mut b).unwrap();
            head.push(b[0]);
        }
        assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));
        c.write_all(b"ping").unwrap();
        let mut pong = [0u8; 4];
        c.read_exact(&mut pong).unwrap();
        assert_eq!(&pong, b"pong");

        // Shut down listener while client and upstream sockets are both open and idle.
        let remaining = listener.shutdown(Duration::from_secs(2));
        assert_eq!(remaining, 0, "CONNECT tunnel leaked {remaining} open connection(s)");

        let _ = close_tx.send(());
        let _ = server.join();
    }

    #[test]
    fn secondary_listener_shuts_down_with_idle_conn_and_tunnel_without_affecting_primary() {
        let up = upstream();
        let t_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let t_port = t_listener.local_addr().unwrap().port();
        let (close_tx, close_rx) = std::sync::mpsc::channel::<()>();
        let t_server = std::thread::spawn(move || {
            if let Some(Ok(mut s)) = t_listener.incoming().next() {
                let mut buf = [0u8; 2];
                if s.read_exact(&mut buf).is_ok() {
                    let _ = s.write_all(b"ok");
                }
                let _ = close_rx.recv_timeout(Duration::from_secs(10));
            }
        });

        let sh = shared();
        sh.update_config(|c| c.decrypt_https = false);
        let p1 = free_port();
        let p2 = free_port();
        let r1 = Arc::new(AtomicBool::new(false));
        let s1 = Arc::new(AtomicBool::new(false));
        let r2 = Arc::new(AtomicBool::new(false));
        let s2 = Arc::new(AtomicBool::new(false));

        let l1 = listen_with(sh.clone(), format!("127.0.0.1:{p1}"), ListenerOptions::default(), r1.clone(), s1.clone()).unwrap();
        let l2 = listen_with(sh.clone(), format!("127.0.0.1:{p2}"), ListenerOptions::default(), r2.clone(), s2.clone()).unwrap();

        // Keep an idle HTTP client and an active CONNECT tunnel open on secondary listener l2.
        let _idle_c = TcpStream::connect(("127.0.0.1", p2)).unwrap();
        let mut tunnel_c = TcpStream::connect(("127.0.0.1", p2)).unwrap();
        tunnel_c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        tunnel_c
            .write_all(format!("CONNECT 127.0.0.1:{t_port} HTTP/1.1\r\nHost: 127.0.0.1:{t_port}\r\n\r\n").as_bytes())
            .unwrap();
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            tunnel_c.read_exact(&mut b).unwrap();
            head.push(b[0]);
        }
        tunnel_c.write_all(b"hi").unwrap();
        let mut reply = [0u8; 2];
        tunnel_c.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"ok");

        assert_eq!(l2.shutdown(Duration::from_secs(2)), 0, "secondary listener leaked open connections");
        assert!(!r2.load(Ordering::SeqCst));
        assert!(r1.load(Ordering::SeqCst), "primary listener must keep running");
        assert!(through_proxy(p1, &format!("http://127.0.0.1:{up}/still-alive")).contains("got GET /still-alive"));
        assert_eq!(l1.shutdown(Duration::from_secs(2)), 0);

        let _ = close_tx.send(());
        let _ = t_server.join();
    }

    #[test]
    fn configure_client_timeouts_sets_read_and_write_timeouts() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let accept = std::thread::spawn(move || {
            let _ = l.accept();
        });
        let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        configure_client_timeouts(&s, Duration::from_millis(350));
        assert!(s.read_timeout().ok().flatten().is_some(), "client read timeout must be set");
        assert!(s.write_timeout().ok().flatten().is_some(), "client write timeout must be set");
        let _ = accept.join();
    }

    #[test]
    fn extract_tls_sni_handles_multi_record_pq_sized_client_hello() {
        // Build a synthetic ~2.2 KiB PQ-sized ClientHello (with a large fake key_share extension
        // BEFORE the SNI extension) split across two TLS 0x16 Handshake records.
        let sni_host = b"pq.example.test";
        let mut sni_ext = Vec::new();
        let list_len = (1 + 2 + sni_host.len()) as u16;
        sni_ext.extend_from_slice(&0x0000u16.to_be_bytes());
        sni_ext.extend_from_slice(&(2 + list_len).to_be_bytes());
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0x00); // host_name
        sni_ext.extend_from_slice(&(sni_host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(sni_host);

        let mut pq_ext = Vec::new();
        let pq_payload = vec![0x42u8; 1800]; // simulates X25519MLKEM768 key_share
        pq_ext.extend_from_slice(&0x0033u16.to_be_bytes());
        pq_ext.extend_from_slice(&(pq_payload.len() as u16).to_be_bytes());
        pq_ext.extend_from_slice(&pq_payload);

        let mut exts = Vec::new();
        exts.extend_from_slice(&pq_ext);
        exts.extend_from_slice(&sni_ext);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        body.extend_from_slice(&[0x11; 32]); // random
        body.push(0); // session_id len
        body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites len
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.push(1); // compression_methods len
        body.push(0); // null compression
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let hs_len = body.len();
        hs.push(((hs_len >> 16) & 0xff) as u8);
        hs.push(((hs_len >> 8) & 0xff) as u8);
        hs.push((hs_len & 0xff) as u8);
        hs.extend_from_slice(&body);

        // Split the handshake message across 2 TLS records right inside the PQ extension.
        let split = 1000usize;
        let mut wire = Vec::new();
        for chunk in [&hs[..split], &hs[split..]] {
            wire.push(0x16);
            wire.extend_from_slice(&[0x03, 0x01]);
            wire.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            wire.extend_from_slice(chunk);
        }
        assert_eq!(extract_tls_sni(&wire).as_deref(), Some("pq.example.test"));
    }

    #[test]
    fn fragmented_tls_client_hello_sni_peek_and_replay_succeeds_in_invisible_and_mitm() {
        use crate::ca::{CertificateAuthority, TlsConfigCache};

        let proxy_ca = Arc::new(CertificateAuthority::generate().unwrap());
        let server_ca = Arc::new(CertificateAuthority::generate().unwrap());
        let https_up = mock_https(server_ca.clone(), 2);

        let sh = shared();
        *sh.tls.lock().unwrap() = Some(Arc::new(TlsConfigCache::new(proxy_ca.clone())));
        sh.update_config(|c| {
            c.verify_upstream_tls = false;
            c.enable_http2 = false;
        });

        let mut roots = rustls::RootCertStore::empty();
        roots.add(rustls_pki_types::CertificateDer::from(proxy_ca.ca_cert_der.clone())).unwrap();
        let client_cfg = client_config_with(roots);

        // Helper that completes a real TLS ClientHello by dripping it in 2 TCP segments separated
        // by a delay (simulating a multi-packet PQ ClientHello), then does an HTTP/1.1 request.
        let send_fragmented_tls = |mut tcp: TcpStream, sni_host: &str, path: &str| -> (String, String) {
            let sni = rustls_pki_types::ServerName::try_from(sni_host.to_string()).unwrap();
            let mut conn = rustls::ClientConnection::new(client_cfg.clone(), sni).unwrap();
            // Capture the ClientHello bytes rustls wants to write.
            let mut hello = Vec::new();
            conn.write_tls(&mut hello).unwrap();
            assert!(hello.len() > 60, "expected real ClientHello bytes");
            // Drip first 40 bytes (before SNI extension!), pause, then send the rest.
            tcp.write_all(&hello[..40]).unwrap();
            tcp.flush().unwrap();
            std::thread::sleep(Duration::from_millis(60));
            tcp.write_all(&hello[40..]).unwrap();
            tcp.flush().unwrap();
            while conn.is_handshaking() {
                conn.complete_io(&mut tcp).unwrap();
            }
            let tls = rustls::StreamOwned::new(conn, tcp);
            let mut io = BufReader::new(tls);
            https_round_trip(&mut io, &format!("GET {path} HTTP/1.1\r\nHost: {sni_host}\r\n\r\n"))
        };

        // 1. Invisible TLS listener with fragmented ClientHello (no redirect_host needed for cert minting;
        //    we set redirect_port so the test connects to local mock_https while SNI supplies the cert host!).
        let p_inv = free_port();
        let inv_opts = ListenerOptions {
            invisible: true,
            redirect_host: "127.0.0.1".into(),
            redirect_port: https_up,
            force_tls: false,
        };
        let l_inv = listen_with(
            sh.clone(),
            format!("127.0.0.1:{p_inv}"),
            inv_opts,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        let tcp_inv = TcpStream::connect(("127.0.0.1", p_inv)).unwrap();
        let _ = tcp_inv.set_read_timeout(Some(Duration::from_secs(5)));
        let (h_inv, b_inv) = send_fragmented_tls(tcp_inv, "frag-inv.test", "/frag-inv");
        assert!(h_inv.starts_with("HTTP/1.1 200 OK"), "{h_inv}");
        assert!(b_inv.contains("got GET /frag-inv"), "{b_inv}");
        assert_eq!(l_inv.shutdown(Duration::from_secs(2)), 0);

        // 2. CONNECT MITM to IP with different SNI host, fragmented across 2 TCP segments.
        //    Proxy MUST read full ClientHello to extract SNI "frag-mitm.test" and mint cert for it!
        let p_mitm = free_port();
        let l_mitm = listen_with(
            sh.clone(),
            format!("127.0.0.1:{p_mitm}"),
            ListenerOptions::default(),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        let mut tcp_mitm = TcpStream::connect(("127.0.0.1", p_mitm)).unwrap();
        let _ = tcp_mitm.set_read_timeout(Some(Duration::from_secs(5)));
        tcp_mitm
            .write_all(format!("CONNECT 127.0.0.1:{https_up} HTTP/1.1\r\nHost: 127.0.0.1:{https_up}\r\n\r\n").as_bytes())
            .unwrap();
        let mut ch = Vec::new();
        let mut b = [0u8; 1];
        while !ch.ends_with(b"\r\n\r\n") {
            tcp_mitm.read_exact(&mut b).unwrap();
            ch.push(b[0]);
        }
        let (h_mitm, b_mitm) = send_fragmented_tls(tcp_mitm, "frag-mitm.test", "/frag-mitm");
        assert!(h_mitm.starts_with("HTTP/1.1 200 OK"), "{h_mitm}");
        assert!(b_mitm.contains("got GET /frag-mitm"), "{b_mitm}");
        assert_eq!(l_mitm.shutdown(Duration::from_secs(2)), 0);
    }

    #[test]
    fn proxied_h2_large_response_past_64k_window_respects_client_flow_control() {
        use crate::ca::{CertificateAuthority, TlsConfigCache};

        let server_ca = Arc::new(CertificateAuthority::generate().unwrap());
        let server_tls = TlsConfigCache::new(server_ca.clone())
            .get_server_config_alpn("127.0.0.1", true)
            .unwrap();

        let payload: Vec<u8> = (0..(160 * 1024)).map(|i| (i % 251) as u8).collect();
        let payload_up = payload.clone();

        let up_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_port = up_listener.local_addr().unwrap().port();
        let up_handle = std::thread::spawn(move || {
            let (mut tcp, _) = up_listener.accept().unwrap();
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
            let mut conn = rustls::ServerConnection::new(server_tls).unwrap();
            while conn.is_handshaking() {
                conn.complete_io(&mut tcp).unwrap();
            }
            let tls = rustls::StreamOwned::new(conn, tcp);
            let mut h2 = crate::h2::H2ServerConn::accept(tls, 1024 * 1024).unwrap();
            if let Ok(Some(req)) = h2.next_request() {
                h2.send_response(
                    req.stream_id,
                    200,
                    &[
                        ("content-type".into(), "application/octet-stream".into()),
                        ("content-length".into(), payload_up.len().to_string()),
                    ],
                    &payload_up,
                )
                .unwrap();
            }
            let mut tls = h2.into_inner();
            let _ = tls.flush();
            tls.conn.send_close_notify();
            let _ = tls.flush();
            let _ = tls.sock.shutdown(std::net::Shutdown::Write);
            let mut drain = [0u8; 256];
            while tls.sock.read(&mut drain).unwrap_or(0) > 0 {}
        });

        let proxy_ca = Arc::new(CertificateAuthority::generate().unwrap());
        let sh = shared();
        *sh.tls.lock().unwrap() = Some(Arc::new(TlsConfigCache::new(proxy_ca.clone())));
        sh.update_config(|c| {
            c.verify_upstream_tls = false;
            c.enable_http2 = true;
        });
        let pp = free_port();
        let listener = listen_with(
            sh.clone(),
            format!("127.0.0.1:{pp}"),
            ListenerOptions::default(),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();

        let mut sock = TcpStream::connect(("127.0.0.1", pp)).unwrap();
        let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = sock.set_write_timeout(Some(Duration::from_secs(5)));
        sock.write_all(format!("CONNECT 127.0.0.1:{up_port} HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\n\r\n").as_bytes())
            .unwrap();
        let mut ch = Vec::new();
        let mut b = [0u8; 1];
        while !ch.ends_with(b"\r\n\r\n") {
            sock.read_exact(&mut b).unwrap();
            ch.push(b[0]);
        }

        let mut roots = rustls::RootCertStore::empty();
        roots.add(rustls_pki_types::CertificateDer::from(proxy_ca.ca_cert_der.clone())).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut ccfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        ccfg.alpn_protocols = vec![b"h2".to_vec()];
        let sni = rustls_pki_types::ServerName::try_from("127.0.0.1".to_string()).unwrap();
        let mut cconn = rustls::ClientConnection::new(Arc::new(ccfg), sni).unwrap();
        while cconn.is_handshaking() {
            cconn.complete_io(&mut sock).unwrap();
        }
        let mut tls = rustls::StreamOwned::new(cconn, sock);

        // Strict H2 client using default 65,535-byte connection & stream windows.
        tls.write_all(crate::h2::CLIENT_PREFACE).unwrap();
        crate::h2::write_settings(&mut tls, &[]).unwrap();
        let req_hdrs = crate::h2::hpack_encode(&[
            (":method".into(), "GET".into()),
            (":scheme".into(), "https".into()),
            (":authority".into(), format!("127.0.0.1:{up_port}")),
            (":path".into(), "/big.bin".into()),
        ]);
        crate::h2::write_header_block(&mut tls, 1, &req_hdrs, true, crate::h2::DEFAULT_MAX_FRAME_SIZE).unwrap();
        tls.flush().unwrap();

        let mut conn_win: i64 = crate::h2::DEFAULT_INITIAL_WINDOW;
        let mut stream_win: i64 = crate::h2::DEFAULT_INITIAL_WINDOW;
        let mut got = Vec::new();
        loop {
            let f = crate::h2::read_frame(&mut tls).unwrap().expect("frame");
            match f.frame_type {
                crate::h2::FRAME_SETTINGS if (f.flags & crate::h2::FLAG_ACK) == 0 => {
                    crate::h2::write_settings_ack(&mut tls).unwrap();
                    tls.flush().unwrap();
                }
                crate::h2::FRAME_DATA if f.stream_id == 1 => {
                    let n = f.payload.len() as i64;
                    assert!(n <= conn_win && n <= stream_win, "proxy violated flow control: n={n} conn={conn_win} stream={stream_win}");
                    conn_win -= n;
                    stream_win -= n;
                    got.extend_from_slice(&f.payload);
                    if (f.flags & crate::h2::FLAG_END_STREAM) != 0 {
                        break;
                    }
                    if conn_win <= 16_384 {
                        crate::h2::write_window_update(&mut tls, 0, 32_768).unwrap();
                        conn_win += 32_768;
                    }
                    if stream_win <= 16_384 {
                        crate::h2::write_window_update(&mut tls, 1, 32_768).unwrap();
                        stream_win += 32_768;
                    }
                    tls.flush().unwrap();
                }
                _ => {}
            }
        }
        assert_eq!(got, payload);
        drop(tls);
        assert_eq!(listener.shutdown(Duration::from_secs(2)), 0);
        up_handle.join().unwrap();
    }

    #[test]
    fn rhai_hooks_decompress_gzip_responses_and_reconcile_content_length_in_h1_and_h2() {
        use crate::ca::{CertificateAuthority, TlsConfigCache};
        use flate2::{write::GzEncoder, Compression};

        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(b"origin-body").unwrap();
        let gz_bytes = gz.finish().unwrap();

        // 1. Plain HTTP/1.1 upstream returning gzipped body and echoing request body + Content-Length.
        let gz_h1 = gz_bytes.clone();
        let h1_up = TcpListener::bind("127.0.0.1:0").unwrap();
        let h1_port = h1_up.local_addr().unwrap().port();
        let seen_h1_req = Arc::new(Mutex::new(String::new()));
        let seen_h1_bg = seen_h1_req.clone();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = h1_up.accept() {
                let mut br = BufReader::new(s.try_clone().unwrap());
                let head = read_head(&mut br).unwrap();
                let cl: usize = header(&head, "content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
                let mut body = vec![0u8; cl];
                let _ = br.read_exact(&mut body);
                *seen_h1_bg.lock().unwrap() = format!("cl={cl} body={}", String::from_utf8_lossy(&body));
                let resp_head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    gz_h1.len()
                );
                let _ = s.write_all(resp_head.as_bytes());
                let _ = s.write_all(&gz_h1);
            }
        });

        // 2. HTTPS + H2 upstream returning gzipped body and echoing request body + Content-Length.
        let server_ca = Arc::new(CertificateAuthority::generate().unwrap());
        let server_tls = TlsConfigCache::new(server_ca.clone())
            .get_server_config_alpn("127.0.0.1", true)
            .unwrap();
        let gz_h2 = gz_bytes.clone();
        let h2_up = TcpListener::bind("127.0.0.1:0").unwrap();
        let h2_port = h2_up.local_addr().unwrap().port();
        let seen_h2_req = Arc::new(Mutex::new(String::new()));
        let seen_h2_bg = seen_h2_req.clone();
        let h2_handle = std::thread::spawn(move || {
            let (mut tcp, _) = h2_up.accept().unwrap();
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
            let mut conn = rustls::ServerConnection::new(server_tls).unwrap();
            while conn.is_handshaking() {
                conn.complete_io(&mut tcp).unwrap();
            }
            let tls = rustls::StreamOwned::new(conn, tcp);
            let mut h2 = crate::h2::H2ServerConn::accept(tls, 1024 * 1024).unwrap();
            if let Ok(Some(req)) = h2.next_request() {
                let cl = req
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default();
                *seen_h2_bg.lock().unwrap() = format!("cl={cl} body={}", String::from_utf8_lossy(&req.body));
                h2.send_response(
                    req.stream_id,
                    200,
                    &[
                        ("content-type".into(), "text/plain".into()),
                        ("content-encoding".into(), "gzip".into()),
                        ("content-length".into(), gz_h2.len().to_string()),
                    ],
                    &gz_h2,
                )
                .unwrap();
            }
            let mut tls = h2.into_inner();
            let _ = tls.flush();
            tls.conn.send_close_notify();
            let _ = tls.flush();
            let _ = tls.sock.shutdown(std::net::Shutdown::Write);
            let mut drain = [0u8; 256];
            while tls.sock.read(&mut drain).unwrap_or(0) > 0 {}
        });

        // Rhai script that mutates both request body and response body (changing lengths).
        // Crucially, NO Match & Replace rules and Intercept OFF — only the Rhai script!
        let script = crate::script::UserScript {
            id: 1,
            name: "mutate-both".into(),
            enabled: true,
            in_scope_only: false,
            kind: crate::script::ScriptKind::TrafficHook,
            source: r#"
                fn on_request(req) {
                    req.body = req.body + "-hooked-req";
                    req
                }
                fn on_response(resp) {
                    resp.body = resp.body + "-hooked-resp";
                    resp
                }
            "#
            .into(),
            permissions: crate::script::ScriptPermissions {
                read_traffic: true,
                modify_traffic: true,
                ..Default::default()
            },
            ..Default::default()
        };

        let proxy_ca = Arc::new(CertificateAuthority::generate().unwrap());
        let sh = shared();
        *sh.tls.lock().unwrap() = Some(Arc::new(TlsConfigCache::new(proxy_ca.clone())));
        sh.update_config(|c| {
            c.verify_upstream_tls = false;
            c.enable_http2 = true;
            c.scripts = vec![script];
        });
        let pp = free_port();
        let listener = listen_with(
            sh.clone(),
            format!("127.0.0.1:{pp}"),
            ListenerOptions::default(),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();

        // Test H1.1 through proxy.
        let req_h1 = format!(
            "POST http://127.0.0.1:{h1_port}/hook HTTP/1.1\r\nHost: 127.0.0.1:{h1_port}\r\nContent-Length: 2\r\n\r\nhi"
        );
        let resp_h1 = String::from_utf8_lossy(&bytes_through(pp, req_h1.as_bytes())).into_owned();
        let expected_resp_body = "origin-body-hooked-resp";
        assert_eq!(*seen_h1_req.lock().unwrap(), "cl=13 body=hi-hooked-req");
        assert!(
            resp_h1.contains(&format!("Content-Length: {}", expected_resp_body.len())),
            "H1.1 response Content-Length must be reconciled after Rhai on_response: {resp_h1:?}"
        );
        assert!(
            resp_h1.ends_with(expected_resp_body),
            "H1.1 response must be decompressed before Rhai on_response: {resp_h1:?}"
        );
        assert!(
            !resp_h1.to_ascii_lowercase().contains("content-encoding:"),
            "H1.1 decompressed response must not retain Content-Encoding: {resp_h1:?}"
        );

        // Test H2 through proxy.
        let mut sock = TcpStream::connect(("127.0.0.1", pp)).unwrap();
        let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
        sock.write_all(format!("CONNECT 127.0.0.1:{h2_port} HTTP/1.1\r\nHost: 127.0.0.1:{h2_port}\r\n\r\n").as_bytes())
            .unwrap();
        let mut ch = Vec::new();
        let mut b = [0u8; 1];
        while !ch.ends_with(b"\r\n\r\n") {
            sock.read_exact(&mut b).unwrap();
            ch.push(b[0]);
        }
        let mut roots = rustls::RootCertStore::empty();
        roots.add(rustls_pki_types::CertificateDer::from(proxy_ca.ca_cert_der.clone())).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut ccfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        ccfg.alpn_protocols = vec![b"h2".to_vec()];
        let sni = rustls_pki_types::ServerName::try_from("127.0.0.1".to_string()).unwrap();
        let mut cconn = rustls::ClientConnection::new(Arc::new(ccfg), sni).unwrap();
        while cconn.is_handshaking() {
            cconn.complete_io(&mut sock).unwrap();
        }
        let mut ctls = rustls::StreamOwned::new(cconn, sock);
        let resp_h2 = crate::h2::exchange_client_stream(
            &mut ctls,
            "POST",
            "https",
            &format!("127.0.0.1:{h2_port}"),
            "/hook",
            &[],
            b"hi",
            1024 * 1024,
        )
        .unwrap();
        assert_eq!(*seen_h2_req.lock().unwrap(), "cl=13 body=hi-hooked-req");
        assert_eq!(String::from_utf8_lossy(&resp_h2.body), expected_resp_body);
        assert_eq!(
            resp_h2.header_value("content-length"),
            Some(expected_resp_body.len().to_string().as_str()),
            "H2 response content-length must match mutated body: {:?}",
            resp_h2.headers
        );
        assert_eq!(resp_h2.header_value("content-encoding"), None);

        drop(ctls);
        assert_eq!(listener.shutdown(Duration::from_secs(2)), 0);
        h2_handle.join().unwrap();
    }

    #[test]
    fn h2_intercept_preserves_target_on_host_edit_and_updates_response_content_length() {
        use crate::ca::{CertificateAuthority, TlsConfigCache};

        let server_ca = Arc::new(CertificateAuthority::generate().unwrap());
        let server_tls = TlsConfigCache::new(server_ca.clone())
            .get_server_config_alpn("127.0.0.1", true)
            .unwrap();
        let up_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_port = up_listener.local_addr().unwrap().port();
        let seen_authority = Arc::new(Mutex::new(String::new()));
        let seen_auth_bg = seen_authority.clone();
        let up_handle = std::thread::spawn(move || {
            let (mut tcp, _) = up_listener.accept().unwrap();
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
            let mut conn = rustls::ServerConnection::new(server_tls).unwrap();
            while conn.is_handshaking() {
                conn.complete_io(&mut tcp).unwrap();
            }
            let tls = rustls::StreamOwned::new(conn, tcp);
            let mut h2 = crate::h2::H2ServerConn::accept(tls, 1024 * 1024).unwrap();
            if let Ok(Some(req)) = h2.next_request() {
                *seen_auth_bg.lock().unwrap() = req.authority.clone();
                h2.send_response(
                    req.stream_id,
                    200,
                    &[
                        ("content-type".into(), "text/plain".into()),
                        ("content-length".into(), "5".into()),
                    ],
                    b"short",
                )
                .unwrap();
            }
            let mut tls = h2.into_inner();
            let _ = tls.flush();
            tls.conn.send_close_notify();
            let _ = tls.flush();
            let _ = tls.sock.shutdown(std::net::Shutdown::Write);
            let mut drain = [0u8; 256];
            while tls.sock.read(&mut drain).unwrap_or(0) > 0 {}
        });

        let proxy_ca = Arc::new(CertificateAuthority::generate().unwrap());
        let sh = shared();
        *sh.tls.lock().unwrap() = Some(Arc::new(TlsConfigCache::new(proxy_ca.clone())));
        sh.intercept.store(true, Ordering::SeqCst);
        sh.update_config(|c| {
            c.verify_upstream_tls = false;
            c.enable_http2 = true;
            c.intercept_requests = true;
            c.intercept_responses = true;
            c.use_rules = false;
        });
        let pp = free_port();
        let listener = listen_with(
            sh.clone(),
            format!("127.0.0.1:{pp}"),
            ListenerOptions::default(),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();

        let client_handle = std::thread::spawn(move || {
            let mut sock = TcpStream::connect(("127.0.0.1", pp)).unwrap();
            let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
            sock.write_all(format!("CONNECT 127.0.0.1:{up_port} HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\n\r\n").as_bytes())
                .unwrap();
            let mut ch = Vec::new();
            let mut b = [0u8; 1];
            while !ch.ends_with(b"\r\n\r\n") {
                sock.read_exact(&mut b).unwrap();
                ch.push(b[0]);
            }
            let mut roots = rustls::RootCertStore::empty();
            roots.add(rustls_pki_types::CertificateDer::from(proxy_ca.ca_cert_der.clone())).unwrap();
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let mut ccfg = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            ccfg.alpn_protocols = vec![b"h2".to_vec()];
            let sni = rustls_pki_types::ServerName::try_from("127.0.0.1".to_string()).unwrap();
            let mut cconn = rustls::ClientConnection::new(Arc::new(ccfg), sni).unwrap();
            while cconn.is_handshaking() {
                cconn.complete_io(&mut sock).unwrap();
            }
            let mut ctls = rustls::StreamOwned::new(cconn, sock);
            crate::h2::exchange_client_stream(
                &mut ctls,
                "GET",
                "https",
                &format!("127.0.0.1:{up_port}"),
                "/vhost",
                &[],
                b"",
                1024 * 1024,
            )
            .unwrap()
        });

        // 1. Wait for held H2 request, rewrite Host to an unresolvable vhost name — proxy MUST
        //    still connect to `at` (127.0.0.1:up_port) just like H1.1, not reroute DNS!
        let mut waited = 0;
        while sh.held.lock().unwrap().is_empty() && waited < 200 {
            std::thread::sleep(Duration::from_millis(15));
            waited += 1;
        }
        let h_req = sh.held.lock().unwrap().remove(0);
        assert_eq!(h_req.kind, HeldKind::Request);
        let edited_req = h_req.raw.replace(&format!("Host: 127.0.0.1:{up_port}"), "Host: vhost.unresolvable.invalid");
        h_req.reply.send(Decision::Forward(edited_req)).unwrap();

        // 2. Wait for held H2 response, edit body to a much longer string — Content-Length MUST update!
        waited = 0;
        while sh.held.lock().unwrap().is_empty() && waited < 200 {
            std::thread::sleep(Duration::from_millis(15));
            waited += 1;
        }
        let h_resp = sh.held.lock().unwrap().remove(0);
        assert_eq!(h_resp.kind, HeldKind::Response);
        let edited_resp = h_resp.raw.replace("short", "much-longer-edited-h2-body");
        h_resp.reply.send(Decision::Forward(edited_resp)).unwrap();

        let resp = client_handle.join().unwrap();
        assert_eq!(*seen_authority.lock().unwrap(), "vhost.unresolvable.invalid");
        assert_eq!(String::from_utf8_lossy(&resp.body), "much-longer-edited-h2-body");
        assert_eq!(
            resp.header_value("content-length"),
            Some("26"),
            "edited H2 response must update content-length: {:?}",
            resp.headers
        );
        assert_eq!(listener.shutdown(Duration::from_secs(2)), 0);
        up_handle.join().unwrap();
    }

    #[test]
    fn target_tls_for_h1_offers_only_http11_even_when_h2_enabled() {
        let sh = shared();
        let mut cfg = (*sh.config()).clone();
        cfg.enable_http2 = true;
        cfg.verify_upstream_tls = false;

        let h2_tls = sh.target_tls_for(&cfg, "example.test", 443).unwrap();
        assert_eq!(h2_tls.alpn_protocols, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);

        let h1_tls = sh.target_tls_for_h1(&cfg, "example.test", 443).unwrap();
        assert_eq!(h1_tls.alpn_protocols, vec![b"http/1.1".to_vec()]);

        // Also verify custom injected upstream_tls carrying `h2` is stripped for HTTP/1.1-only paths.
        let mut custom = (*upstream_client_config()).clone();
        custom.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let sh_custom = Shared {
            upstream_tls: Arc::new(custom),
            ..sh.clone()
        };
        let mut verify_cfg = (*sh_custom.config()).clone();
        verify_cfg.enable_http2 = true;
        verify_cfg.verify_upstream_tls = true;
        let custom_h1 = sh_custom.target_tls_for_h1(&verify_cfg, "example.test", 443).unwrap();
        assert_eq!(custom_h1.alpn_protocols, vec![b"http/1.1".to_vec()]);
    }

    #[test]
    fn invisible_tls_respects_decrypt_https_false() {
        let ca = Arc::new(CertificateAuthority::generate().unwrap());
        let server_ca = Arc::new(CertificateAuthority::generate().unwrap());
        let https_up = mock_https(server_ca.clone(), 1);
        let sh = shared();
        *sh.tls.lock().unwrap() = Some(Arc::new(TlsConfigCache::new(ca)));
        sh.update_config(|c| c.decrypt_https = false);

        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let running = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let opts = ListenerOptions {
            invisible: true,
            redirect_host: "127.0.0.1".into(),
            redirect_port: https_up,
            force_tls: false,
        };
        let listener = listen_with(sh.clone(), format!("127.0.0.1:{port}"), opts, running, stop).unwrap();

        // Trust ONLY the upstream's own CA cert: if the proxy MITMs, the TLS handshake fails.
        let mut roots = rustls::RootCertStore::empty();
        roots.add(rustls_pki_types::CertificateDer::from(server_ca.ca_cert_der.clone())).unwrap();
        let cfg = client_config_with(roots);
        let sni = rustls_pki_types::ServerName::try_from("127.0.0.1".to_string()).unwrap();
        let conn = rustls::ClientConnection::new(cfg, sni).unwrap();
        let tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        tls.write_all(b"GET /opaque HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").unwrap();
        tls.flush().unwrap();
        let mut resp = String::new();
        let _ = tls.read_to_string(&mut resp);
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
        assert!(resp.contains("got GET /opaque"), "{resp}");
        assert!(!resp.to_ascii_lowercase().contains("content-length:"), "raw upstream response must pass through untouched: {resp}");
        drop(tls);
        assert_eq!(listener.shutdown(Duration::from_secs(2)), 0);
        assert_eq!(sh.history.len(), 0, "opaque tunnel must not decrypt or record traffic");
    }

    #[test]
    fn serve_h2_requests_exits_promptly_when_stop_is_set() {
        let sh = shared();
        sh.update_config(|c| c.read_timeout_secs = 30);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let sh_srv = sh.clone();
        let srv = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let at = Target { https: true, host: "127.0.0.1".into(), port };
            tls_h2::serve_h2_requests(&sh_srv, &mut sock, &at, &stop_srv);
        });

        let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
        client.write_all(crate::h2::CLIENT_PREFACE).unwrap();
        client.flush().unwrap();
        std::thread::sleep(Duration::from_millis(120));
        let started = std::time::Instant::now();
        stop.store(true, Ordering::SeqCst);
        srv.join().unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "serve_h2_requests must exit promptly on stop, took {:?}",
            started.elapsed()
        );
    }
}
