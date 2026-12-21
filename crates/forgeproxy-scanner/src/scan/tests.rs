use super::*;

#[cfg(test)]
#[allow(clippy::module_inception)]
mod tests {
    use super::*;
    use crate::test_utils::assert_table;

    #[test]
    fn passive_scan_matrix() {
        struct PassiveCase {
            name: &'static str,
            secure: bool,
            headers: &'static str,
            body: &'static str,
            expected_present: &'static [&'static str],
            expected_absent: &'static [&'static str],
        }

        let cases = [
            PassiveCase {
                name: "HTTPS response missing HSTS, CSP, XFO, Cache-Control no-store, and cookie flags",
                secure: true,
                headers: "Content-Type: text/html\nSet-Cookie: s=1; Path=/",
                body: "<p>hi</p>",
                expected_present: &[
                    "Strict transport security not enforced",
                    "Content security policy: not enforced",
                    "Frameable response (potential Clickjacking)",
                    "TLS cookie without secure flag set",
                    "Cookie without HttpOnly flag set",
                    "Cacheable HTTPS response",
                ],
                expected_absent: &[
                    "Directory listing",
                    "Password field with autocomplete enabled",
                    "Cleartext submission of password",
                    "Email addresses disclosed",
                    "Private IP addresses disclosed",
                ],
            },
            PassiveCase {
                name: "hardened HTTPS response with HSTS, CSP, XFO, no-store, and Secure+HttpOnly cookie",
                secure: true,
                headers: "Strict-Transport-Security: max-age=31536000\nContent-Security-Policy: default-src 'self'; frame-ancestors 'none'\nX-Frame-Options: DENY\nCache-Control: no-store\nSet-Cookie: id=1; Secure; HttpOnly",
                body: "<p>hardened</p>",
                expected_present: &[],
                expected_absent: &[
                    "Strict transport security not enforced",
                    "Content security policy: not enforced",
                    "Frameable response (potential Clickjacking)",
                    "TLS cookie without secure flag set",
                    "Cookie without HttpOnly flag set",
                    "Cacheable HTTPS response",
                ],
            },
            PassiveCase {
                name: "plain HTTP password form without autocomplete=off triggers cleartext and autocomplete issues",
                secure: false,
                headers: "Content-Type: text/html\nContent-Security-Policy: default-src 'self'\nX-Frame-Options: SAMEORIGIN",
                body: "<form><input type=\"password\" name=\"pw\"></form>",
                expected_present: &[
                    "Password field with autocomplete enabled",
                    "Cleartext submission of password",
                ],
                expected_absent: &[
                    "Strict transport security not enforced",
                    "Cacheable HTTPS response",
                ],
            },
            PassiveCase {
                name: "HTTPS password form with autocomplete=off triggers neither password issue",
                secure: true,
                headers: "Strict-Transport-Security: max-age=3600\nContent-Security-Policy: default-src 'self'\nX-Frame-Options: DENY\nCache-Control: no-store",
                body: "<form><input type=\"password\" autocomplete=\"off\"></form>",
                expected_present: &[],
                expected_absent: &[
                    "Password field with autocomplete enabled",
                    "Cleartext submission of password",
                ],
            },
            PassiveCase {
                name: "directory listing, email disclosure, and RFC1918 private IP disclosure",
                secure: false,
                headers: "Content-Security-Policy: default-src 'self'\nX-Frame-Options: DENY",
                body: "<title>Index of /backup</title> Contact ops@corp.internal on 192.168.1.25",
                expected_present: &[
                    "Directory listing",
                    "Email addresses disclosed",
                    "Private IP addresses disclosed",
                ],
                expected_absent: &[],
            },
        ];

        assert_table!(cases, |case| {
            let findings = passive_checks("a.test", "/", case.secure, case.headers, case.body);
            let names: Vec<&str> = findings.iter().map(|x| x.name.as_str()).collect();
            for &exp in case.expected_present {
                assert!(names.contains(&exp), "case '{}': expected '{}' in {names:?}", case.name, exp);
            }
            for &abs in case.expected_absent {
                assert!(!names.contains(&abs), "case '{}': unexpected '{}' in {names:?}", case.name, abs);
            }
        });

        // Consolidation deduplicates identical (cwe, host, path) and sorts High -> Info
        let one = passive_checks("a.test", "/", true, "", "");
        let mut twice = one.clone();
        twice.extend(one.clone());
        assert_eq!(consolidate(twice).len(), one.len());

        // Active reflection & SQL error signature matrix
        assert!(reflects_marker("hello fp9x2a world", "fp9x2a"));
        assert!(!reflects_marker("hello world", "fp9x2a"));

        let sql_cases = [
            ("MySQL syntax error", "Error: You have an error in your SQL syntax near ''", Some("You have an error in your SQL syntax")),
            ("MSSQL unclosed quote", "Unclosed quotation mark after the character string", Some("Unclosed quotation mark after the character string")),
            // the message itself now names the fault, which reads better on a finding than the
            // bare code; any ORA- code is still recognised, including ones with no phrase
            ("Oracle ORA-00933", "ORA-00933: SQL command not properly ended", Some("SQL command not properly ended")),
            ("Oracle code alone", "ORA-01722", Some("ORA-")),
            ("PDO SQLSTATE", "Fatal: SQLSTATE[42000]: Syntax error", Some("SQLSTATE[")),
            ("PostgreSQL error", "Warning: PostgreSQL query failed: ERROR", Some("PostgreSQL query failed")),
            ("SQLite3 error", "Warning: SQLite3::query(): near \"'\"", Some("SQLite3::query")),
            ("normal HTML page", "<html><body>Welcome</body></html>", None),
        ];
        assert_table!(sql_cases, |(name, body, expected)| {
            assert_eq!(sql_error_signature(body), expected, "{name}");
        });
    }

    /// A scan with an Interactor relay plants a unique canary in each out-of-band vector,
    /// polls the relay once the probes are in, and turns every callback into a firm, high
    /// finding carrying the interaction's protocol, source and time.
    #[test]
    fn out_of_band_canaries_become_consolidated_findings() {
        let mocks = crate::test_utils::OastMocks::start();
        let opts = crate::http::SendOptions::default();
        let oast = ScanInteractor::configure(&mocks.relay, "", &opts).expect("the relay is configured");
        let limits = ScanLimits { depth: 0, max_pages: 1, oast_settle: std::time::Duration::from_millis(150), ..ScanLimits::default() };
        let url = format!("{}/app", mocks.target);

        let stop = std::sync::atomic::AtomicBool::new(false);
        let outcome = run_scan(&url, false, limits, Some(oast), &opts, &ScanContext::default(), &stop, &mut |_, _, _, _, _, _| {});

        // the target was actually sent unique correlation tokens, one per probe
        let seen = mocks.seen.lock().unwrap().clone();
        // four probes, so four distinct canaries reach the target (the SSRF header probe sends
        // its one canary in two headers, so the raw count is a little higher).
        let distinct: std::collections::HashSet<&String> = seen.iter().collect();
        assert_eq!(distinct.len(), 4, "one distinct canary per out-of-band vector: {seen:?}");

        // every planted class came back as its own firm, high finding
        let names: Vec<&str> = outcome.findings.iter().map(|f| f.name.as_str()).collect();
        assert!(names.contains(&BLIND_SSRF.1), "SSRF callback reported: {names:?}");
        assert!(names.contains(&BLIND_XXE.1), "XXE callback reported: {names:?}");
        assert!(names.contains(&OOB_COMMAND_INJECTION.1), "command injection callback reported: {names:?}");

        // the two SSRF vectors are two places the input left the application, so each is its
        // own finding, naming its vector; the repeated polls do not duplicate them
        let ssrf: Vec<&str> = outcome.findings.iter().filter(|f| f.cwe == BLIND_SSRF.0).map(|f| f.point.as_str()).collect();
        assert_eq!(ssrf.len(), 2, "one per vector: {ssrf:?}");

        for f in outcome.findings.iter().filter(|f| [BLIND_SSRF.0, BLIND_XXE.0, OOB_COMMAND_INJECTION.0].contains(&f.cwe)) {
            assert_eq!(f.severity, Severity::High, "{} is high", f.name);
            assert_eq!(f.confidence, Confidence::Firm, "{} is firm", f.name);
            assert!(f.detail.contains("DNS"), "the protocol is named: {}", f.detail);
            assert!(f.detail.contains("203.0.113.9"), "the source address is named: {}", f.detail);
            assert!(f.detail.contains("2026-11-17T10:00:00Z"), "the time is named: {}", f.detail);
            assert!(!f.request.is_empty(), "the probe exchange is kept");
            assert!(!f.remediation.is_empty(), "advice is given");
        }

        // the planting request is kept on the finding, headers and all
        let ssrf = outcome.findings.iter().find(|f| f.cwe == BLIND_SSRF.0 && f.point.contains("Forwarded")).expect("an SSRF finding");
        assert!(ssrf.request.contains("X-Forwarded-Host"), "the probe request is kept on the finding: {}", ssrf.request);
        // and every probe exchange is recorded in the scan's history alongside the crawl, the
        // XXE one as the POST it was sent as
        assert!(outcome.history.iter().any(|e| e.method == "POST"), "the XXE probe exchange is in history");
        assert!(outcome.history.len() >= 5, "crawl page, marker probe and four OAST probes are all recorded");
    }

    /// A scan with no relay configured issues no out-of-band probes and finishes normally.
    #[test]
    fn a_scan_with_no_relay_is_quiet_and_clean() {
        let mocks = crate::test_utils::OastMocks::start();
        assert!(ScanInteractor::configure("", "", &crate::http::SendOptions::default()).is_none(), "an empty relay leaves OAST off");
        let opts = crate::http::SendOptions::default();
        let limits = ScanLimits { depth: 0, max_pages: 1, oast_settle: std::time::Duration::from_millis(10), ..ScanLimits::default() };
        let url = format!("{}/app", mocks.target);

        let stop = std::sync::atomic::AtomicBool::new(false);
        let outcome = run_scan(&url, false, limits, None, &opts, &ScanContext::default(), &stop, &mut |_, _, _, _, _, _| {});

        assert!(mocks.seen.lock().unwrap().is_empty(), "no canary is sent when no relay is set");
        assert!(
            !outcome.findings.iter().any(|f| [BLIND_SSRF.0, BLIND_XXE.0, OOB_COMMAND_INJECTION.0].contains(&f.cwe)),
            "no out-of-band findings without a relay"
        );
    }

    #[test]
    fn crawler_link_and_origin_matrix() {
        let origin_cases = [
            ("HTTPS default port and uppercase host", "https://A.Test/x", Some(("https".into(), "a.test".into(), 443u16))),
            ("HTTP explicit port 8080", "http://a.test:8080", Some(("http".into(), "a.test".into(), 8080u16))),
            ("userinfo stripped from authority", "https://u:p@b.test/", Some(("https".into(), "b.test".into(), 443u16))),
            ("IPv6 literal with explicit port", "http://[::1]:9000/p", Some(("http".into(), "::1".into(), 9000u16))),
            ("non-numeric port rejected", "http://a.test:notaport/", None),
            ("non-http(s) scheme rejected", "ftp://a.test/", None),
            ("empty host rejected", "https:///nohost", None),
        ];

        assert_table!(origin_cases, |(name, url, expected)| {
            assert_eq!(origin_of_url(url), expected, "{name}");
        });

        let links = extract_links(
            "https://a.test/dir/page",
            r#"<a href="/x">x</a><a href="y.html">y</a><a href="https://other.test/">o</a>"#,
        );
        assert_eq!(links, vec!["https://a.test/x".to_string(), "https://a.test/dir/y.html".to_string()]);

        let page = r#"
            <a href="/ok1">same, absolute path</a>
            <a href="https://shop.test/ok2">same origin</a>
            <a href="https://SHOP.test:443/ok3">same, other spelling</a>
            <a href="//shop.test/ok4">protocol-relative</a>
            <a href="https://shop.test.evil.example/x">look-alike host</a>
            <a href="https://shop.testing.example/x">longer name</a>
            <a href="https://shop.test@evil.example/x">user@ prefix</a>
            <a href="https://shop.test:8443/x">other port</a>
            <a href="http://shop.test/x">other scheme</a>
            <a href="https://api.shop.test/x">subdomain</a>"#;
        let links = extract_links("https://shop.test/start", page);
        assert_eq!(
            links,
            [
                "https://shop.test/ok1",
                "https://shop.test/ok2",
                "https://SHOP.test:443/ok3",
                "https://shop.test/ok4"
            ]
        );
        assert!(links.iter().all(|l| !l.contains("evil") && !l.contains(":8443") && !l.starts_with("http:")));
        assert!(extract_links("not a url", page).is_empty());
    }

    /// The passive checks added with the wider CWE coverage: each fires on a fixture that shows
    /// its weakness and stays quiet on one that does not, so new checks do not add false-positive
    /// noise. Findings are matched by name through the aggregate `passive_checks`.
    #[test]
    fn expanded_passive_matrix() {
        fn present(secure: bool, path: &str, headers: &str, body: &str, name: &str) -> bool {
            passive_checks("a.test", path, secure, headers, body)
                .iter()
                .any(|f| f.name == name)
        }

        // X-Content-Type-Options
        assert!(present(true, "/", "Content-Type: text/html", "", CONTENT_TYPE_OPTIONS.1));
        assert!(!present(true, "/", "X-Content-Type-Options: nosniff", "", CONTENT_TYPE_OPTIONS.1));

        // CORS: wildcard is permissive; a named origin with credentials is flagged separately
        assert!(present(true, "/", "Access-Control-Allow-Origin: *", "", CORS_PERMISSIVE.1));
        assert!(present(true, "/", "Access-Control-Allow-Origin: https://x.test\nAccess-Control-Allow-Credentials: true", "", CORS_CREDENTIALED_ORIGIN.1));
        assert!(!present(true, "/", "Access-Control-Allow-Origin: https://x.test", "", CORS_CREDENTIALED_ORIGIN.1));

        // Referrer-Policy present silences the check
        assert!(present(true, "/", "Content-Type: text/html", "", REFERRER_POLICY.1));
        assert!(!present(true, "/", "Referrer-Policy: no-referrer", "", REFERRER_POLICY.1));

        // version banner
        assert!(present(true, "/", "Server: acme/1.4.2", "", VERSION_BANNER.1));
        assert!(!present(true, "/", "Server: acme", "", VERSION_BANNER.1));

        // SameSite
        assert!(present(true, "/", "Set-Cookie: s=1; Secure; HttpOnly", "", COOKIE_NO_SAMESITE.1));
        assert!(!present(true, "/", "Set-Cookie: s=1; Secure; HttpOnly; SameSite=Lax", "", COOKIE_NO_SAMESITE.1));

        // sensitive token in the URL query string
        assert!(present(true, "/cb?access_token=abc123", "", "", TOKEN_IN_URL.1));
        assert!(!present(true, "/cb?page=2", "", "", TOKEN_IN_URL.1));

        // JWTs: alg none and a missing signature
        let hn = crate::codec::base64url_encode(br#"{"alg":"none","typ":"JWT"}"#);
        let hs = crate::codec::base64url_encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let pl = crate::codec::base64url_encode(br#"{"sub":"1"}"#);
        let sig = crate::codec::base64url_encode(b"signaturebytes");
        let body_none = format!("token: {hn}.{pl}.");
        let body_unprot = format!("token: {hs}.{pl}.");
        let body_signed = format!("token: {hs}.{pl}.{sig}");
        assert!(present(true, "/", "", &body_none, JWT_UNSIGNED.1));
        assert!(present(true, "/", "", &body_unprot, JWT_UNPROTECTED.1));
        assert!(!present(true, "/", "", &body_signed, JWT_UNSIGNED.1));
        assert!(!present(true, "/", "", &body_signed, JWT_UNPROTECTED.1));

        // credential in a response: a PEM key, and a long secret assignment (but not a placeholder)
        assert!(present(true, "/", "", "-----BEGIN RSA PRIVATE KEY-----\nMIIB...\n", SECRET_IN_RESPONSE.1));
        assert!(present(true, "/", "", "{\"api_key\":\"a1b2c3d4e5f6g7h8i9j0\"}", SECRET_IN_RESPONSE.1));
        assert!(!present(true, "/", "", "{\"api_key\":\"your_example_key_here\"}", SECRET_IN_RESPONSE.1));

        // source map reference
        assert!(present(true, "/app.js", "", "//# sourceMappingURL=app.js.map", SOURCE_MAP_EXPOSED.1));
        assert!(!present(true, "/app.js", "", "var x = 1;", SOURCE_MAP_EXPOSED.1));

        // stack trace
        assert!(present(true, "/", "", "Traceback (most recent call last):\n  File ...", STACK_TRACE.1));
        assert!(!present(true, "/", "", "<p>All good</p>", STACK_TRACE.1));

        // mixed content on a secure page
        assert!(present(true, "/", "", r#"<img src="http://cdn.test/a.png">"#, MIXED_CONTENT.1));
        assert!(!present(false, "/", "", r#"<img src="http://cdn.test/a.png">"#, MIXED_CONTENT.1));
        assert!(!present(true, "/", "", r#"<img src="https://cdn.test/a.png">"#, MIXED_CONTENT.1));

        // external script without SRI
        assert!(present(true, "/", "", r#"<script src="https://cdn.other/x.js"></script>"#, MISSING_SRI.1));
        assert!(!present(true, "/", "", r#"<script src="https://cdn.other/x.js" integrity="sha384-x"></script>"#, MISSING_SRI.1));
        assert!(!present(true, "/", "", r#"<script src="/local.js"></script>"#, MISSING_SRI.1));

        // framed-in active content from another origin
        assert!(present(true, "/", "", r#"<iframe src="https://ads.other/f"></iframe>"#, UNTRUSTED_INCLUSION.1));
        assert!(!present(true, "/", "", r#"<iframe src="/own/f"></iframe>"#, UNTRUSTED_INCLUSION.1));

        // DOM XSS source-to-sink
        assert!(present(true, "/", "", "var h = location.hash; el.innerHTML = h;", DOM_XSS_SINK.1));
        assert!(!present(true, "/", "", "var h = location.hash; el.textContent = h;", DOM_XSS_SINK.1));

        // postMessage handler with no origin check
        assert!(present(true, "/", "", "window.addEventListener('message', function(e){ handle(e.data); });", POSTMESSAGE_NO_ORIGIN.1));
        assert!(!present(true, "/", "", "window.addEventListener('message', function(e){ if (e.origin === O) handle(e.data); });", POSTMESSAGE_NO_ORIGIN.1));
    }

    #[test]
    fn passive_audit_of_captured_traffic_finds_issues_without_new_requests() {
        let entry = |url: &str, response: &str| crate::http::HttpEntry {
            row: crate::http::EntryRow {
                id: 1,
                tool: "Proxy".into(),
                method: "GET".into(),
                host: "a.test".into(),
                path: "/".into(),
                status: "200 OK".into(),
                length: 0,
                mime: "text/html".into(),
                url: url.into(),
                truncated: false,
                time: 0,
                elapsed_ms: 0,
                graphql: String::new(),
                ..Default::default()
            },
            request: "GET /".into(),
            response: response.into(),
        };
        let entries = vec![
            entry("https://a.test/", "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: acme/1.2\r\n\r\n<p>hi</p>"),
            entry("https://a.test/", ""),
        ];
        let names: Vec<String> = passive_audit_history(&entries).iter().map(|f| f.name.clone()).collect();
        assert!(names.iter().any(|n| n == VERSION_BANNER.1), "version banner from the Server header: {names:?}");
        assert!(names.iter().any(|n| n == CSP_NOT_ENFORCED.1), "missing CSP: {names:?}");
    }

    #[test]
    fn passive_audit_normalizes_host_with_port_from_url_before_consolidating() {
        let make = |id: usize, host: &str, url: &str, path: &str| crate::http::HttpEntry {
            row: crate::http::EntryRow {
                id,
                tool: "Proxy".into(),
                method: "GET".into(),
                host: host.into(),
                path: path.into(),
                status: "200 OK".into(),
                length: 0,
                mime: "application/json".into(),
                url: url.into(),
                truncated: false,
                time: 0,
                elapsed_ms: 0,
                graphql: String::new(),
                ..Default::default()
            },
            request: format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n").into(),
            response: "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nServer: acme/1.2\r\nSet-Cookie: sid=abc; Path=/\r\n\r\n{}".into(),
        };
        let entries = vec![
            make(1, "127.0.0.1", "http://127.0.0.1:3001/api/Quantitys/", "/api/Quantitys/"),
            make(2, "127.0.0.1:3001", "http://127.0.0.1:3001/api/Quantitys/", "/api/Quantitys/"),
            make(3, "example.com:80", "http://example.com:80/login", "/login"),
            make(4, "example.com", "http://example.com/login", "/login"),
        ];
        let findings = passive_audit_history(&entries);

        let local_banners: Vec<_> = findings
            .iter()
            .filter(|f| f.name == VERSION_BANNER.1 && f.host.starts_with("127.0.0.1"))
            .collect();
        assert_eq!(local_banners.len(), 1, "expected 1 consolidated banner for 127.0.0.1:3001, got {local_banners:?}");
        assert_eq!(local_banners[0].host, "127.0.0.1:3001");

        let local_cookie_issues: Vec<_> = findings
            .iter()
            .filter(|f| f.path == "/api/Quantitys/" && f.point.contains("sid"))
            .collect();
        assert!(!local_cookie_issues.is_empty(), "expected per-path cookie findings");
        assert!(
            local_cookie_issues.iter().all(|f| f.host == "127.0.0.1:3001"),
            "all findings for 127.0.0.1:3001 should use canonical host:port, got {local_cookie_issues:?}"
        );

        let default_port_banners: Vec<_> = findings
            .iter()
            .filter(|f| f.name == VERSION_BANNER.1 && f.host.starts_with("example.com"))
            .collect();
        assert_eq!(default_port_banners.len(), 1, "expected 1 consolidated banner for example.com, got {default_port_banners:?}");
        assert_eq!(default_port_banners[0].host, "example.com");
    }

    #[test]
    fn session_ids_reads_only_session_cookies() {
        let h = "set-cookie: sessionid=abc; Path=/\nset-cookie: theme=dark\nset-cookie: user_sid=xyz; HttpOnly";
        let ids = session_ids(h);
        assert_eq!(ids.get("sessionid").map(String::as_str), Some("abc"));
        assert_eq!(ids.get("user_sid").map(String::as_str), Some("xyz"));
        assert!(!ids.contains_key("theme"), "a non-session cookie is ignored");
    }

    #[test]
    fn cookie_authenticated_websocket_handshake_is_flagged_as_cswsh() {
        let entry = |request: &str| crate::http::HttpEntry {
            row: crate::http::EntryRow {
                id: 1,
                tool: "Proxy".into(),
                method: "GET".into(),
                host: "a.test".into(),
                path: "/ws".into(),
                status: "101 Switching Protocols".into(),
                length: 0,
                mime: String::new(),
                url: "https://a.test/ws".into(),
                truncated: false,
                time: 0,
                elapsed_ms: 0,
                graphql: String::new(),
                ..Default::default()
            },
            request: request.into(),
            response: "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n".into(),
        };
        let with_cookie = entry("GET /ws HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nCookie: sid=abc\r\n\r\n");
        let no_cookie = entry("GET /ws HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n");
        assert!(passive_audit_history(&[with_cookie]).iter().any(|f| f.name == CSWSH.1), "a cookie-authed handshake is flagged");
        assert!(!passive_audit_history(&[no_cookie]).iter().any(|f| f.name == CSWSH.1), "no cookie, no CSWSH");
    }

    /// A crawled page's query parameters are audited actively, not just the start URL's.
    ///
    /// The landing page carries no parameters of its own; the reflecting page is only reachable
    /// by following a link. Before crawled URLs were audited this scan reported nothing above
    /// the passive checks, which is the shape a real site has: the weaknesses are a click in.
    #[test]
    fn a_crawled_url_is_actively_audited_not_only_the_start_page() {
        let target = crate::test_utils::ScanTarget::start();
        let limits = ScanLimits {
            depth: 2,
            max_pages: 20,
            oast_settle: std::time::Duration::from_millis(10),
            intensity: crate::checks::Intensity::Standard, ..Default::default()
        };
        let opts = crate::http::SendOptions::default();
        let stop = std::sync::atomic::AtomicBool::new(false);
        let outcome = run_scan(&target.base, true, limits, None, &opts, &ScanContext::default(), &stop, &mut |_, _, _, _, _, _| {});

        let xss: Vec<&Finding> = outcome.findings.iter().filter(|f| f.cwe == REFLECTED_XSS.0).collect();
        assert!(!xss.is_empty(), "the crawled page's reflected parameter is reported: {:?}",
            outcome.findings.iter().map(|f| f.name.as_str()).collect::<Vec<_>>());
        assert!(xss.iter().any(|f| f.path.starts_with("/s")), "the finding names the crawled page: {:?}",
            xss.iter().map(|f| f.path.as_str()).collect::<Vec<_>>());
        assert!(xss.iter().any(|f| f.point.contains("q")), "the finding names the parameter: {:?}",
            xss.iter().map(|f| f.point.as_str()).collect::<Vec<_>>());
    }

    /// One endpoint is audited once, however many parameter *values* the crawl happens to find.
    ///
    /// `/s?q=hi` and `/s?q=there` are the same endpoint with the same parameter, so probing both
    /// would double every request for nothing. The crawl still fetches each page once; only the
    /// audit is deduplicated.
    #[test]
    fn two_crawled_urls_that_differ_only_in_parameter_values_are_audited_once() {
        let target = crate::test_utils::ScanTarget::start();
        let limits = ScanLimits {
            depth: 2,
            max_pages: 20,
            oast_settle: std::time::Duration::from_millis(10),
            intensity: crate::checks::Intensity::Standard, ..Default::default()
        };
        let opts = crate::http::SendOptions::default();
        let stop = std::sync::atomic::AtomicBool::new(false);
        run_scan(&target.base, true, limits, None, &opts, &ScanContext::default(), &stop, &mut |_, _, _, _, _, _| {});

        let reqs = target.requests();
        let hits = |needle: &str| reqs.iter().filter(|r| r.contains(needle)).count();
        // the crawl fetches each variant exactly once
        assert_eq!(hits("GET /s?q=there"), 1, "the second variant is crawled but not audited: {reqs:?}");
        // and the first variant carries the audit, so it is requested many times over
        assert!(hits("GET /s?q=hi") > 1, "the endpoint is audited through the first variant: {reqs:?}");
    }

    /// Active probing of crawled pages honours the target scope and the chosen intensity.
    ///
    /// Scope is the operator's promise about what may be touched, and the audit sends far more
    /// traffic than the crawl does, so an excluded page must be probed by neither.
    /// "Scan this request": a captured JSON POST is sent and audited as it is. The reflection
    /// is in the JSON body, which a GET of the URL would never reach.
    #[test]
    fn a_captured_request_is_scanned_as_it_is() {
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (head, body) = crate::test_utils::read_http_request(&stream);
                let post = head.starts_with("POST /api/search");
                // echoes the JSON "q" into a page, unescaped: only for a POST with a JSON body
                let page = match serde_json::from_str::<serde_json::Value>(&body).ok().filter(|_| post) {
                    Some(v) => format!("<html><body><p>results for {}</p></body></html>", v["q"].as_str().unwrap_or("")),
                    None => "<html><body>send a search</body></html>".to_string(),
                };
                let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}", page.len());
                let mut stream = stream;
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        let url = format!("{base}/api/search");
        let raw = "POST /api/search HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n\r\n{\"q\":\"shoe\"}".to_string();
        let ctx = ScanContext { base: Some(crate::insertion::BaseRequest::from_raw(&url, &raw)), ..Default::default() };
        let limits = ScanLimits { depth: 0, intensity: crate::checks::Intensity::Standard, ..Default::default() };
        let stop = std::sync::atomic::AtomicBool::new(false);
        let out = run_scan(&url, false, limits, None, &crate::http::SendOptions::default(), &ctx, &stop, &mut |_, _, _, _, _, _| {});
        let first = &out.history[0];
        assert_eq!(first.method, "POST", "the captured request is what is sent first");
        assert!(first.request.text().ends_with("{\"q\":\"shoe\"}"), "{:?}", first.request);
        let xss = out.findings.iter().find(|f| f.name == REFLECTED_XSS.1).expect("the reflection in the JSON body is found");
        assert!(xss.point.contains('q'), "at the JSON field: {}", xss.point);

        // a GET of the same URL never reaches it
        let plain = run_scan(&url, false, ScanLimits { depth: 0, intensity: crate::checks::Intensity::Standard, ..Default::default() }, None, &crate::http::SendOptions::default(), &ScanContext::default(), &stop, &mut |_, _, _, _, _, _| {});
        assert!(!plain.findings.iter().any(|f| f.name == REFLECTED_XSS.1));
    }

    /// A target that answers 429 is given the room it asked for: the scan pauses, asks again,
    /// carries on with the answer, and says it was held back.
    #[test]
    fn a_scan_backs_off_when_the_target_asks() {
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let asked_t = asked.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let _ = crate::test_utils::read_http_request(&stream);
                let n = asked_t.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let resp = if n == 0 {
                    "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                } else {
                    let page = "<html><body>calm now</body></html>";
                    format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}", page.len())
                };
                let mut stream = stream;
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        let limits = ScanLimits { depth: 0, intensity: crate::checks::Intensity::PassiveOnly, ..Default::default() };
        let stop = std::sync::atomic::AtomicBool::new(false);
        let started = std::time::Instant::now();
        let out = run_scan(&base, false, limits, None, &crate::http::SendOptions::default(), &ScanContext::default(), &stop, &mut |_, _, _, _, _, _| {});
        assert!(started.elapsed() >= std::time::Duration::from_millis(900), "it waited the second it was asked to");
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 2, "and asked again once");
        assert!(out.history.iter().any(|e| e.status.starts_with("200")), "the page it then got is what was audited");
        assert!(out.warnings.iter().any(|w| w.contains("429 or 503")), "{:?}", out.warnings);
    }

    #[test]
    fn crawled_pages_are_probed_only_in_scope_and_only_at_active_intensities() {
        let run = |intensity, scope: Option<&crate::scope::TargetScope>| {
            let target = crate::test_utils::ScanTarget::start();
            let limits = ScanLimits {
                depth: 2,
                max_pages: 20,
                oast_settle: std::time::Duration::from_millis(10),
                intensity,
                ..Default::default()
            };
            let opts = crate::http::SendOptions::default();
            let stop = std::sync::atomic::AtomicBool::new(false);
            let ctx = ScanContext { scope, login: None, ..Default::default() };
            run_scan(&target.base, true, limits, None, &opts, &ctx, &stop, &mut |_, _, _, _, _, _| {});
            // how many times /s was asked for: once per crawl, many more if it was audited
            target.requests().iter().filter(|r| r.starts_with("GET /s?")).count()
        };

        let probed = run(crate::checks::Intensity::Standard, None);
        assert!(probed > 2, "with no scope set, the crawled page is audited: {probed}");

        let passive = run(crate::checks::Intensity::PassiveOnly, None);
        assert_eq!(passive, 2, "passive only sends no probes, just the two crawl fetches");

        // a scope that admits the site but excludes the reflecting page
        let mut scope = crate::scope::TargetScope::default();
        scope.include.push(crate::scope::ScopeRule::new("http://127.0.0.1"));
        scope.exclude.push(crate::scope::ScopeRule::new("http://127.0.0.1/s"));
        let out_of_scope = run(crate::checks::Intensity::Standard, Some(&scope));
        assert_eq!(out_of_scope, 0, "an excluded page is neither crawled nor probed");
    }

    /// Credentials are submitted to a login form the crawl finds, not only to one on the start
    /// page, and the session they return opens the pages behind it.
    ///
    /// Pointing a scan at a site's root is the ordinary thing to do, and almost no site puts its
    /// login form there. Before the crawl looked, the credentials were simply never sent and the
    /// authenticated half of the site went unseen -- silently.
    #[test]
    fn credentials_reach_a_login_form_found_by_the_crawl() {
        let target = crate::test_utils::ScanTarget::start();
        let limits = ScanLimits {
            depth: 3,
            max_pages: 40,
            oast_settle: std::time::Duration::from_millis(10),
            intensity: crate::checks::Intensity::PassiveOnly, ..Default::default()
        };
        let opts = crate::http::SendOptions::default();
        let stop = std::sync::atomic::AtomicBool::new(false);
        let ctx = ScanContext {
            scope: None,
            login: Some(Login { username: "agent".into(), password: "secret".into(), ..Default::default() }),
            ..Default::default()
        };
        let outcome = run_scan(&target.base, true, limits, None, &opts, &ctx, &stop, &mut |_, _, _, _, _, _| {});

        let reqs = target.requests();
        assert!(
            reqs.iter().any(|r| r.starts_with("POST /login") && r.contains("user=agent") && r.contains("pass=secret")),
            "the configured credentials were submitted: {reqs:?}"
        );
        assert!(reqs.iter().any(|r| r.starts_with("GET /vault")),
            "a page linked only from the authenticated area was reached: {reqs:?}");
        assert!(outcome.warnings.is_empty(), "nothing to warn about when the login worked: {:?}", outcome.warnings);
    }

    /// Credentials that are configured but never submitted are reported, rather than the scan
    /// quietly running as an anonymous visitor and reporting whatever it could see.
    #[test]
    fn a_login_that_never_happened_is_warned_about() {
        // a target with no form anywhere: a bare page that links only to itself
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            use std::io::Write;
            for stream in listener.incoming().flatten() {
                let _ = crate::test_utils::read_http_request(&stream);
                let payload = "<html><body>nothing to sign in to</body></html>";
                let mut stream = stream;
                let _ = stream.write_all(format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{payload}",
                    payload.len()
                ).as_bytes());
            }
        });

        let limits = ScanLimits {
            depth: 1,
            max_pages: 5,
            oast_settle: std::time::Duration::from_millis(10),
            intensity: crate::checks::Intensity::PassiveOnly, ..Default::default()
        };
        let opts = crate::http::SendOptions::default();
        let stop = std::sync::atomic::AtomicBool::new(false);
        let ctx = ScanContext {
            scope: None,
            login: Some(Login { username: "agent".into(), password: "secret".into(), ..Default::default() }),
            ..Default::default()
        };
        let outcome = run_scan(&base, true, limits, None, &opts, &ctx, &stop, &mut |_, _, _, _, _, _| {});

        assert_eq!(outcome.warnings.len(), 1, "exactly one warning: {:?}", outcome.warnings);
        let w = &outcome.warnings[0];
        assert!(w.contains("login"), "the warning names what went unused: {w}");
        assert!(w.to_lowercase().contains("no login form"), "the warning says why: {w}");
    }

    /// A rejected login that already had a pre-login CSRF cookie must NOT be treated as logged in;
    /// it reports a clear authentication-failed warning instead of silently continuing.
    #[test]
    fn failed_login_with_prelogin_csrf_cookie_warns_instead_of_false_success() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            use std::io::Write;
            for mut stream in listener.incoming().flatten() {
                let (req, _body) = crate::test_utils::read_http_request(&stream);
                let form = r#"<html><body><form action="/login" method="post"><input type="hidden" name="csrf" value="tok"><input type="text" name="user"><input type="password" name="pass"></form></body></html>"#;
                let resp = if req.starts_with("POST /login") {
                    format!(
                        "HTTP/1.1 401 Unauthorized\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}",
                        form.len()
                    )
                } else {
                    format!(
                        "HTTP/1.1 200 OK\r\nSet-Cookie: csrftoken=pre123; Path=/\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}",
                        form.len()
                    )
                };
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let limits = ScanLimits {
            depth: 1,
            max_pages: 5,
            oast_settle: std::time::Duration::from_millis(10),
            intensity: crate::checks::Intensity::PassiveOnly,
            ..Default::default()
        };
        let opts = crate::http::SendOptions::default();
        let stop = std::sync::atomic::AtomicBool::new(false);
        let ctx = ScanContext {
            login: Some(Login { username: "agent".into(), password: "wrong".into(), ..Default::default() }),
            ..Default::default()
        };
        let outcome = run_scan(&base, false, limits, None, &opts, &ctx, &stop, &mut |_, _, _, _, _, _| {});
        assert!(
            outcome.warnings.iter().any(|w| w.contains("appears to have failed") && w.contains("401")),
            "expected failed-login warning: {:?}",
            outcome.warnings
        );
    }

    /// Multi-hop redirect login (/login -> 302 /callback setting session cookie -> 302 /app)
    /// and explicit `login_url` capture the session cookie from the intermediate hop.
    #[test]
    fn explicit_login_url_and_multihop_redirect_capture_session_cookie() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            use std::io::Write;
            for mut stream in listener.incoming().flatten() {
                let (req, _body) = crate::test_utils::read_http_request(&stream);
                let first_line = req.lines().next().unwrap_or("");
                let has_sess = req.lines().any(|l| l.to_ascii_lowercase().starts_with("cookie:") && l.contains("sid=hop_ok"));
                let resp = if first_line.starts_with("GET /auth/signin") {
                    let body = r#"<form action="/auth/signin" method="post"><input name="user"><input type="password" name="pass"></form>"#;
                    format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                } else if first_line.starts_with("POST /auth/signin") {
                    "HTTP/1.1 302 Found\r\nLocation: /auth/callback\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                } else if first_line.starts_with("GET /auth/callback") {
                    "HTTP/1.1 302 Found\r\nSet-Cookie: sid=hop_ok; Path=/\r\nLocation: /app\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                } else if first_line.starts_with("GET /app") && has_sess {
                    let body = "<html><body>Welcome dashboard Sign out</body></html>";
                    format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                } else {
                    let body = "<html><body>Public landing (no link to signin)</body></html>";
                    format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                };
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let login = Login {
            username: "agent".into(),
            password: "secret".into(),
            login_url: format!("{base}/auth/signin"),
            logged_in_indicator: "Sign out".into(),
            ..Default::default()
        };
        let opts = crate::http::SendOptions::default();
        let tested = test_login(&base, &login, &opts).expect("test_login should succeed across 2 hops");
        assert!(tested.contains("1 cookie(s) captured"), "{tested}");

        let limits = ScanLimits {
            depth: 1,
            max_pages: 5,
            oast_settle: std::time::Duration::from_millis(10),
            intensity: crate::checks::Intensity::PassiveOnly,
            ..Default::default()
        };
        let stop = std::sync::atomic::AtomicBool::new(false);
        let ctx = ScanContext { login: Some(login), ..Default::default() };
        let outcome = run_scan(&format!("{base}/app"), false, limits, None, &opts, &ctx, &stop, &mut |_, _, _, _, _, _| {});
        assert!(outcome.warnings.is_empty(), "no warnings expected: {:?}", outcome.warnings);
        assert!(
            outcome.history.iter().any(|e| e.row.path == "/app" && e.response.text().contains("Welcome dashboard")),
            "start URL /app should be fetched with the multi-hop session cookie"
        );

        // Relative login_url (/auth/signin) resolves against start URL
        let rel_login = Login {
            username: "agent".into(),
            password: "secret".into(),
            login_url: "/auth/signin".into(),
            ..Default::default()
        };
        let rel_tested = test_login(&format!("{base}/app"), &rel_login, &opts).expect("relative login_url should resolve against base");
        assert!(rel_tested.contains("1 cookie(s) captured"), "{rel_tested}");
    }

    /// A failed login that redirects back to the login form with a rotated flash/session cookie
    /// (common in Rails/Sinatra/Django) must still be reported as failed, not logged in.
    #[test]
    fn failed_login_redirecting_back_to_form_with_rotated_flash_cookie_is_rejected() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            use std::io::Write;
            for mut stream in listener.incoming().flatten() {
                let (req, _body) = crate::test_utils::read_http_request(&stream);
                let form = r#"<html><body><form action="/authenticate" method="post"><input name="username"><input type="password" name="password"></form></body></html>"#;
                let resp = if req.starts_with("POST /authenticate") {
                    "HTTP/1.1 302 Found\r\nSet-Cookie: rack.session=flash_err_2; Path=/\r\nLocation: /login\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                } else {
                    format!(
                        "HTTP/1.1 200 OK\r\nSet-Cookie: rack.session=initial_1; Path=/\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}",
                        form.len()
                    )
                };
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let login = Login { username: "tom".into(), password: "wrong".into(), ..Default::default() };
        let opts = crate::http::SendOptions::default();
        let err = test_login(&format!("{base}/login"), &login, &opts)
            .expect_err("redirect back to the same login form must fail even with a rotated flash cookie");
        assert!(err.contains("login form re-appeared"), "{err}");
    }

    /// Database error messages are recognised across the engines a tester actually meets, not
    /// just the one phrasing per engine that the first pass covered.
    ///
    /// The check itself was never wrong -- it drew the error out and reported it. It simply did
    /// not know most of the sentences a database writes, so a confirmed error-based weakness
    /// went unreported because of the wording of the message.
    #[test]
    fn sql_error_signatures_cover_the_common_engines() {
        let cases = [
            // MySQL / MariaDB
            ("mysql manual hint", "check the manual that corresponds to your MySQL server version"),
            ("mysql fetch", "Warning: mysql_fetch_array() expects parameter 1 to be resource"),
            ("mysql result", "supplied argument is not a valid MySQL result resource"),
            ("mariadb driver", "com.mysql.jdbc.exceptions.MySQLSyntaxErrorException"),
            // SQL Server
            ("mssql incorrect syntax", "Incorrect syntax near the keyword 'FROM'"),
            ("mssql ole db", "Microsoft OLE DB Provider for SQL Server error '80040e14'"),
            ("mssql client", "System.Data.SqlClient.SqlException: Invalid column name"),
            // Oracle
            ("oracle quoted string", "ORA-01756: quoted string not properly terminated"),
            ("oracle missing expression", "ORA-00936: missing expression"),
            // PostgreSQL
            ("postgres syntax", "ERROR: syntax error at or near \"'\""),
            ("postgres pg_query", "Warning: pg_query(): Query failed"),
            ("postgres jdbc", "org.postgresql.util.PSQLException: ERROR"),
            // SQLite
            ("sqlite token", "SQLITE_ERROR: unrecognized token: \"'\""),
            ("sqlite python", "sqlite3.OperationalError: near \"'\": syntax error"),
            // JDBC / generic
            ("jdbc syntax", "java.sql.SQLSyntaxErrorException: malformed statement"),
            ("odbc access", "Microsoft Access Driver] Syntax error in string in query expression"),
        ];
        assert_table!(cases, |(name, body)| {
            assert!(sql_error_signature(body).is_some(), "{name} is recognised: {body}");
        });

        // and ordinary pages still say nothing, so the check stays quiet on a healthy response
        let quiet = [
            ("plain page", "<html><body>Welcome back</body></html>"),
            ("the word sql alone", "Our SQL tutorial covers SELECT statements."),
            ("an unrelated error", "ERROR: the file could not be opened"),
            ("a price", "Total: 100% of the order"),
        ];
        assert_table!(quiet, |(name, body)| {
            assert_eq!(sql_error_signature(body), None, "{name} is not a database error: {body}");
        });
    }

    #[test]
    fn the_cookie_jar_follows_what_the_site_sets() {
        let mut jar = vec![("Cookie".to_string(), "sid=old; theme=dark".to_string())];
        merge_cookies(&mut jar, "Set-Cookie: sid=new; Path=/\nSet-Cookie: theme=; Max-Age=0");
        assert_eq!(jar[0].1, "sid=new");
        assert!(is_logout_link("https://a.test/account/logout?x=1"));
        assert!(is_static_link("https://a.test/a/b.png"));
        assert!(!is_static_link("https://a.test/a/b.php"));
    }

    #[test]
    fn page_links_read_every_spelling_of_a_link() {
        let body = r#"<BASE HREF="https://a.test/app/"><A HREF=one>1</A><img src='two.png'><a data-href="/no">x</a>
                      <a href = "/three?x=1&amp;y=2">3</a><meta http-equiv="refresh" content="0; url=/four">"#;
        let links = page_links("https://a.test/", body);
        for want in ["https://a.test/app/one", "https://a.test/app/two.png", "https://a.test/three?x=1&y=2", "https://a.test/four"] {
            assert!(links.contains(&want.to_string()), "{want} in {links:?}");
        }
        assert!(!links.iter().any(|l| l.ends_with("/no")));
    }

    #[test]
    fn the_scans_own_headers_and_cookies_go_on_every_request() {
        use std::io::{BufRead, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}/", l.local_addr().unwrap());
        let heads = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen = heads.clone();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let mut r = std::io::BufReader::new(s.try_clone().unwrap());
                let mut head = String::new();
                loop {
                    let mut line = String::new();
                    if r.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    head.push_str(&line);
                }
                seen.lock().unwrap().push(head);
                let mut s = s;
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            }
        });
        let ctx = ScanContext {
            headers: vec![("Authorization".into(), "Bearer t0k".into()), ("Cookie".into(), "sid=abc".into())],
            ..Default::default()
        };
        let limits = ScanLimits { depth: 0, max_pages: 1, intensity: crate::checks::Intensity::PassiveOnly, ..ScanLimits::default() };
        let stop = std::sync::atomic::AtomicBool::new(false);
        run_scan(&base, false, limits, None, &crate::http::SendOptions::default(), &ctx, &stop, &mut |_, _, _, _, _, _| {});
        let heads = heads.lock().unwrap();
        assert!(!heads.is_empty());
        for h in heads.iter() {
            let low = h.to_ascii_lowercase();
            assert!(low.contains("authorization: bearer t0k") && low.contains("cookie: sid=abc"), "{h}");
        }
    }

    #[test]
    fn robots_sitemap_and_js_endpoint_discovery_widen_static_crawl() {
        let robots = "User-agent: *\nDisallow: /admin/\nAllow: /public/docs\nDisallow: /secret/*\nSitemap: https://a.test/custom-sitemap.xml\n";
        let (paths, sitemaps) = parse_robots_txt("https://a.test", robots);
        assert!(paths.contains(&"https://a.test/admin/".to_string()), "{paths:?}");
        assert!(paths.contains(&"https://a.test/public/docs".to_string()), "{paths:?}");
        assert!(paths.contains(&"https://a.test/secret/".to_string()), "{paths:?}");
        assert_eq!(sitemaps, vec!["https://a.test/custom-sitemap.xml"]);

        let xml = r#"<urlset><url><loc>https://a.test/p1</loc></url><url><loc>https://a.test/p2?a=1&amp;b=2</loc></url></urlset>"#;
        let sm_urls = parse_sitemap_xml("https://a.test", xml);
        assert_eq!(sm_urls, vec!["https://a.test/p1", "https://a.test/p2?a=1&b=2"]);

        let html = r#"<div data-url="/dash"></div><img srcset="/img/a.png 1x, /img/b.png 2x"><script>fetch("/api/v2/orders"); const x = "/graphql";</script>"#;
        let links = page_links("https://a.test/", html);
        assert!(links.contains(&"https://a.test/dash".to_string()), "{links:?}");
        assert!(links.contains(&"https://a.test/img/b.png".to_string()), "{links:?}");
        assert!(links.contains(&"https://a.test/api/v2/orders".to_string()), "{links:?}");
        assert!(links.contains(&"https://a.test/graphql".to_string()), "{links:?}");
    }

    #[test]
    fn disabled_checks_and_triage_merge_preserve_analyst_decisions() {
        let mut disabled = std::collections::HashSet::new();
        disabled.insert(CSP_NOT_ENFORCED.1.to_string());
        disabled.insert("permissions_policy".to_string());
        let found = passive_checks_filtered("a.test", "/", true, "Content-Type: text/html", "<html></html>", &disabled);
        assert!(!found.iter().any(|f| f.name == CSP_NOT_ENFORCED.1));
        assert!(!found.iter().any(|f| f.name == PERMISSIONS_POLICY.1));

        let mut prior = Finding::new(FRAMEABLE, Confidence::Firm, "a.test", "/", "frameable");
        prior.status = FindingStatus::AcceptedRisk;
        prior.notes = "Intentional embed widget".into();
        prior.severity_override = Some(Severity::Low);
        prior.severity = Severity::Low;

        let fresh = Finding::new(FRAMEABLE, Confidence::Firm, "a.test", "/", "frameable");
        let merged = merge_findings(&[prior], vec![fresh]);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].status, FindingStatus::AcceptedRisk);
        assert_eq!(merged[0].notes, "Intentional embed widget");
        assert_eq!(merged[0].severity, Severity::Low);
    }

    #[test]
    fn pause_flag_blocks_until_resumed() {
        let pause = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let p2 = pause.clone();
        let t = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(90));
            p2.store(false, std::sync::atomic::Ordering::SeqCst);
        });
        let started = std::time::Instant::now();
        wait_if_paused(Some(&pause), &stop);
        t.join().unwrap();
        assert!(started.elapsed() >= std::time::Duration::from_millis(80));
    }

    type RecordedRequests = std::sync::Arc<std::sync::Mutex<Vec<(String, String, String)>>>;

    fn spawn_recording_server(
        reflect_q: bool,
    ) -> (
        String,
        RecordedRequests,
        std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) {
        use std::io::{BufRead, BufReader, Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind test server");
        let addr = listener.local_addr().unwrap();
        let _ = listener.set_nonblocking(true);
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let shutdown = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen_bg = std::sync::Arc::clone(&seen);
        let stop_bg = std::sync::Arc::clone(&shutdown);
        std::thread::spawn(move || {
            while !stop_bg.load(std::sync::atomic::Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                        let Ok(peek) = stream.try_clone() else { continue };
                        let mut reader = BufReader::new(peek);
                        let mut head = String::new();
                        loop {
                            let mut line = String::new();
                            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                                break;
                            }
                            if line == "\r\n" || line == "\n" {
                                break;
                            }
                            head.push_str(&line);
                        }
                        if head.trim().is_empty() {
                            continue;
                        }
                        let mut first = head.lines().next().unwrap_or("").split_whitespace();
                        let method = first.next().unwrap_or("GET").to_string();
                        let path = first.next().unwrap_or("/").to_string();
                        let clen = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok())?
                            })
                            .unwrap_or(0);
                        let mut body_buf = vec![0u8; clen];
                        let _ = reader.read_exact(&mut body_buf);
                        let body = String::from_utf8_lossy(&body_buf).into_owned();
                        seen_bg.lock().unwrap().push((method, path.clone(), body));
                        let rbody = if reflect_q {
                            let raw_q = path
                                .split_once('?')
                                .and_then(|(_, qs)| qs.split('&').find_map(|p| p.strip_prefix("q=")))
                                .unwrap_or("");
                            let decoded = raw_q
                                .replace("%22", "\"")
                                .replace("%3C", "<")
                                .replace("%3c", "<")
                                .replace("%3E", ">")
                                .replace("%3e", ">");
                            format!("<html><body>echo:{decoded}</body></html>")
                        } else {
                            "<html><body>ok</body></html>".to_string()
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            rbody.len(),
                            rbody
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        (format!("http://{addr}"), seen, shutdown)
    }

    #[test]
    fn scan_with_all_active_checks_disabled_sends_zero_active_probes() {
        let (origin, seen, shutdown) = spawn_recording_server(false);
        let url = format!("{origin}/graphql?q=1");

        let all_active: std::collections::HashSet<String> = [
            REFLECTED_XSS.1,
            INPUT_REFLECTED.1,
            SQL_INJECTION.1,
            OPEN_REDIRECT.1,
            SSTI.1,
            PATH_TRAVERSAL.1,
            XPATH_INJECTION.1,
            LDAP_INJECTION.1,
            CRLF_INJECTION.1,
            TIMED_SQL_INJECTION.1,
            TIMED_COMMAND_INJECTION.1,
            HOST_HEADER_INJECTION.1,
            CORS_ORIGIN_REFLECTED.1,
            PROTOTYPE_POLLUTION.1,
            HTTP_VERB_TAMPERING.1,
            EXPOSED_FILE.1,
            GRAPHQL_INTROSPECTION.1,
            GRAPHQL_FIELD_SUGGESTIONS.1,
            GRAPHQL_BATCHING.1,
            GRAPHQL_ALIAS_LIMIT.1,
            GRAPHQL_CSRF.1,
            JWT_WEAK_SECRET.1,
            JWT_SIG_NOT_VERIFIED.1,
            CSWSH.1,
            TLS_LEGACY_PROTOCOL.1,
            TLS_CERT_ISSUE.1,
            MISSING_AUTHORIZATION.1,
            BROKEN_ACCESS_CONTROL.1,
            BLIND_SSRF.1,
            BLIND_XXE.1,
            OOB_COMMAND_INJECTION.1,
        ]
        .into_iter()
        .map(str::to_string)
        .collect();

        let limits = ScanLimits {
            intensity: crate::checks::Intensity::Thorough,
            disabled_checks: all_active,
            ..Default::default()
        };
        let mut mgr = crate::session::SessionManager::default();
        mgr.identities.push(crate::session::UserIdentity {
            name: "Viewer".into(),
            enabled: true,
            role: "viewer".into(),
            headers: vec![("Authorization".into(), "Bearer viewer-tok".into())],
            ..Default::default()
        });
        let h = crate::codec::base64_encode(br#"{"alg":"HS256","typ":"JWT"}"#, true, false);
        let p = crate::codec::base64_encode(br#"{"sub":"1"}"#, true, false);
        let tok = format!("{h}.{p}.sig");
        let ctx = ScanContext {
            headers: vec![("Authorization".into(), format!("Bearer {tok}"))],
            session: Some(std::sync::Arc::new(std::sync::Mutex::new(mgr))),
            ..Default::default()
        };
        let stop = std::sync::atomic::AtomicBool::new(false);
        let _outcome = run_scan(
            &url,
            false,
            limits,
            None,
            &crate::http::SendOptions::default(),
            &ctx,
            &stop,
            &mut |_, _, _, _, _, _| {},
        );
        shutdown.store(true, std::sync::atomic::Ordering::Relaxed);

        let recorded = seen.lock().unwrap();
        assert_eq!(
            recorded.len(),
            1,
            "with every active check disabled, only the initial GET /graphql?q=1 should hit the wire: {recorded:?}"
        );
        assert_eq!(recorded[0].0, "GET");
        assert_eq!(recorded[0].1, "/graphql?q=1");
    }

    #[test]
    fn scan_with_selective_disabled_checks_omits_their_wire_probes() {
        let (origin, seen, shutdown) = spawn_recording_server(true);
        let url = format!("{origin}/graphql?q=1");

        let disabled: std::collections::HashSet<String> = [
            PROTOTYPE_POLLUTION.1,
            TIMED_SQL_INJECTION.1,
            TIMED_COMMAND_INJECTION.1,
            EXPOSED_FILE.1,
            GRAPHQL_INTROSPECTION.1,
            GRAPHQL_FIELD_SUGGESTIONS.1,
            GRAPHQL_BATCHING.1,
            GRAPHQL_ALIAS_LIMIT.1,
            GRAPHQL_CSRF.1,
        ]
        .into_iter()
        .map(str::to_string)
        .collect();

        let limits = ScanLimits {
            intensity: crate::checks::Intensity::Thorough,
            disabled_checks: disabled,
            ..Default::default()
        };
        let stop = std::sync::atomic::AtomicBool::new(false);
        let outcome = run_scan(
            &url,
            false,
            limits,
            None,
            &crate::http::SendOptions::default(),
            &ScanContext::default(),
            &stop,
            &mut |_, _, _, _, _, _| {},
        );
        shutdown.store(true, std::sync::atomic::Ordering::Relaxed);

        assert!(
            outcome.findings.iter().any(|f| f.name == REFLECTED_XSS.1),
            "enabled reflected XSS check should still run and report"
        );
        let recorded = seen.lock().unwrap();
        assert!(
            !recorded.iter().any(|(_, path, _)| path.contains("__proto__")),
            "prototype pollution probe hit the wire: {recorded:?}"
        );
        assert!(
            !recorded.iter().any(|(_, path, _)| {
                let low = path.to_ascii_lowercase();
                low.contains("sleep") || low.contains("pg_sleep")
            }),
            "timing probe hit the wire: {recorded:?}"
        );
        assert!(
            !recorded.iter().any(|(_, path, _)| path.contains("/.env") || path.contains("/.git")),
            "exposed-file probe hit the wire: {recorded:?}"
        );
        assert!(
            !recorded.iter().any(|(_, path, body)| {
                body.contains("__schema") || body.contains("__typename") || path.contains("__typename")
            }),
            "GraphQL probe hit the wire: {recorded:?}"
        );
    }

    #[test]
    fn streaming_scan_omits_in_memory_history_while_preserving_sink_and_entry_ids() {
        let (origin, _seen, shutdown) = spawn_recording_server(true);
        let url = format!("{origin}/search?q=1");

        let limits = ScanLimits {
            depth: 0,
            max_pages: 5,
            intensity: crate::checks::Intensity::Standard,
            ..Default::default()
        };
        let stop = std::sync::atomic::AtomicBool::new(false);

        // Streaming mode: sink receives full exchanges, outcome.history stays empty,
        // and findings still receive valid scan-local entry_id / scheme / method.
        let mut streamed_count = 0usize;
        let mut saw_body_in_sink = false;
        let streaming_ctx = ScanContext {
            stream_history: true,
            ..Default::default()
        };
        let streamed = run_scan(
            &url,
            false,
            limits.clone(),
            None,
            &crate::http::SendOptions::default(),
            &streaming_ctx,
            &stop,
            &mut |_method, _u, _req, _elapsed, r, _eligible| {
                streamed_count += 1;
                if !r.body.is_empty() {
                    saw_body_in_sink = true;
                }
            },
        );
        assert!(streamed_count > 0, "sink should receive streamed exchanges");
        assert!(saw_body_in_sink, "sink should receive full response bodies");
        assert!(
            streamed.history.is_empty(),
            "streaming run_scan must not retain full HttpEntry bodies in outcome.history (got {})",
            streamed.history.len()
        );
        assert!(
            streamed.findings.iter().any(|f| f.name == REFLECTED_XSS.1),
            "active findings should still be reported in streaming mode"
        );
        for f in &streamed.findings {
            let eid = f.entry_id.expect("finding should still link to a scan-local entry_id");
            assert!(
                (1..=streamed_count).contains(&eid),
                "entry_id {eid} should be within 1..={streamed_count}"
            );
            assert!(!f.scheme.is_empty(), "scheme should be populated from exchange metadata");
            assert!(!f.method.is_empty(), "method should be populated from exchange metadata");
        }

        // Non-streaming mode (default, used for CLI --report hydration): outcome.history is retained.
        let retained = run_scan(
            &url,
            false,
            limits,
            None,
            &crate::http::SendOptions::default(),
            &ScanContext::default(),
            &stop,
            &mut |_, _, _, _, _, _| {},
        );
        shutdown.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(
            !retained.history.is_empty(),
            "non-streaming run_scan must retain outcome.history for CLI --report hydration"
        );
        assert!(
            retained.history.iter().any(|e| !e.response.text().is_empty()),
            "non-streaming history should keep response bodies"
        );
    }

    #[test]
    fn auth_candidates_bound_count_bytes_and_strip_unused_buffers() {
        let mut candidates = Vec::new();
        let mut used_bytes = 0usize;

        let req = crate::insertion::PreparedRequest {
            method: "GET".into(),
            url: "http://example.test/api/account".into(),
            headers: vec![("Authorization".into(), "Bearer tok".into())],
            body: String::new(),
        };
        let resp = crate::http::SendResult {
            status: "200 OK".into(),
            version: "HTTP/1.1".into(),
            headers: "X-Large: header-data\n".repeat(128),
            body: "x".repeat(1024),
            raw_body: Some(vec![0xff; 4096]),
            length: 4096,
            mime: "application/json".into(),
            elapsed: std::time::Duration::from_millis(5),
            error: None,
        };

        // First candidate fits and strips unused headers & raw_body.
        assert!(try_push_auth_candidate(&mut candidates, &mut used_bytes, 10, 3000, req.clone(), &resp, false));
        assert_eq!(candidates.len(), 1);
        assert!(candidates[0].primary_resp.headers.is_empty(), "headers should be stripped");
        assert!(candidates[0].primary_resp.raw_body.is_none(), "raw_body should be dropped");

        // Second candidate fits (~2700 bytes total <= 3000).
        assert!(try_push_auth_candidate(&mut candidates, &mut used_bytes, 10, 3000, req.clone(), &resp, false));
        assert_eq!(candidates.len(), 2);

        // Third candidate exceeds the 3000-byte budget and is rejected.
        assert!(!try_push_auth_candidate(&mut candidates, &mut used_bytes, 10, 3000, req.clone(), &resp, false));
        assert_eq!(candidates.len(), 2);
        assert!(used_bytes <= 3000);

        // Count cap is also enforced even when byte budget has room.
        let mut small_candidates = Vec::new();
        let mut small_bytes = 0usize;
        assert!(try_push_auth_candidate(&mut small_candidates, &mut small_bytes, 1, 100_000, req.clone(), &resp, false));
        assert!(!try_push_auth_candidate(&mut small_candidates, &mut small_bytes, 1, 100_000, req, &resp, false));
        assert_eq!(small_candidates.len(), 1);
    }

    #[test]
    fn rhai_active_script_uses_pool_session_and_honors_stop() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen_headers = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_srv = Arc::clone(&seen_headers);
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let done_srv = Arc::clone(&done);
        let srv = std::thread::spawn(move || {
            let _ = listener.set_nonblocking(true);
            while !done_srv.load(std::sync::atomic::Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                        let mut buf = [0u8; 4096];
                        let n = sock.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]).to_string();
                        if req.starts_with("GET /script-probe") {
                            seen_srv.lock().unwrap().push(req);
                        }
                        let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                        let _ = sock.write_all(resp.as_bytes());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        let mut mgr = crate::session::SessionManager::default();
        mgr.vars.insert("tok".into(), "sess-42".into());
        mgr.rules.push(crate::session::SessionRule {
            name: "InjectToken".into(),
            enabled: true,
            host_pattern: "*".into(),
            macro_name: String::new(),
            apply_scanner: true,
            apply_repeater: false,
            apply_intruder: false,
            use_cookie_jar: false,
            invalid_status_codes: Vec::new(),
            invalid_location_contains: String::new(),
            invalid_body_contains: String::new(),
            inject_headers: vec![("X-Session-Token".into(), "Bearer {{tok}}".into())],
        });
        let session = Arc::new(Mutex::new(mgr));

        let probe_url = format!("http://127.0.0.1:{port}/script-probe");
        let script = crate::script::UserScript {
            id: 1,
            name: "active-probe".into(),
            enabled: true,
            kind: crate::script::ScriptKind::ActiveCheck,
            in_scope_only: true,
            permissions: crate::script::ScriptPermissions {
                read_traffic: true,
                report_findings: true,
                network_send: true,
                ..Default::default()
            },
            source: format!(r#"fn check_active(target) {{ let r = send_request("GET", "{probe_url}", "", ""); }}"#),
            description: String::new(),
        };

        let ctx = ScanContext {
            session: Some(session),
            scripts: vec![script],
            ..ScanContext::default()
        };
        let mut limits = ScanLimits {
            depth: 0,
            max_pages: 1,
            intensity: crate::checks::Intensity::Light,
            ..ScanLimits::default()
        };
        // Disable built-in active checks so only the Rhai active check probes /script-probe.
        limits.disabled_checks = [
            REFLECTED_XSS.1, INPUT_REFLECTED.1, SQL_INJECTION.1, OPEN_REDIRECT.1,
            HOST_HEADER_INJECTION.1, CORS_ORIGIN_REFLECTED.1, EXPOSED_FILE.1, CSWSH.1,
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let opts = crate::http::SendOptions::default();
        let stop = std::sync::atomic::AtomicBool::new(false);
        let start = format!("http://127.0.0.1:{port}/");
        let _ = run_scan(&start, false, limits, None, &opts, &ctx, &stop, &mut |_, _, _, _, _, _| {});
        done.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = srv.join();

        let seen = seen_headers.lock().unwrap();
        assert_eq!(seen.len(), 1, "active script should have sent /script-probe: {seen:?}");
        assert!(
            seen[0].to_ascii_lowercase().contains("x-session-token: bearer sess-42"),
            "active script request must carry SessionManager header: {}",
            seen[0]
        );
    }

    #[test]
    fn oast_plant_includes_seed_targets() {
        let mocks = crate::test_utils::OastMocks::start();
        let opts = crate::http::SendOptions::default();
        let oast = ScanInteractor::configure(&mocks.relay, "", &opts).expect("relay configured");
        let limits = ScanLimits {
            depth: 0,
            max_pages: 1,
            intensity: crate::checks::Intensity::Light,
            oast_settle: std::time::Duration::from_millis(80),
            ..ScanLimits::default()
        };
        let seed = crate::insertion::BaseRequest::get(&format!("{}/seeded?seed_target_param=1", mocks.target));
        let ctx = ScanContext {
            seeds: vec![seed],
            ..ScanContext::default()
        };
        let url = format!("{}/app", mocks.target);
        let stop = std::sync::atomic::AtomicBool::new(false);
        let outcome = run_scan(&url, false, limits, Some(oast), &opts, &ctx, &stop, &mut |_, _, _, _, _, _| {});
        assert!(
            outcome.history.iter().any(|e| {
                e.url.contains("/seeded")
                    && e.url.contains("seed_target_param=")
                    && !e.url.ends_with("seed_target_param=1")
            }),
            "OAST plant should probe insertion points from seed_targets"
        );
    }

    #[test]
    fn scan_crawler_and_active_probes_filter_site_map_eligibility() {
        use std::io::{Read, Write};
        use std::sync::atomic::AtomicBool;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let shutdown = std::sync::Arc::new(AtomicBool::new(false));
        let stop_bg = shutdown.clone();
        let spa_shell = format!(
            "<!doctype html><html><head><title>App</title></head><body>\
             <a href=\"/real-page\">Real</a>\
             <a href=\"/missing-404\">Missing</a>\
             <a href=\"/soft-404-route\">Soft404</a>\
             <!-- {} --></body></html>",
            "x".repeat(200)
        );
        let spa_bg = spa_shell.clone();
        let handle = std::thread::spawn(move || {
            while !stop_bg.load(std::sync::atomic::Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(std::time::Duration::from_millis(500)));
                        let mut buf = [0u8; 4096];
                        let n = sock.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let path = req
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("/");
                        let (status, ct, body) = match path {
                            "/" => ("200 OK", "text/html", spa_bg.as_str()),
                            "/real-page" => ("200 OK", "text/html", "<html><body><h1>Real Distinct Endpoint</h1><p>Unique content here.</p></body></html>"),
                            "/missing-404" => ("404 Not Found", "text/plain", "Not Found"),
                            "/soft-404-route" => ("200 OK", "text/html", spa_bg.as_str()),
                            "/.env" => ("200 OK", "text/plain", "DB_PASSWORD=supersecret\nAPI_KEY=token123\n"),
                            "/.git/HEAD" | "/.git/config" | "/.svn/entries" | "/.hg/requires" => ("404 Not Found", "text/plain", "Not Found"),
                            _ => ("200 OK", "text/html", spa_bg.as_str()),
                        };
                        let resp = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes());
                        let _ = sock.flush();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let url = format!("http://127.0.0.1:{port}/");
        let limits = ScanLimits {
            depth: 1,
            max_pages: 10,
            intensity: crate::checks::Intensity::Standard,
            ..ScanLimits::default()
        };
        let stop = AtomicBool::new(false);
        let outcome = run_scan(
            &url,
            true,
            limits,
            None,
            &crate::http::SendOptions::default(),
            &ScanContext::default(),
            &stop,
            &mut |_, _, _, _, _, _| {},
        );
        shutdown.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = handle.join();

        let eligible_paths: Vec<&str> = outcome
            .history
            .iter()
            .filter(|e| e.row.site_map_eligible == Some(true))
            .map(|e| e.path.as_str())
            .collect();
        let all_paths: Vec<&str> = outcome.history.iter().map(|e| e.path.as_str()).collect();

        // All exchanges are still recorded in HTTP history.
        assert!(all_paths.contains(&"/missing-404"), "404 crawl still recorded in history: {all_paths:?}");
        assert!(all_paths.contains(&"/soft-404-route"), "soft-404 crawl still recorded in history: {all_paths:?}");
        assert!(all_paths.contains(&"/.git/HEAD"), "failed active probe still recorded in history: {all_paths:?}");
        assert!(all_paths.contains(&"/.env"), "confirmed exposed file recorded in history: {all_paths:?}");

        // Site Map eligibility keeps real pages + confirmed exposed file, and excludes 404/soft-404/failed probes.
        assert!(eligible_paths.contains(&"/"), "root page eligible: {eligible_paths:?}");
        assert!(eligible_paths.contains(&"/real-page"), "real crawled page eligible: {eligible_paths:?}");
        assert!(eligible_paths.contains(&"/.env"), "confirmed exposed file /.env promoted to eligible: {eligible_paths:?}");
        assert!(!outcome.promoted_entry_ids.is_empty(), "confirmed /.env finding must be in promoted_entry_ids");
        assert!(!eligible_paths.contains(&"/missing-404"), "404 crawled page excluded: {eligible_paths:?}");
        assert!(!eligible_paths.contains(&"/soft-404-route"), "soft-404 fallback crawled page excluded: {eligible_paths:?}");
        assert!(!eligible_paths.contains(&"/.git/HEAD"), "failed active probe /.git/HEAD excluded: {eligible_paths:?}");
        assert!(!eligible_paths.contains(&"/.env.local"), "soft-404 active probe /.env.local excluded: {eligible_paths:?}");
    }

    #[test]
    fn oast_skipped_in_passive_only_mode() {
        let mocks = crate::test_utils::OastMocks::start();
        let opts = crate::http::SendOptions::default();
        let oast = ScanInteractor::configure(&mocks.relay, "", &opts).expect("relay configured");
        let limits = ScanLimits {
            depth: 0,
            max_pages: 1,
            intensity: crate::checks::Intensity::PassiveOnly,
            oast_settle: std::time::Duration::from_millis(50),
            ..ScanLimits::default()
        };
        let url = format!("{}/app", mocks.target);
        let stop = std::sync::atomic::AtomicBool::new(false);
        let outcome = run_scan(&url, false, limits, Some(oast), &opts, &ScanContext::default(), &stop, &mut |_, _, _, _, _, _| {});
        assert!(
            !outcome.history.iter().any(|e| {
                let req = e.request.text();
                req.contains("X-Forwarded-Host:")
                    || req.contains("application/xml")
                    || e.url.contains("?url=")
                    || e.url.contains("?cmd=")
            }),
            "PassiveOnly scan must not transmit any OAST probes: {:?}",
            outcome.history.iter().map(|e| (&e.method, &e.url)).collect::<Vec<_>>()
        );
    }

    #[test]
    fn oast_plant_honors_per_check_disabled_checks() {
        let mocks = crate::test_utils::OastMocks::start();
        let opts = crate::http::SendOptions::default();
        let oast = ScanInteractor::configure(&mocks.relay, "", &opts).expect("relay configured");
        let mut disabled = std::collections::HashSet::new();
        disabled.insert(BLIND_XXE.1.to_string());
        disabled.insert(OOB_COMMAND_INJECTION.1.to_string());
        let limits = ScanLimits {
            depth: 0,
            max_pages: 1,
            intensity: crate::checks::Intensity::Light,
            oast_settle: std::time::Duration::from_millis(50),
            disabled_checks: disabled,
            ..ScanLimits::default()
        };
        let seed = crate::insertion::BaseRequest::get(&format!("{}/seeded?target=1", mocks.target));
        let ctx = ScanContext {
            seeds: vec![seed],
            ..ScanContext::default()
        };
        let url = format!("{}/app", mocks.target);
        let stop = std::sync::atomic::AtomicBool::new(false);
        let outcome = run_scan(&url, false, limits, Some(oast), &opts, &ctx, &stop, &mut |_, _, _, _, _, _| {});
        assert!(
            outcome.history.iter().any(|e| e.request.text().contains("X-Forwarded-Host:")),
            "enabled BLIND_SSRF should still transmit its forwarding-header probe"
        );
        assert!(
            !outcome.history.iter().any(|e| e.request.text().contains("application/xml")),
            "disabled BLIND_XXE must not transmit XML probes"
        );
        assert!(
            !outcome.history.iter().any(|e| e.url.contains("$(") || e.url.contains("%24%28") || e.url.contains("?cmd=")),
            "disabled OOB_COMMAND_INJECTION must not transmit command-substitution probes"
        );
    }

    #[test]
    fn session_not_rotated_detects_missing_set_cookie_on_login() {
        use std::io::{Read, Write};
        use std::sync::atomic::{AtomicBool, Ordering};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let shutdown = std::sync::Arc::new(AtomicBool::new(false));
        let stop_bg = shutdown.clone();
        let handle = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(std::time::Duration::from_millis(500)));
                        let mut buf = [0u8; 4096];
                        let n = sock.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let line = req.lines().next().unwrap_or("");
                        let resp = if line.starts_with("POST /login") {
                            // Vulnerable login: authenticates the pre-login session without rotating or re-sending Set-Cookie.
                            "HTTP/1.1 302 Found\r\nLocation: /home\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        } else if line.starts_with("GET /login") {
                            let body = "<html><body><form method=\"post\" action=\"/login\"><input name=\"user\"><input type=\"password\" name=\"pass\"></form></body></html>";
                            let hdr = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: sid=fixed123; Path=/\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                            let _ = sock.write_all(hdr.as_bytes());
                            let _ = sock.flush();
                            continue;
                        } else {
                            let body = "<html><body><h1>Welcome back</h1></body></html>";
                            let hdr = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                            let _ = sock.write_all(hdr.as_bytes());
                            let _ = sock.flush();
                            continue;
                        };
                        let _ = sock.write_all(resp.as_bytes());
                        let _ = sock.flush();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let url = format!("http://127.0.0.1:{port}/login");
        let limits = ScanLimits {
            depth: 0,
            max_pages: 3,
            intensity: crate::checks::Intensity::PassiveOnly,
            ..ScanLimits::default()
        };
        let ctx = ScanContext {
            login: Some(Login {
                username: "alice".into(),
                password: "secret".into(),
                logged_in_indicator: "Welcome back".into(),
                ..Login::default()
            }),
            ..ScanContext::default()
        };
        let stop = AtomicBool::new(false);
        let outcome = run_scan(&url, false, limits, None, &crate::http::SendOptions::default(), &ctx, &stop, &mut |_, _, _, _, _, _| {});
        shutdown.store(true, Ordering::Relaxed);
        let _ = handle.join();

        assert!(
            outcome.findings.iter().any(|f| f.name == SESSION_NOT_ROTATED.1),
            "expected SESSION_NOT_ROTATED when login omits Set-Cookie, got {:?}",
            outcome.findings.iter().map(|f| &f.name).collect::<Vec<_>>()
        );
    }

    #[test]
    fn login_form_rejects_4xx_and_5xx_error_statuses_without_session_fixation_fp() {
        use std::io::{Read, Write};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        for status in ["404 Not Found", "500 Internal Server Error"] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            let port = listener.local_addr().expect("addr").port();
            let shutdown = Arc::new(AtomicBool::new(false));
            let s_flag = shutdown.clone();
            listener.set_nonblocking(true).expect("nonblocking");
            let handle = std::thread::spawn(move || {
                while !s_flag.load(Ordering::Relaxed) {
                    let Ok((mut stream, _)) = listener.accept() else {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                        continue;
                    };
                    let mut buf = [0u8; 4096];
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(200)));
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let resp = if req.starts_with("POST ") {
                        let body = "<html><body>Welcome back</body></html>";
                        format!(
                            "HTTP/1.1 {status}\r\n\
                             Content-Type: text/html\r\n\
                             Content-Length: {}\r\n\
                             Connection: close\r\n\r\n{body}",
                            body.len()
                        )
                    } else {
                        let body = "<html><body><form method=\"POST\" action=\"/login\">\
                                    <input name=\"username\" type=\"text\">\
                                    <input name=\"password\" type=\"password\">\
                                    </form></body></html>";
                        format!(
                            "HTTP/1.1 200 OK\r\n\
                             Content-Type: text/html\r\n\
                             Set-Cookie: sessionid=pre-login-token; Path=/\r\n\
                             Content-Length: {}\r\n\
                             Connection: close\r\n\r\n{body}",
                            body.len()
                        )
                    };
                    let _ = stream.write_all(resp.as_bytes());
                }
            });

            let url = format!("http://127.0.0.1:{port}/login");
            let limits = ScanLimits {
                depth: 0,
                max_pages: 3,
                intensity: crate::checks::Intensity::PassiveOnly,
                ..ScanLimits::default()
            };
            let ctx = ScanContext {
                login: Some(Login {
                    username: "alice".into(),
                    password: "secret".into(),
                    logged_in_indicator: "Welcome back".into(),
                    ..Login::default()
                }),
                ..ScanContext::default()
            };
            let stop = AtomicBool::new(false);
            let outcome = run_scan(&url, false, limits, None, &crate::http::SendOptions::default(), &ctx, &stop, &mut |_, _, _, _, _, _| {});
            shutdown.store(true, Ordering::Relaxed);
            let _ = handle.join();

            assert!(
                !outcome.findings.iter().any(|f| f.name == SESSION_NOT_ROTATED.1),
                "HTTP {status} must not report SESSION_NOT_ROTATED"
            );
        }
    }
}
