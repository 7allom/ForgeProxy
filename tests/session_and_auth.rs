//! Integration test for Part D Step 4: project cookie jars, multi-step login macros with
//! response token extraction, automatic session-expiry detection (302 redirect -> login) + retry,
//! multi-identity request replay/comparison (CWE-639 horizontal IDOR and CWE-862 missing
//! authorization), and `.forge` project session persistence across CLI runs.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

fn start_session_fixture_server() -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().unwrap();
    let login_hits = Arc::new(AtomicUsize::new(0));
    let login_hits_bg = login_hits.clone();

    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let login_hits_bg = login_hits_bg.clone();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut first = String::new();
                if reader.read_line(&mut first).unwrap_or(0) == 0 {
                    return;
                }
                let mut content_len = 0usize;
                let mut cookie = String::new();
                let mut auth = String::new();
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap_or(0) > 0 {
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        } else if k.eq_ignore_ascii_case("cookie") {
                            cookie = v.trim().to_string();
                        } else if k.eq_ignore_ascii_case("authorization") {
                            auth = v.trim().to_string();
                        }
                    }
                    line.clear();
                }
                let mut body_bytes = vec![0u8; content_len.min(65536)];
                if content_len > 0 {
                    let _ = reader.read_exact(&mut body_bytes);
                }
                let req_body = String::from_utf8_lossy(&body_bytes);
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let target = parts.next().unwrap_or("/");
                let path = target.split('?').next().unwrap_or(target);

                let is_alice = cookie.contains("sid=alice_fresh") && auth == "Bearer jwt_alice_99";
                let is_bob = cookie.contains("sid=bob_valid");

                let resp = match (method, path) {
                    // Step 1 of login macro: issue pre-login cookie + CSRF token
                    ("GET", "/login") => {
                        let b = r#"<html><form method="post" action="/login"><input name="csrf" value="csrf_step4"></form></html>"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nSet-Cookie: pre=ready; Path=/\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                            b.len()
                        )
                    }
                    // Step 2 of login macro: validate pre cookie + CSRF, issue fresh session + bearer token
                    ("POST", "/login") if cookie.contains("pre=ready") && req_body.contains("csrf=csrf_step4") => {
                        login_hits_bg.fetch_add(1, Ordering::SeqCst);
                        let b = r#"{"access_token":"jwt_alice_99","user":"alice"}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nSet-Cookie: sid=alice_fresh; Path=/; HttpOnly\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                            b.len()
                        )
                    }
                    ("POST", "/login") => {
                        let b = "invalid login";
                        format!("HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len())
                    }
                    // Authenticated dashboard: redirects unauthenticated/expired sessions to /login;
                    // rejects Bob with 403; serves links to Alice.
                    ("GET", "/dashboard") if is_alice => {
                        let b = r#"<html><body><h1>Alice Dashboard</h1>
<a href="/api/orders/1001">Order 1001</a>
<a href="/api/me">My profile</a>
<a href="/api/admin/audit">Audit log</a>
</body></html>"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                            b.len()
                        )
                    }
                    ("GET", "/dashboard") if is_bob => {
                        let b = "forbidden for peer user";
                        format!("HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len())
                    }
                    ("GET", "/dashboard") => {
                        "HTTP/1.1 302 Found\r\nLocation: /login\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                    }
                    // Horizontal IDOR (CWE-639): rejects anonymous with 401, but returns Alice's order to Bob!
                    ("GET", "/api/orders/1001") if is_alice || is_bob => {
                        let b = r#"{"order_id":1001,"owner":"alice","amount":9500,"iban":"DE89370400440532013000"}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                            b.len()
                        )
                    }
                    ("GET", "/api/orders/1001") => {
                        let b = r#"{"error":"unauthorized"}"#;
                        format!(
                            "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                            b.len()
                        )
                    }
                    // Properly isolated per-user endpoint (NO false positive): Alice and Bob see distinct JSON.
                    ("GET", "/api/me") if is_alice => {
                        let b = r#"{"user":"alice","role":"admin","email":"alice@corp.test","department":"finance"}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                            b.len()
                        )
                    }
                    ("GET", "/api/me") if is_bob => {
                        let b = r#"{"user":"bob","role":"viewer","email":"bob@corp.test","department":"support"}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                            b.len()
                        )
                    }
                    ("GET", "/api/me") => {
                        let b = r#"{"error":"unauthorized"}"#;
                        format!(
                            "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                            b.len()
                        )
                    }
                    // Missing authorization (CWE-862): returns sensitive admin audit log even without credentials!
                    ("GET", "/api/admin/audit") => {
                        let b = r#"{"audit_events":["root_login","key_rotation","full_db_export"],"actor":"alice"}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                            b.len()
                        )
                    }
                    _ => {
                        let b = "not found";
                        format!("HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len())
                    }
                };

                let mut stream = stream;
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(200)));
                let mut drain = [0u8; 64];
                while matches!(stream.read(&mut drain), Ok(n) if n > 0) {}
            });
        }
    });

    (addr, login_hits)
}

#[test]
fn session_refresh_and_multi_identity_comparison_end_to_end() {
    let (addr, login_hits) = start_session_fixture_server();
    let origin = format!("http://{addr}");

    let dir = std::env::temp_dir().join(format!("forge-step4-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cfg_dir = dir.join("cfg");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    let sess_file = dir.join("session.json");
    let proj_file = dir.join("engagement.forge");
    let repeat_req = dir.join("me.txt");

    // Build a SessionManager JSON containing a 2-step login macro (CSRF + JSON token extraction),
    // a session rule detecting 302 -> /login or 401, and two secondary identities (Bob + Anonymous).
    let session_json = serde_json::json!({
        "cookie_jar": {
            "entries": [{
                "name": "sid",
                "value": "expired_token",
                "domain": "127.0.0.1",
                "path": "/",
                "secure": false,
                "http_only": true
            }]
        },
        "macros": [{
            "name": "AliceLogin",
            "kind": "http",
            "steps": [
                {
                    "method": "GET",
                    "url": format!("{origin}/login"),
                    "headers": [],
                    "body": "",
                    "extractors": [{
                        "var_name": "csrf",
                        "target": "BodyRegex",
                        "pattern": r#"name="csrf" value="([^"]+)""#
                    }]
                },
                {
                    "method": "POST",
                    "url": format!("{origin}/login"),
                    "headers": [["Content-Type", "application/x-www-form-urlencoded"]],
                    "body": "user=alice&csrf={{csrf}}",
                    "extractors": [{
                        "var_name": "token",
                        "target": "JsonPointer",
                        "pattern": "/access_token"
                    }]
                }
            ]
        }],
        "rules": [{
            "name": "KeepAliceLoggedIn",
            "enabled": true,
            "host_pattern": "*",
            "macro_name": "AliceLogin",
            "apply_scanner": true,
            "apply_repeater": true,
            "apply_intruder": true,
            "use_cookie_jar": true,
            "invalid_status_codes": [401],
            "invalid_location_contains": "/login",
            "invalid_body_contains": "",
            "inject_headers": [["Authorization", "Bearer {{token}}"]]
        }],
        "identities": [
            {
                "name": "Bob",
                "enabled": true,
                "role": "peer-user",
                "cookie_header": "sid=bob_valid",
                "headers": [],
                "macro_name": ""
            },
            {
                "name": "Anonymous",
                "enabled": true,
                "role": "anonymous",
                "cookie_header": "",
                "headers": [],
                "macro_name": ""
            }
        ],
        "vars": {},
        "proxy_sync": {
            "enabled": false,
            "host_pattern": "",
            "sync_cookies": true,
            "bearer_var": "",
            "token_header": "",
            "token_var": ""
        }
    });
    std::fs::write(&sess_file, serde_json::to_string_pretty(&session_json).unwrap()).unwrap();

    let bin = env!("CARGO_BIN_EXE_forgeproxy");
    let out = Command::new(bin)
        .args([
            "scan",
            &format!("{origin}/dashboard"),
            "--crawl",
            "--intensity",
            "light",
            "--max-pages",
            "10",
            "--session-file",
            sess_file.to_str().unwrap(),
            "--project",
            proj_file.to_str().unwrap(),
            "--json",
            "--config",
            cfg_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run forgeproxy scan");

    assert!(
        out.status.success(),
        "scan exited {:?}\nstderr:\n{}\nstdout:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout),
    );
    assert!(login_hits.load(Ordering::SeqCst) >= 1, "2-step login macro should have executed after 302 -> /login");

    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid JSON findings");
    let findings = doc["findings"].as_array().expect("findings array");

    // 1. Horizontal IDOR (CWE-639) detected on /api/orders/1001 for Bob
    assert!(
        findings.iter().any(|f| f["cwe"] == 639 && f["path"] == "/api/orders/1001" && f["detail"].as_str().unwrap_or("").contains("Bob")),
        "expected CWE-639 IDOR on /api/orders/1001, got: {findings:#?}"
    );
    // 2. Missing authorization (CWE-862) detected on /api/admin/audit for Anonymous
    assert!(
        findings.iter().any(|f| f["cwe"] == 862 && f["path"] == "/api/admin/audit" && f["detail"].as_str().unwrap_or("").contains("Anonymous")),
        "expected CWE-862 missing auth on /api/admin/audit, got: {findings:#?}"
    );
    // 3. No false positive on /api/me (Bob receives Bob's distinct profile) or /dashboard (Bob gets 403, anon gets 302)
    assert!(
        !findings.iter().any(|f| (f["cwe"] == 639 || f["cwe"] == 862) && (f["path"] == "/api/me" || f["path"] == "/dashboard")),
        "unexpected access-control false positive on /api/me or /dashboard: {findings:#?}"
    );

    // 4. Verify the refreshed session (cookie jar + Bearer token) persisted into the `.forge`
    // project by running `forgeproxy repeat --project` without passing credentials in the request.
    std::fs::write(&repeat_req, format!("GET /api/me HTTP/1.1\r\nHost: {addr}\r\n\r\n")).unwrap();
    let rep = Command::new(bin)
        .args([
            "repeat",
            "--req",
            repeat_req.to_str().unwrap(),
            "--target",
            &origin,
            "--project",
            proj_file.to_str().unwrap(),
            "--json",
            "--config",
            cfg_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run forgeproxy repeat");
    assert!(rep.status.success(), "repeat failed: {}", String::from_utf8_lossy(&rep.stderr));
    let rep_json: serde_json::Value = serde_json::from_slice(&rep.stdout).expect("repeat JSON");
    assert_eq!(rep_json["status_code"], 200, "persisted session should authenticate /api/me: {rep_json}");
    assert!(
        rep_json["response"].as_str().unwrap_or("").contains(r#""user":"alice""#),
        "expected Alice's profile using persisted project session: {rep_json}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ipv6_cookie_jar_and_session_rule_matching() {
    use forgeproxy_scanner::session::{CookieJar, SessionRule, SessionTool};

    let mut jar = CookieJar::default();
    jar.ingest_set_cookie(
        "http://[::1]:8080/login",
        "Set-Cookie: sid=v6_session; Path=/; HttpOnly\r\n",
    );
    assert_eq!(jar.entries.len(), 1);
    assert_eq!(jar.entries[0].domain, "::1");
    assert_eq!(
        jar.cookie_header_for("http://[::1]:8080/api/me").as_deref(),
        Some("sid=v6_session")
    );
    assert_eq!(
        jar.cookie_header_for("http://[::1]:9090/api/me").as_deref(),
        Some("sid=v6_session")
    );
    assert!(jar.cookie_header_for("http://127.0.0.1:8080/api/me").is_none());

    let rule_any_port = SessionRule {
        host_pattern: "::1".into(),
        ..Default::default()
    };
    assert!(rule_any_port.applies_to(SessionTool::Scanner, "http://[::1]:8080/app"));
    assert!(rule_any_port.applies_to(SessionTool::Repeater, "https://[::1]:8443/app"));

    let rule_port = SessionRule {
        host_pattern: "[::1]:8443".into(),
        ..Default::default()
    };
    assert!(rule_port.applies_to(SessionTool::Scanner, "https://[::1]:8443/app"));
    assert!(!rule_port.applies_to(SessionTool::Scanner, "http://[::1]:8080/app"));
    assert!(!rule_port.applies_to(SessionTool::Scanner, "https://[::1]/app"));
}

#[test]
fn host_pattern_optional_port_matching() {
    use forgeproxy_net::auth::{
        host_matches_pattern, matching_auth_for, matching_cert, ClientCertRule, PlatformAuthRule,
    };

    assert!(host_matches_pattern("127.0.0.1:8080", "127.0.0.1:8080"));
    assert!(!host_matches_pattern("127.0.0.1:8081", "127.0.0.1:8080"));
    assert!(!host_matches_pattern("127.0.0.1", "127.0.0.1:8080"));
    assert!(host_matches_pattern("127.0.0.1:8080", "127.0.0.1"));

    assert!(host_matches_pattern("[::1]:8443", "[::1]:8443"));
    assert!(!host_matches_pattern("[::1]:8080", "[::1]:8443"));
    assert!(host_matches_pattern("[::1]:8443", "::1"));
    assert!(host_matches_pattern("api.internal:8443", "*.internal:8443"));
    assert!(!host_matches_pattern("api.internal:9443", "*.internal:8443"));
    assert!(host_matches_pattern("api.internal:9443", "*.internal"));
    assert!(host_matches_pattern("anything.test:8080", "*:8080"));
    assert!(!host_matches_pattern("anything.test:8081", "*:8080"));
    assert!(host_matches_pattern("anything.test:8081", "*"));
    assert!(!host_matches_pattern("api.test:8080", "api.test:notaport"));

    let auth_rules = vec![PlatformAuthRule {
        enabled: true,
        host: "127.0.0.1:8080".into(),
        path_prefix: "/v1".into(),
        ..Default::default()
    }];
    assert!(matching_auth_for(&auth_rules, "127.0.0.1:8080", "/v1/items").is_some());
    assert!(matching_auth_for(&auth_rules, "127.0.0.1:8081", "/v1/items").is_none());

    let cert_rules = vec![ClientCertRule {
        enabled: true,
        host: "[::1]:8443".into(),
        cert_path: "client.pem".into(),
        key_path: String::new(),
    }];
    assert!(matching_cert(&cert_rules, "[::1]:8443").is_some());
    assert!(matching_cert(&cert_rules, "[::1]:9443").is_none());
}

#[test]
fn platform_auth_schemes_scope_overwrite_and_overrides() {
    use forgeproxy_net::auth::{AuthScheme, PlatformAuthRule};
    use forgeproxy_net::http::{self, SendOptions};
    use forgeproxy_project::settings::{Overrides, UserSettings};

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://{addr}");
    let auth_pattern = format!("127.0.0.1:{}", addr.port());

    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut first = String::new();
                if reader.read_line(&mut first).unwrap_or(0) == 0 {
                    return;
                }
                let mut auth = String::new();
                let mut api_key = String::new();
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap_or(0) > 0 {
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("authorization") {
                            auth = v.trim().to_string();
                        } else if k.eq_ignore_ascii_case("x-api-key") {
                            api_key = v.trim().to_string();
                        }
                    }
                    line.clear();
                }
                let target = first.split_whitespace().nth(1).unwrap_or("/");
                let resp = match target {
                    "/basic" => {
                        let b = format!("auth={auth}");
                        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len())
                    }
                    "/bearer" => {
                        let b = format!("auth={auth}");
                        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len())
                    }
                    "/apikey/v1/data" | "/apikey/other" => {
                        let b = format!("key={api_key}");
                        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len())
                    }
                    "/digest" => {
                        if auth.starts_with("Digest ") && auth.contains("username=\"alice\"") {
                            let b = "digest-ok";
                            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len())
                        } else {
                            let b = "need-digest";
                            format!(
                                "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"test\", nonce=\"abc123\", qop=\"auth\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                                b.len()
                            )
                        }
                    }
                    "/ntlm" => {
                        if auth.starts_with("NTLM ") {
                            let b = "ntlm-type2";
                            let mut type2 = [0u8; 48];
                            type2[0..8].copy_from_slice(b"NTLMSSP\0");
                            type2[8..12].copy_from_slice(&2u32.to_le_bytes());
                            type2[24..32].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
                            const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
                            let mut ch = String::with_capacity(64);
                            for chunk in type2.chunks(3) {
                                let n = ((chunk[0] as u32) << 16)
                                    | ((chunk[1] as u32) << 8)
                                    | (chunk[2] as u32);
                                ch.push(B64[((n >> 18) & 0x3f) as usize] as char);
                                ch.push(B64[((n >> 12) & 0x3f) as usize] as char);
                                ch.push(B64[((n >> 6) & 0x3f) as usize] as char);
                                ch.push(B64[(n & 0x3f) as usize] as char);
                            }
                            let mut w = stream.try_clone().unwrap();
                            let t2_resp = format!(
                                "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM {ch}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{b}",
                                b.len()
                            );
                            let _ = w.write_all(t2_resp.as_bytes());
                            let _ = w.flush();
                            let mut second = String::new();
                            if reader.read_line(&mut second).unwrap_or(0) > 0 {
                                let mut auth2 = String::new();
                                let mut l2 = String::new();
                                while reader.read_line(&mut l2).unwrap_or(0) > 0 {
                                    if l2 == "\r\n" || l2 == "\n" {
                                        break;
                                    }
                                    if let Some((k, v)) = l2.split_once(':') {
                                        if k.eq_ignore_ascii_case("authorization") {
                                            auth2 = v.trim().to_string();
                                        }
                                    }
                                    l2.clear();
                                }
                                if auth2.starts_with("NTLM ") {
                                    let b2 = "ntlm-ok";
                                    format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b2}", b2.len())
                                } else {
                                    "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                                }
                            } else {
                                return;
                            }
                        } else {
                            let b = "need-ntlm";
                            format!(
                                "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                                b.len()
                            )
                        }
                    }
                    _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                };
                let mut stream = stream;
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            });
        }
    });

    // Basic + overwrite_existing false vs true
    let mut opts = SendOptions::default();
    opts.net.platform_auth = vec![PlatformAuthRule {
        enabled: true,
        host: auth_pattern.clone(),
        scheme: AuthScheme::Basic,
        username: "admin".into(),
        password: "secret".into(),
        overwrite_existing: false,
        ..Default::default()
    }];
    let r = http::send("GET", &format!("{origin}/basic"), &[], "", false, true, &opts);
    assert_eq!(r.body, "auth=Basic YWRtaW46c2VjcmV0");
    let r_keep = http::send(
        "GET",
        &format!("{origin}/basic"),
        &[("Authorization".into(), "Basic Y3VzdG9t".into())],
        "",
        false,
        true,
        &opts,
    );
    assert_eq!(r_keep.body, "auth=Basic Y3VzdG9t");
    opts.net.platform_auth[0].overwrite_existing = true;
    let r_over = http::send(
        "GET",
        &format!("{origin}/basic"),
        &[("Authorization".into(), "Basic Y3VzdG9t".into())],
        "",
        false,
        true,
        &opts,
    );
    assert_eq!(r_over.body, "auth=Basic YWRtaW46c2VjcmV0");

    // Bearer via UserSettings + Project Overrides
    let user = UserSettings {
        platform_auth: vec![PlatformAuthRule {
            enabled: true,
            host: auth_pattern.clone(),
            scheme: AuthScheme::Basic,
            username: "user".into(),
            password: "pw".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let overrides = Overrides {
        platform_auth: Some(vec![PlatformAuthRule {
            enabled: true,
            host: auth_pattern.clone(),
            scheme: AuthScheme::Bearer,
            token: "proj_tok_42".into(),
            ..Default::default()
        }]),
        ..Default::default()
    };
    let eff = user.with_overrides(&overrides);
    let r_bearer = http::send("GET", &format!("{origin}/bearer"), &[], "", false, true, &eff.send_options());
    assert_eq!(r_bearer.body, "auth=Bearer proj_tok_42");

    // API Key with path_prefix scoping
    opts.net.platform_auth = vec![PlatformAuthRule {
        enabled: true,
        host: auth_pattern.clone(),
        path_prefix: "/apikey/v1".into(),
        scheme: AuthScheme::ApiKey,
        header_name: "X-API-Key".into(),
        token: "k-secret".into(),
        ..Default::default()
    }];
    assert_eq!(
        http::send("GET", &format!("{origin}/apikey/v1/data"), &[], "", false, true, &opts).body,
        "key=k-secret"
    );
    assert_eq!(
        http::send("GET", &format!("{origin}/apikey/other"), &[], "", false, true, &opts).body,
        "key="
    );

    // Digest 401 challenge/retry
    opts.net.platform_auth = vec![PlatformAuthRule {
        enabled: true,
        host: auth_pattern.clone(),
        scheme: AuthScheme::Digest,
        username: "alice".into(),
        password: "pw1".into(),
        ..Default::default()
    }];
    let r_dig = http::send("GET", &format!("{origin}/digest"), &[], "", false, true, &opts);
    assert_eq!(r_dig.body, "digest-ok");

    // NTLM Type 1 -> Type 2 -> Type 3 handshake
    opts.net.platform_auth = vec![PlatformAuthRule {
        enabled: true,
        host: auth_pattern,
        scheme: AuthScheme::Ntlm,
        username: "alice".into(),
        password: "pw1".into(),
        domain: "CORP".into(),
        ..Default::default()
    }];
    let r_ntlm = http::send_raw_bytes(
        "GET",
        &format!("{origin}/ntlm"),
        &[],
        &[],
        http::RawSendConfig {
            follow_redirects: false,
            unpack: true,
            preserve_content_length: false,
            cancel: None,
        },
        &opts,
    );
    assert_eq!(r_ntlm.body, "ntlm-ok");
}

#[test]
fn scanner_form_login_indicators_and_mid_scan_relogin() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://{addr}");
    let login_count = Arc::new(AtomicUsize::new(0));
    let app_hits = Arc::new(AtomicUsize::new(0));
    let lc_bg = login_count.clone();
    let ah_bg = app_hits.clone();

    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let lc_bg = lc_bg.clone();
            let ah_bg = ah_bg.clone();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut first = String::new();
                if reader.read_line(&mut first).unwrap_or(0) == 0 {
                    return;
                }
                let mut content_len = 0usize;
                let mut cookie = String::new();
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap_or(0) > 0 {
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        } else if k.eq_ignore_ascii_case("cookie") {
                            cookie = v.trim().to_string();
                        }
                    }
                    line.clear();
                }
                let mut body = vec![0u8; content_len.min(16384)];
                if content_len > 0 {
                    let _ = reader.read_exact(&mut body);
                }
                let body_s = String::from_utf8_lossy(&body);
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let path = parts.next().unwrap_or("/").split('?').next().unwrap_or("/");

                let resp = match (method, path) {
                    ("GET", "/login") => {
                        let b = r#"<html><body><form method="post" action="/login"><input name="username"><input type="password" name="password"><button>Sign in</button></form></body></html>"#;
                        format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len())
                    }
                    ("POST", "/login") if body_s.contains("username=alice") && body_s.contains("password=pass123") => {
                        let n = lc_bg.fetch_add(1, Ordering::SeqCst) + 1;
                        let b = r#"<html><body>Welcome Alice — LOGGED_IN_OK <a href="/page2">Page 2</a></body></html>"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nSet-Cookie: sid=sess_{n}; Path=/\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                            b.len()
                        )
                    }
                    ("GET", "/") | ("GET", "/page2") => {
                        let hit = ah_bg.fetch_add(1, Ordering::SeqCst) + 1;
                        if cookie.contains("sid=sess_") && hit != 2 {
                            let b = r#"<html><body>LOGGED_IN_OK <a href="/page2">Page 2</a></body></html>"#;
                            format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len())
                        } else {
                            let b = r#"<html><body>SESSION_EXPIRED please login</body></html>"#;
                            format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len())
                        }
                    }
                    _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                };
                let mut stream = stream;
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            });
        }
    });

    let dir = std::env::temp_dir().join(format!("forge-login-ind-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cfg_dir = dir.join("cfg");
    std::fs::create_dir_all(&cfg_dir).unwrap();

    let bin = env!("CARGO_BIN_EXE_forgeproxy");
    let out = Command::new(bin)
        .args([
            "scan",
            &format!("{origin}/"),
            "--crawl",
            "--intensity",
            "passive",
            "--max-pages",
            "5",
            "--login-user",
            "alice",
            "--login-password",
            "pass123",
            "--login-url",
            &format!("{origin}/login"),
            "--login-in-indicator",
            "LOGGED_IN_OK",
            "--login-out-indicator",
            "SESSION_EXPIRED",
            "--json",
            "--config",
            cfg_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run forgeproxy scan with login indicators");

    assert!(
        out.status.success(),
        "scan failed: {}\n{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        login_count.load(Ordering::SeqCst) >= 2,
        "expected initial login plus mid-scan re-login on SESSION_EXPIRED, got {} logins",
        login_count.load(Ordering::SeqCst)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn strict_h2_ntlm_returns_clear_error_hint() {
    use forgeproxy_net::auth::{AuthScheme, PlatformAuthRule};
    use forgeproxy_net::h2::{self, H2ServerConn};
    use forgeproxy_net::http::SendOptions;
    use rustls_pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};

    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let cert_der = CertificateDer::from_pem_slice(cert.cert.pem().as_bytes()).unwrap();
    let key_der = PrivateKeyDer::from_pem_slice(cert.signing_key.serialize_pem().as_bytes()).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut scfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    scfg.alpn_protocols = vec![b"h2".to_vec()];
    let scfg = Arc::new(scfg);

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || -> Result<(), String> {
        let (sock, _) = listener.accept().map_err(|e| format!("accept: {e}"))?;
        let conn = rustls::ServerConnection::new(scfg).map_err(|e| format!("tls server conn: {e}"))?;
        let mut tls = rustls::StreamOwned::new(conn, sock);
        let last_stream_id;
        {
            let mut h2 = H2ServerConn::accept(&mut tls, 1024 * 1024)
                .map_err(|e| format!("h2 accept: {e}"))?;
            let req = h2
                .next_request()
                .map_err(|e| format!("h2 next_request: {e}"))?
                .ok_or_else(|| "mock H2 server received no request".to_string())?;
            last_stream_id = req.stream_id;
            h2.send_response(
                req.stream_id,
                401,
                &[("www-authenticate".into(), "NTLM".into())],
                b"ntlm required",
            )
            .map_err(|e| format!("h2 send_response: {e}"))?;
        }
        // Gracefully close H2 + TLS + TCP and drain unread client bytes so Windows
        // does not emit a TCP RST (os error 10054) while the client reads the 401.
        let _ = h2::write_goaway(&mut tls, last_stream_id, 0);
        let _ = tls.flush();
        tls.conn.send_close_notify();
        let _ = tls.flush();
        let _ = tls.sock.shutdown(std::net::Shutdown::Write);
        let _ = tls.sock.set_read_timeout(Some(std::time::Duration::from_millis(500)));
        let mut drain = [0u8; 4096];
        loop {
            match tls.sock.read(&mut drain) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
        Ok(())
    });

    let mut opts = SendOptions::default();
    opts.net.verify_tls = false;
    opts.net.platform_auth = vec![PlatformAuthRule {
        enabled: true,
        host: format!("127.0.0.1:{port}"),
        scheme: AuthScheme::Ntlm,
        username: "alice".into(),
        password: "pw".into(),
        ..Default::default()
    }];
    let res = h2::send_http2_request(
        "GET",
        &format!("https://127.0.0.1:{port}/secret"),
        &[],
        "",
        true,
        false,
        &opts,
    );
    server
        .join()
        .expect("mock H2 server thread panicked")
        .expect("mock H2 server failed");
    let err = res.error.expect("expected strict H2 NTLM error");
    assert!(
        err.contains("NTLM") && (err.contains("Auto") || err.contains("HTTP/1.1")),
        "unexpected strict H2 NTLM error message: {err}"
    );
}

#[test]
fn mtls_client_cert_loading_against_loopback_tls_server() {
    use forgeproxy_net::auth::ClientCertRule;
    use forgeproxy_net::ca::CertificateAuthority;
    use rustls::server::WebPkiClientVerifier;
    use rustls_pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName};

    let ca = CertificateAuthority::generate().unwrap();
    let ca_cert = CertificateDer::from_pem_slice(ca.ca_cert_pem.as_bytes()).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca_cert).unwrap();

    let server_cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let server_cert_der = CertificateDer::from_pem_slice(server_cert.cert.pem().as_bytes()).unwrap();
    let server_key_der = PrivateKeyDer::from_pem_slice(server_cert.signing_key.serialize_pem().as_bytes()).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .unwrap();
    let scfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![server_cert_der], server_key_der)
            .unwrap(),
    );

    let dir = std::env::temp_dir().join(format!("forge-mtls-loopback-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let client_pem = dir.join("client.pem");
    std::fs::write(&client_pem, format!("{}\n{}", ca.ca_cert_pem, ca.ca_key_pem)).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().unwrap();
    let port = addr.port();
    std::thread::spawn(move || {
        for sock in listener.incoming().flatten().take(2) {
            let scfg = scfg.clone();
            std::thread::spawn(move || {
                let mut conn = rustls::ServerConnection::new(scfg).unwrap();
                let mut sock = sock;
                while conn.is_handshaking() {
                    if conn.complete_io(&mut sock).is_err() {
                        return;
                    }
                }
                let mut tls = rustls::StreamOwned::new(conn, sock);
                let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                let _ = tls.flush();
            });
        }
    });

    let rules = vec![ClientCertRule {
        enabled: true,
        host: format!("127.0.0.1:{port}"),
        cert_path: client_pem.to_string_lossy().into_owned(),
        key_path: String::new(),
    }];

    // Matching host:port attaches the client cert and completes the mTLS handshake.
    let ok_cfg = forgeproxy_net::upstream::client_tls_config(false, &rules, &format!("127.0.0.1:{port}")).unwrap();
    let mut ok_sock = std::net::TcpStream::connect(addr).unwrap();
    let mut ok_conn = rustls::ClientConnection::new(ok_cfg, ServerName::try_from("127.0.0.1".to_string()).unwrap()).unwrap();
    while ok_conn.is_handshaking() {
        ok_conn.complete_io(&mut ok_sock).expect("mTLS handshake should succeed on matching port");
    }

    // Non-matching port does NOT attach the client cert, so the server rejects the handshake.
    let miss_cfg = forgeproxy_net::upstream::client_tls_config(false, &rules, &format!("127.0.0.1:{}", port.wrapping_add(1))).unwrap();
    let miss_sock = std::net::TcpStream::connect(addr).unwrap();
    let miss_conn = rustls::ClientConnection::new(miss_cfg, ServerName::try_from("127.0.0.1".to_string()).unwrap()).unwrap();
    let mut buf = [0u8; 32];
    let mut tls = rustls::StreamOwned::new(miss_conn, miss_sock);
    assert!(tls.read(&mut buf).is_err(), "server requiring mTLS must reject connection without client cert");

    let _ = std::fs::remove_dir_all(&dir);
}
