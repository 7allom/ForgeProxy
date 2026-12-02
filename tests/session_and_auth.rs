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
            "inject_header_name": "Authorization",
            "inject_header_template": "Bearer {{token}}"
        }],
        "identities": [
            {
                "name": "Bob",
                "enabled": true,
                "role": "peer-user",
                "cookie_header": "sid=bob_valid",
                "auth_header": "",
                "macro_name": ""
            },
            {
                "name": "Anonymous",
                "enabled": true,
                "role": "anonymous",
                "cookie_header": "",
                "auth_header": "",
                "macro_name": ""
            }
        ],
        "vars": {}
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
