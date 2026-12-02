//! End-to-end scanner integration test against a local loopback fixture server built in code.
//! Exercises `robots.txt` discovery, active CORS reflection, weak CSP, missing Permissions-Policy,
//! cross-origin isolation, outdated client-side library detection, backup-file discovery, and the
//! enriched JSON report (CVSS 3.1, OWASP Top 10, ASVS, and root-cause grouped remediation).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};

struct FixtureGuard {
    dir: std::path::PathBuf,
}

impl Drop for FixtureGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn start_fixture_server() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let Ok(read_half) = stream.try_clone() else { continue };
            let mut reader = BufReader::new(read_half);
            let mut first = String::new();
            if reader.read_line(&mut first).unwrap_or(0) == 0 {
                continue;
            }
            let mut content_len = 0usize;
            let mut origin = String::new();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) <= 2 {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        content_len = v.trim().parse().unwrap_or(0);
                    } else if k.trim().eq_ignore_ascii_case("origin") {
                        origin = v.trim().to_string();
                    }
                }
            }
            // Drain any request body cleanly so macOS/BSD never emits a TCP RST on close.
            if content_len > 0 {
                let mut sink = vec![0u8; content_len.min(65536)];
                let _ = reader.read_exact(&mut sink);
            }

            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("GET");
            let path = parts.next().unwrap_or("/");
            let clean_path = path.split('?').next().unwrap_or(path);

            let cors_headers = if !origin.is_empty() {
                format!("Access-Control-Allow-Origin: {origin}\r\nAccess-Control-Allow-Credentials: true\r\n")
            } else {
                String::new()
            };

            let (status, extra_hdrs, body) = match clean_path {
                "/robots.txt" => (
                    "200 OK",
                    "Content-Type: text/plain\r\n".to_string(),
                    "User-agent: *\nDisallow: /hidden-page\n".to_string(),
                ),
                "/" => (
                    "200 OK",
                    format!(
                        "Content-Type: text/html\r\nContent-Security-Policy: default-src 'self' 'unsafe-inline'\r\nSet-Cookie: __Host-sid=abc; Path=/app\r\n{cors_headers}"
                    ),
                    "<html><body><a href=\"/admin\">Admin</a><script src=\"/js/jquery-3.4.1.min.js\"></script></body></html>".to_string(),
                ),
                "/hidden-page" => (
                    "200 OK",
                    "Content-Type: text/html\r\n".to_string(),
                    "<html><body>Hidden page reached via robots.txt</body></html>".to_string(),
                ),
                "/admin" if method == "GET" => (
                    "403 Forbidden",
                    "Content-Type: text/plain\r\n".to_string(),
                    "denied".to_string(),
                ),
                "/admin" => (
                    "200 OK",
                    "Content-Type: text/plain\r\n".to_string(),
                    "welcome admin panel".to_string(),
                ),
                "/.git/HEAD" => (
                    "200 OK",
                    "Content-Type: text/plain\r\n".to_string(),
                    "ref: refs/heads/main\n".to_string(),
                ),
                _ => (
                    "404 Not Found",
                    "Content-Type: text/plain\r\n".to_string(),
                    "not found".to_string(),
                ),
            };

            let resp = format!(
                "HTTP/1.1 {status}\r\n{extra_hdrs}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let mut stream = stream;
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(200)));
            let mut drain = [0u8; 64];
            while matches!(stream.read(&mut drain), Ok(n) if n > 0) {}
        }
    });
    addr
}

#[test]
fn headless_scanner_reports_enriched_findings_against_local_fixture() {
    let addr = start_fixture_server();
    let dir = std::env::temp_dir().join(format!("forge-scan-fixture-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let _guard = FixtureGuard { dir: dir.clone() };
    let report_path = dir.join("report.json");

    let out = Command::new(env!("CARGO_BIN_EXE_forgeproxy"))
        .args([
            "scan",
            "--intensity",
            "standard",
            "--depth",
            "2",
            "--max-pages",
            "15",
            "--report",
        ])
        .arg(&report_path)
        .arg("--config")
        .arg(&dir)
        .arg(format!("http://{addr}/"))
        .stdin(Stdio::null())
        .output()
        .expect("run forgeproxy scan");

    assert!(
        out.status.success(),
        "scan exited {:?}\nstdout: {}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let raw = std::fs::read_to_string(&report_path).expect("JSON report written");
    let doc: serde_json::Value = serde_json::from_str(&raw).expect("valid JSON report");
    let issues = doc["issues"].as_array().expect("issues array");
    let names: Vec<&str> = issues.iter().filter_map(|i| i["name"].as_str()).collect();

    assert!(names.contains(&"Content security policy: weak directives"), "weak CSP reported: {names:?}");
    assert!(names.contains(&"Permissions-Policy header not set"), "Permissions-Policy reported: {names:?}");
    assert!(names.contains(&"Cross-origin isolation headers not set"), "COOP/COEP/CORP reported: {names:?}");
    assert!(names.contains(&"Cookie prefix requirements not met"), "invalid __Host- cookie reported: {names:?}");
    assert!(names.contains(&"Outdated client-side library detected"), "outdated jQuery reported: {names:?}");
    assert!(names.contains(&"Cross-origin resource sharing: arbitrary origin reflected"), "active CORS reflection reported: {names:?}");
    assert!(names.contains(&"Sensitive file exposed"), "exposed .git/HEAD reported: {names:?}");

    // Every issue carries CVSS 3.1, OWASP Top 10, ASVS, and root_cause metadata
    for issue in issues {
        assert!(issue["cvss_vector"].as_str().unwrap_or("").starts_with("CVSS:3.1/"), "{issue}");
        assert!(issue["owasp_top10"].as_str().unwrap_or("").starts_with('A'), "{issue}");
        assert!(issue["asvs"].as_str().unwrap_or("").starts_with('V'), "{issue}");
        assert!(!issue["root_cause"].as_str().unwrap_or("").is_empty(), "{issue}");
    }
    let groups = doc["remediation_groups"].as_array().expect("remediation_groups array");
    assert!(!groups.is_empty(), "grouped remediation populated");
}
