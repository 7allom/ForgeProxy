//! End-to-end integration test for Part D Step 5 manual tools:
//! - CLI `intruder` with `--baseline`, `--grep`, `--extract`, `--only-diff`, and `--attack-config`
//!   (3-set Cluster bomb + processing rules)
//! - CLI `discover` with streamed wordlist, extensions, recursion, and soft-404 filtering

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::Command;

fn start_fixture_server() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().unwrap();

    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut first = String::new();
                if reader.read_line(&mut first).unwrap_or(0) == 0 {
                    return;
                }
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap_or(0) > 0 {
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                    line.clear();
                }
                let target = first.split_whitespace().nth(1).unwrap_or("/");
                let (status, body) = match target {
                    "/lookup?u=default" => ("200 OK", r#"{"role":"guest","note":"standard"}"#),
                    "/lookup?u=alice" => ("200 OK", r#"{"role":"member","note":"standard"}"#),
                    "/lookup?u=bob" => ("200 OK", r#"{"role":"lead","note":"SPECIAL_MATCH_42"}"#),
                    "/combo?a=U_X&b=10&c=OK" => ("200 OK", r#"{"hit":"triple_ok"}"#),
                    t if t.starts_with("/combo") => ("200 OK", r#"{"hit":"normal"}"#),
                    "/v2" => ("200 OK", "v2 index directory listing"),
                    "/v2/info.json" => ("200 OK", r#"{"service":"catalog","ok":true}"#),
                    "/health" => ("200 OK", "ok"),
                    _ => ("200 OK", "uniform soft missing fallback response body for unknown routes"),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let mut w = stream;
                let _ = w.write_all(resp.as_bytes());
                let _ = w.flush();
                let _ = w.shutdown(std::net::Shutdown::Write);
                let mut drain = [0u8; 64];
                let _ = w.read(&mut drain);
            });
        }
    });

    addr
}

#[test]
fn cli_intruder_baseline_grep_extract_config_and_discover_end_to_end() {
    let addr = start_fixture_server();
    let bin = env!("CARGO_BIN_EXE_forgeproxy");
    let tmp = std::env::temp_dir().join(format!("fp_step5_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp);

    // 1. CLI intruder: --baseline + --grep + --extract + --only-diff
    let req_path = tmp.join("req.txt");
    let words_path = tmp.join("words.txt");
    std::fs::write(&req_path, format!("GET /lookup?u=\u{00a7}default\u{00a7} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", addr.port())).unwrap();
    std::fs::write(&words_path, "default\nalice\nbob\n").unwrap();

    let out = Command::new(bin)
        .args([
            "intruder",
            "--req", req_path.to_str().unwrap(),
            "--wordlist", words_path.to_str().unwrap(),
            "--target", &format!("http://127.0.0.1:{}", addr.port()),
            "--baseline",
            "--grep", "SPECIAL_MATCH",
            "--extract", r#"role="role":"([^"]+)""#,
            "--only-diff",
            "--json",
        ])
        .output()
        .expect("run forgeproxy intruder");
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid intruder json");
    let results = json["results"].as_array().expect("results array");
    assert!(!results.is_empty(), "expected diff rows: {json}");
    assert!(results.iter().all(|r| r["differs_from_baseline"] == true));
    let bob = results.iter().find(|r| r["payload"] == "bob").expect("bob row present");
    assert_eq!(bob["extracts"]["role"], "lead");
    assert_eq!(bob["grep_matches"][0], "SPECIAL_MATCH");

    // 2. CLI intruder: --attack-config with 3 sets + processing rules
    let cfg_path = tmp.join("attack_cfg.json");
    let cfg = serde_json::json!({
        "version": 1,
        "target": format!("http://127.0.0.1:{}", addr.port()),
        "template": format!("GET /combo?a=\u{00a7}x\u{00a7}&b=\u{00a7}y\u{00a7}&c=\u{00a7}z\u{00a7} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", addr.port()),
        "attack_type": "ClusterBomb",
        "update_host": true,
        "payload_encoding": "Auto",
        "sets": [
            { "source": { "kind": "List" }, "list": "x", "rules": [ { "kind": "Prefix", "value": "u_" }, { "kind": "Uppercase" } ] },
            { "source": { "kind": "Numbers", "from": 1, "to": 1, "step": 1, "pad": 0, "prefix": "" }, "list": "", "rules": [ { "kind": "Suffix", "value": "0" } ] },
            { "source": { "kind": "List" }, "list": "ok", "rules": [ { "kind": "Uppercase" } ] }
        ],
        "grep_match": [ { "label": "Triple", "pattern": "triple_ok", "regex": false, "case_sensitive": true } ],
        "grep_extract": [],
        "compare_baseline": false
    });
    std::fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();

    let out2 = Command::new(bin)
        .args(["intruder", "--attack-config", cfg_path.to_str().unwrap(), "--json"])
        .output()
        .expect("run forgeproxy intruder --attack-config");
    assert!(out2.status.success(), "stderr: {}", String::from_utf8_lossy(&out2.stderr));
    let json2: serde_json::Value = serde_json::from_slice(&out2.stdout).expect("valid config json");
    let res2 = json2["results"].as_array().unwrap();
    assert_eq!(res2.len(), 1);
    assert_eq!(res2[0]["payload"], "U_X, 10, OK");
    assert_eq!(res2[0]["grep_matches"][0], "Triple");

    // 3. CLI discover: recursion + extensions + soft-404 filtering
    let routes_path = tmp.join("routes.txt");
    std::fs::write(&routes_path, "v2\nhealth\ninfo\nnonexistent\n").unwrap();
    let out3 = Command::new(bin)
        .args([
            "discover",
            &format!("http://127.0.0.1:{}", addr.port()),
            "--wordlist", routes_path.to_str().unwrap(),
            "--ext", ",.json",
            "--depth", "1",
            "--threads", "2",
            "--json",
        ])
        .output()
        .expect("run forgeproxy discover");
    assert!(out3.status.success(), "stderr: {}", String::from_utf8_lossy(&out3.stderr));
    let json3: serde_json::Value = serde_json::from_slice(&out3.stdout).expect("valid discover json");
    let hits = json3["hits"].as_array().expect("hits array");
    let urls: Vec<&str> = hits.iter().filter_map(|h| h["url"].as_str()).collect();
    assert!(urls.iter().any(|u| u.ends_with("/v2")), "found /v2: {urls:?}");
    assert!(urls.iter().any(|u| u.ends_with("/health")), "found /health: {urls:?}");
    assert!(urls.iter().any(|u| u.ends_with("/v2/info.json")), "recursed into /v2/info.json: {urls:?}");
    assert!(!urls.iter().any(|u| u.contains("nonexistent")), "soft-404 filtered: {urls:?}");

    let _ = std::fs::remove_dir_all(&tmp);
}
