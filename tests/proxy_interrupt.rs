//! The compiled `forgeproxy proxy` stops cleanly when interrupted: it exits 0 and leaves a
//! project file holding what it captured.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Ensures the spawned child process and temporary directory are always cleaned up even if an
/// assertion panics mid-test.
struct ChildGuard {
    child: Child,
    dir: PathBuf,
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A loopback server that answers every request with `served <path>`. Returns `host:port`.
fn serve() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let addr = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let Ok(read_half) = stream.try_clone() else { continue };
            let mut reader = BufReader::new(read_half);
            let mut first = String::new();
            let _ = reader.read_line(&mut first);
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" || line == "\n" {
                    break;
                }
            }
            let path = first.split_whitespace().nth(1).unwrap_or("/").to_string();
            let body = format!("served {path}");
            let answer = format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}", body.len());
            let mut stream = stream;
            let _ = stream.write_all(answer.as_bytes());
        }
    });
    addr
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

#[test]
fn an_interrupted_headless_proxy_saves_its_capture_and_exits_zero() {
    let upstream = serve();
    let dir = std::env::temp_dir().join(format!("forge-interrupt-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let project = dir.join("capture.forge");
    let port = free_port();

    // its own config directory, so no saved settings or CA from this machine leak in
    let child = Command::new(env!("CARGO_BIN_EXE_forgeproxy"))
        .args(["proxy", "--bind", "127.0.0.1", "--port", &port.to_string(), "--project"])
        .arg(&project)
        .arg("--config")
        .arg(&dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the proxy starts");
    let mut guard = ChildGuard { child, dir: dir.clone() };
    let mut stderr = BufReader::new(guard.child.stderr.take().unwrap());

    // wait until it says it is listening
    let mut banner = String::new();
    while !banner.contains("Listening on") {
        let mut line = String::new();
        if stderr.read_line(&mut line).unwrap_or(0) == 0 {
            panic!("the proxy ended before listening: {banner}");
        }
        banner.push_str(&line);
    }

    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("the proxy listens");
    let request = format!("GET http://{upstream}/interrupted HTTP/1.1\r\nHost: {upstream}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).unwrap();
    let mut answer = String::new();
    let _ = stream.read_to_string(&mut answer);
    assert!(answer.contains("served /interrupted"), "the proxy forwarded the request: {answer:?}");

    let status = Command::new("kill").args(["-INT", &guard.child.id().to_string()]).status().expect("kill runs");
    assert!(status.success());

    let asked = Instant::now();
    let exit = loop {
        if let Some(exit) = guard.child.try_wait().unwrap() {
            break exit;
        }
        if asked.elapsed() > Duration::from_secs(10) {
            panic!("the proxy did not stop after the interrupt");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut rest = String::new();
    let _ = stderr.read_to_string(&mut rest);
    assert_eq!(exit.code(), Some(0), "stderr: {banner}{rest}");
    assert!(rest.contains("Captured 1 request;"), "the summary: {rest}");

    // a project file is a SQLite database holding each entry's row beside its messages
    let head = std::fs::read(&project).expect("the project was written");
    assert!(head.starts_with(b"SQLite format 3\0"), "the project is a database");
    let db = rusqlite::Connection::open_with_flags(&project, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).expect("it opens");
    let mut st = db.prepare("SELECT row FROM entries ORDER BY id").expect("an entries table");
    let paths: Vec<String> = st
        .query_map([], |r| r.get::<_, String>(0))
        .expect("rows")
        .map(|row| {
            let row: serde_json::Value = serde_json::from_str(&row.expect("a row")).expect("each row is JSON");
            row["path"].as_str().unwrap_or_default().to_string()
        })
        .collect();
    assert_eq!(paths, ["/interrupted"]);
    let meta: String = db.query_row("SELECT value FROM meta WHERE key = 'project'", [], |r| r.get(0)).expect("the project's own state");
    assert!(serde_json::from_str::<serde_json::Value>(&meta).is_ok(), "kept as JSON");
}

#[test]
fn an_interrupted_headless_scan_flushes_project_and_report() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let addr = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let Ok(read_half) = stream.try_clone() else { continue };
            let mut reader = BufReader::new(read_half);
            let mut first = String::new();
            let _ = reader.read_line(&mut first);
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" || line == "\n" {
                    break;
                }
            }
            let path = first.split_whitespace().nth(1).unwrap_or("/").to_string();
            if path != "/page-0" {
                std::thread::sleep(Duration::from_millis(250));
            }
            let links: String = (1..=30).map(|i| format!("<a href=\"/page-{i}\">p{i}</a>")).collect();
            let body = format!("<html><head><title>Index of {path}</title></head><body>{links}</body></html>");
            let answer = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let mut stream = stream;
            let _ = stream.write_all(answer.as_bytes());
        }
    });

    let dir = std::env::temp_dir().join(format!("forge-scan-interrupt-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let project = dir.join("scan.forge");
    let report = dir.join("report.json");
    let start_url = format!("http://{addr}/page-0");

    let child = Command::new(env!("CARGO_BIN_EXE_forgeproxy"))
        .args([
            "scan",
            &start_url,
            "--crawl",
            "--intensity",
            "passive",
            "--project",
        ])
        .arg(&project)
        .arg("--report")
        .arg(&report)
        .arg("--config")
        .arg(&dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the scan starts");
    let mut guard = ChildGuard { child, dir: dir.clone() };
    let mut stderr = BufReader::new(guard.child.stderr.take().unwrap());

    // Wait until at least the first page has been fetched.
    let mut seen = String::new();
    while !seen.contains("GET http://") {
        let mut line = String::new();
        if stderr.read_line(&mut line).unwrap_or(0) == 0 {
            panic!("the scan ended before fetching /page-0: {seen}");
        }
        seen.push_str(&line);
    }

    let status = Command::new("kill").args(["-INT", &guard.child.id().to_string()]).status().expect("kill runs");
    assert!(status.success());

    let asked = Instant::now();
    let exit = loop {
        if let Some(exit) = guard.child.try_wait().unwrap() {
            break exit;
        }
        if asked.elapsed() > Duration::from_secs(10) {
            panic!("the scan did not stop after SIGINT");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut rest = String::new();
    let _ = stderr.read_to_string(&mut rest);
    assert_eq!(exit.code(), Some(0), "expected clean exit after SIGINT; stderr: {seen}{rest}");

    let head = std::fs::read(&project).expect("the project file was flushed on SIGINT");
    assert!(head.starts_with(b"SQLite format 3\0"), "the project is a SQLite database");
    let db = rusqlite::Connection::open_with_flags(&project, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).expect("it opens");
    let count: i64 = db.query_row("SELECT COUNT(*) FROM entries", [], |r| r.get(0)).expect("entries count");
    assert!(count >= 1, "expected partial traffic flushed to .forge, got {count}");

    let rep: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&report).expect("report written")).expect("valid JSON");
    let issues = rep["issues"].as_array().expect("issues array");
    assert!(!issues.is_empty(), "expected partial findings flushed to report.json");
}
