use super::*;

// ---- repeat --------------------------------------------------------------

const REPEAT_USAGE: &str = "\
forgeproxy repeat --req <file> [options]

Send one raw HTTP request and show the response.

Options:
  --req <path>              The file holding the raw request to send (binary-safe). Use `-` to
                            read from stdin. Required.
  --target <url>            Where to send it; its path comes from the request line. Without
                            this the request's Host header is used, over plain HTTP.
  --identity <name>         Apply a named session identity from --project.
  --proxy <url>             Route this request through an upstream proxy (http:// or socks5://).
  --insecure                Skip upstream TLS certificate verification for this run.
  --timeout <secs>          Per-request timeout in seconds (default from settings).
  --follow-redirects        Follow 3xx responses to where they point.
  --http2                   Require HTTP/2 (ALPN h2 over HTTPS).
  --http1                   Force HTTP/1.1 instead of Auto ALPN negotiation.
  --update-content-length   Recompute Content-Length from body size instead of keeping the
                            request file's explicit Content-Length header verbatim.
  --project <path>          Apply the project's scoped Match & Replace and session rules,
                            and stream the exchange into it.
  --json                    Print a JSON envelope instead of the raw response.
  --config <dir>            Read settings.json from here.
";

pub(super) fn sub_repeat(argv: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    sub_repeat_until(argv, out, err, None)
}

pub(super) fn sub_repeat_until(
    argv: &[String],
    out: &mut dyn Write,
    err: &mut dyn Write,
    shutdown: Option<Arc<AtomicBool>>,
) -> i32 {
    let parsed = match SubArgs::parse(
        argv,
        &["--req", "--target", "--identity", "--proxy", "--timeout", "--project", "--config"],
        &["--follow-redirects", "--http2", "--http1", "--update-content-length", "--insecure", "--json"],
        &[],
    ) {
        Ok(p) => p,
        Err(e) => return refuse(err, &e),
    };
    if parsed.help {
        let _ = write!(out, "{REPEAT_USAGE}");
        return EXIT_OK;
    }
    if parsed.has("--http2") && parsed.has("--http1") {
        return refuse(err, "Give at most one of --http2 and --http1.");
    }
    let Some(req_path) = parsed.value("--req") else {
        let _ = writeln!(err, "repeat needs --req <file>: the raw request to send.");
        return EXIT_FAILED;
    };
    let raw_bytes = if req_path == "-" {
        let mut buf = Vec::new();
        if let Err(e) = std::io::Read::read_to_end(&mut std::io::stdin(), &mut buf) {
            return refuse(err, &format!("Couldn't read request from stdin: {e}"));
        }
        buf
    } else {
        match read_request_bytes(req_path) {
            Ok(b) => b,
            Err(e) => return refuse(err, &e),
        }
    };
    let head_preview = String::from_utf8_lossy(crate::http::split_head_body_bytes(&raw_bytes).0).into_owned();
    let target_url = match request_url(&head_preview, parsed.value("--target")) {
        Ok(u) => u,
        Err(e) => return refuse(err, &e),
    };
    let settings = settings_of_config(&parsed, err);

    let mut proj = match parsed.value("--project") {
        Some(path) => match ProjectSession::open(path, "Repeater run") {
            Ok(p) => Some(p),
            Err(e) => return refuse(err, &e),
        },
        None => None,
    };
    let effective_settings = proj
        .as_ref()
        .map(|p| settings.with_overrides(&p.file.overrides))
        .unwrap_or_else(|| settings.clone());
    let shared_session = proj
        .as_ref()
        .map(|p| Arc::new(std::sync::Mutex::new(p.file.session.clone())));
    let http_version = if parsed.has("--http2") {
        crate::repeater::HttpVersion::Http2
    } else if parsed.has("--http1") {
        crate::repeater::HttpVersion::Http11
    } else {
        crate::repeater::HttpVersion::Auto
    };
    let parts = crate::http::parse_raw_request_bytes(&raw_bytes);
    let preserve_content_length = !parsed.has("--update-content-length") && parts.content_length.is_some();
    let mut send_options = effective_settings.send_options();
    if let Some(proxy_str) = parsed.value("--proxy") {
        match super::scan_cmd::parse_cli_proxy(proxy_str) {
            Ok(p) => send_options.net.upstream = p,
            Err(e) => return refuse(err, &e),
        }
    }
    if parsed.has("--insecure") {
        send_options.net.verify_tls = false;
    }
    if parsed.value("--timeout").is_some() {
        let secs = match parsed.number("--timeout", 15) {
            Ok(n) => n.clamp(1, 300),
            Err(e) => return refuse(err, &e),
        };
        send_options.timeout = std::time::Duration::from_secs(secs as u64);
    }
    let identity_name = parsed
        .value("--identity")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let req = crate::repeater::RepeaterSendRequest {
        raw_bytes,
        target_url,
        http_version,
        follow_redirects: parsed.has("--follow-redirects"),
        unpack_response: true,
        preserve_content_length,
        identity_name,
    };
    let env = crate::repeater::RepeaterEnv {
        match_replace: proj
            .as_ref()
            .map(|p| p.file.match_replace.clone())
            .unwrap_or_default(),
        scope: proj
            .as_ref()
            .map(|p| p.file.scope())
            .unwrap_or_default(),
        send_options,
        session: shared_session.clone(),
        recorder: proj.as_ref().map(|p| p.recorder(effective_settings.max_entries)),
    };
    let stop = match shutdown {
        Some(flag) => flag,
        None => interrupt_flag(err),
    };
    let _ = writeln!(err, "{} {}", parts.method, req.target_url);
    let outcome = crate::repeater::execute_repeater(&req, &env, &stop, None);
    for w in &outcome.warnings {
        let _ = writeln!(err, "Warning: {w}");
    }
    if outcome.cancelled {
        let _ = writeln!(err, "Cancelled.");
        return EXIT_FAILED;
    }
    let r = &outcome.result;
    if parsed.has("--json") {
        let env_json = serde_json::json!({
            "status": r.status,
            "status_code": crate::http::status_code(&r.status),
            "version": r.version,
            "length": r.length,
            "mime": r.mime,
            "elapsed_ms": outcome.elapsed_ms,
            "error": r.error,
            "response": r.raw_response(),
        });
        let _ = writeln!(out, "{}", serde_json::to_string_pretty(&env_json).unwrap_or_else(|_| "{}".into()));
    } else {
        let _ = writeln!(out, "{}", r.raw_response());
    }

    if let Some(p) = proj.as_mut() {
        if let Some(sess) = shared_session.as_ref() {
            p.file.session = sess.lock().unwrap_or_else(|e| e.into_inner()).clone();
        }
        if let Err(e) = p.save() {
            return refuse(err, &format!("Couldn't save {}: {e}", p.path));
        }
        let _ = writeln!(err, "Saved {}.", p.path);
    }
    if r.error.is_some() {
        EXIT_FAILED
    } else {
        EXIT_OK
    }
}

