use super::*;

// ---- repeat --------------------------------------------------------------

const REPEAT_USAGE: &str = "\
forgeproxy repeat --req <file> [options]

Send one raw HTTP request and show the response.

Options:
  --req <path>           The file holding the raw request to send. Required.
  --target <url>         Where to send it; its path comes from the request line. Without
                         this the request's Host header is used, over plain HTTP.
  --follow-redirects     Follow 3xx responses to where they point.
  --http2                Send the request over HTTP/2 (ALPN h2 over HTTPS).
  --project <path>       Apply the project's Match & Replace rules, and keep the exchange in it.
  --json                 Print a JSON envelope instead of the raw response.
  --config <dir>         Read settings.json from here.
";

pub(super) fn sub_repeat(argv: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let parsed = match SubArgs::parse(
        argv,
        &["--req", "--target", "--project", "--config"],
        &["--follow-redirects", "--http2", "--json"],
        &[],
    ) {
        Ok(p) => p,
        Err(e) => return refuse(err, &e),
    };
    if parsed.help {
        let _ = write!(out, "{REPEAT_USAGE}");
        return EXIT_OK;
    }
    let Some(req_path) = parsed.value("--req") else {
        let _ = writeln!(err, "repeat needs --req <file>: the raw request to send.");
        return EXIT_FAILED;
    };
    let raw = match read_request_file(req_path) {
        Ok(t) => t,
        Err(e) => return refuse(err, &e),
    };
    let settings = settings_of_config(&parsed, err);

    // the project, when one is named, supplies the Match & Replace rules and keeps the exchange
    let mut project = match parsed.value("--project") {
        Some(path) => match open_or_new_project(path, "Repeater run") {
            Ok(f) => Some((path.to_string(), f)),
            Err(e) => return refuse(err, &e),
        },
        None => None,
    };
    // External command rules run only programs registered in this machine's settings
    let rules = crate::rewrite::resolve(
        &project.as_ref().map(|(_, f)| f.match_replace.clone()).unwrap_or_default(),
        &settings.external_tools,
    );

    // the request as it is sent, after any rewrite rules act on it
    let sent = crate::rewrite::apply_first_line_of(&rules, &raw);
    let (method, _, headers, body) = crate::http::parse_raw_request(&sent);
    let htext = headers.iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join("\n");
    let (htext, body) = crate::rewrite::apply(&rules, true, &htext, &body);
    let mut hv: Vec<(String, String)> = htext
        .lines()
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    let url = match request_url(&sent, parsed.value("--target")) {
        Ok(u) => u,
        Err(e) => return refuse(err, &e),
    };

    let effective_settings = project
        .as_ref()
        .map(|(_, f)| settings.with_overrides(&f.overrides))
        .unwrap_or_else(|| settings.clone());
    let send_opts = effective_settings.send_options();
    let (session_active, sent_gen) = project.as_ref().map_or((false, 0u64), |(_, f)| {
        if f.session.has_active_rule(crate::session::SessionTool::Repeater, &url) {
            (true, f.session.prepare_request(crate::session::SessionTool::Repeater, &url, &mut hv))
        } else {
            (false, 0)
        }
    });
    let _ = writeln!(err, "{method} {url}");
    let started = std::time::Instant::now();
    let use_h2 = parsed.has("--http2");
    let mut r = if use_h2 {
        crate::h2::send_http2_request(&method, &url, &hv, &body, true, false, &send_opts)
    } else {
        crate::http::send_raw(&method, &url, &hv, &body, parsed.has("--follow-redirects"), true, &send_opts)
    };
    if session_active {
        if let Some((_, f)) = project.as_mut() {
            match f.session.on_response(crate::session::SessionTool::Repeater, &url, &r, sent_gen, &send_opts) {
                Ok(true) => {
                    f.session.prepare_request(crate::session::SessionTool::Repeater, &url, &mut hv);
                    r = if use_h2 {
                        crate::h2::send_http2_request(&method, &url, &hv, &body, true, false, &send_opts)
                    } else {
                        crate::http::send_raw(&method, &url, &hv, &body, parsed.has("--follow-redirects"), true, &send_opts)
                    };
                }
                Ok(false) => {}
                Err(e) => {
                    let _ = writeln!(err, "Warning: {e}");
                }
            }
        }
    }
    let elapsed_ms = started.elapsed().as_millis();
    if !rules.is_empty() {
        let (rh, rb) = crate::rewrite::apply(&rules, false, &r.headers, &r.body);
        r.headers = rh;
        r.length = rb.len();
        r.body = rb;
    }

    if parsed.has("--json") {
        let env = serde_json::json!({
            "status": r.status,
            "status_code": crate::http::status_code(&r.status),
            "length": r.length,
            "mime": r.mime,
            "elapsed_ms": elapsed_ms,
            "error": r.error,
            "response": r.raw_response(),
        });
        let _ = writeln!(out, "{}", serde_json::to_string_pretty(&env).unwrap_or_else(|_| "{}".into()));
    } else {
        let _ = writeln!(out, "{}", r.raw_response());
    }

    if let Some((path, file)) = project.as_mut() {
        let first_line = sent.lines().next().unwrap_or("GET / HTTP/1.1").trim_end_matches('\r');
        let hlines: String = hv.iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join("\n");
        let recorded_req = if hlines.trim().is_empty() {
            format!("{first_line}\n\n{body}")
        } else {
            format!("{first_line}\n{hlines}\n\n{body}")
        };
        append_history(file, vec![entry_of("Repeater", &method, &url, recorded_req, &r, elapsed_ms as u64)]);
        if let Err(e) = crate::project::write(file, path) {
            return refuse(err, &format!("Couldn't save {path}: {e}"));
        }
        let _ = writeln!(err, "Saved {path}.");
    }
    if r.error.is_some() {
        EXIT_FAILED
    } else {
        EXIT_OK
    }
}

