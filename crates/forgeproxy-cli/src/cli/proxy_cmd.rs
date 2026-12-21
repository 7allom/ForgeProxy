use super::*;

// ---- proxy ---------------------------------------------------------------

const PROXY_USAGE: &str = "\
forgeproxy proxy --project <file> [options]

Run the intercepting proxy with no window, writing what it captures to a project.

Options:
  --project <path>       The .forge file the captured traffic is written to. Required.
  --bind <host>          The address to listen on (default from settings).
  --port <n>             The port to listen on (default from settings).
  --invisible            Enable invisible/transparent proxy mode (for DNS/hosts redirects).
  --redirect-host <host> With --invisible: forward all traffic to this host.
  --redirect-port <n>    With --invisible: forward all traffic to this port.
  --force-tls            With --invisible: assume TLS on incoming connections.
  --no-decrypt           Tunnel HTTPS connections opaque without TLS interception.
  --duration <secs>      Stop after this many seconds. Without it, runs until interrupted.

Ctrl+C or a termination request stops the listener, writes the project one last time and
exits 0. A snapshot is also written every couple of seconds in case the process is killed.
  --config <dir>         Read settings.json from here.
";

pub(super) fn sub_proxy(argv: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    sub_proxy_until(argv, out, err, None)
}

/// A flag that turns true when the process is asked to stop (Ctrl+C, or a termination
/// request), set up once per process; later calls hand back the same flag. When the handler
/// cannot be set up, the flag still works for `--duration` and the process can be ended as before.
pub(super) fn interrupt_flag(err: &mut dyn Write) -> Arc<AtomicBool> {
    static FLAG: std::sync::OnceLock<Arc<AtomicBool>> = std::sync::OnceLock::new();
    let mut failure = None;
    let flag = FLAG.get_or_init(|| {
        let flag = Arc::new(AtomicBool::new(false));
        let raised = flag.clone();
        match ctrlc::set_handler(move || raised.store(true, Ordering::SeqCst)) {
            // something else in the process already listens for it; carry on without ours
            Ok(()) | Err(ctrlc::Error::MultipleHandlers) => {}
            Err(e) => failure = Some(e.to_string()),
        }
        flag
    });
    if let Some(e) = failure {
        let _ = writeln!(err, "Couldn't listen for Ctrl+C ({e}); ending the process still keeps the last snapshot.");
    }
    flag.clone()
}

/// How long a stopping proxy waits for connections it already accepted to finish.
const PROXY_DRAIN: std::time::Duration = std::time::Duration::from_secs(3);
/// How often the headless proxy checks whether it should stop.
const PROXY_WAKE: std::time::Duration = std::time::Duration::from_millis(50);
/// How often the headless proxy writes a snapshot of the capture while it runs.
const PROXY_SNAPSHOT: std::time::Duration = std::time::Duration::from_secs(2);

/// The `proxy` subcommand, stopping when `shutdown` turns true or `--duration` runs out,
/// whichever comes first. Either way the listener is closed, open connections get a moment to
/// finish, and the project is written one last time. With `shutdown` left `None`, the
/// process-wide Ctrl+C flag is set up just before listening; tests pass a flag of their own.
pub(super) fn sub_proxy_until(
    argv: &[String],
    out: &mut dyn Write,
    err: &mut dyn Write,
    shutdown: Option<Arc<AtomicBool>>,
) -> i32 {
    let parsed = match SubArgs::parse(
        argv,
        &["--project", "--bind", "--port", "--redirect-host", "--redirect-port", "--duration", "--config"],
        &["--invisible", "--force-tls", "--no-decrypt"],
        &[],
    ) {
        Ok(p) => p,
        Err(e) => return refuse(err, &e),
    };
    if parsed.help {
        let _ = write!(out, "{PROXY_USAGE}");
        return EXIT_OK;
    }
    let Some(project_path) = parsed.value("--project").map(str::to_string) else {
        let _ = writeln!(err, "proxy needs --project <file>: where the captured traffic is written.");
        return EXIT_FAILED;
    };
    let settings = settings_of_config(&parsed, err);
    let host = parsed.value("--bind").map(str::trim).filter(|h| !h.is_empty()).unwrap_or(settings.proxy_host.trim());
    let port = match parsed.value("--port") {
        None => settings.proxy_port.trim().to_string(),
        Some(v) => match v.trim().parse::<u16>().ok().filter(|p| *p > 0) {
            Some(p) => p.to_string(),
            None => return refuse(err, &format!("--port wants a number from 1 to 65535, not {v:?}.")),
        },
    };
    let redirect_port = match parsed.value("--redirect-port") {
        None => 0u16,
        Some(v) => match v.trim().parse::<u16>().ok().filter(|p| *p > 0) {
            Some(p) => p,
            None => return refuse(err, &format!("--redirect-port wants a number from 1 to 65535, not {v:?}.")),
        },
    };
    let listener_opts = crate::proxy::ListenerOptions {
        invisible: parsed.has("--invisible"),
        redirect_host: parsed
            .value("--redirect-host")
            .map(str::trim)
            .unwrap_or_default()
            .to_string(),
        redirect_port,
        force_tls: parsed.has("--force-tls"),
    };
    let no_decrypt = parsed.has("--no-decrypt");
    let duration = match parsed.value("--duration") {
        None => None,
        Some(v) => match v.trim().parse::<u64>() {
            Ok(s) => Some(std::time::Duration::from_secs(s)),
            Err(_) => return refuse(err, &format!("--duration wants a number of seconds, not {v:?}.")),
        },
    };

    // the project may already exist; preserve its existing traffic, rules, scope, TLS passthrough and overrides
    let mut file = match open_or_new_project(&project_path, "Proxy capture") {
        Ok(f) => f,
        Err(e) => return refuse(err, &e),
    };
    // the capture is recorded straight into the project file, so it is on disk as it arrives:
    // a project that is not there yet, or is still in the old JSON format, is written out as a
    // database first (with any traffic it held)
    if !crate::store::is_database(Path::new(&project_path)) {
        if let Err(e) = crate::project::write(&file, &project_path) {
            return refuse(err, &e);
        }
    }
    file.history.clear();
    let history = match crate::store::Store::at(Path::new(&project_path)) {
        Ok(s) => s,
        Err(e) => return refuse(err, &e),
    };
    let existing_history_len = history.len();
    let next_hist_id = file.next_entry_id.max(history.rows().iter().map(|e| e.id).max().unwrap_or(0));
    let next_ws_id = file.websocket_messages.iter().map(|m| m.id).max().unwrap_or(0);
    let next_id = std::sync::Arc::new(std::sync::Mutex::new(next_hist_id));
    let rules = if file.match_replace.is_empty() { crate::rewrite::defaults() } else { file.match_replace.clone() };
    let tls = load_ca_cache(&config_dir_of(&parsed));
    // the captured WebSocket messages go into the project beside the requests
    let ws_messages: crate::websocket::MessageLog = std::sync::Arc::new(std::sync::Mutex::new(
        file.websocket_messages.clone(),
    ));
    let effective = settings.with_overrides(&file.overrides);
    let shared = crate::proxy::Shared::headless(history.clone(), next_id.clone(), rules, &effective.headless_proxy_config(), tls, ws_messages.clone());
    *shared.ws_next_id.lock().unwrap_or_else(|e| e.into_inner()) = next_ws_id;
    shared.update_config(|c| {
        c.scope = file.scope();
        c.tls_passthrough = file.tls_passthrough.clone();
        if no_decrypt {
            c.decrypt_https = false;
        }
    });
    if !crate::proxy::is_loopback_interface(host) {
        let _ = writeln!(err, "Warning: {}", crate::proxy::exposed_listener_warning(host));
    }
    let port_num: u16 = port.parse().unwrap_or(crate::rules::PROXY_PORT);
    let addr = crate::upstream::authority(host, port_num);
    let shutdown = match shutdown {
        Some(flag) => flag,
        None => interrupt_flag(err),
    };
    let running = shared.running.clone();
    let listener_stop = shared.stop.clone();
    let listener = match crate::proxy::listen_with(shared, addr.clone(), listener_opts, running, listener_stop) {
        Ok(l) => l,
        Err(e) => return refuse(err, &e),
    };
    match &duration {
        Some(d) => {
            let _ = writeln!(err, "Listening on {addr} for {} s. Point a browser's proxy at it.", d.as_secs());
        }
        None => {
            let _ = writeln!(err, "Listening on {addr}. Press Ctrl+C to stop; progress is saved as it arrives.");
        }
    }

    // the requests are in the file already; this saves the WebSocket messages and the rest
    let flush = |file: &mut crate::project::ProjectFile| -> Result<usize, String> {
        let added = history.len().saturating_sub(existing_history_len);
        file.websocket_messages = ws_messages.lock().unwrap_or_else(|e| e.into_inner()).clone();
        file.next_entry_id = *next_id.lock().unwrap_or_else(|e| e.into_inner());
        crate::project::save_into(file, &history, &project_path).map(|()| added)
    };

    let started = std::time::Instant::now();
    let mut last_flush = started;
    let interrupted = loop {
        if shutdown.load(Ordering::SeqCst) {
            break true;
        }
        if duration.map_or(false, |d| started.elapsed() >= d) {
            break false;
        }
        // a snapshot every couple of seconds, so a process that is killed outright loses little
        if last_flush.elapsed() >= PROXY_SNAPSHOT {
            if let Err(e) = flush(&mut file) {
                let _ = writeln!(err, "Couldn't write a snapshot of {project_path}: {e}");
            }
            last_flush = std::time::Instant::now();
        }
        std::thread::sleep(PROXY_WAKE);
    };
    if interrupted {
        let _ = writeln!(err, "Stopping: closing the listener and saving the capture.");
    }
    // no new connections from here; the ones already open get a moment to record what they carry
    let still_open = listener.shutdown(PROXY_DRAIN);
    if still_open > 0 {
        let _ = writeln!(err, "{still_open} connection(s) still open after {} s; saving without them.", PROXY_DRAIN.as_secs());
    }
    match flush(&mut file) {
        Ok(n) => {
            let _ = writeln!(
                err,
                "Captured {n} {}{}; wrote {project_path} after {:.1} s.",
                if n == 1 { "request" } else { "requests" },
                match ws_messages.lock().unwrap_or_else(|e| e.into_inner()).len() {
                    0 => String::new(),
                    1 => " and 1 WebSocket message".to_string(),
                    m => format!(" and {m} WebSocket messages"),
                },
                started.elapsed().as_secs_f64()
            );
            EXIT_OK
        }
        Err(e) => refuse(err, &format!("Couldn't save {project_path}: {e}")),
    }
}

/// The root CA's per-host certificate cache, when a CA is set up, so the headless proxy can
/// open intercepted HTTPS. `None` when none is set up, which leaves HTTPS tunnelled unopened.
fn load_ca_cache(dir: &Path) -> Option<std::sync::Arc<crate::ca::TlsConfigCache>> {
    let ca = crate::ca::CertificateAuthority::load_saved(dir).ok()??;
    Some(std::sync::Arc::new(crate::ca::TlsConfigCache::new(std::sync::Arc::new(ca))))
}

