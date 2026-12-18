//! Request sending, the Intruder runner, and small parsing/diff helpers.

use crate::http::{self, EntryRow, HttpEntry};
use crate::intruder;
use crate::rewrite;
use crate::rules;
use crate::scan;
use crate::state::{App, IntResult, Job, Task, TaskKind};
use std::sync::Arc;
use std::time::Duration;

/// Snapshot of everything a worker needs to execute one Repeater tab's request.
struct RepeaterSendSpec {
    tab_id: usize,
    gen: u64,
    raw_request: String,
    tab_url: String,
    http_version: crate::repeater::HttpVersion,
    rules: Vec<rewrite::Rule>,
    follow: bool,
    unpack: bool,
    opts: http::SendOptions,
    tx: std::sync::mpsc::Sender<Job>,
    rec: crate::store::Recorder,
    session: Arc<std::sync::Mutex<crate::session::SessionManager>>,
    events: crate::proxy::Events,
}

fn prepare_repeater_spec(app: &mut App, idx: usize) -> Option<RepeaterSendSpec> {
    let tab = app.repeater_tabs.get_mut(idx)?;
    if !tab.can_send() {
        return None;
    }
    tab.waiting = true;
    tab.send_gen = tab.send_gen.wrapping_add(1).max(1);
    tab.status_text = "Sending...".into();
    tab.request = http::sync_content_length(std::mem::take(&mut tab.request));
    tab.url = repeater_target(&tab.request, &tab.url);
    let tab_id = tab.id;
    let gen = tab.send_gen;
    let raw_request = tab.request.clone();
    let tab_url = tab.url.clone();
    let http_version = tab.http_version;
    let (rep_host, _) = http::split_url(&tab_url);
    let rep_in_scope = app.proxy.scope.lock().unwrap_or_else(|e| e.into_inner()).is_in_scope(&tab_url);
    let scoped_rules = rewrite::filter_for_target(&app.mr_rules, &rep_host, rep_in_scope);
    Some(RepeaterSendSpec {
        tab_id,
        gen,
        raw_request,
        tab_url,
        http_version,
        rules: scoped_rules,
        follow: app.rep_follow,
        unpack: app.rep_unpack,
        opts: app.send_options(),
        tx: app.tx.clone(),
        rec: app.recorder(),
        session: app.session.clone(),
        events: app.proxy.events.clone(),
    })
}

/// Ensure a logged raw request carrying a non-empty body records the `Content-Length`
/// header that the HTTP sender writes on the wire.
fn ensure_wire_content_length(raw: String, body: &str) -> String {
    if body.is_empty() {
        return raw;
    }
    let (head, _) = http::split_head_body(&raw);
    let has_framing = head.lines().skip(1).any(|l| {
        l.split_once(':').is_some_and(|(k, _)| {
            k.trim().eq_ignore_ascii_case("content-length") || k.trim().eq_ignore_ascii_case("transfer-encoding")
        })
    });
    if has_framing {
        return raw;
    }
    let (sep, split_idx) = match (raw.find("\r\n\r\n"), raw.find("\n\n")) {
        (Some(a), Some(b)) if a <= b => ("\r\n\r\n", a),
        (Some(_), Some(b)) => ("\n\n", b),
        (Some(a), None) => ("\r\n\r\n", a),
        (None, Some(b)) => ("\n\n", b),
        (None, None) => return raw,
    };
    let line_sep = if sep == "\r\n\r\n" { "\r\n" } else { "\n" };
    format!(
        "{}{line_sep}Content-Length: {}{sep}{}",
        &raw[..split_idx],
        body.len(),
        &raw[split_idx + sep.len()..]
    )
}

fn execute_repeater_spec(spec: RepeaterSendSpec, barrier: Option<Arc<std::sync::Barrier>>) {
    let RepeaterSendSpec { tab_id, gen, raw_request, tab_url, http_version, rules, follow, unpack, opts, tx, rec, session, events } = spec;
    let req_sent = rewrite::apply_first_line_of(&rules, &raw_request);
    let (method, _, mut headers, body) = parse_raw_request(&req_sent);
    let url = repeater_target(&req_sent, &tab_url);
    if let Some(host) = host_header(&req_sent) {
        headers.insert(0, ("Host".to_string(), host));
    }
    let orig_htext = headers.iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join("\n");
    let (htext, body2) = rewrite::apply(&rules, true, &orig_htext, &body);
    let mut hv = parse_headers(&htext);
    let hv_before_session = hv.clone();
    let (session_active, sent_gen) = {
        let mgr = session.lock().unwrap_or_else(|e| e.into_inner());
        if mgr.has_active_rule(crate::session::SessionTool::Repeater, &url) {
            (true, mgr.prepare_request(crate::session::SessionTool::Repeater, &url, &mut hv))
        } else {
            (false, 0)
        }
    };
    if let Some(b) = barrier {
        b.wait();
    }
    let dispatch = |hv: &[(String, String)]| -> http::SendResult {
        match http_version {
            crate::repeater::HttpVersion::Http2 => {
                crate::h2::send_http2_request(&method, &url, hv, &body2, unpack, false, &opts)
            }
            crate::repeater::HttpVersion::Auto if opts.net.enable_http2 && url.starts_with("https://") && !follow => {
                crate::h2::send_http2_request(&method, &url, hv, &body2, unpack, true, &opts)
            }
            _ => http::send_raw(&method, &url, hv, &body2, follow, unpack, &opts),
        }
    };
    let started = std::time::Instant::now();
    let mut r = dispatch(&hv);
    if session_active {
        let should_retry = match crate::session::on_response_shared(
            &session,
            crate::session::SessionTool::Repeater,
            &url,
            &r,
            sent_gen,
            &opts,
            None,
        ) {
            Ok(v) => v,
            Err(e) => {
                crate::proxy::log_error(&events, format!("Session rule: {e}"));
                false
            }
        };
        if should_retry {
            session
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .prepare_request(crate::session::SessionTool::Repeater, &url, &mut hv);
            r = dispatch(&hv);
        }
    }
    let logged_req = if htext == orig_htext && body2 == body && hv == hv_before_session {
        let synced = http::sync_content_length(req_sent);
        ensure_wire_content_length(synced, &body2)
    } else {
        let first_line = req_sent.lines().next().unwrap_or("GET / HTTP/1.1").trim_end_matches('\r');
        let mut wire = String::from(first_line);
        if !hv.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
            if let Some(host) = host_header(&req_sent) {
                wire.push_str("\nHost: ");
                wire.push_str(&host);
            }
        }
        let has_te = hv.iter().any(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"));
        for (k, v) in &hv {
            if k.eq_ignore_ascii_case("content-length") {
                continue;
            }
            wire.push('\n');
            wire.push_str(k);
            wire.push_str(": ");
            wire.push_str(v);
        }
        if !body2.is_empty() && !has_te {
            wire.push_str(&format!("\nContent-Length: {}", body2.len()));
        }
        wire.push_str("\n\n");
        wire.push_str(&body2);
        wire
    };
    let elapsed = started.elapsed();
    let elapsed_ms = elapsed.as_millis();
    let (rh, rb) = rewrite::apply(&rules, false, &r.headers, &r.body);
    r.headers = rh;
    r.body = rb;
    if r.error.is_none() {
        r.length = r.body.len();
    }
    let _ = record_bg_full(&rec, "Repeater", &method, &url, logged_req.clone(), elapsed, &r);
    let _ = tx.send(Job::Repeater {
        tab: tab_id,
        gen,
        sent_method: method,
        sent_url: url,
        sent_request: logged_req,
        result: r,
        elapsed_ms,
    });
}

/// Send the active Repeater tab's request; the response comes back to that tab (by id),
/// whichever tab is showing by then.
pub fn send_repeater(app: &mut App) {
    let idx = app.active_repeater_tab.min(app.repeater_tabs.len().saturating_sub(1));
    send_repeater_tab(app, idx);
}

/// Send Repeater tab `idx`.
pub fn send_repeater_tab(app: &mut App, idx: usize) {
    let Some(spec) = prepare_repeater_spec(app, idx) else { return };
    std::thread::spawn(move || execute_repeater_spec(spec, None));
}

/// Send every sendable tab in `group`, either sequentially (one worker thread in order) or
/// in parallel (synchronized behind a barrier for race-condition testing) (A13).
pub fn send_repeater_group(app: &mut App, group: &str, mode: crate::repeater::GroupSendMode) {
    let indices = app.repeater_tabs_in_group(group);
    let mut specs = Vec::new();
    for idx in indices {
        if let Some(spec) = prepare_repeater_spec(app, idx) {
            specs.push(spec);
        }
    }
    if specs.is_empty() {
        return;
    }
    match mode {
        crate::repeater::GroupSendMode::Sequential => {
            std::thread::spawn(move || {
                for spec in specs {
                    execute_repeater_spec(spec, None);
                }
            });
        }
        crate::repeater::GroupSendMode::Parallel => {
            let barrier = Arc::new(std::sync::Barrier::new(specs.len()));
            for spec in specs {
                let b = barrier.clone();
                std::thread::spawn(move || execute_repeater_spec(spec, Some(b)));
            }
        }
    }
}

/// Stop any running content discovery job (C7).
pub fn stop_discovery(app: &mut App) {
    app.disc_stop.store(true, std::sync::atomic::Ordering::SeqCst);
    app.disc_run_id = app.disc_run_id.wrapping_add(1);
    app.disc_running = false;
}

/// Launch route-inventory content discovery on a background thread (C7).
pub fn start_discovery(app: &mut App) {
    stop_discovery(app);
    app.disc_hits.clear();
    app.disc_sel = None;
    app.disc_sent = 0;
    app.disc_last_url.clear();
    app.disc_msg.clear();

    let cfg = crate::discovery::DiscoveryConfig {
        base_url: app.disc_base_url.trim().to_string(),
        source: app.disc_source.clone(),
        list: app.disc_list.clone(),
        include_site_map_names: app.disc_include_sitemap,
        extensions: crate::discovery::parse_extensions(&app.disc_extensions),
        max_depth: app.disc_max_depth.min(6),
        max_requests: app.disc_max_requests.clamp(1, 50_000),
        concurrency: app.disc_concurrency.clamp(1, 32),
        delay_ms: app.disc_delay_ms,
        respect_scope: app.disc_respect_scope,
        scripts: app.settings.scripts.clone(),
    };
    if let Err(e) = crate::discovery::normalize_dir_url(&cfg.base_url) {
        app.disc_msg = e;
        return;
    }
    let site_map_candidates = if cfg.include_site_map_names {
        crate::discovery::site_map_names(&app.site_map)
    } else {
        Vec::new()
    };
    let primary_empty = match cfg.source.build_with_scripts(&cfg.list, &cfg.scripts) {
        Ok(set) => set.is_empty(),
        Err(e) => {
            app.disc_msg = e;
            return;
        }
    };
    if primary_empty && site_map_candidates.is_empty() {
        app.disc_msg = "Provide an input iteration set or capture site-map paths first".into();
        return;
    }

    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    app.disc_stop = stop.clone();
    app.disc_run_id = app.disc_run_id.wrapping_add(1).max(1);
    let run_id = app.disc_run_id;
    app.disc_running = true;
    app.disc_max_shown = cfg.max_requests;
    let scope = app.target_scope.clone();
    let pool_opts = app.settings.pool(cfg.concurrency, cfg.delay_ms);
    let send_opts = app.send_options();
    let session = Some(app.session.clone());
    let recorder = Some(app.recorder());
    let tx = app.tx.clone();

    std::thread::spawn(move || {
        let tx_hit = tx.clone();
        let tx_prog = tx.clone();
        let res = crate::discovery::run_discovery(
            &cfg,
            site_map_candidates,
            &scope,
            pool_opts,
            &send_opts,
            session,
            recorder,
            stop,
            move |hit| {
                let _ = tx_hit.send(Job::DiscoveryHit { run_id, hit });
            },
            move |sent, max, last_url| {
                let _ = tx_prog.send(Job::DiscoveryProgress { run_id, sent, max, last_url });
            },
        );
        let err = res.err();
        let _ = tx.send(Job::DiscoveryDone { run_id, error: err });
    });
}

/// "Send to Repeater": the request goes into a new tab (numbered after the others), which
/// is shown; existing tabs are left as they are.
pub fn send_to_repeater(app: &mut App, method: &str, url: &str, request: &str) {
    let fb = active_fallback_for(app, request);
    let target = HttpTarget::parse_or_infer(url, request.as_bytes(), fb.as_ref());
    let path = resolve_request_path(url, request);
    let full_url = format!("{}{path}", target.to_url());
    let method = request_method(request).unwrap_or_else(|| method.to_string());
    app.add_repeater_tab(&method, &full_url, request);
    app.rep_ws_mode = false;
    app.tab = crate::state::Tab::Repeater;
}

/// Open WebSocket Replay pre-filled with a captured WebSocket endpoint and message (C12).
pub fn send_ws_to_replay(app: &mut App, host: &str, path: &str, payload: &str, binary: bool, tls: Option<bool>) {
    let scheme = match tls {
        Some(true) => "wss",
        Some(false) => "ws",
        None => {
            if host.ends_with(":80") { "ws" } else { "wss" }
        }
    };
    let clean_path = if path.starts_with('/') { path.to_string() } else { format!("/{path}") };
    if !host.is_empty() {
        app.ws_rep_url = format!("{scheme}://{host}{clean_path}");
    }
    app.ws_rep_draft = payload.to_string();
    app.ws_rep_binary = binary;
    app.rep_ws_mode = true;
    app.tab = crate::state::Tab::Repeater;
}

/// Connect WebSocket Replay to `app.ws_rep_url` with optional custom handshake headers (C12).
pub fn ws_replay_connect(app: &mut App) {
    ws_replay_disconnect(app);
    let url = app.ws_rep_url.trim().to_string();
    let custom_headers = parse_headers(&app.ws_rep_headers);
    app.ws_rep_conn_id = app.ws_rep_conn_id.wrapping_add(1).max(1);
    let conn_id = app.ws_rep_conn_id;
    app.ws_rep_connecting = true;
    app.ws_rep_connected = false;
    app.ws_rep_status = "Connecting...".into();
    let tx = app.tx.clone();
    let opts = app.send_options();
    match crate::websocket::connect_client(url, custom_headers, opts, move |event| {
        let _ = tx.send(Job::WsReplay { conn_id, event });
    }) {
        Ok(handle) => {
            app.ws_rep_handle = Some(handle);
        }
        Err(e) => {
            app.ws_rep_connecting = false;
            app.ws_rep_status = e;
        }
    }
}

/// Disconnect any active WebSocket Replay connection and stop any running WS Iterator (C12).
pub fn ws_replay_disconnect(app: &mut App) {
    app.ws_iter_stop.store(true, std::sync::atomic::Ordering::SeqCst);
    app.ws_iter_running = false;
    if let Some(h) = app.ws_rep_handle.take() {
        h.close();
    }
    app.ws_rep_connected = false;
    app.ws_rep_connecting = false;
    app.ws_rep_status = "Disconnected".into();
}

/// Send one text or binary frame over the live WebSocket Replay connection (C12).
pub fn ws_replay_send_draft(app: &mut App) {
    let Some(handle) = app.ws_rep_handle.clone() else {
        app.ws_rep_status = "Not connected".into();
        return;
    };
    let (opcode, payload) = if app.ws_rep_binary {
        (crate::websocket::Opcode::Binary, crate::codec::hex_decode(&app.ws_rep_draft))
    } else {
        (crate::websocket::Opcode::Text, app.ws_rep_draft.as_bytes().to_vec())
    };
    if let Err(e) = handle.send(opcode, payload, String::new()) {
        app.ws_rep_status = e;
    }
}

/// Run an input iteration set over the live WebSocket Replay connection, substituting every
/// `§...§` position in `app.ws_rep_draft` (C12).
pub fn ws_iterator_start(app: &mut App) {
    let Some(handle) = app.ws_rep_handle.clone() else {
        app.ws_iter_msg = "Connect WebSocket first".into();
        return;
    };
    if !app.ws_rep_connected {
        app.ws_iter_msg = "Wait for WebSocket handshake to complete".into();
        return;
    }
    if intruder::count_positions(&app.ws_rep_draft) == 0 {
        app.ws_iter_msg = "Mark at least one §position§ in the message draft".into();
        return;
    }
    let set = match app.ws_iter_source.build_with_scripts(&app.ws_iter_list, &app.settings.scripts) {
        Ok(s) if !s.is_empty() => s,
        Ok(_) => {
            app.ws_iter_msg = "Input iteration set is empty".into();
            return;
        }
        Err(e) => {
            app.ws_iter_msg = e;
            return;
        }
    };
    let plan = intruder::AttackPlan::with_sets(intruder::AttackType::Sniper, &app.ws_rep_draft, vec![set])
        .with_encoding(intruder::PayloadEncoding::Raw);
    let total = plan.len();
    if total == 0 {
        app.ws_iter_msg = "No messages generated".into();
        return;
    }
    app.ws_iter_stop.store(true, std::sync::atomic::Ordering::SeqCst);
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    app.ws_iter_stop = stop.clone();
    app.ws_iter_run_id = app.ws_iter_run_id.wrapping_add(1).max(1);
    let run_id = app.ws_iter_run_id;
    app.ws_iter_running = true;
    app.ws_iter_sent = 0;
    app.ws_iter_total = total;
    app.ws_iter_msg.clear();
    let delay_ms = app.ws_iter_delay_ms;
    let binary = app.ws_rep_binary;
    let tx = app.tx.clone();

    std::thread::spawn(move || {
        for i in 0..total {
            if stop.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            let (label, msg) = plan.request(i);
            let (opcode, bytes) = if binary {
                (crate::websocket::Opcode::Binary, crate::codec::hex_decode(&msg))
            } else {
                (crate::websocket::Opcode::Text, msg.into_bytes())
            };
            if handle.send(opcode, bytes, format!("iter #{}: {label}", i + 1)).is_err() {
                break;
            }
            let _ = tx.send(Job::WsIteratorProgress { run_id, sent: i + 1 });
            if delay_ms > 0 && i + 1 < total {
                let mut left = delay_ms;
                while left > 0 && !stop.load(std::sync::atomic::Ordering::SeqCst) {
                    let step = left.min(25);
                    std::thread::sleep(Duration::from_millis(step));
                    left -= step;
                }
            }
        }
        let _ = tx.send(Job::WsIteratorDone { run_id });
    });
}

pub use crate::codec::payload_lines;

/// How many payload sets are active for the current Intruder attack type and template.
pub fn intruder_set_count(app: &App) -> usize {
    match app.int_attack {
        intruder::AttackType::Sniper | intruder::AttackType::BatteringRam => 1,
        intruder::AttackType::Pitchfork | intruder::AttackType::ClusterBomb => {
            intruder::count_positions(&app.int_template).max(2)
        }
    }
}

/// Ensure `app.int_extra_sets` has enough slots to cover `count` total payload sets (sets 3..=N).
pub fn ensure_intruder_sets(app: &mut App, count: usize) {
    let extra = count.saturating_sub(2);
    if app.int_extra_sets.len() < extra {
        app.int_extra_sets.resize_with(extra, intruder::PayloadSetConfig::default);
    }
}

/// Snapshot all currently configured payload sets (1..=N) as [`intruder::PayloadSetConfig`].
pub fn intruder_set_configs(app: &App) -> Vec<intruder::PayloadSetConfig> {
    let n = intruder_set_count(app);
    let mut out = Vec::with_capacity(n);
    out.push(intruder::PayloadSetConfig {
        source: app.int_source_a.clone(),
        list: app.int_payloads.clone(),
        rules: app.int_rules_a.clone(),
    });
    if n >= 2 {
        out.push(intruder::PayloadSetConfig {
            source: app.int_source_b.clone(),
            list: app.int_payloads_b.clone(),
            rules: app.int_rules_b.clone(),
        });
    }
    for k in 2..n {
        out.push(app.int_extra_sets.get(k - 2).cloned().unwrap_or_default());
    }
    out
}

/// Snapshot the full Intruder configuration for saving to JSON (A12).
pub fn intruder_export_config(app: &App) -> intruder::AttackConfig {
    let mut sets = vec![
        intruder::PayloadSetConfig {
            source: app.int_source_a.clone(),
            list: app.int_payloads.clone(),
            rules: app.int_rules_a.clone(),
        },
        intruder::PayloadSetConfig {
            source: app.int_source_b.clone(),
            list: app.int_payloads_b.clone(),
            rules: app.int_rules_b.clone(),
        },
    ];
    sets.extend(app.int_extra_sets.iter().cloned());
    intruder::AttackConfig {
        version: 1,
        target: app.int_target.clone(),
        template: app.int_template.clone(),
        attack_type: app.int_attack,
        update_host: app.int_update_host,
        payload_encoding: app.int_payload_encoding,
        sets,
        grep_match: app.int_grep_match.clone(),
        grep_extract: app.int_grep_extract.clone(),
        compare_baseline: app.int_compare_baseline,
    }
}

/// Apply a loaded [`intruder::AttackConfig`] to `app` (A12).
pub fn intruder_apply_config(app: &mut App, cfg: intruder::AttackConfig) {
    reset_attack(app);
    if !cfg.target.is_empty() {
        app.int_target = cfg.target;
    }
    if !cfg.template.is_empty() {
        app.int_template = cfg.template;
    }
    app.int_attack = cfg.attack_type;
    app.int_update_host = cfg.update_host;
    app.int_payload_encoding = cfg.payload_encoding;
    let mut it = cfg.sets.into_iter();
    let s0 = it.next().unwrap_or_default();
    let s1 = it.next().unwrap_or_default();
    app.int_source_a = s0.source;
    app.int_payloads = s0.list;
    app.int_rules_a = s0.rules;
    app.int_source_b = s1.source;
    app.int_payloads_b = s1.list;
    app.int_rules_b = s1.rules;
    app.int_extra_sets = it.collect();
    app.int_active_set = 0;
    app.int_grep_match = cfg.grep_match;
    app.int_grep_extract = cfg.grep_extract;
    app.int_compare_baseline = cfg.compare_baseline;
}

/// Why the Intruder attack can't start yet, or None when it can.
pub fn attack_problem(app: &App) -> Option<String> {
    let target = app.int_target.trim();
    if !(target.starts_with("http://") || target.starts_with("https://")) || url_parts(target).1.is_empty() {
        return Some("Enter a target such as http://host:port".into());
    }
    let positions = intruder::count_positions(&app.int_template);
    if positions == 0 {
        return Some("Mark at least one payload position with § (Add § or Auto §)".into());
    }
    let set_problem = |source: &intruder::InputSource, list: &str, which: &str| match source.build_with_scripts(list, &app.settings.scripts) {
        Err(e) => Some(e),
        Ok(set) if set.is_empty() => Some(match source {
            intruder::InputSource::List => format!("Enter at least one payload{which}"),
            intruder::InputSource::File { path } if path.trim().is_empty() => format!("Choose a wordlist file{which}"),
            _ => format!("The input set{which} produces no values"),
        }),
        Ok(_) => None,
    };
    if let Some(p) = set_problem(&app.int_source_a, &app.int_payloads, "") {
        return Some(p);
    }
    let multi = matches!(app.int_attack, intruder::AttackType::Pitchfork | intruder::AttackType::ClusterBomb);
    if multi && positions > 1 {
        if let Some(p) = set_problem(&app.int_source_b, &app.int_payloads_b, " in payload set 2") {
            return Some(p);
        }
        // Extra sets (3..=positions) are validated if configured (non-empty/non-list), or required when
        // all positions are expected to carry inputs. Leave unpopulated extra List sets harmlessly at
        // default so existing 2-set templates with 3+ markers still work, while invalid files/generators report errors.
        for k in 2..positions {
            if let Some(cfg) = app.int_extra_sets.get(k - 2) {
                let non_default = cfg.source != intruder::InputSource::List || !cfg.list.trim().is_empty();
                if non_default {
                    let which = format!(" in payload set {}", k + 1);
                    if let Some(p) = set_problem(&cfg.source, &cfg.list, &which) {
                        return Some(p);
                    }
                }
            }
        }
    }
    None
}

/// Stop the running attack and forget its results (they belong to the old request).
pub fn reset_attack(app: &mut App) {
    app.int_stop.store(true, std::sync::atomic::Ordering::SeqCst);
    app.int_attack_id += 1;
    app.int_running = false;
    app.int_results.clear();
    app.int_total = 0;
    app.int_result_sel = None;
}

/// Run the Intruder attack with the shared resource pool, optional baseline diffing,
/// per-set processing rules, and per-attack grep-match / regex-extract rules.
pub fn start_attack(app: &mut App) {
    if let Some(problem) = attack_problem(app) {
        app.int_msg = problem;
        return;
    }
    app.int_msg.clear();
    reset_attack(app);
    // the plan computes each request from its index on demand, so a large Cluster bomb is
    // never materialised in memory
    let configs = intruder_set_configs(app);
    let mut built_sets = Vec::with_capacity(configs.len());
    let mut built_rules = Vec::with_capacity(configs.len());
    for (idx, cfg) in configs.into_iter().enumerate() {
        match cfg.source.build_with_scripts(&cfg.list, &app.settings.scripts) {
            Ok(set) => {
                built_sets.push(set);
                built_rules.push(cfg.rules);
            }
            // Extra sets (idx >= 1) only matter for Pitchfork/ClusterBomb
            Err(_) if idx > 0 && !matches!(app.int_attack, intruder::AttackType::Pitchfork | intruder::AttackType::ClusterBomb) => {
                built_sets.push(intruder::InputSet::List(Vec::new()));
                built_rules.push(Vec::new());
            }
            Err(e) => {
                app.int_msg = e;
                return;
            }
        }
    }
    let plan = intruder::AttackPlan::with_sets_and_rules(app.int_attack, &app.int_template, built_sets, built_rules)
        .with_encoding(app.int_payload_encoding);
    if plan.is_empty() {
        app.int_msg = "These payloads produce no requests for this attack type".into();
        return;
    }
    // a fresh stop flag: the old one stays set for any worker still finishing
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    app.int_stop = stop.clone();
    let attack = app.int_attack_id;
    let total = plan.len();
    app.int_total = total;
    app.int_running = true;
    app.show_attack = true;
    let grep_match = Arc::new(app.int_grep_match.clone());
    let grep_extract = Arc::new(app.int_grep_extract.clone());
    app.int_result_extract_names = grep_extract.iter().map(|r| r.display_name().to_string()).collect();
    let compare_baseline = app.int_compare_baseline;
    let origin = origin_of(app.int_target.trim());
    let update_host = app.int_update_host;
    let plan = Arc::new(plan);
    let workers = app.int_concurrency.max(1).min(total);
    let opts = app.send_options();
    let pool_cfg = app.settings.pool(workers, app.int_delay_ms);
    let (tx, rec, session, events) = (app.tx.clone(), app.recorder(), app.session.clone(), app.proxy.events.clone());

    std::thread::spawn(move || {
        let pool = crate::pool::ResourcePool::new(pool_cfg);
        let baseline: Arc<Option<intruder::BaselineRef>> = if compare_baseline && !stop.load(std::sync::atomic::Ordering::SeqCst) {
            let base_raw = plan.baseline_request();
            let (method, path, _, body) = parse_raw_request(&base_raw);
            let mut headers = intruder::dispatch_headers(&base_raw, update_host);
            let path = if path.starts_with('/') { path } else { format!("/{path}") };
            let full = format!("{origin}{path}");
            {
                let mgr = session.lock().unwrap_or_else(|e| e.into_inner());
                if mgr.has_active_rule(crate::session::SessionTool::Intruder, &full) {
                    mgr.prepare_request(crate::session::SessionTool::Intruder, &full, &mut headers);
                }
            }
            let agent = http::agent_for_url(false, &opts, &full);
            let r = pool.send(&stop, || match &agent {
                Ok(a) => http::send_with(a, &method, &full, &headers, &body, true, &opts),
                Err(_) => http::send(&method, &full, &headers, &body, false, true, &opts),
            });
            if r.error.is_none() && !stop.load(std::sync::atomic::Ordering::SeqCst) {
                Arc::new(Some(intruder::BaselineRef::from_response(&r.status, r.length, &r.body)))
            } else {
                Arc::new(None)
            }
        } else {
            Arc::new(None)
        };

        if stop.load(std::sync::atomic::Ordering::SeqCst) {
            let _ = tx.send(Job::IntruderDone { attack });
            return;
        }

        let next = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let done = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        for _ in 0..workers {
            let (plan, next, done, origin, stop, pool) =
                (plan.clone(), next.clone(), done.clone(), origin.clone(), stop.clone(), pool.clone());
            let (tx, rec, session, events) = (tx.clone(), rec.clone(), session.clone(), events.clone());
            let (grep_match, grep_extract, baseline) = (grep_match.clone(), grep_extract.clone(), baseline.clone());
            let opts = opts.clone();
            std::thread::spawn(move || {
                let agent = http::agent_for_url(false, &opts, &origin);
                while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if i >= total {
                        break;
                    }
                    let (label, raw) = plan.request(i);
                    let (method, path, _, body) = parse_raw_request(&raw);
                    let mut headers = intruder::dispatch_headers(&raw, update_host);
                    let path = if path.starts_with('/') { path } else { format!("/{path}") };
                    let full = format!("{origin}{path}");
                    let (session_active, sent_gen) = {
                        let mgr = session.lock().unwrap_or_else(|e| e.into_inner());
                        if mgr.has_active_rule(crate::session::SessionTool::Intruder, &full) {
                            (true, mgr.prepare_request(crate::session::SessionTool::Intruder, &full, &mut headers))
                        } else {
                            (false, 0)
                        }
                    };
                    let mut r = pool.send(&stop, || match &agent {
                        Ok(a) => http::send_with(a, &method, &full, &headers, &body, true, &opts),
                        Err(_) => http::send(&method, &full, &headers, &body, false, true, &opts),
                    });
                    if session_active && !stop.load(std::sync::atomic::Ordering::SeqCst) {
                        let should_retry = match crate::session::on_response_shared(
                            &session,
                            crate::session::SessionTool::Intruder,
                            &full,
                            &r,
                            sent_gen,
                            &opts,
                            Some(&stop),
                        ) {
                            Ok(v) => v,
                            Err(e) => {
                                crate::proxy::log_error(&events, format!("Session rule: {e}"));
                                false
                            }
                        };
                        if should_retry {
                            session
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .prepare_request(crate::session::SessionTool::Intruder, &full, &mut headers);
                            r = pool.send(&stop, || match &agent {
                                Ok(a) => http::send_with(a, &method, &full, &headers, &body, true, &opts),
                                Err(_) => http::send(&method, &full, &headers, &body, false, true, &opts),
                            });
                        }
                    }
                    if stop.load(std::sync::atomic::Ordering::SeqCst) {
                        break;
                    }
                    let logged_raw = if session_active {
                        crate::insertion::PreparedRequest { method: method.clone(), url: full.clone(), headers, body }.to_raw()
                    } else {
                        raw
                    };
                    let history_id = record_bg_full(&rec, "Intruder", &method, &full, logged_raw, r.elapsed, &r);
                    let resp_haystack = if grep_match.is_empty() && grep_extract.is_empty() {
                        String::new()
                    } else {
                        r.raw_response()
                    };
                    let grep_matches: Vec<String> = grep_match
                        .iter()
                        .filter(|rule| rule.matches(&resp_haystack))
                        .map(|rule| rule.display_label().to_string())
                        .collect();
                    let extracts: Vec<String> = grep_extract
                        .iter()
                        .map(|rule| rule.extract(&resp_haystack))
                        .collect();
                    let differs_from_baseline = r.error.is_none()
                        && baseline.as_ref().as_ref().is_some_and(|b| b.differs_from(&r.status, r.length, &r.body));
                    let result = IntResult {
                        request: i + 1,
                        payload: label,
                        status: if r.error.is_some() { String::new() } else { r.status.clone() },
                        length: r.length,
                        elapsed_ms: r.elapsed.as_millis() as u64,
                        differs_from_baseline,
                        grep_matches,
                        extracts,
                        error: r.error.clone().unwrap_or_default(),
                        history_id,
                    };
                    let _ = tx.send(Job::Intruder { attack, result });
                }
                if done.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1 == workers {
                    let _ = tx.send(Job::IntruderDone { attack });
                }
            });
        }
    });
}

/// Run a [`crate::session::LoginMacro`] on a background worker thread so testing a macro in
/// Settings never stalls the UI loop; updates the project cookie jar and extracted variables.
pub fn test_login_macro(app: &mut App, macro_def: crate::session::LoginMacro) {
    if app.sess_macro_running {
        return;
    }
    app.sess_macro_running = true;
    app.sess_msg = format!("Running macro '{}'...", macro_def.name);
    let opts = app.send_options();
    let session = app.session.clone();
    let tx = app.tx.clone();
    std::thread::spawn(move || {
        let mut jar = session.lock().unwrap_or_else(|e| e.into_inner()).cookie_jar.clone();
        let msg = match macro_def.run(&mut jar, &opts) {
            Ok(vars) => {
                let extracted = vars.len();
                let cookies = {
                    let mut mgr = session.lock().unwrap_or_else(|e| e.into_inner());
                    mgr.cookie_jar = jar;
                    mgr.vars.extend(vars);
                    mgr.cookie_jar.entries.len()
                };
                format!("Macro '{}' succeeded ({cookies} jar cookies, {extracted} vars extracted).", macro_def.name)
            }
            Err(e) => e,
        };
        let _ = tx.send(Job::SessionMacroDone(msg));
    });
}

/// Send a single background HTTP GET against `url` using `rule` so users can verify a
/// Platform authentication rule in Settings without stalling the UI thread.
pub fn test_platform_auth(app: &mut App, mut rule: crate::auth::PlatformAuthRule, url: String) {
    if app.pa_test_running {
        return;
    }
    let url = url.trim().to_string();
    let low = url.to_ascii_lowercase();
    if !low.starts_with("http://") && !low.starts_with("https://") {
        app.pa_test_msg = "Enter a full http:// or https:// URL to test.".into();
        return;
    }
    let (authority, path) = crate::http::split_url(&url);
    let host = crate::http::split_host_port(&authority).0;
    rule.enabled = true;
    if crate::auth::matching_auth_for(std::slice::from_ref(&rule), &host, &path).is_none() {
        app.pa_test_msg = format!("Rule does not match host '{host}' and path '{path}'.");
        return;
    }
    app.pa_test_running = true;
    app.pa_test_msg = format!("Testing {} auth against {url}...", rule.scheme.label());
    let mut opts = app.send_options();
    opts.net.platform_auth = vec![rule.clone()];
    let tx = app.tx.clone();
    std::thread::spawn(move || {
        let r = http::send("GET", &url, &[], "", false, true, &opts);
        let msg = if let Some(err) = r.error {
            format!("Test failed: {err}")
        } else {
            format!("{} ({} ms, {} bytes)", r.status, r.elapsed.as_millis(), r.length)
        };
        let _ = tx.send(Job::PlatformAuthTestDone(msg));
    });
}

/// Test Scanner form login credentials against `url` (or `app.scan_login_url` when set) on a
/// background worker thread so verifying credentials in Settings never stalls the UI loop.
pub fn test_scanner_login(app: &mut App, url: String) {
    if app.scan_login_test_running {
        return;
    }
    let login = scan::Login {
        username: app.scan_login_user.clone(),
        password: app.scan_login_password.clone(),
        login_url: app.scan_login_url.clone(),
        logged_in_indicator: app.scan_login_in_indicator.clone(),
        logged_out_indicator: app.scan_login_out_indicator.clone(),
    };
    if !login.is_set() {
        app.scan_login_test_msg = "Enter both a username and a password first.".into();
        return;
    }
    let login_url_low = login.login_url.trim().to_ascii_lowercase();
    let target = if login_url_low.starts_with("http://") || login_url_low.starts_with("https://") {
        login.login_url.trim().to_string()
    } else {
        url.trim().to_string()
    };
    let low = target.to_ascii_lowercase();
    if !low.starts_with("http://") && !low.starts_with("https://") {
        app.scan_login_test_msg = "Enter a full http:// or https:// Login URL or Test URL.".into();
        return;
    }
    app.scan_login_test_running = true;
    app.scan_login_test_msg = format!("Testing form login at {target}...");
    let opts = app.send_options();
    let tx = app.tx.clone();
    std::thread::spawn(move || {
        let msg = match scan::test_login(&target, &login, &opts) {
            Ok(ok) => ok,
            Err(err) => err,
        };
        let _ = tx.send(Job::ScanLoginTestDone(msg));
    });
}

/// Audit the traffic already captured in the proxy history with the passive checks, making no
/// new requests, and show the findings as a finished task. A quick way to surface the passive
/// issues in whatever has been browsed without starting a crawl.
pub fn audit_traffic_passively(app: &mut App) {
    // the checks run on a worker that reads the store one entry at a time: a full store is tens
    // of thousands of responses on disk, and the window has to keep drawing meanwhile
    let store = app.history.clone();
    let id = crate::state::next_task_id();
    let n = store.len();
    app.tasks.push(Task {
        id,
        stop: None,
        pause: None,
        kind: TaskKind::Scan { crawl: false },
        url: format!("Passive audit of {n} captured responses"),
        capturing: false,
        running: true,
        requests: n,
        findings: Vec::new(),
        log: vec![format!("Auditing {n} captured responses with the passive checks; no new requests are made.")],
    });
    app.task_sel = app.tasks.len() - 1;
    app.task_sub = 0;
    app.tab = crate::state::Tab::Dashboard;
    app.dash_sub = 2;
    let tx = app.tx.clone();
    let scripts = app.settings.scripts.clone();
    let scope = (app.target_scope != crate::scope::TargetScope::default()).then(|| app.target_scope.clone());
    std::thread::spawn(move || {
        let mut found = Vec::new();
        store.for_each(|e| found.extend(scan::passive_audit_entry_with_scripts(&e, &scripts, scope.as_ref())));
        let findings = scan::consolidate(found);
        let _ = tx.send(Job::ScanDone { task: id, findings });
    });
}

/// Start a scan task: optional crawl of same-site links within the crawl limits,
/// passive checks on every page, then a benign marker check on the start page.
pub fn start_scan(app: &mut App, url: String, crawl: bool) {
    start_scan_of(app, url, crawl, None, None);
}

/// "Scan this request": audit a captured request as it is -- its method, headers and body --
/// without crawling from it. The scan shows on the Dashboard like any other.
pub fn scan_request(app: &mut App, url: &str, raw: &str) {
    let base = crate::insertion::BaseRequest::from_raw(url, raw);
    start_scan_of(app, url.to_string(), false, Some(base), None);
    app.tab = crate::state::Tab::Dashboard;
    app.dash_sub = 2;
}

/// "Scan this branch": crawl and audit strictly under `branch_url`, preserving any existing
/// scope exclusions (C8).
pub fn scan_branch(app: &mut App, branch_url: &str) {
    let mut branch_scope = crate::scope::TargetScope::default();
    branch_scope.include.push(crate::scope::ScopeRule::new(branch_url));
    branch_scope.exclude = app.target_scope.exclude.clone();
    start_scan_of(app, branch_url.to_string(), true, None, Some(branch_scope));
    app.tab = crate::state::Tab::Dashboard;
    app.dash_sub = 2;
}

/// Open Target > Discovery pre-filled with `branch_url`.
pub fn discover_branch(app: &mut App, branch_url: &str) {
    app.disc_base_url = branch_url.to_string();
    app.tab = crate::state::Tab::Target;
    app.target_sub = 3;
}

/// Import an OpenAPI/Swagger, Postman, HAR, or GraphQL schema JSON file into the project
/// history & site map, returning a human-readable summary.
pub fn import_api_into_history(app: &mut App, path: &std::path::Path, base_override: Option<&str>) -> Result<String, String> {
    let outcome = crate::api_import::import_file(path, crate::api_import::ImportFormat::Auto, base_override)?;
    let count = outcome.requests.len();
    let rec = app.recorder();
    for item in outcome.requests {
        let raw_req = item.base.to_raw();
        let (host, rpath) = http::split_url(&item.base.url);
        let graphql = crate::graphql::operation_label(&raw_req);
        let resp_str = item.response_raw.unwrap_or_default();
        let resp_len = resp_str.len();
        let status = item.response_status.unwrap_or_default();
        let mime = item.response_mime.unwrap_or_default();
        let _ = rec.record(|id| HttpEntry {
            row: EntryRow {
                id,
                tool: "Import".into(),
                method: item.base.method.clone(),
                host,
                path: rpath,
                status,
                length: resp_len,
                mime,
                url: item.base.url.clone(),
                truncated: false,
                time: http::now_ms(),
                elapsed_ms: 0,
                graphql,
                ..Default::default()
            },
            request: raw_req.into(),
            response: resp_str.into(),
        });
    }
    sync_site_map(app);
    let msg = format!("Imported {count} endpoint(s) from {} ({})", path.display(), outcome.format.label());
    crate::proxy::log(&app.proxy.events, msg.clone());
    Ok(msg)
}

fn start_scan_of(
    app: &mut App,
    url: String,
    crawl: bool,
    base: Option<crate::insertion::BaseRequest>,
    scope_override: Option<crate::scope::TargetScope>,
) {
    let task = crate::state::next_task_id();
    // the Stop button and closing the project raise this; so does the crawl time limit
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let pause = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let profile = app.scan_profiles.get(app.active_scan_profile).cloned();
    let profile_note = profile.as_ref().map(|p| format!(" (profile: {})", p.name)).unwrap_or_default();
    app.tasks.push(Task {
        id: task,
        stop: Some(stop.clone()),
        pause: Some(pause.clone()),
        kind: TaskKind::Scan { crawl },
        url: match &base {
            Some(b) => format!("{} {url}", b.method),
            None => url.clone(),
        },
        capturing: false,
        running: true,
        requests: 0,
        findings: Vec::new(),
        log: vec![format!("Started {}{profile_note}", if crawl { "crawl and audit" } else if base.is_some() { "audit of the selected request" } else { "audit" })],
    });
    app.task_sel = app.tasks.len() - 1;
    app.task_sub = 0;
    let (tx, rec) = (app.tx.clone(), app.recorder());
    let opts = app.send_options();
    let (relay, token) = (app.interactor_server.clone(), app.interactor_token.clone());
    let (intensity, depth, max_pages, delay_ms, disabled_checks) = match profile {
        Some(p) => (
            p.intensity,
            p.depth,
            p.max_pages,
            p.delay_ms,
            p.disabled_checks.into_iter().collect::<std::collections::HashSet<_>>(),
        ),
        None => (
            app.settings.scan_intensity,
            app.settings.scan_depth,
            app.settings.scan_max_pages,
            app.settings.scan_delay_ms,
            std::collections::HashSet::new(),
        ),
    };
    let pool = app.settings.pool(1, delay_ms);
    // A branch override or user-configured scope bounds the crawl and probes; an empty default
    // scope leaves the same-origin rule to do the bounding.
    let scope = scope_override
        .or_else(|| (app.target_scope != crate::scope::TargetScope::default()).then(|| app.target_scope.clone()));
    let login = scan::Login {
        username: app.scan_login_user.clone(),
        password: app.scan_login_password.clone(),
        login_url: app.scan_login_url.clone(),
        logged_in_indicator: app.scan_login_in_indicator.clone(),
        logged_out_indicator: app.scan_login_out_indicator.clone(),
    };
    let login = login.is_set().then_some(login);
    let session = app.session.clone();
    let browser_crawl = crawl && app.new_scan_browser_crawl;
    let browser_binary = app.settings.browser_binary.clone();
    let scripts = app.settings.scripts.clone();
    std::thread::spawn(move || {
        let started = std::time::Instant::now();
        // Out-of-band wiring: built here on the worker so the relay key pair is made off the
        // drawing thread. `None` when no Interactor relay is set, which leaves OAST off.
        let oast = scan::ScanInteractor::configure(&relay, &token, &opts);
        let limits = scan::ScanLimits {
            depth,
            max_pages,
            oast_settle: scan::DEFAULT_OAST_SETTLE,
            intensity,
            pool,
            disabled_checks,
            pause: Some(pause),
        };
        // The drawn scan is held to the crawl time limit exactly as before: the sink raises the
        // shared stop flag once the wall clock is passed, and the engine checks it between
        // requests. Each exchange is recorded to history and reported as progress from the one
        // callback, so there is a single scan engine behind both the app and the command line.
        let limit = std::time::Duration::from_secs(rules::CRAWL_MAX_TIME_MIN * 60);
        let stop_clock = stop.clone();
        let mut requests = 0usize;
        let ctx = scan::ScanContext {
            scope: scope.as_ref(),
            login,
            base,
            session: Some(session),
            browser_crawl,
            browser_binary,
            scripts,
            stream_history: true,
            ..Default::default()
        };
        let mut local_to_store: Vec<usize> = Vec::new();
        let mut outcome = scan::run_scan(&url, crawl, limits, oast, &opts, &ctx, &stop, &mut |method, u, request, elapsed, r| {
            let store_id = record_bg_full(&rec, "Scanner", method, u, request.to_string(), elapsed, r);
            local_to_store.push(store_id);
            requests += 1;
            let _ = tx.send(Job::ScanProgress { task, requests, line: format!("{method} {u} — {}", r.status) });
            if started.elapsed() > limit {
                stop_clock.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        });
        for f in &mut outcome.findings {
            f.entry_id = f.entry_id.and_then(|local_id| {
                local_id
                    .checked_sub(1)
                    .and_then(|idx| local_to_store.get(idx).copied())
                    .filter(|&id| id > 0)
            });
        }
        // Anything the run was told to do but could not goes into the task's own log, where the
        // Dashboard shows it beside the progress lines.
        for w in &outcome.warnings {
            let _ = tx.send(Job::ScanProgress { task, requests, line: format!("Warning: {w}") });
        }
        let _ = tx.send(Job::ScanDone { task, findings: outcome.findings });
    });
}

pub use crate::http::{
    HttpTarget, entry_url, host_header, host_header_value, origin_of, parse_headers,
    parse_raw_request, repeater_target, request_method, request_target, set_host_header,
    set_request_method, set_request_target, split_head_body, split_host_port, url_parts,
};
pub use crate::store::record_bg_full;
pub use crate::tooling::tool_context;

/// "Send to Decoder": the text becomes the Decoder's input (a JWT is also loaded into the
/// JWT Inspector, and the Transform view offers to open it).
pub fn send_text_to_decoder(app: &mut App, text: String) {
    use crate::state::{DecBlock, Tab};
    if crate::codec::is_jwt(&text) {
        app.jwt_input = text.trim().to_string();
    }
    app.dec_raw = vec![text.as_bytes().to_vec()];
    app.dec_hex_input = crate::ui_tools::format_hex_bytes(text.as_bytes());
    app.dec_hex_error = None;
    app.dec_blocks = vec![DecBlock { text, hex: false, label: None }];
    app.dec_view = 0;
    app.tab = Tab::Decoder;
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum SendTo {
    Repeater,
    Intruder,
    Sequencer,
    Comparer,
    ComparerRequest,
    Decoder,
    Organizer,
    Scope,
    /// Audit the request with the scanner, as it is ("Scan this request").
    Scanner,
    /// A program the user registered, by its place in `UserSettings::external_tools`. Open
    /// rather than closed, so a tool can be added without the menus knowing what it is.
    External(usize),
}

fn active_fallback_for(app: &App, request: &str) -> Option<HttpTarget> {
    let clean = request.replace('§', "");
    let req_host = host_header(&clean).map(|h| {
        split_host_port(&h)
            .0
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string()
    });
    let mut candidates = Vec::new();
    let int_u = app.int_target.trim();
    if !int_u.is_empty() && int_u != crate::state::DEFAULT_INT_TARGET {
        candidates.push(HttpTarget::parse_or_infer(int_u, b"", None));
    }
    if let Some(tab) = app.repeater_tabs.get(app.active_repeater_tab) {
        let u = tab.url.trim();
        if !u.is_empty() && u != crate::state::DEFAULT_REP_URL {
            candidates.push(HttpTarget::parse_or_infer(u, b"", None));
        }
    }
    if let Some(rh) = &req_host {
        if let Some(matched) = candidates.iter().find(|c| c.host.eq_ignore_ascii_case(rh)) {
            return Some(matched.clone());
        }
    }
    candidates.into_iter().next()
}

fn resolve_request_path(url: &str, request: &str) -> String {
    let clean = request.replace('§', "");
    let (_, _, bar_path) = url_parts(url);
    let target = request_target(&clean).unwrap_or_default();
    if target.starts_with("http://") || target.starts_with("https://") {
        url_parts(&target).2
    } else if target.starts_with('/') {
        target
    } else {
        bar_path
    }
}

/// Resolve the target origin (`scheme://host[:port]`) using [`HttpTarget::parse_or_infer`].
pub fn resolve_target_origin(app: &App, url: &str, request: &str) -> String {
    let fb = active_fallback_for(app, request);
    HttpTarget::parse_or_infer(url, request.as_bytes(), fb.as_ref()).to_url()
}

/// "Send to Intruder": populates the Intruder target and request template from a raw request
/// and switches to the Intruder tab, resolving the target through [`HttpTarget::parse_or_infer`].
pub fn send_to_intruder(app: &mut App, url: &str, request: &str) {
    let fb = active_fallback_for(app, request);
    let target = HttpTarget::parse_or_infer(url, request.as_bytes(), fb.as_ref());
    app.int_target = target.to_url();
    app.int_template = request.to_string();
    // results of the previous attack belong to the previous request
    reset_attack(app);
    app.int_sel = None;
    app.tab = crate::state::Tab::Intruder;
}

/// "Send to Sequencer": populates the Sequencer live-capture request template and target origin,
/// resets any previous token collection, and switches to the Sequencer tab.
pub fn send_to_sequencer(app: &mut App, url: &str, request: &str) {
    app.seq_stop.store(true, std::sync::atomic::Ordering::SeqCst);
    app.seq_run_id = app.seq_run_id.wrapping_add(1);
    app.seq_running = false;
    let fb = active_fallback_for(app, request);
    let target = HttpTarget::parse_or_infer(url, request.as_bytes(), fb.as_ref());
    app.seq_origin = target.to_url();
    app.seq_template = request.to_string();
    app.seq_samples.clear();
    app.seq_analysis = None;
    app.seq_message.clear();
    app.seq_sub = 0;
    app.tab = crate::state::Tab::Sequencer;
}

/// "Send to Organizer": files the request/response in the Organizer's inbox, selects it and
/// switches to Organizer. The inbox is where everything arrives, whichever collection the
/// table happens to be showing -- an item cannot be put straight into a collection the user
/// is not looking at without it seeming to have gone nowhere.
pub fn send_to_organizer(app: &mut App, url: &str, request: &str, response: &str) {
    use crate::state::{OrgItem, OrgStatus, Tab};
    let fb = active_fallback_for(app, request);
    let target = HttpTarget::parse_or_infer(url, request.as_bytes(), fb.as_ref());
    let path = resolve_request_path(url, request);
    let full_url = format!("{}{path}", target.to_url());
    let (host, path) = http::split_url(&full_url);
    let method = request_method(request).unwrap_or_else(|| "GET".to_string());
    let id = crate::organizer::next_item_id(&app.organizer);
    app.organizer.push(OrgItem {
        id,
        collection: crate::organizer::INBOX,
        method,
        host,
        path,
        note: String::new(),
        highlight: None,
        status: OrgStatus::New,
        request: request.to_string(),
        response: response.to_string(),
        url: full_url,
    });
    app.org_collection = crate::organizer::INBOX;
    app.org_sel = Some(id);
    app.tab = Tab::Organizer;
}

/// Full raw HTTP request for an Organizer item (synthesizing a minimal HTTP/1.1 request if
/// loaded from an older project file that only stored method/host/path).
pub fn org_item_request(it: &crate::state::OrgItem) -> String {
    if !it.request.trim().is_empty() {
        return it.request.clone();
    }
    let path = if it.path.is_empty() { "/".to_string() } else { it.path.clone() };
    format!("{} {} HTTP/1.1\nHost: {}\nUser-Agent: {}\nAccept: */*\nConnection: close\n\n", it.method, path, it.host, http::USER_AGENT)
}

/// Target URL for an Organizer item.
pub fn org_item_url(it: &crate::state::OrgItem) -> String {
    if !it.url.trim().is_empty() {
        return it.url.clone();
    }
    format!("http://{}{}", it.host, if it.path.is_empty() { "/" } else { &it.path })
}

/// "Proxy history", "Repeater history"... for labels of items taken from history.
pub fn history_name(e: &EntryRow) -> String {
    format!("{} history", e.tool)
}

/// Turn a recorded entry into a full raw request (Proxy entries already are one), as text for
/// the editors: a body that is not UTF-8 shows its other bytes as U+FFFD.
pub fn raw_request(e: &HttpEntry) -> String {
    let text = e.request.text();
    let first = text.lines().next().unwrap_or("");
    if first.split_whitespace().count() >= 3 {
        return text.into_owned();
    }
    let path = if e.path.is_empty() { "/".to_string() } else { e.path.clone() };
    format!("{} {} HTTP/1.1\nHost: {}\nUser-Agent: {}\nAccept: */*\nConnection: close\n\n", e.method, path, e.host, http::USER_AGENT)
}

/// Compact response fingerprint kept per origin for Site Map soft-404 / fallback deduplication.
#[derive(Clone, Debug)]
pub struct ResponseSample {
    pub status: u16,
    pub length: usize,
    pub mime: String,
    pub body_sample: String,
}

const SITE_MAP_MAX_BASELINES_PER_ORIGIN: usize = 16;
const SITE_MAP_SAMPLE_BYTES: usize = 4096;

/// Extract up to `SITE_MAP_SAMPLE_BYTES` of the HTTP response body (after headers) at a UTF-8 boundary.
fn response_body_sample(raw_response: &str) -> String {
    let body = raw_response
        .split_once("\r\n\r\n")
        .or_else(|| raw_response.split_once("\n\n"))
        .map_or(raw_response, |(_, b)| b);
    if body.len() <= SITE_MAP_SAMPLE_BYTES {
        return body.to_string();
    }
    let mut end = SITE_MAP_SAMPLE_BYTES;
    while end > 0 && !body.is_char_boundary(end) {
        end -= 1;
    }
    body[..end].to_string()
}

fn normalized_mime(mime: &str) -> String {
    mime.split(';').next().unwrap_or("").trim().to_ascii_lowercase()
}

fn record_site_map_baseline(app: &mut App, origin: &str, id: usize, status: u16, length: usize, mime: &str) {
    let min_len = if status == 404 { 32 } else { 128 };
    if length < min_len {
        return;
    }
    let norm_mime = normalized_mime(mime);
    let list = app.site_map_baselines.entry(origin.to_string()).or_default();
    if list.len() >= SITE_MAP_MAX_BASELINES_PER_ORIGIN {
        return;
    }
    let tol_match = list.iter().any(|s| {
        s.status == status
            && s.mime == norm_mime
            && s.length.abs_diff(length) <= (s.length / 20).max(64)
    });
    if tol_match {
        return;
    }
    let Some(entry) = app.history.load(id) else {
        return;
    };
    let body_sample = response_body_sample(&entry.response.text());
    if body_sample.len() < min_len {
        return;
    }
    list.push(ResponseSample { status, length, mime: norm_mime, body_sample });
}

/// Returns `true` when a previously unseen path returns a response nearly identical (status,
/// MIME, length, and >=94% body similarity) to an earlier baseline response on the same origin.
fn is_duplicate_fallback_response(app: &App, origin: &str, id: usize, status: u16, length: usize, mime: &str) -> bool {
    let min_len = if status == 404 { 32 } else { 128 };
    if length < min_len {
        return false;
    }
    let Some(samples) = app.site_map_baselines.get(origin) else {
        return false;
    };
    let norm_mime = normalized_mime(mime);
    let candidates: Vec<&ResponseSample> = samples
        .iter()
        .filter(|s| {
            s.status == status
                && s.mime == norm_mime
                && s.length.abs_diff(length) <= (s.length / 20).max(64)
        })
        .collect();
    if candidates.is_empty() {
        return false;
    }
    let Some(entry) = app.history.load(id) else {
        return false;
    };
    let cand_body = response_body_sample(&entry.response.text());
    if cand_body.len() < min_len {
        return false;
    }
    candidates
        .iter()
        .any(|s| crate::checks::active::body_similarity(&s.body_sample, &cand_body) >= 0.94)
}

/// File any history entries recorded since the last call into `app.site_map`. Runs on the UI
/// thread (background threads record straight into the shared history, which has no `App`), so
/// it works incrementally from a cursor; a shrunken history (a project load or clear) rebuilds
/// the map from scratch.
pub fn sync_site_map(app: &mut App) {
    struct SyncRow {
        url: String,
        id: usize,
        method: String,
        status: String,
        status_code: Option<u16>,
        length: usize,
        mime: String,
    }
    let (rebuild, min_id, snapshot) = {
        let hist = app.history.rows();
        let first_id = hist.front().map(|e| e.id).unwrap_or(0);
        let last_id = hist.back().map(|e| e.id).unwrap_or(0);
        // `site_map_cursor` tracks the last indexed HttpEntry::id so ring-buffer eviction
        // (where `hist.len()` stays constant) still indexes newly arriving entries, while a
        // project reset/load (cursor == 0 or last_id < cursor) triggers a clean rebuild.
        let rebuild = app.site_map_cursor == 0 || last_id < app.site_map_cursor;
        let to_row = |e: &std::sync::Arc<http::EntryRow>| SyncRow {
            url: entry_url(e),
            id: e.id,
            method: e.method.clone(),
            status: e.status.clone(),
            status_code: e.status_code(),
            length: e.length,
            mime: e.mime.clone(),
        };
        let snap: Vec<SyncRow> = if rebuild {
            hist.iter().map(to_row).collect()
        } else if last_id > app.site_map_cursor {
            // ids are strictly monotonic, so binary search directly to the first unseen entry
            let start = hist.partition_point(|e| e.id <= app.site_map_cursor);
            hist.range(start..).map(to_row).collect()
        } else {
            Vec::new()
        };
        app.site_map_cursor = last_id;
        (rebuild, first_id, snap)
    };
    if rebuild {
        app.site_map = crate::target::SiteMap::default();
        app.site_map_baselines.clear();
    } else if min_id > 1 {
        app.site_map.prune_before(min_id);
    }
    for row in snapshot {
        let origin = crate::target::origin_for(&row.url);
        let node_url = crate::target::node_url_for(&row.url);
        let is_root = node_url == origin;
        let already_known = app.site_map.contains_url(&row.url);
        if !is_root && !already_known {
            if let Some(code) = row.status_code {
                if is_duplicate_fallback_response(app, &origin, row.id, code, row.length, &row.mime) {
                    continue;
                }
            }
        }
        app.site_map.insert_url(&row.url, row.id, &row.method, Some(&row.status));
        if let Some(code) = row.status_code {
            record_site_map_baseline(app, &origin, row.id, code, row.length, &row.mime);
        }
    }
}

/// A recorded entry as a runnable `curl` command (for "Copy as cURL").
pub fn entry_as_curl(e: &HttpEntry) -> String {
    crate::export::to_curl(&raw_request(e), &origin_of(&entry_url(e)))
}

pub fn send_to(app: &mut App, e: &HttpEntry, to: SendTo) {
    use crate::state::Tab;
    match to {
        SendTo::Repeater => send_to_repeater(app, &e.method, &entry_url(e), &raw_request(e)),
        SendTo::Intruder => send_to_intruder(app, &entry_url(e), &raw_request(e)),
        SendTo::Sequencer => send_to_sequencer(app, &entry_url(e), &raw_request(e)),
        SendTo::Comparer => {
            crate::ui_comparer::add(app, format!("{} #{} (Response)", history_name(e), e.id), e.response.bytes());
            app.tab = Tab::Comparer;
        }
        SendTo::ComparerRequest => {
            crate::ui_comparer::add(app, format!("{} #{} (Request)", history_name(e), e.id), raw_request(e).as_bytes());
            app.tab = Tab::Comparer;
        }
        SendTo::Decoder => {
            let text = if !e.request.text().trim().is_empty() { raw_request(e) } else { e.response.text().into_owned() };
            send_text_to_decoder(app, text);
        }
        SendTo::Organizer => {
            send_to_organizer(app, &entry_url(e), &raw_request(e), &e.response.text());
            if let Some(last) = app.organizer.last_mut() {
                last.highlight = e.highlight;
                last.note = e.note_summary();
            }
        }
        SendTo::Scope => app.target_scope.add(&scope_prefix(e)),
        SendTo::Scanner => scan_request(app, &entry_url(e), &raw_request(e)),
        SendTo::External(i) => run_external_tool(app, i, &entry_url(e), &raw_request(e), &e.response.text()),
    }
}

/// Send a message held as text, rather than as a stored entry, to one destination.
///
/// The context menus work from the request and response in front of the user, which may be
/// an edit nobody has sent yet and so has no entry in the store. Only the destinations those
/// menus offer are handled here.
pub fn send_message_to(app: &mut App, to: SendTo, url: &str, request: &str, response: &str) {
    match to {
        SendTo::External(i) => run_external_tool(app, i, url, request, response),
        SendTo::Repeater => {
            let method = request_method(request).unwrap_or_else(|| "GET".to_string());
            send_to_repeater(app, &method, url, request);
        }
        SendTo::Intruder => send_to_intruder(app, url, request),
        SendTo::Sequencer => send_to_sequencer(app, url, request),
        SendTo::Organizer => send_to_organizer(app, url, request, response),
        SendTo::Decoder => send_text_to_decoder(app, request.to_string()),
        SendTo::Scanner => scan_request(app, &repeater_target(request, url), request),
        // the rest need an entry of their own, and the menus route them directly
        SendTo::Comparer | SendTo::ComparerRequest | SendTo::Scope => {}
    }
}

/// Active ForgeProxy HTTP listener URL (e.g. `http://127.0.0.1:8080`) when running.
pub fn active_proxy_url(app: &App) -> Option<String> {
    if !app.proxy.running.load(std::sync::atomic::Ordering::SeqCst) {
        return None;
    }
    let raw_host = app.proxy_host.trim();
    let host = match raw_host {
        "" | "0.0.0.0" => "127.0.0.1".to_string(),
        "::" => "[::1]".to_string(),
        h if h.contains(':') && !h.starts_with('[') => format!("[{h}]"),
        h => h.to_string(),
    };
    let port: u16 = app
        .proxy_port
        .trim()
        .parse()
        .unwrap_or(crate::rules::PROXY_PORT);
    Some(format!("http://{host}:{port}"))
}

/// Path to ForgeProxy's CA certificate PEM when available.
pub fn ca_cert_path(app: &App) -> Option<String> {
    let cert_path = crate::ca::config_dir().join(crate::ca::CERT_FILE);
    if app.ca.is_some() || cert_path.is_file() {
        Some(cert_path.to_string_lossy().into_owned())
    } else {
        None
    }
}

/// Populate global workbench fields (`proxy_url`, `ca_cert_path`) on `ctx`.
pub fn enrich_tool_context(app: &App, ctx: &mut crate::tooling::ToolContext) {
    ctx.proxy_url = active_proxy_url(app).unwrap_or_default();
    ctx.ca_cert_path = ca_cert_path(app).unwrap_or_default();
}

/// Dispatch an `ExternalTool` (saved or temporary Quick-Launch copy) with an already-enriched
/// `ToolContext` to either the integrated console or the native system terminal.
pub fn dispatch_tool_with_context(
    app: &mut App,
    tool: &crate::tooling::ExternalTool,
    ctx: &crate::tooling::ToolContext,
) {
    match tool.launch_mode {
        crate::tooling::ToolLaunchMode::Console => {
            if let Err(e) = crate::tooling::tokenize_strict(&tool.args) {
                let msg = format!("Error: {e}");
                app.automation_msg = msg.clone();
                app.toast(crate::theme::NoticeKind::Warning, msg);
                return;
            }
            let id = crate::tooling::run_tracked(tool, ctx, &app.runs, &app.event_log);
            app.automation_run_sel = Some(id);
            app.toast(
                crate::theme::NoticeKind::Info,
                format!("Running {} in Automation", tool.display_name()),
            );
        }
        crate::tooling::ToolLaunchMode::Terminal => {
            match crate::tooling::launch_in_system_terminal(tool, ctx, &app.runs, &app.event_log) {
                Ok(id) => {
                    app.automation_run_sel = Some(id);
                    app.toast(
                        crate::theme::NoticeKind::Info,
                        format!("Launched {} in system terminal", tool.display_name()),
                    );
                }
                Err(err) => {
                    app.automation_msg = err.clone();
                    app.toast(crate::theme::NoticeKind::Warning, err);
                }
            }
        }
    }
}

/// Launch a registered external tool with a prepared `ToolContext`.
/// Opens the Quick-Launch modal when `force_modal || tool.edit_before_run`; otherwise
/// dispatches immediately honoring `tool.launch_mode`.
pub fn launch_external_tool(
    app: &mut App,
    index: usize,
    mut ctx: crate::tooling::ToolContext,
    force_modal: bool,
) {
    let Some(tool) = app
        .settings
        .external_tools
        .get(index)
        .filter(|t| t.is_runnable())
        .cloned()
    else {
        return;
    };
    enrich_tool_context(app, &mut ctx);
    if force_modal || tool.edit_before_run {
        app.quick_launch = Some(crate::ui_automation::QuickLaunchState::from_tool(
            index, &tool, ctx,
        ));
    } else {
        dispatch_tool_with_context(app, &tool, &ctx);
    }
}

/// Open a zero-config interactive native terminal pre-populated with ForgeProxy context variables.
pub fn open_in_terminal(app: &mut App, mut ctx: crate::tooling::ToolContext) {
    enrich_tool_context(app, &mut ctx);
    match crate::tooling::open_interactive_terminal(&ctx, &app.event_log) {
        Ok(term) => {
            app.toast(
                crate::theme::NoticeKind::Info,
                format!("Opened interactive terminal ({term})"),
            );
        }
        Err(err) => {
            app.toast(crate::theme::NoticeKind::Warning, err);
        }
    }
}

/// Build a minimal synthetic `GET` HTTP/1.1 request for a URL (e.g. from console selection).
pub fn synthetic_get_request(url: &str) -> String {
    let (host, path) = crate::http::split_url(url);
    let path = if path.is_empty() { "/" } else { path.as_str() };
    format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ForgeProxy\r\nAccept: */*\r\n\r\n")
}

/// Resolve `(method, full_url, raw_request, raw_response)` for a finding, resolving
/// `entry_id` from `app.history` when `finding.request`/`finding.response` are empty and falling
/// back to a synthetic `GET` request only when no captured exchange is available.
pub fn finding_request_context(
    app: &App,
    finding: &crate::scan::Finding,
    task_idx: Option<usize>,
) -> (String, String, String, String) {
    let has_req = !finding.request.trim().is_empty();
    let has_resp = !finding.response.trim().is_empty();
    let linked = if !has_req || !has_resp {
        finding.entry_id.and_then(|id| app.history.load(id))
    } else {
        None
    };

    let path = if finding.path.is_empty() {
        "/"
    } else {
        finding.path.as_str()
    };
    let full_url = if !has_req {
        if let Some(ref e) = linked {
            let u = entry_url(e);
            if !u.is_empty() {
                u
            } else {
                finding_fallback_url(app, finding, task_idx, path, None)
            }
        } else {
            finding_fallback_url(app, finding, task_idx, path, None)
        }
    } else {
        finding_fallback_url(app, finding, task_idx, path, linked.as_deref())
    };

    let raw_request = if has_req {
        finding.request.clone()
    } else if let Some(ref e) = linked {
        raw_request(e)
    } else {
        synthetic_get_request(&full_url)
    };
    let method = if has_req {
        request_method(&finding.request).unwrap_or_else(|| "GET".to_string())
    } else if let Some(ref e) = linked {
        request_method(&raw_request)
            .or_else(|| (!e.method.is_empty()).then(|| e.method.clone()))
            .unwrap_or_else(|| "GET".to_string())
    } else {
        "GET".to_string()
    };
    let raw_response = if has_resp {
        finding.response.clone()
    } else if let Some(ref e) = linked {
        e.response.text().into_owned()
    } else {
        String::new()
    };
    (method, full_url, raw_request, raw_response)
}

fn finding_fallback_url(
    app: &App,
    finding: &crate::scan::Finding,
    task_idx: Option<usize>,
    path: &str,
    linked: Option<&HttpEntry>,
) -> String {
    if finding.host.starts_with("http://") || finding.host.starts_with("https://") {
        if finding.host.ends_with('/') && path.starts_with('/') {
            format!("{}{}", finding.host.trim_end_matches('/'), path)
        } else {
            format!("{}{}", finding.host, path)
        }
    } else {
        let linked_scheme = linked.and_then(|e| {
            if e.url.starts_with("http://") {
                Some("http")
            } else if e.url.starts_with("https://") {
                Some("https")
            } else {
                None
            }
        });
        let scheme = (!finding.scheme.trim().is_empty())
            .then_some(finding.scheme.trim())
            .or(linked_scheme)
            .or_else(|| {
                task_idx
                    .and_then(|ti| app.tasks.get(ti))
                    .filter(|t| t.url.starts_with("http://"))
                    .map(|_| "http")
            })
            .unwrap_or("https");
        if path.starts_with('/') {
            format!("{scheme}://{}{}", finding.host, path)
        } else {
            format!("{scheme}://{}/{}", finding.host, path)
        }
    }
}

/// Jump to `Proxy > HTTP history` and select/scroll to `entry_id`, clearing any active tool or
/// message filter that would hide that row.
pub fn open_in_http_history(app: &mut App, entry_id: usize) {
    app.tab = crate::state::Tab::Proxy;
    app.proxy_sub = 1;
    app.history_sel = Some(entry_id);
    app.history_scroll_to = Some(entry_id);
    if let Some(row) = app.history.row(entry_id) {
        if app.history_tool_filter.as_deref().is_some_and(|t| t != row.tool) {
            app.history_tool_filter = None;
        }
        let no_msg_filters = app.history_filter.search_term.trim().is_empty()
            && app.history_filter.expression.trim().is_empty();
        let visible = no_msg_filters
            && app.history_filter.matches(
                &row,
                &app.target_scope,
                &app.skip_extensions,
                &crate::history::FilterHits::default(),
            );
        if !visible {
            app.history_filter.reset_filter();
            app.history_filter.hide_static_assets = false;
            app.history_filter.hide_browser_noise = false;
        }
    }
}

/// Hand one message to a registered program, dispatching to the integrated console or the
/// user's native system terminal according to `tool.launch_mode`.
///
/// The run is recorded like any other, so a program started from a "Send to" menu appears in
/// the Automation tab's history with its output beside it, rather than only a line in the
/// event log saying how it ended.
pub fn run_external_tool(app: &mut App, index: usize, url: &str, request: &str, response: &str) {
    let ctx = tool_context(url, request, response);
    launch_external_tool(app, index, ctx, false);
}

/// The message the Automation tab's target address stands for: the exchange it was picked
/// from, or the most recent recorded one for the same address, or the address alone.
pub fn automation_context(app: &App) -> crate::tooling::ToolContext {
    let url = app.automation_target.trim().to_string();
    let picked = app.automation_source.filter(|id| app.history.row(*id).is_some());
    let id = picked.or_else(|| {
        (!url.is_empty()).then(|| app.history.rows().iter().rev().find(|e| entry_url(e) == url).map(|e| e.id)).flatten()
    });
    let mut ctx = match id.and_then(|id| app.history.load(id)) {
        Some(e) => {
            let target = if url.is_empty() { entry_url(&e) } else { url };
            tool_context(&target, &raw_request(&e), &e.response.text())
        }
        None => tool_context(&url, "", ""),
    };
    enrich_tool_context(app, &mut ctx);
    ctx
}

/// Start whatever the Automation tab has selected, on the address in its target bar,
/// dispatching to Console or system terminal based on `tool.launch_mode`.
pub fn run_automation_selection(app: &mut App) {
    let ctx = automation_context(app);
    if ctx.url.is_empty() {
        app.automation_msg = "Give a target address before running anything.".into();
        return;
    }
    let started = match app.automation_sel {
        crate::ui_automation::AutomationSel::Program(i) => {
            match app.settings.external_tools.get(i).filter(|t| t.is_runnable()) {
                Some(tool) => match tool.launch_mode {
                    crate::tooling::ToolLaunchMode::Console => {
                        if let Err(e) = crate::tooling::tokenize_strict(&tool.args) {
                            app.automation_msg = format!("Error: {e}");
                            None
                        } else {
                            let id = crate::tooling::run_tracked(tool, &ctx, &app.runs, &app.event_log);
                            app.automation_msg = format!("Running {}.", tool.display_name());
                            Some(id)
                        }
                    }
                    crate::tooling::ToolLaunchMode::Terminal => {
                        match crate::tooling::launch_in_system_terminal(tool, &ctx, &app.runs, &app.event_log) {
                            Ok(id) => {
                                app.automation_msg = format!("Launched {} in system terminal.", tool.display_name());
                                Some(id)
                            }
                            Err(err) => {
                                app.automation_msg = err;
                                None
                            }
                        }
                    }
                },
                None => {
                    app.automation_msg = "This program needs a menu label and an executable before it can run.".into();
                    None
                }
            }
        }
        crate::ui_automation::AutomationSel::None => {
            app.automation_msg = "Choose a program on the left.".into();
            None
        }
    };
    if let Some(id) = started {
        // the run that was just started is the one worth looking at
        app.automation_run_sel = Some(id);
    }
}

/// Start a recorded run again, on the message it was started on the first time.
pub fn rerun_automation(app: &mut App, id: u64) {
    let Some(run) = app.runs.get(id) else { return };
    let ctx = run.context.clone();
    let started = match &run.origin {
        crate::tooling::RunOrigin::Program(name) => {
            match app.settings.external_tools.iter().find(|t| t.name.trim() == name && t.is_runnable()) {
                Some(tool) => Some(crate::tooling::run_tracked(tool, &ctx, &app.runs, &app.event_log)),
                None => {
                    app.automation_msg = format!("There is no registered program called \"{name}\" any more.");
                    None
                }
            }
        }
    };
    if let Some(id) = started {
        app.automation_run_sel = Some(id);
    }
}

/// Take findings reported by a program into the issue store, through the same consolidation
/// the audit engine uses: a repeat of one already there is merged rather than listed twice.
pub fn take_in_findings(app: &mut App, incoming: Vec<crate::scan::Finding>) -> usize {
    let before = app.findings.len();
    app.findings = crate::scan::merge_findings(&app.findings, incoming);
    // Preserve prior triage from scan tasks if an external import introduces a matching key.
    let task_prior: std::collections::HashMap<crate::scan::FindingKey, crate::scan::Finding> = app
        .tasks
        .iter()
        .flat_map(|t| t.findings.iter())
        .filter(|f| {
            f.is_false_positive()
                || f.severity_override.is_some()
                || f.status != crate::scan::FindingStatus::New
                || !f.notes.trim().is_empty()
        })
        .map(|f| (f.dedup_key(), f.clone()))
        .collect();
    for f in &mut app.findings {
        if let Some(prev) = task_prior.get(&f.dedup_key()) {
            let has_local_triage = f.is_false_positive()
                || f.severity_override.is_some()
                || f.status != crate::scan::FindingStatus::New
                || !f.notes.trim().is_empty();
            if !has_local_triage {
                if f.original_severity.is_none() {
                    f.original_severity = prev.original_severity;
                }
                f.status = prev.status;
                f.notes = prev.notes.clone();
                f.severity_override = prev.severity_override;
                if prev.is_false_positive() {
                    f.severity = crate::scan::Severity::FalsePositive;
                    f.status = crate::scan::FindingStatus::FalsePositive;
                } else if let Some(ov) = prev.severity_override {
                    f.severity = ov;
                }
            }
        }
    }
    app.bump_findings_rev();
    app.findings.len().saturating_sub(before)
}

/// Move findings parsed by background runs into the issue store, once a frame.
///
/// A worker thread cannot reach the store, so it leaves what it parsed on the run record and
/// this takes it from there -- which is also where the imported count on the run comes from.
pub fn drain_tool_findings(app: &mut App) {
    for (id, findings) in app.runs.take_findings() {
        let mut seen: std::collections::HashSet<_> =
            app.findings.iter().map(|f| f.dedup_key()).collect();
        let lines: Vec<String> = findings
            .iter()
            .map(|f| {
                let tag = if seen.insert(f.dedup_key()) {
                    "new"
                } else {
                    "merged"
                };
                format!(
                    "[{tag}] [{}] {} — {}{}",
                    f.severity.label(),
                    f.name,
                    f.host,
                    f.path
                )
            })
            .collect();
        let added = take_in_findings(app, findings);
        app.runs.record_imported(id, added, lines);
    }
    for run in app.runs.take_finished_unpersisted() {
        let _ = app.history.insert_tool_run(&run);
    }
}

/// The scope prefix for an entry: its origin ("https://host:port/").
pub fn scope_prefix(e: &EntryRow) -> String {
    origin_of(&entry_url(e)) + "/"
}

/// Sequencer live capture: send the chosen request repeatedly with the configured number of
/// threads (ProjectDefaults: 5) and collect a token from each response.
///
/// Every request is recorded in the traffic store under the Sequencer's own name, whatever
/// came of it: the ones a token was read from, the ones that answered with something the
/// token is not in (a 404, a response without the header being read), and the ones whose
/// connection failed. A capture stopped part way through keeps everything it sent up to then.
pub fn start_sequencer(app: &mut App) {
    if app.seq_template.trim().is_empty() {
        return;
    }
    // Signal any prior workers to stop and allocate a fresh stop flag + run generation so
    // stopping and quickly restarting can never mix old and new capture results.
    app.seq_stop.store(true, std::sync::atomic::Ordering::SeqCst);
    app.seq_run_id = app.seq_run_id.wrapping_add(1);
    let run = app.seq_run_id;
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    app.seq_stop = stop.clone();
    app.seq_running = true;
    app.seq_message.clear();
    let (method, path, headers, body) = parse_raw_request(&app.seq_template);
    let url = if path.starts_with("http://") || path.starts_with("https://") {
        path
    } else {
        let origin = app.seq_origin.trim_end_matches('/');
        let rel = if path.is_empty() {
            "/".to_string()
        } else if path.starts_with('/') {
            path
        } else {
            format!("/{path}")
        };
        format!("{origin}{rel}")
    };
    let location = app.seq_location.clone();
    let target = app.seq_target_samples.max(1).min(crate::sequencer::MAX_TOKENS);
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(app.seq_samples.len()));
    let done = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let threads = app.sequencer_threads.max(1);
    let opts = app.send_options();
    // the request as the user wrote it, which is what was parsed and sent: recorded verbatim,
    // as Repeater records its own
    let raw = app.seq_template.clone();
    for _ in 0..threads {
        let (tx, stop, count, done) = (app.tx.clone(), stop.clone(), count.clone(), done.clone());
        let (method, url, headers, body, location) = (method.clone(), url.clone(), headers.clone(), body.clone(), location.clone());
        let (rec, raw) = (app.recorder(), raw.clone());
        let opts = opts.clone();
        std::thread::spawn(move || {
            let agent = http::agent_for_url(false, &opts, &url);
            // a few responses in a row without a token (a rate limit, a blip) are waited out;
            // only a run of them means the request no longer yields one
            const MAX_MISSES: u32 = 5;
            let mut misses = 0u32;
            while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                // Atomically reserve a sample slot before sending so concurrent workers
                // never overshoot `target`. Released below if the response yields no token.
                let reserved = loop {
                    let cur = count.load(std::sync::atomic::Ordering::SeqCst);
                    if cur >= target {
                        break false;
                    }
                    if count
                        .compare_exchange_weak(
                            cur,
                            cur + 1,
                            std::sync::atomic::Ordering::SeqCst,
                            std::sync::atomic::Ordering::SeqCst,
                        )
                        .is_ok()
                    {
                        break true;
                    }
                };
                if !reserved {
                    break;
                }
                let sent_at = std::time::Instant::now();
                let r = match &agent {
                    Ok(a) => http::send_with(a, &method, &url, &headers, &body, true, &opts),
                    Err(_) => http::send(&method, &url, &headers, &body, false, true, &opts),
                };
                // recorded before the token is looked for, so a response the token is not in
                // is in Logger all the same -- that is the one the user needs to read
                let _ = record_bg_full(&rec, "Sequencer", &method, &url, raw.clone(), sent_at.elapsed(), &r);
                let full = r.raw_response();
                match crate::sequencer::extract_token(&location, &full) {
                    Some(t) => {
                        misses = 0;
                        let _ = tx.send(Job::SeqToken(run, t));
                    }
                    None => {
                        count.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                        misses += 1;
                        if misses >= MAX_MISSES {
                            let _ = tx.send(Job::SeqMiss(run, r.status.clone()));
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(200 * u64::from(misses)));
                    }
                }
            }
            if done.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1 == threads {
                let _ = tx.send(Job::SeqDone(run));
            }
        });
    }
}

/// The session payloads are being handed out under, started if there is none yet or if the
/// relay has been changed since. Only the identifiers are made here, which is quick; the key
/// pair that goes with them is generated in the background by [`register_interactor`],
/// because that is not.
pub fn interactor_session(app: &mut App) -> &mut crate::interactor::OastSession {
    let server = app.interactor_server.trim().to_string();
    let candidates = crate::interactor::candidate_servers(&server);
    let matches = app.interactor_session.as_ref().is_some_and(|s| {
        let sh = crate::interactor::server_host(&s.server);
        candidates.iter().any(|c| crate::interactor::server_host(c) == sh)
    });
    if !matches {
        let first = candidates.into_iter().next().unwrap_or(server);
        app.interactor_session = Some(crate::interactor::OastSession::begin(&first));
        app.interactor_registering = false;
    }
    app.interactor_session.as_mut().expect("a session was just put there")
}

/// Politely deregister a previously registered Interactsh session in the background.
pub fn deregister_interactor_bg(app: &App, session: Option<crate::interactor::OastSession>) {
    let Some(session) = session.filter(|s| s.registered) else {
        return;
    };
    let (token, opts) = (app.interactor_token.clone(), app.send_options());
    std::thread::spawn(move || {
        let _ = crate::interactor::deregister(&session, &token, &opts);
    });
}

/// Register the current session with its relay (or the first reachable fallback relay),
/// off the drawing thread. Does nothing for a session that is already registered, or while
/// one is being registered.
pub fn register_interactor(app: &mut App) {
    if app.interactor_registering || app.interactor_server.trim().is_empty() {
        return;
    }
    let session = interactor_session(app).clone();
    if session.registered {
        return;
    }
    app.interactor_registering = true;
    let (tx, server_list, token, opts) = (
        app.tx.clone(),
        app.interactor_server.trim().to_string(),
        app.interactor_token.clone(),
        app.send_options(),
    );
    std::thread::spawn(move || {
        let res = crate::interactor::register_first_available(Some(session), &server_list, &token, &opts).map(|(s, _)| s);
        let _ = tx.send(Job::InteractorSession(res));
    });
}

/// Dispatch a background Interactor poll via `Job::InteractorPoll`: it registers a session if
/// there is none, collects what has come in, and registers again if the relay has forgotten
/// the one it had. None of it is recorded in the traffic store -- polling is this app talking
/// to its own relay, not traffic to a target.
pub fn poll_interactor(app: &mut App) {
    let server = app.interactor_server.trim().to_string();
    if server.is_empty() {
        app.interactor_msg = "Enter an Interactor server address first.".into();
        return;
    }
    if app.interactor_polling {
        return;
    }
    app.interactor_polling = true;
    app.interactor_msg = format!("Polling {server}…");
    let payloads = app.interactor_payloads.clone();
    let session = app.interactor_session.clone();
    let token = app.interactor_token.clone();
    let opts = app.send_options();
    let tx = app.tx.clone();
    std::thread::spawn(move || {
        let res = crate::interactor::run_poll(session, &server, &token, &payloads, &opts);
        let _ = tx.send(Job::InteractorPoll(res));
    });
}


/// Drive the Interactor poll timer. Called once a frame from the Interactor tab, so the
/// timer only runs while that tab is on screen: it starts a poll off the drawing thread once
/// the interval has passed, and asks for the frame that will start the next one, so polling
/// goes on without the user touching anything.
///
/// A failed poll or registration switches `interactor_auto_poll` off where the failure is
/// reported, so a relay that has gone away is asked once and not every ten seconds.
pub fn interactor_auto_poll_tick(app: &mut App, ctx: &eframe::egui::Context) {
    if !app.interactor_auto_poll {
        app.interactor_last_poll = None;
        return;
    }
    if app.interactor_server.trim().is_empty() {
        // there is nothing to poll, and asking every ten seconds would say so every ten
        // seconds: say it once and stop the timer
        app.interactor_auto_poll = false;
        app.interactor_last_poll = None;
        app.interactor_msg = "Enter an Interactor server address first.".into();
        return;
    }
    // Settings > Interactor: how long to wait between polls
    let every = Duration::from_secs(app.settings.interactor_poll_secs.max(1));
    let due = app.interactor_last_poll.is_none_or(|t| t.elapsed() >= every);
    if due && !app.interactor_polling {
        app.interactor_last_poll = Some(std::time::Instant::now());
        poll_interactor(app);
    }
    // a poll in flight already keeps the frames coming; this is for the wait between them
    ctx.request_repaint_after(every);
}

/// The address an out-of-band interaction stands for, as the rest of the app reads one: the
/// payload's hostname, over the scheme the interaction came in on. Empty when the relay named
/// neither a payload nor an identifier.
pub fn interactor_interaction_url(hit: &crate::interactor::InteractorInteraction) -> String {
    let host = match hit.payload.trim() {
        "" => hit.unique_id.trim(),
        payload => payload,
    };
    if host.is_empty() {
        return String::new();
    }
    let scheme = match crate::interactor::normalize_protocol(&hit.interaction_type).as_str() {
        "HTTPS" | "FTPS" | "SMTPS" => "https",
        _ => "http",
    };
    format!("{scheme}://{host}/")
}

/// Open the transcript a relay captured in the Repeater, to be sent again by hand.
pub fn send_interactor_to_repeater(app: &mut App, hit: &crate::interactor::InteractorInteraction) {
    let url = interactor_interaction_url(hit);
    let method = request_method(&hit.raw_request).unwrap_or_else(|| "GET".to_string());
    send_to_repeater(app, &method, &url, &hit.raw_request);
}

/// Keep the transcript a relay captured in the Organizer, with whatever was answered.
pub fn send_interactor_to_organizer(app: &mut App, hit: &crate::interactor::InteractorInteraction) {
    let url = interactor_interaction_url(hit);
    send_to_organizer(app, &url, &hit.raw_request, &hit.raw_response);
}

/// Open what the interaction carried in the Decoder: the transcript when there is one, and the
/// payload that fired otherwise -- a lookup carries no message, but its hostname is the thing
/// worth taking apart.
pub fn send_interactor_to_decoder(app: &mut App, hit: &crate::interactor::InteractorInteraction) {
    let text = match hit.raw_request.trim().is_empty() {
        false => hit.raw_request.clone(),
        true => hit.payload.clone(),
    };
    send_text_to_decoder(app, text);
}

/// Install the bundled offline manual locally and open it in the default web browser.
pub fn open_docs(app: &mut App) {
    open_docs_with(app, forgeproxy_manual::open_url);
}

/// Open a specific bundled offline manual page (by slug, e.g. `"scripting"`) in the default browser.
pub fn open_docs_page(app: &mut App, slug: &str) {
    open_docs_page_with(app, Some(slug), forgeproxy_manual::open_url);
}

pub(crate) fn open_docs_with(app: &mut App, launch: impl FnOnce(&str) -> std::io::Result<()>) {
    open_docs_page_with(app, None, launch);
}

pub(crate) fn open_docs_page_with(
    app: &mut App,
    slug: Option<&str>,
    launch: impl FnOnce(&str) -> std::io::Result<()>,
) {
    match forgeproxy_manual::open_with(slug, launch) {
        Ok(_) => app.toast(crate::theme::NoticeKind::Info, "Documentation opened in your browser"),
        Err(msg) => app.toast(crate::theme::NoticeKind::Warning, msg),
    }
}


#[cfg(test)]
mod tests;
