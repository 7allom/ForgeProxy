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
    rec: http::Recorder,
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
    tab.url = repeater_target(&tab.request, &tab.url);
    let tab_id = tab.id;
    let gen = tab.send_gen;
    let raw_request = tab.request.clone();
    let tab_url = tab.url.clone();
    let http_version = tab.http_version;
    let (rep_host, _) = http::split_url(&tab_url);
    let rep_in_scope = app.proxy.scope.lock().unwrap_or_else(|e| e.into_inner()).is_in_scope(&tab_url);
    let resolved_rules = rewrite::resolve(&app.mr_rules, &app.settings.external_tools);
    let scoped_rules = rewrite::filter_for_target(&resolved_rules, &rep_host, rep_in_scope);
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
        let should_retry = match session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .on_response(crate::session::SessionTool::Repeater, &url, &r, sent_gen, &opts)
        {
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
        req_sent
    } else {
        let first_line = req_sent.lines().next().unwrap_or("GET / HTTP/1.1").trim_end_matches('\r');
        let mut wire = String::from(first_line);
        if !hv.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
            if let Some(host) = host_header(&req_sent) {
                wire.push_str("\nHost: ");
                wire.push_str(&host);
            }
        }
        for (k, v) in &hv {
            wire.push('\n');
            wire.push_str(k);
            wire.push_str(": ");
            wire.push_str(v);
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
pub fn send_ws_to_replay(app: &mut App, host: &str, path: &str, payload: &str, binary: bool) {
    let scheme = if host.ends_with(":80") { "ws" } else { "wss" };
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

/// Non-empty payload lines.
pub fn payload_lines(s: &str) -> Vec<String> {
    s.lines().filter(|l| !l.trim().is_empty()).map(|l| l.to_string()).collect()
}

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
            let agent = http::agent(false, &opts);
            let r = pool.send(&stop, || match &agent {
                Ok(a) => http::send_with_limit(a, &method, &full, &headers, &body, true, opts.max_body),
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
                let agent = http::agent(false, &opts);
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
                        Ok(a) => http::send_with_limit(a, &method, &full, &headers, &body, true, opts.max_body),
                        Err(_) => http::send(&method, &full, &headers, &body, false, true, &opts),
                    });
                    if session_active && !stop.load(std::sync::atomic::Ordering::SeqCst) {
                        let should_retry = match session
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .on_response(crate::session::SessionTool::Intruder, &full, &r, sent_gen, &opts)
                        {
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
                                Ok(a) => http::send_with_limit(a, &method, &full, &headers, &body, true, opts.max_body),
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
}

/// "Scan this branch": crawl and audit strictly under `branch_url`, preserving any existing
/// scope exclusions (C8).
pub fn scan_branch(app: &mut App, branch_url: &str) {
    let mut branch_scope = crate::scope::TargetScope::default();
    branch_scope.include.push(crate::scope::ScopeRule::new(branch_url));
    branch_scope.exclude = app.target_scope.exclude.clone();
    start_scan_of(app, branch_url.to_string(), true, None, Some(branch_scope));
    app.tab = crate::state::Tab::Dashboard;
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
    let login = scan::Login { username: app.scan_login_user.clone(), password: app.scan_login_password.clone() };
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
            ..Default::default()
        };
        let outcome = scan::run_scan(&url, crawl, limits, oast, &opts, &ctx, &stop, &mut |method, u, request, elapsed, r| {
            let _ = record_bg_full(&rec, "Scanner", method, u, request.to_string(), elapsed, r);
            requests += 1;
            let _ = tx.send(Job::ScanProgress { task, requests, line: format!("{method} {u} — {}", r.status) });
            if started.elapsed() > limit {
                stop_clock.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        });
        // Anything the run was told to do but could not goes into the task's own log, where the
        // Dashboard shows it beside the progress lines.
        for w in &outcome.warnings {
            let _ = tx.send(Job::ScanProgress { task, requests, line: format!("Warning: {w}") });
        }
        let _ = tx.send(Job::ScanDone { task, findings: outcome.findings });
    });
}

pub fn origin_of(url: &str) -> String {
    let scheme_end = url.find("://").map(|i| i + 3).unwrap_or(0);
    match url[scheme_end..].find('/') {
        Some(i) => url[..scheme_end + i].to_string(),
        None => url.trim_end_matches('/').to_string(),
    }
}

/// An absolute URL split into (scheme, authority, path-and-query). The path defaults to "/",
/// a missing scheme comes back empty and any #fragment is dropped.
pub fn url_parts(url: &str) -> (String, String, String) {
    let url = url.trim();
    let url = url.split('#').next().unwrap_or(url);
    let (scheme, rest) = match url.find("://") {
        Some(i) => (url[..i].to_ascii_lowercase(), &url[i + 3..]),
        None => (String::new(), url),
    };
    let cut = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(cut);
    let path = if path.is_empty() { "/".to_string() } else if path.starts_with('?') { format!("/{path}") } else { path.to_string() };
    (scheme, authority.to_string(), path)
}

/// Index of each header line of a raw request (between the request line and the blank line).
fn header_lines(lines: &[&str]) -> std::ops::Range<usize> {
    let end = lines.iter().skip(1).position(|l| l.trim().is_empty()).map(|i| i + 1).unwrap_or(lines.len());
    1.min(end)..end
}

/// Value of the request's Host header, if it has a non-empty one.
pub fn host_header(raw: &str) -> Option<String> {
    let lines: Vec<&str> = raw.split('\n').collect();
    lines[header_lines(&lines)].iter().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        (k.trim().eq_ignore_ascii_case("host") && !v.trim().is_empty()).then(|| v.trim().to_string())
    })
}

/// What the Host header should say for an origin: the authority, less the port when it is the
/// default for the scheme (RFC 9110 7.2). A non-standard port stays, so 8080 and 8443 are sent
/// as `host:8080` and `host:8443`; so is a port on a scheme we don't recognise.
pub fn host_header_value(scheme: &str, authority: &str) -> String {
    let (host, port) = split_host_port(authority);
    match port {
        Some("80") if scheme.eq_ignore_ascii_case("http") => host.to_string(),
        Some("443") if scheme.eq_ignore_ascii_case("https") => host.to_string(),
        _ => authority.trim().to_string(),
    }
}

/// Set the Host header (replacing the first one, or adding it after the request line).
pub fn set_host_header(raw: &str, authority: &str) -> String {
    let mut lines: Vec<String> = raw.split('\n').map(String::from).collect();
    let refs: Vec<&str> = lines.iter().map(|l| l.as_str()).collect();
    let range = header_lines(&refs);
    let found = range.clone().find(|&i| lines[i].split_once(':').is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("host")));
    match found {
        Some(i) => {
            let cr = if lines[i].ends_with('\r') { "\r" } else { "" };
            lines[i] = format!("Host: {authority}{cr}");
        }
        None if !lines.is_empty() => {
            let cr = if lines[0].ends_with('\r') { "\r" } else { "" };
            lines.insert(1, format!("Host: {authority}{cr}"));
        }
        None => {}
    }
    lines.join("\n")
}

/// The request-line target ("/path?query", or an absolute URL), if the line has one.
pub fn request_target(raw: &str) -> Option<String> {
    raw.lines().next()?.split_whitespace().nth(1).map(String::from)
}

/// The request line's method ("GET"), if it has one.
pub fn request_method(raw: &str) -> Option<String> {
    raw.lines().next()?.split_whitespace().next().map(String::from)
}

/// Replace the request-line method, keeping the target, version and everything else.
pub fn set_request_method(raw: &str, method: &str) -> String {
    let (first, rest) = match raw.split_once('\n') { Some((f, r)) => (f, Some(r)), None => (raw, None) };
    let cr = if first.ends_with('\r') { "\r" } else { "" };
    let line = first.trim_end_matches('\r');
    let after = line.trim_start().split_once(char::is_whitespace).map(|(_, a)| a).unwrap_or("");
    let line = if after.is_empty() { method.to_string() } else { format!("{method} {after}") };
    match rest {
        Some(r) => format!("{line}{cr}\n{r}"),
        None => format!("{line}{cr}"),
    }
}

/// Replace the request-line target, keeping the method and HTTP version.
pub fn set_request_target(raw: &str, target: &str) -> String {
    let (first, rest) = match raw.split_once('\n') { Some((f, r)) => (f, Some(r)), None => (raw, None) };
    let cr = if first.ends_with('\r') { "\r" } else { "" };
    let parts: Vec<&str> = first.trim_end_matches('\r').split_whitespace().collect();
    if parts.len() < 2 {
        return raw.to_string();
    }
    let mut line = format!("{} {target}", parts[0]);
    for p in &parts[2..] {
        line.push(' ');
        line.push_str(p);
    }
    match rest {
        Some(r) => format!("{line}{cr}\n{r}"),
        None => format!("{line}{cr}"),
    }
}

/// Where a Repeater request goes: the address bar's scheme and authority, and the path from
/// the request line (an absolute-form request line wins outright). The address bar decides
/// where the connection is made, so the Host header can say something else -- which is how a
/// virtual host, a cache key or a back end that trusts the Host header is tested. Only when the
/// bar names no host (empty, or still the untouched example) does the Host header stand in;
/// its port then picks the scheme when it is 80 or 443.
pub fn repeater_target(raw: &str, url: &str) -> String {
    let (bar_scheme, bar_authority, bar_path) = url_parts(url);
    let target = request_target(raw).unwrap_or_default();
    if target.starts_with("http://") || target.starts_with("https://") {
        let (s, a, p) = url_parts(&target);
        return format!("{s}://{a}{p}");
    }
    // origin-form path; authority-form (CONNECT host:port) and "*" fall back to the address bar
    let path = if target.starts_with('/') { target } else { bar_path };
    let bar_names_a_host = !bar_authority.is_empty() && url.trim() != crate::state::DEFAULT_REP_URL;
    if bar_names_a_host && !bar_scheme.is_empty() {
        return format!("{bar_scheme}://{bar_authority}{path}");
    }
    let authority = host_header(raw).unwrap_or(bar_authority);
    let scheme = match authority.rsplit_once(':').map(|(_, port)| port) {
        Some("443") => "https".to_string(),
        Some("80") => "http".to_string(),
        _ if !bar_scheme.is_empty() => bar_scheme,
        _ => "http".to_string(),
    };
    format!("{scheme}://{authority}{path}")
}

/// Split a raw HTTP request into `(head, body)` at the earliest blank line (`\r\n\r\n`, `\n\n`,
/// `\r\n\n`, or `\n\r\n`), so both LF-edited and CRLF-framed requests keep their bodies intact.
pub fn split_head_body(raw: &str) -> (&str, &str) {
    let candidates = [
        raw.find("\r\n\r\n").map(|i| (i, 4)),
        raw.find("\n\n").map(|i| (i, 2)),
        raw.find("\r\n\n").map(|i| (i, 3)),
        raw.find("\n\r\n").map(|i| (i, 3)),
    ];
    match candidates.into_iter().flatten().min_by_key(|(i, _)| *i) {
        Some((i, sep_len)) => (&raw[..i], &raw[i + sep_len..]),
        None => (raw, ""),
    }
}

pub fn parse_raw_request(raw: &str) -> (String, String, Vec<(String, String)>, String) {
    let (head, body) = split_head_body(raw);
    let mut lines = head.lines().map(|l| l.trim_end_matches('\r'));
    let first = lines.next().unwrap_or("GET / HTTP/1.1");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let path = parts.next().unwrap_or("/").to_string();
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .filter(|(k, _)| !k.trim().eq_ignore_ascii_case("host") && !k.trim().eq_ignore_ascii_case("content-length"))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    (method, path, headers, body.to_string())
}

pub fn parse_headers(s: &str) -> Vec<(String, String)> {
    s.lines().filter_map(|l| l.split_once(':').map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))).collect()
}

/// Record a request sent by a tool, storing `request` verbatim: the full raw HTTP request (request line,
/// headers and body) actually sent, so the history viewer shows exactly what went over the
/// wire rather than just "METHOD url".
///
/// This is the one path every background sender records through -- Repeater, Intruder, the
/// scan workers and Sequencer's live capture -- so Logger's capture switch and the store's
/// limit hold for all of them alike.
pub fn record_bg_full(
    rec: &http::Recorder,
    tool: &str,
    method: &str,
    url: &str,
    request: String,
    elapsed: Duration,
    r: &http::SendResult,
) -> usize {
    let (host, path) = http::split_url(url);
    let graphql = crate::graphql::operation_label(&request);
    rec.record(|id| HttpEntry {
        row: EntryRow {
            id,
            tool: tool.into(),
            method: method.into(),
            host,
            path,
            status: r.status.clone(),
            length: r.length,
            mime: r.mime.clone(),
            url: url.to_string(),
            truncated: false,
            time: http::now_ms(),
            elapsed_ms: elapsed.as_millis() as u64,
            graphql,
            protocol: if r.version.is_empty() { "HTTP/1.1".into() } else { r.version.clone() },
            ..Default::default()
        },
        request: request.into(),
        // the status line, the headers, then the body after a blank line -- and, when the
        // connection failed instead, the note `http::send` puts in place of a response
        response: r.recorded_response(),
    })
    .unwrap_or(0)
}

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
    app.dec_blocks = vec![DecBlock { text, hex: false, label: None, color: eframe::egui::Color32::TRANSPARENT }];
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

/// Split an authority (`host:port`, `[::1]:8888`, or `host`) into `(hostname, Option<port>)`.
pub fn split_host_port(auth: &str) -> (&str, Option<&str>) {
    let auth = auth.trim();
    if let Some(rest) = auth.strip_prefix('[') {
        if let Some(idx) = rest.find(']') {
            let host = &auth[..=idx + 1];
            let port = rest[idx + 1..].strip_prefix(':').filter(|p| !p.is_empty());
            return (host, port);
        }
    }
    match auth.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') && !p.is_empty() => (h, Some(p)),
        _ => (auth, None),
    }
}

/// Unified HTTP/HTTPS target endpoint (`scheme://host[:port]`) resolved across all tools.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpTarget {
    pub is_tls: bool,
    pub host: String,
    pub port: u16,
}

impl HttpTarget {
    /// Format this target as an origin URL (`http://host[:port]` or `https://host[:port]`),
    /// omitting the port only when it matches the scheme's default (80 for HTTP, 443 for HTTPS).
    pub fn to_url(&self) -> String {
        let scheme = if self.is_tls { "https" } else { "http" };
        let default_port = if self.is_tls { 443 } else { 80 };
        let bare = self.host.trim_start_matches('[').trim_end_matches(']');
        let host_fmt = if bare.contains(':') {
            format!("[{bare}]")
        } else {
            bare.to_string()
        };
        if self.port == default_port {
            format!("{scheme}://{host_fmt}")
        } else {
            format!("{scheme}://{host_fmt}:{}", self.port)
        }
    }

    /// Resolve an [`HttpTarget`] from a source URL, raw HTTP request bytes, and an optional
    /// fallback target context.
    ///
    /// Resolution precedence:
    /// 1. An absolute-form request line (`GET http://...` or `GET https://...`) in `raw_http`.
    /// 2. Explicit `url` scheme (`http://` vs `https://`) combined with `Host:` header / URL
    ///    authority, ignoring Repeater's untouched `DEFAULT_REP_URL` placeholder when `Host:`
    ///    points to a different host.
    /// 3. Port-inferred scheme (`443` -> `https`, `80`/`8080`/`8888`/etc. -> `http`) or
    ///    inheritance from `fallback` when targeting the same host.
    pub fn parse_or_infer(url: &str, raw_http: &[u8], fallback: Option<&HttpTarget>) -> Self {
        let raw_str = String::from_utf8_lossy(raw_http);
        let clean_req = raw_str.replace('§', "");

        if let Some(req_target) = request_target(&clean_req) {
            if req_target.starts_with("http://") || req_target.starts_with("https://") {
                let (s, a, _) = url_parts(&req_target);
                let (h, p_opt) = split_host_port(&a);
                let bare_h = h.trim_start_matches('[').trim_end_matches(']').to_string();
                if !bare_h.is_empty() {
                    let is_tls = s == "https";
                    let default_port = if is_tls { 443 } else { 80 };
                    let port = p_opt.and_then(|p| p.parse::<u16>().ok()).unwrap_or(default_port);
                    return HttpTarget {
                        is_tls,
                        host: bare_h,
                        port,
                    };
                }
            }
        }

        let req_host_raw = host_header(&clean_req)
            .map(|h| h.trim().to_string())
            .filter(|h| !h.is_empty());
        let req_parsed: Option<(String, Option<u16>)> = req_host_raw.as_deref().and_then(|rh| {
            let (h, p_opt) = split_host_port(rh);
            let bare = h.trim_start_matches('[').trim_end_matches(']').to_string();
            (!bare.is_empty()).then(|| (bare, p_opt.and_then(|p| p.parse::<u16>().ok())))
        });

        let (bar_scheme, bar_authority, _) = url_parts(url);
        let (bar_h_raw, bar_p_str) = split_host_port(&bar_authority);
        let bar_host = bar_h_raw.trim_start_matches('[').trim_end_matches(']').to_string();
        let bar_port: Option<u16> = bar_p_str.and_then(|p| p.parse::<u16>().ok());

        let is_stale_default_rep = url.trim() == crate::state::DEFAULT_REP_URL
            && req_parsed
                .as_ref()
                .is_some_and(|(rh, _)| !rh.eq_ignore_ascii_case("example.com"));

        let bar_matches_req_host = match (&req_parsed, bar_host.is_empty()) {
            (Some((rh, _)), false) => rh.eq_ignore_ascii_case(&bar_host),
            (None, false) => true,
            _ => false,
        };

        let (host, explicit_port) = if let Some((rh, rp)) = req_parsed {
            let port = if rp.is_some() {
                rp
            } else if !is_stale_default_rep && bar_matches_req_host && bar_port.is_some() {
                bar_port
            } else if let Some(fb) = fallback.filter(|fb| fb.host.eq_ignore_ascii_case(&rh)) {
                Some(fb.port)
            } else {
                None
            };
            (rh, port)
        } else if !bar_host.is_empty() && !is_stale_default_rep {
            let port = bar_port.or_else(|| {
                fallback
                    .filter(|fb| fb.host.eq_ignore_ascii_case(&bar_host))
                    .map(|fb| fb.port)
            });
            (bar_host, port)
        } else if let Some(fb) = fallback {
            return fb.clone();
        } else {
            return HttpTarget {
                is_tls: false,
                host: "localhost".to_string(),
                port: 80,
            };
        };

        let has_known_bar_scheme =
            !is_stale_default_rep && (bar_scheme == "http" || bar_scheme == "https");

        if has_known_bar_scheme && (bar_matches_req_host || req_host_raw.is_none()) {
            let is_tls = bar_scheme == "https";
            let default_port = if is_tls { 443 } else { 80 };
            let port = explicit_port.unwrap_or(default_port);
            return HttpTarget { is_tls, host, port };
        }

        let fb_match = fallback.filter(|fb| {
            fb.host.eq_ignore_ascii_case(&host)
                && (explicit_port.is_none() || explicit_port == Some(fb.port))
        });

        let (is_tls, port) = match explicit_port {
            Some(443) => (fb_match.map_or(true, |fb| fb.is_tls), 443),
            Some(80) => (fb_match.map_or(false, |fb| fb.is_tls), 80),
            Some(p) => (fb_match.map_or(false, |fb| fb.is_tls), p),
            None => match fb_match {
                Some(fb) => (fb.is_tls, fb.port),
                None => (false, 80),
            },
        };

        HttpTarget { is_tls, host, port }
    }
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

/// File any history entries recorded since the last call into `app.site_map`. Runs on the UI
/// thread (background threads record straight into the shared history, which has no `App`), so
/// it works incrementally from a cursor; a shrunken history (a project load or clear) rebuilds
/// the map from scratch.
pub fn sync_site_map(app: &mut App) {
    let (rebuild, snapshot) = {
        let hist = app.history.rows();
        let last_id = hist.last().map(|e| e.id).unwrap_or(0);
        // `site_map_cursor` tracks the last indexed HttpEntry::id so ring-buffer eviction
        // (where `hist.len()` stays constant) still indexes newly arriving entries, while a
        // project reset/load (cursor == 0 or last_id < cursor) triggers a clean rebuild.
        let rebuild = app.site_map_cursor == 0 || last_id < app.site_map_cursor;
        let snap: Vec<(String, usize, String, String)> = if rebuild {
            hist.iter()
                .map(|e| (entry_url(e), e.id, e.method.clone(), e.status.clone()))
                .collect()
        } else if last_id > app.site_map_cursor {
            // ids are strictly monotonic, so binary search directly to the first unseen entry
            let start = hist.partition_point(|e| e.id <= app.site_map_cursor);
            hist[start..]
                .iter()
                .map(|e| (entry_url(e), e.id, e.method.clone(), e.status.clone()))
                .collect()
        } else {
            Vec::new()
        };
        app.site_map_cursor = last_id;
        (rebuild, snap)
    };
    if rebuild {
        app.site_map = crate::target::SiteMap::default();
    }
    for (url, id, method, status) in snapshot {
        app.site_map.insert_url(&url, id, &method, Some(&status));
    }
}

/// A recorded entry as a runnable `curl` command (for "Copy as cURL").
pub fn entry_as_curl(e: &HttpEntry) -> String {
    crate::export::to_curl(&raw_request(e), &origin_of(&entry_url(e)))
}

pub fn entry_url(e: &EntryRow) -> String {
    if !e.url.is_empty() {
        return e.url.clone();
    }
    format!("http://{}{}", e.host, if e.path.is_empty() { "/" } else { &e.path })
}

pub fn send_to(app: &mut App, e: &HttpEntry, to: SendTo) {
    use crate::state::Tab;
    match to {
        SendTo::Repeater => send_to_repeater(app, &e.method, &entry_url(e), &raw_request(e)),
        SendTo::Intruder => send_to_intruder(app, &entry_url(e), &raw_request(e)),
        SendTo::Sequencer => send_to_sequencer(app, &entry_url(e), &raw_request(e)),
        SendTo::Comparer => {
            crate::comparer::add(app, format!("{} #{} (Response)", history_name(e), e.id), e.response.bytes());
            app.tab = Tab::Comparer;
        }
        SendTo::ComparerRequest => {
            crate::comparer::add(app, format!("{} #{} (Request)", history_name(e), e.id), raw_request(e).as_bytes());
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

/// What one message is, for filling a program's argument template in.
pub fn tool_context(url: &str, request: &str, response: &str) -> crate::tooling::ToolContext {
    let (scheme, host, path) = url_parts(url);
    // the port the exchange actually used, worked out from the address and the request
    let port = HttpTarget::parse_or_infer(url, request.as_bytes(), None).port.to_string();
    crate::tooling::ToolContext {
        url: url.to_string(),
        scheme,
        host,
        port,
        method: request_method(request).unwrap_or_default(),
        path,
        request: request.to_string(),
        response: response.to_string(),
        prev_out_file: String::new(),
        vars: Default::default(),
    }
}

/// Hand one message to a registered program, off the drawing thread.
///
/// The run is recorded like any other, so a program started from a "Send to" menu appears in
/// the Automation tab's history with its output beside it, rather than only a line in the
/// event log saying how it ended.
pub fn run_external_tool(app: &App, index: usize, url: &str, request: &str, response: &str) {
    let Some(tool) = app.settings.external_tools.get(index).filter(|t| t.is_runnable()) else {
        return;
    };
    let ctx = tool_context(url, request, response);
    crate::tooling::run_tracked(tool, &ctx, &app.runs, &app.event_log);
}

/// The message the Automation tab's target address stands for: the exchange it was picked
/// from, or the most recent recorded one for the same address, or the address alone.
pub fn automation_context(app: &App) -> crate::tooling::ToolContext {
    let url = app.automation_target.trim().to_string();
    let picked = app.automation_source.filter(|id| app.history.row(*id).is_some());
    let id = picked.or_else(|| {
        (!url.is_empty()).then(|| app.history.rows().iter().rev().find(|e| entry_url(e) == url).map(|e| e.id)).flatten()
    });
    match id.and_then(|id| app.history.load(id)) {
        Some(e) => {
            let target = if url.is_empty() { entry_url(&e) } else { url };
            tool_context(&target, &raw_request(&e), &e.response.text())
        }
        None => tool_context(&url, "", ""),
    }
}

/// Start whatever the Automation tab has selected, on the address in its target bar.
pub fn run_automation_selection(app: &mut App) {
    let ctx = automation_context(app);
    if ctx.url.is_empty() {
        app.automation_msg = "Give a target address before running anything.".into();
        return;
    }
    let started = match app.automation_sel {
        crate::ui_automation::AutomationSel::Program(i) => {
            match app.settings.external_tools.get(i).filter(|t| t.is_runnable()) {
                Some(tool) => {
                    let id = crate::tooling::run_tracked(tool, &ctx, &app.runs, &app.event_log);
                    app.automation_msg = format!("Running {}.", tool.display_name());
                    Some(id)
                }
                None => {
                    app.automation_msg = "This program needs a menu label and an executable before it can run.".into();
                    None
                }
            }
        }
        crate::ui_automation::AutomationSel::Pipeline(i) => {
            match app.settings.automation_plans.get(i).filter(|pl| pl.is_runnable()) {
                Some(plan) => {
                    let id = crate::tooling::run_plan(plan, &app.settings.external_tools, &ctx, &app.runs, &app.event_log);
                    app.automation_msg = format!("Running {}.", plan.display_name());
                    Some(id)
                }
                None => {
                    app.automation_msg = "This pipeline needs a name and at least one step before it can run.".into();
                    None
                }
            }
        }
        crate::ui_automation::AutomationSel::None => {
            app.automation_msg = "Choose a program or a pipeline on the left.".into();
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
        crate::tooling::RunOrigin::Pipeline(name) => {
            match app.settings.automation_plans.iter().find(|pl| pl.name.trim() == name && pl.is_runnable()) {
                Some(plan) => {
                    Some(crate::tooling::run_plan(plan, &app.settings.external_tools, &ctx, &app.runs, &app.event_log))
                }
                None => {
                    app.automation_msg = format!("There is no pipeline called \"{name}\" any more.");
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
    app.findings.len().saturating_sub(before)
}

/// Move findings parsed by background runs into the issue store, once a frame.
///
/// A worker thread cannot reach the store, so it leaves what it parsed on the run record and
/// this takes it from there -- which is also where the imported count on the run comes from.
pub fn drain_tool_findings(app: &mut App) {
    for (id, findings) in app.runs.take_findings() {
        let lines: Vec<String> = findings
            .iter()
            .map(|f| format!("[{}] {} — {}{}", f.severity.label(), f.name, f.host, f.path))
            .collect();
        let added = take_in_findings(app, findings);
        app.runs.record_imported(id, added, lines);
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
            let agent = http::agent(false, &opts);
            // a few responses in a row without a token (a rate limit, a blip) are waited out;
            // only a run of them means the request no longer yields one
            const MAX_MISSES: u32 = 5;
            let mut misses = 0u32;
            while !stop.load(std::sync::atomic::Ordering::SeqCst) && count.load(std::sync::atomic::Ordering::SeqCst) < target {
                let sent_at = std::time::Instant::now();
                let r = match &agent {
                    Ok(a) => http::send_with_limit(a, &method, &url, &headers, &body, true, opts.max_body),
                    Err(_) => http::send(&method, &url, &headers, &body, false, true, &opts),
                };
                // recorded before the token is looked for, so a response the token is not in
                // is in Logger all the same -- that is the one the user needs to read
                let _ = record_bg_full(&rec, "Sequencer", &method, &url, raw.clone(), sent_at.elapsed(), &r);
                let full = r.raw_response();
                match crate::sequencer::extract_token(&location, &full) {
                    Some(t) => {
                        misses = 0;
                        count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let _ = tx.send(Job::SeqToken(run, t));
                    }
                    None => {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::assert_table;

    const REQ: &str = "GET /a?b=1 HTTP/1.1\nHost: shop.test:8080\nAccept: */*\n\nbody: not a header";

    #[test]
    fn url_parts_splits() {
        assert_eq!(url_parts("https://ex.com"), ("https".into(), "ex.com".into(), "/".into()));
        assert_eq!(url_parts("http://h:81/p/q?x=1#f"), ("http".into(), "h:81".into(), "/p/q?x=1".into()));
        assert_eq!(url_parts("h.test?x"), ("".into(), "h.test".into(), "/?x".into()));
    }

    #[test]
    fn host_header_read_and_write() {
        assert_eq!(host_header(REQ).as_deref(), Some("shop.test:8080"));
        let r = set_host_header(REQ, "other.test");
        assert_eq!(host_header(&r).as_deref(), Some("other.test"));
        assert!(r.ends_with("\n\nbody: not a header"));
        // no Host header: added straight after the request line, CRLF kept
        let r = set_host_header("GET / HTTP/1.1\r\nAccept: */*\r\n\r\n", "n.test");
        assert_eq!(r, "GET / HTTP/1.1\r\nHost: n.test\r\nAccept: */*\r\n\r\n");
        // a "host:" line in the body is not a header
        assert_eq!(host_header("GET / HTTP/1.1\n\nHost: body.test"), None);

        // the port is sent only when it is not the scheme's default (RFC 9110 7.2)
        let port_cases: [(&str, &str, &str); 8] = [
            ("http", "shop.test", "shop.test"),
            ("http", "shop.test:80", "shop.test"),
            ("http", "shop.test:8080", "shop.test:8080"),
            ("https", "shop.test:443", "shop.test"),
            ("https", "shop.test:8443", "shop.test:8443"),
            ("https", "shop.test:80", "shop.test:80"),
            ("", "shop.test:80", "shop.test:80"),
            ("https", "[::1]:443", "[::1]"),
        ];
        assert_table!(port_cases, |idx, (scheme, authority, want)| {
            assert_eq!(host_header_value(scheme, authority), want, "case #{idx} ({scheme} {authority})");
        });
    }

    #[test]
    fn request_target_read_and_write() {
        assert_eq!(request_target(REQ).as_deref(), Some("/a?b=1"));
        let r = set_request_target(REQ, "/z");
        assert!(r.starts_with("GET /z HTTP/1.1\nHost: shop.test:8080\n"));
        assert_eq!(set_request_target("garbage", "/z"), "garbage");
    }

    #[test]
    fn request_method_read_and_write() {
        assert_eq!(request_method(REQ).as_deref(), Some("GET"));
        let r = set_request_method(REQ, "POST");
        assert!(r.starts_with("POST /a?b=1 HTTP/1.1\nHost: shop.test:8080\n"));
        assert!(r.ends_with("\n\nbody: not a header"));
        // CRLF kept, lone method replaced, empty request gets one
        assert_eq!(set_request_method("GET / HTTP/1.1\r\nHost: x\r\n", "PUT"), "PUT / HTTP/1.1\r\nHost: x\r\n");
        assert_eq!(set_request_method("GET", "HEAD"), "HEAD");
        assert_eq!(set_request_method("", "GET"), "GET");
        assert_eq!(request_method(""), None);
    }

    #[test]
    fn repeater_target_follows_the_request() {
        // the untouched example address gives way to the Host header
        assert_eq!(repeater_target(REQ, "https://example.com/"), "https://shop.test:8080/a?b=1");
        // a real address bar decides where the connection goes, whatever the Host header says
        assert_eq!(repeater_target(REQ, "https://real.test/"), "https://real.test/a?b=1");
        // an empty bar takes the Host header
        assert_eq!(repeater_target(REQ, ""), "http://shop.test:8080/a?b=1");
        // request line "/" means "/", not the address bar's path
        assert_eq!(repeater_target("GET / HTTP/1.1\nHost: h.test\n\n", "http://h.test/old/path"), "http://h.test/");
        // well-known ports pick the scheme when the Host header is what names the target
        assert_eq!(repeater_target("GET /x HTTP/1.1\nHost: h.test:443\n\n", ""), "https://h.test:443/x");
        // no Host header: the address bar's host
        assert_eq!(repeater_target("GET /x HTTP/1.1\n\n", "https://bar.test/"), "https://bar.test/x");
        // absolute-form request line
        assert_eq!(repeater_target("GET http://abs.test/p HTTP/1.1\nHost: x\n\n", "https://bar.test/"), "http://abs.test/p");
        // CONNECT entries from the proxy keep the address bar's path
        assert_eq!(repeater_target("CONNECT t.test:443 HTTP/1.1\nHost: t.test:443", "https://t.test/"), "https://t.test/");
    }

    // ---- Intruder runner (thread pool over the lazy plan) ----

    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Mutex;

    /// A minimal HTTP/1.1 server that records each request line and answers "ok". Handles
    /// connections concurrently, so a pooled attack is served in parallel.
    fn test_http_server() -> (u16, Arc<Mutex<Vec<String>>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let log = log.clone();
                std::thread::spawn(move || {
                    let mut s = s;
                    let mut buf = Vec::new();
                    let mut byte = [0u8; 1];
                    while !buf.ends_with(b"\r\n\r\n") && s.read(&mut byte).unwrap_or(0) == 1 {
                        buf.push(byte[0]);
                    }
                    let head = String::from_utf8_lossy(&buf);
                    let content_len: usize = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse().ok())?
                        })
                        .unwrap_or(0);
                    if content_len > 0 {
                        let mut sink = vec![0u8; content_len.min(65536)];
                        let _ = s.read_exact(&mut sink);
                    }
                    let first = head.lines().next().unwrap_or("").to_string();
                    log.lock().unwrap().push(first);
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                    let _ = s.flush();
                    // Let the client finish reading and close its end before tearing down the socket:
                    // closing immediately races with ureq 2's macOS setsockopt timeout reset (EINVAL).
                    let _ = s.set_read_timeout(Some(std::time::Duration::from_millis(200)));
                    let mut drain = [0u8; 64];
                    while matches!(s.read(&mut drain), Ok(n) if n > 0) {}
                });
            }
        });
        (port, seen)
    }

    fn test_app() -> (egui::Context, App) {
        crate::test_utils::MockAppBuilder::new().build_with_ctx()
    }

    /// Run update frames until the attack finishes (or a generous timeout).
    fn drain_attack(ctx: &egui::Context, app: &mut App, expected: usize) {
        for _ in 0..600 {
            let _ = ctx.run(egui::RawInput::default(), |ctx| eframe::App::update(app, ctx, &mut eframe::Frame::_new_kittest()));
            if app.int_results.len() >= expected && !app.int_running {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    fn payloads_hit(seen: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
        let mut v: Vec<String> = seen.lock().unwrap().iter()
            .filter_map(|l| l.split("x=").nth(1).and_then(|s| s.split_whitespace().next()).map(str::to_string))
            .collect();
        v.sort();
        v
    }

    #[test]
    fn pool_runs_every_planned_request_once() {
        let (port, seen) = test_http_server();
        let (ctx, mut app) = test_app();
        app.int_target = format!("http://127.0.0.1:{port}");
        app.int_template = "GET /p?x=§v§ HTTP/1.1\nHost: 127.0.0.1\n\n".into();
        app.int_attack = intruder::AttackType::Sniper;
        app.int_payloads = "a\nb\nc\nd\ne".into();
        app.int_concurrency = 3;
        app.int_delay_ms = 0;
        start_attack(&mut app);
        assert_eq!(app.int_total, 5);
        assert!(app.int_running);
        drain_attack(&ctx, &mut app, 5);
        assert_eq!(app.int_results.len(), 5, "every request produced a result");
        assert!(!app.int_running, "the pool finished");
        assert_eq!(payloads_hit(&seen), ["a", "b", "c", "d", "e"], "each payload reached the server once");
    }

    #[test]
    fn result_stores_the_full_substituted_request() {
        let (port, _seen) = test_http_server();
        let (ctx, mut app) = test_app();
        app.int_target = format!("http://127.0.0.1:{port}");
        app.int_template = "POST /p HTTP/1.1\nHost: 127.0.0.1\nX-Marker: keepme\n\nbody=§v§".into();
        app.int_attack = intruder::AttackType::Sniper;
        app.int_payloads = "alpha\nbeta".into();
        app.int_concurrency = 1;
        app.int_delay_ms = 0;
        start_attack(&mut app);
        drain_attack(&ctx, &mut app, 2);
        assert_eq!(app.int_results.len(), 2);

        // the recorded history entry holds the full raw request: request line, the custom
        // header, and the substituted body (not just "METHOD url")
        let hist = app.history.entries();
        let mut requests: Vec<String> = app
            .int_results
            .iter()
            .map(|res| hist.iter().find(|e| e.id == res.history_id).unwrap().request.text().into_owned())
            .collect();
        requests.sort();
        assert!(requests[0].starts_with("POST /p HTTP/1.1"), "{}", requests[0]);
        assert!(requests.iter().all(|r| r.contains("X-Marker: keepme")), "custom header kept: {requests:?}");
        assert!(requests[0].contains("body=alpha") && requests[1].contains("body=beta"), "bodies substituted: {requests:?}");
    }

    #[test]
    fn throttle_delay_still_sends_all_requests() {
        let (port, seen) = test_http_server();
        let (ctx, mut app) = test_app();
        app.int_target = format!("http://127.0.0.1:{port}");
        app.int_template = "GET /p?x=§v§ HTTP/1.1\nHost: 127.0.0.1\n\n".into();
        app.int_attack = intruder::AttackType::Sniper;
        app.int_payloads = "1\n2\n3".into();
        app.int_concurrency = 1; // single worker so the delay actually paces it
        app.int_delay_ms = 10;
        let start = std::time::Instant::now();
        start_attack(&mut app);
        drain_attack(&ctx, &mut app, 3);
        assert_eq!(app.int_results.len(), 3);
        assert_eq!(payloads_hit(&seen), ["1", "2", "3"]);
        // a per-request delay means the whole run took at least a couple of delays
        assert!(start.elapsed() >= std::time::Duration::from_millis(20), "the delay paced the requests");
    }

    #[test]
    fn the_delay_paces_the_attack_not_each_worker() {
        let (port, _seen) = test_http_server();
        let (ctx, mut app) = test_app();
        app.int_target = format!("http://127.0.0.1:{port}");
        app.int_template = "GET /p?x=§v§ HTTP/1.1\nHost: 127.0.0.1\n\n".into();
        app.int_attack = intruder::AttackType::Sniper;
        app.int_payloads = "1\n2\n3\n4".into();
        app.int_concurrency = 4; // four workers, but one pace between them
        app.int_delay_ms = 60;
        let start = std::time::Instant::now();
        start_attack(&mut app);
        drain_attack(&ctx, &mut app, 4);
        assert_eq!(app.int_results.len(), 4);
        // four requests a delay apart span three delays, however many workers send them
        assert!(start.elapsed() >= std::time::Duration::from_millis(180), "took {:?}", start.elapsed());
    }

    #[test]
    fn stopping_halts_the_pool_early() {
        let (port, _seen) = test_http_server();
        let (ctx, mut app) = test_app();
        app.int_target = format!("http://127.0.0.1:{port}");
        app.int_template = "GET /p?x=§v§ HTTP/1.1\nHost: 127.0.0.1\n\n".into();
        app.int_attack = intruder::AttackType::Sniper;
        app.int_payloads = (0..500).map(|n| n.to_string()).collect::<Vec<_>>().join("\n");
        app.int_concurrency = 2;
        start_attack(&mut app);
        assert_eq!(app.int_total, 500);
        app.int_stop.store(true, std::sync::atomic::Ordering::SeqCst);
        drain_attack(&ctx, &mut app, 500);
        assert!(!app.int_running, "stopped");
        assert!(app.int_results.len() < 500, "not every request ran after Stop");
    }

    #[test]
    fn http_target_parse_or_infer_matrix() {
        use crate::assert_table;

        struct Case<'a> {
            desc: &'a str,
            url: &'a str,
            raw_http: &'a [u8],
            fallback: Option<HttpTarget>,
            expected: HttpTarget,
            expected_url: &'a str,
        }

        let cases = [
            Case {
                desc: "explicit http URL with custom port",
                url: "http://127.0.0.1:8888/login",
                raw_http: b"POST /login HTTP/1.1\nHost: 127.0.0.1:8888\n\nuser=admin",
                fallback: None,
                expected: HttpTarget { is_tls: false, host: "127.0.0.1".into(), port: 8888 },
                expected_url: "http://127.0.0.1:8888",
            },
            Case {
                desc: "explicit https URL on custom port",
                url: "https://127.0.0.1:8888/login",
                raw_http: b"POST /login HTTP/1.1\nHost: 127.0.0.1:8888\n\nuser=admin",
                fallback: None,
                expected: HttpTarget { is_tls: true, host: "127.0.0.1".into(), port: 8888 },
                expected_url: "https://127.0.0.1:8888",
            },
            Case {
                desc: "explicit https URL on default port 443 omits port in to_url",
                url: "https://example.com/api",
                raw_http: b"",
                fallback: None,
                expected: HttpTarget { is_tls: true, host: "example.com".into(), port: 443 },
                expected_url: "https://example.com",
            },
            Case {
                desc: "explicit http URL on default port 80 omits port in to_url",
                url: "http://example.com/api",
                raw_http: b"",
                fallback: None,
                expected: HttpTarget { is_tls: false, host: "example.com".into(), port: 80 },
                expected_url: "http://example.com",
            },
            Case {
                desc: "explicit http scheme on port 443 is preserved",
                url: "http://target.local:443/",
                raw_http: b"GET / HTTP/1.1\nHost: target.local:443\n\n",
                fallback: None,
                expected: HttpTarget { is_tls: false, host: "target.local".into(), port: 443 },
                expected_url: "http://target.local:443",
            },
            Case {
                desc: "port-inferred https from schemeless authority :443",
                url: "api.internal:443/v1",
                raw_http: b"",
                fallback: None,
                expected: HttpTarget { is_tls: true, host: "api.internal".into(), port: 443 },
                expected_url: "https://api.internal",
            },
            Case {
                desc: "port-inferred http from schemeless authority :8080",
                url: "api.internal:8080/v1",
                raw_http: b"",
                fallback: None,
                expected: HttpTarget { is_tls: false, host: "api.internal".into(), port: 8080 },
                expected_url: "http://api.internal:8080",
            },
            Case {
                desc: "raw HTTP bytes with Host: 127.0.0.1:8888 and empty URL infers http",
                url: "",
                raw_http: b"POST /login HTTP/1.1\nHost: 127.0.0.1:8888\n\nuser=admin",
                fallback: None,
                expected: HttpTarget { is_tls: false, host: "127.0.0.1".into(), port: 8888 },
                expected_url: "http://127.0.0.1:8888",
            },
            Case {
                desc: "raw HTTP bytes with custom port Host: internal.corp:8443 and TLS fallback on same host",
                url: "",
                raw_http: b"GET /admin HTTP/1.1\nHost: internal.corp:8443\n\n",
                fallback: Some(HttpTarget { is_tls: true, host: "internal.corp".into(), port: 8443 }),
                expected: HttpTarget { is_tls: true, host: "internal.corp".into(), port: 8443 },
                expected_url: "https://internal.corp:8443",
            },
            Case {
                desc: "raw HTTP bytes with Host header without port inherits fallback scheme and port on same host",
                url: "",
                raw_http: b"POST /login HTTP/1.1\nHost: 127.0.0.1\n\nuser=admin",
                fallback: Some(HttpTarget { is_tls: true, host: "127.0.0.1".into(), port: 8888 }),
                expected: HttpTarget { is_tls: true, host: "127.0.0.1".into(), port: 8888 },
                expected_url: "https://127.0.0.1:8888",
            },
            Case {
                desc: "untouched DEFAULT_REP_URL does not force https onto pasted local HTTP request",
                url: crate::state::DEFAULT_REP_URL,
                raw_http: b"POST /login HTTP/1.1\nHost: 127.0.0.1:8888\n\nuser=admin",
                fallback: Some(HttpTarget { is_tls: true, host: "example.com".into(), port: 443 }),
                expected: HttpTarget { is_tls: false, host: "127.0.0.1".into(), port: 8888 },
                expected_url: "http://127.0.0.1:8888",
            },
            Case {
                desc: "IPv6 host and port in raw Host header",
                url: "",
                raw_http: b"GET /ipv6 HTTP/1.1\nHost: [::1]:8888\n\n",
                fallback: None,
                expected: HttpTarget { is_tls: false, host: "::1".into(), port: 8888 },
                expected_url: "http://[::1]:8888",
            },
            Case {
                desc: "absolute-form request line overrides stale URL bar",
                url: "https://stale.example.com/",
                raw_http: b"GET http://abs.local:9000/p HTTP/1.1\nHost: abs.local:9000\n\n",
                fallback: None,
                expected: HttpTarget { is_tls: false, host: "abs.local".into(), port: 9000 },
                expected_url: "http://abs.local:9000",
            },
        ];

        assert_table!(cases, |idx, case| {
            let got = HttpTarget::parse_or_infer(case.url, case.raw_http, case.fallback.as_ref());
            assert_eq!(got, case.expected, "case #{idx} ({}) target mismatch", case.desc);
            assert_eq!(got.to_url(), case.expected_url, "case #{idx} ({}) to_url mismatch", case.desc);
        });
    }

    #[test]
    fn inter_tool_routing_preserves_target_and_payload_matrix() {
        use crate::assert_table;
        use crate::state::Tab;
        use crate::test_utils::{HttpFixture, MockAppBuilder};

        let fixtures = [
            (
                "plaintext localhost:8888 POST",
                HttpFixture::post("127.0.0.1", "/login", "user=admin&pass=secret").with_port(8888),
            ),
            (
                "TLS default port 443 GET",
                HttpFixture::get("auth.example.com", "/session?id=42").with_tls(true),
            ),
            (
                "plaintext custom port 8080 PUT",
                HttpFixture::post("internal.corp", "/api/v1/items", "{\"k\":\"v\"}")
                    .with_method("PUT")
                    .with_port(8080),
            ),
            (
                "TLS custom port 8443 POST",
                HttpFixture::post("secure.corp", "/token", "grant=client").with_tls(true).with_port(8443),
            ),
        ];

        assert_table!(fixtures, |idx, (desc, fx)| {
            let expected_origin = fx.origin();
            let expected_url = fx.url();
            let raw_req = fx.raw_request();
            let entry = fx.clone().into_history_entry(idx + 1, "Proxy");

            // 1. Send to Intruder (direct & via send_to)
            let mut app = MockAppBuilder::new().build();
            send_to_intruder(&mut app, &expected_url, &raw_req);
            assert_eq!(app.tab, Tab::Intruder, "case #{idx} ({desc}): Intruder tab");
            assert_eq!(app.int_target, expected_origin, "case #{idx} ({desc}): Intruder target");
            assert_eq!(app.int_template, raw_req, "case #{idx} ({desc}): Intruder payload bit-for-bit");

            // 2. Send to Repeater
            let mut app = MockAppBuilder::new().build();
            send_to(&mut app, &entry, SendTo::Repeater);
            assert_eq!(app.tab, Tab::Repeater, "case #{idx} ({desc}): Repeater tab");
            let rep = app.repeater_tabs.last().expect("Repeater tab created");
            assert_eq!(rep.method, fx.method, "case #{idx} ({desc}): Repeater method");
            assert_eq!(rep.url, expected_url, "case #{idx} ({desc}): Repeater url");
            assert_eq!(rep.request, raw_req, "case #{idx} ({desc}): Repeater payload bit-for-bit");

            // 3. Send to Sequencer
            let mut app = MockAppBuilder::new().build();
            app.seq_samples = vec!["stale_tok".into()];
            send_to(&mut app, &entry, SendTo::Sequencer);
            assert_eq!(app.tab, Tab::Sequencer, "case #{idx} ({desc}): Sequencer tab");
            assert_eq!(app.seq_origin, expected_origin, "case #{idx} ({desc}): Sequencer origin");
            assert_eq!(app.seq_template, raw_req, "case #{idx} ({desc}): Sequencer payload bit-for-bit");
            assert!(app.seq_samples.is_empty(), "case #{idx} ({desc}): Sequencer samples cleared");

            // 4. Send to Organizer
            let mut app = MockAppBuilder::new().build();
            send_to(&mut app, &entry, SendTo::Organizer);
            let org = app.organizer.last().expect("Organizer item created");
            assert_eq!(org.method, fx.method, "case #{idx} ({desc}): Organizer method");
            assert_eq!(org.url, expected_url, "case #{idx} ({desc}): Organizer url");
            assert_eq!(org.request, raw_req, "case #{idx} ({desc}): Organizer request bit-for-bit");
            assert_eq!(org.response, entry.response.text(), "case #{idx} ({desc}): Organizer response bit-for-bit");

            // 5. Send to Decoder
            let mut app = MockAppBuilder::new().build();
            send_to(&mut app, &entry, SendTo::Decoder);
            assert_eq!(app.tab, Tab::Decoder, "case #{idx} ({desc}): Decoder tab");
            assert_eq!(app.dec_blocks[0].text, raw_req, "case #{idx} ({desc}): Decoder text bit-for-bit");
            assert_eq!(app.dec_raw[0], raw_req.as_bytes(), "case #{idx} ({desc}): Decoder raw bytes bit-for-bit");

            // 6. Send to Comparer (Request)
            let mut app = MockAppBuilder::new().build();
            send_to(&mut app, &entry, SendTo::ComparerRequest);
            assert_eq!(app.tab, Tab::Comparer, "case #{idx} ({desc}): Comparer tab");
            let comp = app.comparer_items.last().expect("Comparer item created");
            assert_eq!(comp.data, raw_req.as_bytes(), "case #{idx} ({desc}): Comparer bytes bit-for-bit");
        });
    }

    #[test]
    fn context_menu_targets_filter_calling_tool() {
        use crate::assert_table;
        use crate::state::Tab;

        let cases = [
            (Tab::Repeater, 6, Some("Send to Repeater")),
            (Tab::Intruder, 6, Some("Send to Intruder")),
            (Tab::Sequencer, 6, Some("Send to Sequencer")),
            (Tab::Comparer, 6, Some("Send to Comparer")),
            (Tab::Decoder, 6, Some("Send to Decoder")),
            (Tab::Organizer, 6, Some("Send to Organizer")),
            (Tab::Dashboard, 6, Some("Scan this request")),
            (Tab::Proxy, 7, None),
            (Tab::Target, 7, None),
            (Tab::Logger, 7, None),
        ];

        assert_table!(cases, |idx, (tab, expected_len, hidden_label)| {
            let targets = crate::ui_tools::traffic_context_menu_targets(tab);
            assert_eq!(targets.len(), expected_len, "case #{idx} ({tab:?}): target count");
            if let Some(hidden) = hidden_label {
                assert!(
                    targets.iter().all(|(l, _)| *l != hidden),
                    "case #{idx} ({tab:?}): self-link {hidden:?} must be hidden"
                );
            }
        });
    }

    // ---- Sequencer live capture: what it sends is recorded ----

    /// A minimal HTTP/1.1 server that answers every request with `head` (its status line and
    /// header lines, CRLF separated) after waiting `delay`, and counts what it has served.
    /// `{n}` anywhere in `head` becomes the number of requests served so far, so each answer
    /// can carry a token of its own.
    fn canned_server(head: &'static str, delay: Duration) -> (u16, Arc<Mutex<usize>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let served = Arc::new(Mutex::new(0usize));
        let count = served.clone();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let count = count.clone();
                std::thread::spawn(move || {
                    let mut s = s;
                    let mut buf = Vec::new();
                    let mut byte = [0u8; 1];
                    while !buf.ends_with(b"\r\n\r\n") && s.read(&mut byte).unwrap_or(0) == 1 {
                        buf.push(byte[0]);
                    }
                    let n = {
                        let mut c = count.lock().unwrap();
                        *c += 1;
                        *c
                    };
                    std::thread::sleep(delay);
                    let body = "page body";
                    let head = head.replace("{n}", &n.to_string());
                    let _ = s.write_all(
                        format!("{head}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes(),
                    );
                });
            }
        });
        (port, served)
    }

    /// An app set up to capture `samples` tokens from a local server, one thread at a time so
    /// what is recorded is exactly what was asked for.
    fn capture_app(port: u16, samples: usize) -> (egui::Context, App) {
        let (ctx, mut app) = test_app();
        app.seq_origin = format!("http://127.0.0.1:{port}");
        app.seq_template = format!("GET /login HTTP/1.1\nHost: 127.0.0.1:{port}\nAccept: */*\n\n");
        app.seq_location = crate::sequencer::TokenLocation::Cookie("sid".into());
        app.seq_target_samples = samples;
        app.sequencer_threads = 1;
        (ctx, app)
    }

    /// Run update frames until the capture has finished (or a generous timeout).
    fn drain_capture(ctx: &egui::Context, app: &mut App) {
        for _ in 0..600 {
            let _ = ctx.run(egui::RawInput::default(), |ctx| eframe::App::update(app, ctx, &mut eframe::Frame::_new_kittest()));
            if !app.seq_running {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    /// The recorded entries, in the order they were recorded.
    fn recorded(app: &App) -> Vec<HttpEntry> {
        app.history.entries()
    }

    /// Recorded entries as one line each, for an assertion that fails to say what it found.
    fn summary(log: &[HttpEntry]) -> Vec<String> {
        log.iter().map(|e| format!("#{} {} {} {} -- {}", e.id, e.tool, e.method, e.url, e.status)).collect()
    }

    /// Live capture records every request it sends under its own name, whether or not the
    /// response turned out to hold a token: a response the token is not in is the one the
    /// user most needs to read afterwards.
    #[test]
    fn live_capture_records_what_it_sends_matrix() {
        struct Case {
            name: &'static str,
            head: &'static str,
            status: &'static str,
            /// Tokens the capture should come away with.
            tokens: usize,
        }
        let cases = [
            Case {
                name: "a response the token is read from",
                head: "HTTP/1.1 200 OK\r\nSet-Cookie: sid=token{n}; Path=/",
                status: "200 OK",
                tokens: 2,
            },
            Case {
                name: "a response with no token in it at all",
                head: "HTTP/1.1 404 Not Found",
                status: "404 Not Found",
                tokens: 0,
            },
        ];
        assert_table!(cases, |idx, case| {
            // answered slowly enough that the recorded duration cannot be mistaken for zero
            let (port, served) = canned_server(case.head, Duration::from_millis(12));
            let (ctx, mut app) = capture_app(port, 2);
            start_sequencer(&mut app);
            drain_capture(&ctx, &mut app);
            let what = format!("case #{idx} ({})", case.name);

            assert_eq!(app.seq_samples.len(), case.tokens, "{what}: tokens collected");
            let sent = *served.lock().unwrap();
            assert!(sent > 0, "{what}: the capture sent nothing");
            let log = recorded(&app);
            assert_eq!(log.len(), sent, "{what}: every request it sent was recorded ({:?})", summary(&log));

            let e = log.first().expect("an entry");
            assert_eq!(e.tool, "Sequencer", "{what}: recorded under its own name");
            assert_eq!(e.method, "GET", "{what}: method");
            assert_eq!(e.host, format!("127.0.0.1:{port}"), "{what}: host");
            assert_eq!(e.path, "/login", "{what}: path");
            assert_eq!(e.url, format!("http://127.0.0.1:{port}/login"), "{what}: url");
            assert_eq!(e.status, case.status, "{what}: status");
            assert_eq!(e.length, "page body".len(), "{what}: response length");
            assert_eq!(e.request, http::Message::from(&app.seq_template), "{what}: the raw request it sent");
            assert_eq!(
                e.response.text().lines().next(),
                Some(format!("HTTP/1.1 {}", case.status).as_str()),
                "{what}: the recorded response opens with a wire-format status line ({:?})",
                e.response
            );
            assert!(e.response.text().ends_with("page body"), "{what}: the response body ({:?})", e.response);
            assert!(e.time > 0, "{what}: recorded with the time it happened");
            assert!(
                (10..60_000).contains(&e.elapsed_ms),
                "{what}: the exchange took {}ms, and the server waited 12ms before answering",
                e.elapsed_ms
            );
            if case.tokens > 0 {
                let tokens: Vec<&str> = app.seq_samples.iter().map(String::as_str).collect();
                assert_eq!(tokens, ["token1", "token2"], "{what}: the tokens are the ones the responses carried");
            } else {
                assert!(app.seq_message.contains("No token found"), "{what}: the miss is reported ({})", app.seq_message);
            }
        });
    }

    /// The audit worker records what it sends too, under its own name: the page it fetches
    /// and the marker probe that follows it. This is the other background sender that reaches
    /// a target of its own, and it must not be the one tool whose traffic goes unrecorded.
    #[test]
    fn the_audit_worker_records_the_requests_it_sends() {
        let (port, served) = canned_server("HTTP/1.1 200 OK", Duration::ZERO);
        let (ctx, mut app) = test_app();
        // the task the scan is given, after the live passive one a project starts with
        let task = app.tasks.len();
        start_scan(&mut app, format!("http://127.0.0.1:{port}/shop"), false);
        for _ in 0..600 {
            let _ = ctx.run(egui::RawInput::default(), |ctx| eframe::App::update(&mut app, ctx, &mut eframe::Frame::_new_kittest()));
            if !app.tasks[task].running {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(!app.tasks[task].running, "the audit finished ({:?})", app.tasks[task].log);
        let log = recorded(&app);
        assert_eq!(log.len(), *served.lock().unwrap(), "every request it sent was recorded ({:?})", summary(&log));
        assert!(log.iter().all(|e| e.tool == "Scanner"), "recorded under its own name ({:?})", summary(&log));
        assert!(log.iter().any(|e| e.path == "/shop"), "the page it audited ({:?})", summary(&log));
        assert!(log.iter().any(|e| e.path.contains("?q=")), "and the marker probe ({:?})", summary(&log));
    }

    /// Pausing capture stops the record and nothing else: the tool goes on sending and goes on
    /// collecting its tokens, and recording picks up again the moment capture is resumed.
    #[test]
    fn pausing_capture_stops_the_record_and_not_the_sequencer() {
        let (port, served) = canned_server("HTTP/1.1 200 OK\r\nSet-Cookie: sid=token{n}; Path=/", Duration::ZERO);
        let (ctx, mut app) = capture_app(port, 3);
        app.capture_paused.store(true, std::sync::atomic::Ordering::Relaxed);
        start_sequencer(&mut app);
        drain_capture(&ctx, &mut app);
        assert_eq!(app.seq_samples.len(), 3, "the capture ran to the end while paused");
        assert_eq!(*served.lock().unwrap(), 3, "and the requests really were sent");
        assert!(recorded(&app).is_empty(), "nothing was recorded while capture was paused");
        assert_eq!(*app.next_id.lock().unwrap(), 0, "and no entry id was spent");

        // resumed: the next capture is recorded as usual
        app.capture_paused.store(false, std::sync::atomic::Ordering::Relaxed);
        app.seq_samples.clear();
        app.seq_target_samples = 2;
        start_sequencer(&mut app);
        drain_capture(&ctx, &mut app);
        let log = recorded(&app);
        assert_eq!(log.len(), 2, "recording picked up again ({:?})", summary(&log));
        assert!(log.iter().all(|e| e.tool == "Sequencer"), "under the Sequencer's name");
    }

    /// Stopping a capture part way through keeps what it has already sent.
    #[test]
    fn stopping_a_capture_keeps_the_requests_it_already_sent() {
        let (port, _served) = canned_server("HTTP/1.1 200 OK\r\nSet-Cookie: sid=token{n}; Path=/", Duration::from_millis(20));
        let (ctx, mut app) = capture_app(port, 50);
        start_sequencer(&mut app);
        // one frame at a time until the first token is in, then stop as the Stop button does
        for _ in 0..600 {
            let _ = ctx.run(egui::RawInput::default(), |ctx| eframe::App::update(&mut app, ctx, &mut eframe::Frame::_new_kittest()));
            if !app.seq_samples.is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        app.seq_stop.store(true, std::sync::atomic::Ordering::SeqCst);
        drain_capture(&ctx, &mut app);
        let log = recorded(&app);
        assert!(!log.is_empty(), "the requests sent before the stop are still recorded");
        assert!(log.len() < 50, "and the capture did stop early ({} recorded)", log.len());
        assert!(log.iter().all(|e| e.tool == "Sequencer" && e.status == "200 OK"), "{:?}", summary(&log));
    }

    /// A registered program is reachable through the same dispatch every other destination
    /// uses, so a menu does not need to know whether a target is built in or added by hand.
    #[test]
    fn send_to_routes_a_message_to_a_registered_program() {
        let (_ctx, mut app) = crate::test_utils::MockAppBuilder::new().build_with_ctx();
        // a program that exists and succeeds, so the dispatch path runs end to end
        app.settings.external_tools = vec![crate::tooling::ExternalTool {
            name: "probe".into(),
            command: "true".into(),
            args: "--target {url}".into(),
            stdin_mode: crate::tooling::ToolStdinMode::RawRequest,
            ..Default::default()
        }];
        let e = crate::http::HttpEntry {
            row: crate::http::EntryRow {
                id: 1, tool: "Proxy".into(), method: "GET".into(), host: "shop.test".into(), path: "/cart".into(),
                status: "200 OK".into(), length: 2, mime: "text/html".into(),
                url: "http://shop.test/cart".into(), truncated: false, time: 0, elapsed_ms: 0, graphql: String::new(),
                ..Default::default()
            },
            request: "GET /cart HTTP/1.1\r\nHost: shop.test\r\n\r\n".into(),
            response: "HTTP/1.1 200 OK\r\n\r\nok".into(),
        };
        // routed by index; the work happens on a thread, so what is checked here is that the
        // dispatch accepts it and leaves the app alone (no tab change, nothing recorded)
        let before = app.tab;
        send_to(&mut app, &e, SendTo::External(0));
        assert_eq!(app.tab, before, "running a program does not move the user somewhere else");

        // an index with no tool behind it, and an unfinished tool, are both no-ops
        send_to(&mut app, &e, SendTo::External(9));
        app.settings.external_tools[0].command.clear();
        send_to(&mut app, &e, SendTo::External(0));
        assert_eq!(app.tab, before);
    }

    /// Findings a program reported reach the issue store through the same consolidation the
    /// audit engine uses: a repeat of one already there is merged rather than listed twice,
    /// and what is really new is counted on the run that found it.
    #[test]
    fn imported_findings_reach_the_issue_store_deduplicated() {
        let (_ctx, mut app) = crate::test_utils::MockAppBuilder::new().build_with_ctx();
        let ctx = crate::tooling::ToolContext {
            url: "https://shop.test/cart".into(),
            request: "GET /cart HTTP/1.1\r\nHost: shop.test\r\n\r\n".into(),
            response: "HTTP/1.1 200 OK\r\n\r\nok".into(),
            ..Default::default()
        };
        let doc = r#"{"findings":[
            {"title":"Reflected input","severity":"medium"},
            {"title":"Reflected input","severity":"medium"},
            {"title":"Directory listing","severity":"low","url":"https://shop.test/files/"}
        ]}"#;
        let parsed = crate::tooling::parse_findings(doc, &ctx).expect("it reads");
        assert_eq!(parsed.len(), 3, "the document named three");

        // left on a run, as a worker thread leaves them, and taken from there
        let id = app.runs.begin(
            "reporter",
            crate::tooling::RunOrigin::Program("reporter".into()),
            &ctx,
        );
        app.runs.offer_findings(id, parsed);
        drain_tool_findings(&mut app);

        assert_eq!(app.findings.len(), 2, "the repeat was merged: {:?}", app.findings);
        let names: Vec<&str> = app.findings.iter().map(|f| f.name.as_str()).collect();
        assert!(names.contains(&"Reflected input") && names.contains(&"Directory listing"), "{names:?}");
        assert_eq!(app.findings[0].severity, crate::scan::Severity::Medium, "highest severity first");
        let run = app.runs.get(id).expect("the run was recorded");
        assert_eq!(run.imported_count, 2, "and the run counted what it put there");
        assert_eq!(run.imported.len(), 3, "while listing every one it reported");
        assert!(run.imported[0].contains("Reflected input"), "{:?}", run.imported);

        // the same document again adds nothing, and says so
        let again = crate::tooling::parse_findings(doc, &ctx).expect("it reads");
        let id2 = app.runs.begin("reporter", crate::tooling::RunOrigin::Program("reporter".into()), &ctx);
        app.runs.offer_findings(id2, again);
        drain_tool_findings(&mut app);
        assert_eq!(app.findings.len(), 2, "nothing new the second time");
        assert_eq!(app.runs.get(id2).expect("recorded").imported_count, 0);

        // a project with imported issues in it is a project worth saving
        assert!(app.has_project_data(), "the issues are project data");
    }

    /// The Automation tab's target bar stands for a whole exchange: the one it was picked
    /// from, or the most recent recorded one for the address, or the address alone.
    #[test]
    fn the_automation_target_resolves_to_an_exchange_matrix() {
        let fixture = crate::test_utils::HttpFixture::get("shop.test", "/cart").with_response("200 OK", "cart");
        let url = fixture.url();
        let entry = fixture.into_history_entry(7, "Proxy");
        let request = entry.request.text().into_owned();

        struct Case {
            name: &'static str,
            open: fn(&mut App),
            url: &'static str,
            has_request: bool,
        }
        let cases = [
            Case {
                name: "picked from the history",
                open: |app| {
                    app.automation_source = Some(7);
                    app.automation_target = "http://shop.test/cart".into();
                },
                url: "http://shop.test/cart",
                has_request: true,
            },
            Case {
                name: "typed, and matching a recorded exchange",
                open: |app| {
                    app.automation_source = None;
                    app.automation_target = "http://shop.test/cart".into();
                },
                url: "http://shop.test/cart",
                has_request: true,
            },
            Case {
                name: "typed, matching nothing recorded",
                open: |app| {
                    app.automation_source = None;
                    app.automation_target = "https://other.test/x".into();
                },
                url: "https://other.test/x",
                has_request: false,
            },
            Case {
                name: "nothing given at all",
                open: |app| {
                    app.automation_source = None;
                    app.automation_target.clear();
                },
                url: "",
                has_request: false,
            },
        ];
        assert_table!(cases, |idx, case| {
            let (_ctx, mut app) = crate::test_utils::MockAppBuilder::new()
                .with_history_entry(entry.clone())
                .build_with_ctx();
            assert_eq!(url, "http://shop.test/cart", "the fixture's address");
            (case.open)(&mut app);
            let ctx = automation_context(&app);
            assert_eq!(ctx.url, case.url, "case #{idx} ({})", case.name);
            assert_eq!(
                !ctx.request.is_empty(),
                case.has_request,
                "case #{idx} ({}): the exchange {}",
                case.name,
                if case.has_request { "came with it" } else { "is not there to find" }
            );
            if case.has_request {
                assert_eq!(ctx.request, request, "case #{idx} ({}): and it is the right one", case.name);
                assert_eq!(ctx.method, "GET", "case #{idx} ({})", case.name);
                assert_eq!(ctx.host, "shop.test", "case #{idx} ({})", case.name);
                assert_eq!(ctx.port, "80", "case #{idx} ({})", case.name);
            }
        });
    }

    /// Running with nothing selected, or with an unfinished program selected, says why rather
    /// than starting something: the run history stays as it was.
    #[test]
    fn running_without_something_to_run_says_why_matrix() {
        use crate::ui_automation::AutomationSel;
        struct Case {
            name: &'static str,
            open: fn(&mut App),
            says: &'static str,
        }
        let cases = [
            Case { name: "no target", open: |app| { app.automation_target.clear(); }, says: "target address" },
            Case {
                name: "nothing selected",
                open: |app| {
                    app.automation_target = "http://h.test/".into();
                    app.automation_sel = AutomationSel::None;
                },
                says: "Choose a program",
            },
            Case {
                name: "an unfinished program",
                open: |app| {
                    app.automation_target = "http://h.test/".into();
                    app.settings.external_tools = vec![crate::tooling::ExternalTool::default()];
                    app.automation_sel = AutomationSel::Program(0);
                },
                says: "menu label",
            },
            Case {
                name: "a pipeline with no steps",
                open: |app| {
                    app.automation_target = "http://h.test/".into();
                    app.settings.automation_plans =
                        vec![crate::tooling::AutomationPlan { name: "empty".into(), steps: Vec::new(), ..Default::default() }];
                    app.automation_sel = AutomationSel::Pipeline(0);
                },
                says: "at least one step",
            },
        ];
        assert_table!(cases, |idx, case| {
            let (_ctx, mut app) = crate::test_utils::MockAppBuilder::new().build_with_ctx();
            (case.open)(&mut app);
            run_automation_selection(&mut app);
            assert!(
                app.automation_msg.contains(case.says),
                "case #{idx} ({}): expected {:?} in {:?}",
                case.name,
                case.says,
                app.automation_msg
            );
            assert!(app.runs.snapshot().is_empty(), "case #{idx} ({}): nothing was started", case.name);
        });
    }

    /// A run started from the Automation tab, and one started from a "Send to" menu, both
    /// appear in the run history -- the one place a run's output can be read.
    #[test]
    fn every_way_of_starting_a_program_is_recorded_matrix() {
        use crate::ui_automation::AutomationSel;
        let tool = crate::tooling::ExternalTool {
            name: "probe".into(),
            command: "true".into(),
            args: "--target {url}".into(),
            ..Default::default()
        };
        let cases: [(&str, fn(&mut App)); 2] = [
            ("the Automation tab's Run button", |app| {
                app.automation_target = "http://shop.test/cart".into();
                app.automation_sel = AutomationSel::Program(0);
                run_automation_selection(app);
            }),
            ("a \"Send to\" menu", |app| {
                send_message_to(
                    app,
                    SendTo::External(0),
                    "http://shop.test/cart",
                    "GET /cart HTTP/1.1\r\nHost: shop.test\r\n\r\n",
                    "HTTP/1.1 200 OK\r\n\r\nok",
                );
            }),
        ];
        assert_table!(cases, |idx, (what, start)| {
            let (_ctx, mut app) = crate::test_utils::MockAppBuilder::new().build_with_ctx();
            app.settings.external_tools = vec![tool.clone()];
            let before = app.tab;
            start(&mut app);
            assert_eq!(app.tab, before, "case #{idx} ({what}): running does not move the user");
            let runs = app.runs.snapshot();
            assert_eq!(runs.len(), 1, "case #{idx} ({what}): the run was recorded");
            assert_eq!(runs[0].label, "probe", "case #{idx} ({what})");
            assert_eq!(runs[0].target_url, "http://shop.test/cart", "case #{idx} ({what})");
            assert_eq!(
                runs[0].origin,
                crate::tooling::RunOrigin::Program("probe".into()),
                "case #{idx} ({what}): and it knows what to start again"
            );
        });
    }

    /// Starting a recorded run again runs the same thing on the same message; one whose
    /// program has since been removed says so instead of running something else.
    #[test]
    fn a_recorded_run_can_be_started_again() {
        let (_ctx, mut app) = crate::test_utils::MockAppBuilder::new().build_with_ctx();
        app.settings.external_tools = vec![crate::tooling::ExternalTool {
            name: "probe".into(),
            command: "true".into(),
            ..Default::default()
        }];
        let ctx = crate::tooling::ToolContext {
            url: "http://shop.test/cart".into(),
            request: "GET /cart HTTP/1.1\r\nHost: shop.test\r\n\r\n".into(),
            ..Default::default()
        };
        let first = app.runs.begin("probe", crate::tooling::RunOrigin::Program("probe".into()), &ctx);
        app.runs.finish(first, crate::tooling::RunStatus::Succeeded, Some(0), 5);

        rerun_automation(&mut app, first);
        let runs = app.runs.snapshot();
        assert_eq!(runs.len(), 2, "a second run was opened");
        assert_eq!(runs[1].target_url, ctx.url, "on the same message as the first");
        assert_eq!(runs[1].context.request, ctx.request);
        assert_eq!(app.automation_run_sel, Some(runs[1].id), "and it is the one being watched");

        // the program it ran is gone: nothing is started, and the reason is on screen
        app.settings.external_tools.clear();
        rerun_automation(&mut app, first);
        assert_eq!(app.runs.snapshot().len(), 2, "nothing further was started");
        assert!(app.automation_msg.contains("probe"), "{:?}", app.automation_msg);

        // and a run id that is not there at all is simply no-op
        rerun_automation(&mut app, 9999);
        assert_eq!(app.runs.snapshot().len(), 2);
    }
}
