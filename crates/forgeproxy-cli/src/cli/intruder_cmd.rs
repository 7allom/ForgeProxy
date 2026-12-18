use super::*;

// ---- intruder ------------------------------------------------------------

const INTRUDER_USAGE: &str = "\
forgeproxy intruder --req <file> (--wordlist <file> | --numbers <range> | --charset <chars>) [options]

Replay a request with each value of an input iteration set in its marked positions. Mark a
position by wrapping it in section signs, like id=\u{00a7}1\u{00a7}.

Options:
  --req <path>           The raw request, with \u{00a7}\u{00a7} marks. Required.
  --wordlist <path>      One value per line, read from the file as the run goes (a large
                         list is never loaded whole).
  --numbers <range>      The numbers FROM:TO, or FROM:TO:STEP, or FROM:TO:STEP:PAD to
                         zero-pad each to PAD digits (e.g. 1:500, 0:1000:10:4).
  --charset <chars>      Every string made of these characters, of the lengths --length gives.
  --length <min[:max]>   With --charset: the lengths to make (default 1).
  --prefix <text>        With --numbers or --charset: put this before every value.
  --target <url>         Where to send the requests. Without this the request's Host is used.
  --battering-ram        Put the same word in every position at once, rather than one at a time.
  --threads <n>          How many requests to keep in flight (default 10).
  --delay-ms <n>         Wait at least this long between requests, across all threads.
  --retries <n>          Try a request that got no response this many more times (default 2).
  --no-backoff           Don't pause and retry when the target answers 429 or 503.
  --match-status <csv>   Keep only these status codes or classes (e.g. 200,3xx).
  --hide-length <csv>    Drop results whose length is one of these.
  --grep <pattern>       Flag responses matching this substring (or `re:<regex>`). Repeatable.
  --extract <name=re>    Extract capture group 1 from responses into a named column. Repeatable.
  --baseline             Compare each response against a baseline (default values) request.
  --only-diff            With --baseline: show only responses that differ from the baseline.
  --attack-config <path> Load a saved JSON attack config (target, template, sets, rules, grep).
  --raw-payloads         Substitute each word byte for byte. Without this, characters that
                         would otherwise end the value (a space, & or =) are percent-encoded.
  --project <path>       Keep the exchanges in this .forge file.
  --json                 Print the results as JSON instead of a table.
  --config <dir>         Read settings.json from here.
";

/// The input iteration set `intruder` was given: exactly one of `--wordlist`, `--numbers` and
/// `--charset`.
fn intruder_source(parsed: &SubArgs) -> Result<crate::intruder::InputSource, String> {
    use crate::intruder::InputSource;
    let given: Vec<&str> = ["--wordlist", "--numbers", "--charset"].into_iter().filter(|o| parsed.value(o).is_some()).collect();
    if given.len() != 1 {
        return Err(match given.len() {
            0 => "intruder needs one of --wordlist, --numbers or --charset.".to_string(),
            _ => format!("Give only one of {}.", given.join(", ")),
        });
    }
    let prefix = parsed.value("--prefix").unwrap_or("").to_string();
    if let Some(path) = parsed.value("--wordlist") {
        return Ok(InputSource::File { path: path.to_string() });
    }
    if let Some(range) = parsed.value("--numbers") {
        let bad = || format!("--numbers wants FROM:TO[:STEP[:PAD]], like 1:500 or 0:1000:10:4, not {range:?}.");
        let parts: Vec<&str> = range.split(':').map(str::trim).collect();
        if !(2..=4).contains(&parts.len()) {
            return Err(bad());
        }
        let num = |s: &str| s.parse::<i64>().map_err(|_| bad());
        let (from, to) = (num(parts[0])?, num(parts[1])?);
        let step = parts.get(2).map_or(Ok(if to >= from { 1 } else { -1 }), |s| num(s))?;
        let pad = parts.get(3).map_or(Ok(0), |s| s.parse::<usize>().map_err(|_| bad()))?;
        if step == 0 {
            return Err("--numbers can't step by 0.".to_string());
        }
        return Ok(InputSource::Numbers { from, to, step, pad, prefix });
    }
    let charset = parsed.value("--charset").unwrap_or("").to_string();
    let length = parsed.value("--length").unwrap_or("1");
    let bad = || format!("--length wants MIN or MIN:MAX (1 to 16), like 1:4, not {length:?}.");
    let (min, max) = match length.split_once(':') {
        Some((a, b)) => (a.trim().parse::<usize>().map_err(|_| bad())?, b.trim().parse::<usize>().map_err(|_| bad())?),
        None => {
            let n = length.trim().parse::<usize>().map_err(|_| bad())?;
            (n, n)
        }
    };
    if min == 0 || max < min || max > 16 {
        return Err(bad());
    }
    Ok(InputSource::Characters { charset, min_len: min, max_len: max, prefix })
}

pub(super) fn sub_intruder(argv: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let parsed = match SubArgs::parse(
        argv,
        &["--req", "--wordlist", "--numbers", "--charset", "--length", "--prefix", "--target", "--threads", "--match-status", "--hide-length", "--project", "--config", "--delay-ms", "--retries", "--attack-config"],
        &["--battering-ram", "--json", "--raw-payloads", "--no-backoff", "--baseline", "--only-diff"],
        &["--grep", "--extract"],
    ) {
        Ok(p) => p,
        Err(e) => return refuse(err, &e),
    };
    if parsed.help {
        let _ = write!(out, "{INTRUDER_USAGE}");
        return EXIT_OK;
    }
    let loaded_cfg: Option<crate::intruder::AttackConfig> = match parsed.value("--attack-config") {
        Some(path) => match std::fs::read_to_string(path).map_err(|e| e.to_string()).and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string())) {
            Ok(c) => Some(c),
            Err(e) => return refuse(err, &format!("Couldn't load --attack-config {path}: {e}")),
        },
        None => None,
    };

    let (template, plan, mut grep_match, mut grep_extract, mut compare_baseline, cfg_target, cfg_update_host) = if let Some(cfg) = loaded_cfg {
        let tmpl = match parsed.value("--req") {
            Some(p) => match read_request_file(p) {
                Ok(t) => t,
                Err(e) => return refuse(err, &e),
            },
            None => cfg.template.clone(),
        };
        if crate::intruder::count_positions(&tmpl) == 0 {
            let _ = writeln!(err, "The request has no \u{00a7}\u{00a7} marks, so there is nothing to vary.");
            return EXIT_FAILED;
        }
        let mut sets = Vec::with_capacity(cfg.sets.len());
        let mut rules = Vec::with_capacity(cfg.sets.len());
        for s in &cfg.sets {
            match s.source.build(&s.list) {
                Ok(built) => {
                    sets.push(built);
                    rules.push(s.rules.clone());
                }
                Err(e) => return refuse(err, &e),
            }
        }
        let encoding = if parsed.has("--raw-payloads") {
            crate::intruder::PayloadEncoding::Raw
        } else {
            cfg.payload_encoding
        };
        let plan = crate::intruder::AttackPlan::with_sets_and_rules(cfg.attack_type, &tmpl, sets, rules).with_encoding(encoding);
        (tmpl, plan, cfg.grep_match, cfg.grep_extract, cfg.compare_baseline, Some(cfg.target), Some(cfg.update_host))
    } else {
        let Some(req_path) = parsed.value("--req") else {
            let _ = writeln!(err, "intruder needs --req <file>, and one of --wordlist, --numbers or --charset.");
            return EXIT_FAILED;
        };
        let source = match intruder_source(&parsed) {
            Ok(s) => s,
            Err(e) => return refuse(err, &e),
        };
        let template = match read_request_file(req_path) {
            Ok(t) => t,
            Err(e) => return refuse(err, &e),
        };
        if crate::intruder::count_positions(&template) == 0 {
            let _ = writeln!(err, "The request has no \u{00a7}\u{00a7} marks, so there is nothing to vary.");
            return EXIT_FAILED;
        }
        let words = match source.build("") {
            Ok(set) => set,
            Err(e) => return refuse(err, &e),
        };
        if words.is_empty() {
            let _ = writeln!(err, "The input set is empty.");
            return EXIT_FAILED;
        }
        let kind = if parsed.has("--battering-ram") {
            crate::intruder::AttackType::BatteringRam
        } else {
            crate::intruder::AttackType::Sniper
        };
        let encoding = if parsed.has("--raw-payloads") {
            crate::intruder::PayloadEncoding::Raw
        } else {
            crate::intruder::PayloadEncoding::Auto
        };
        let plan = crate::intruder::AttackPlan::with_sets(kind, &template, vec![words]).with_encoding(encoding);
        (template, plan, Vec::new(), Vec::new(), false, None, None)
    };
    if parsed.has("--baseline") || parsed.has("--only-diff") {
        compare_baseline = true;
    }
    for raw_g in parsed.multi.get("--grep").map(Vec::as_slice).unwrap_or(&[]) {
        if let Some(re_pat) = raw_g.strip_prefix("re:") {
            grep_match.push(crate::intruder::GrepMatchRule {
                label: re_pat.to_string(),
                pattern: re_pat.to_string(),
                regex: true,
                case_sensitive: false,
            });
        } else {
            grep_match.push(crate::intruder::GrepMatchRule {
                label: raw_g.clone(),
                pattern: raw_g.clone(),
                regex: false,
                case_sensitive: false,
            });
        }
    }
    for raw_e in parsed.multi.get("--extract").map(Vec::as_slice).unwrap_or(&[]) {
        let (name, pat) = match raw_e.split_once('=') {
            Some((n, p)) if !n.trim().is_empty() && !p.is_empty() => (n.trim().to_string(), p.to_string()),
            _ => return refuse(err, &format!("--extract wants NAME=REGEX, not {raw_e:?}.")),
        };
        grep_extract.push(crate::intruder::GrepExtractRule { name, pattern: pat });
    }

    let threads = match parsed.number("--threads", 10) {
        Ok(n) => n.clamp(1, 50),
        Err(e) => return refuse(err, &e),
    };
    let keep = match parse_status_filter(parsed.value("--match-status")) {
        Ok(f) => f,
        Err(e) => return refuse(err, &e),
    };
    let hide_len = match parse_len_filter(parsed.value("--hide-length")) {
        Ok(f) => f,
        Err(e) => return refuse(err, &e),
    };

    // the origin every request connects to, taken once from the target or the first request
    let target_opt = parsed.value("--target").or_else(|| cfg_target.as_deref().filter(|s| !s.is_empty()));
    let origin = match request_origin(&template, target_opt) {
        Ok(o) => o,
        Err(e) => return refuse(err, &e),
    };
    let settings = settings_of_config(&parsed, err);
    let plan = std::sync::Arc::new(plan);
    let total = plan.len();
    if total == 0 {
        let _ = writeln!(err, "These payloads produce no requests for this attack type.");
        return EXIT_FAILED;
    }
    let _ = writeln!(err, "{} requests against {origin}...", total);

    // Open `--project` up front so its SessionManager applies to every Intruder worker.
    let mut project = match parsed.value("--project") {
        Some(path) => match open_or_new_project(path, "Intruder run") {
            Ok(f) => Some((path.to_string(), f)),
            Err(e) => return refuse(err, &e),
        },
        None => None,
    };
    let shared_session = project
        .as_ref()
        .map(|(_, f)| std::sync::Arc::new(std::sync::Mutex::new(f.session.clone())));
    // one row per request, gathered off the worker threads and then put back in order
    let rows = std::sync::Arc::new(std::sync::Mutex::new(Vec::<IntruderRow>::new()));
    let next = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let effective_settings = project
        .as_ref()
        .map(|(_, f)| settings.with_overrides(&f.overrides))
        .unwrap_or_else(|| settings.clone());
    let opts = effective_settings.send_options();
    let update_host = cfg_update_host.unwrap_or(settings.int_update_host);
    let keep_bodies = project.is_some();
    let workers = threads.min(total);
    let pool = match pool_options(&parsed, &settings, workers, settings.int_delay_ms) {
        Ok(p) => crate::pool::ResourcePool::new(p),
        Err(e) => return refuse(err, &e),
    };
    // a headless run is stopped by ending the process: the pool's waits never see a stop
    let never = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let baseline: std::sync::Arc<Option<crate::intruder::BaselineRef>> = if compare_baseline {
        let base_raw = plan.baseline_request();
        let (method, path, _, body) = crate::http::parse_raw_request(&base_raw);
        let mut headers = crate::intruder::dispatch_headers(&base_raw, update_host);
        let path = if path.starts_with('/') { path } else { format!("/{path}") };
        let full = format!("{origin}{path}");
        if let Some(s) = shared_session.as_ref() {
            let mgr = s.lock().unwrap_or_else(|e| e.into_inner());
            if mgr.has_active_rule(crate::session::SessionTool::Intruder, &full) {
                mgr.prepare_request(crate::session::SessionTool::Intruder, &full, &mut headers);
            }
        }
        let agent = crate::http::agent_for_url(false, &opts, &full).ok();
        let r = pool.send(&never, || match &agent {
            Some(a) => crate::http::send_with(a, &method, &full, &headers, &body, true, &opts),
            None => crate::http::send(&method, &full, &headers, &body, false, true, &opts),
        });
        std::sync::Arc::new(r.error.is_none().then(|| crate::intruder::BaselineRef::from_response(&r.status, r.length, &r.body)))
    } else {
        std::sync::Arc::new(None)
    };
    let grep_match = std::sync::Arc::new(grep_match);
    let grep_extract = std::sync::Arc::new(grep_extract);
    let mut handles = Vec::new();
    for _ in 0..workers {
        let (plan, rows, next, origin, opts, pool, never, session, grep_match, grep_extract, baseline) = (
            plan.clone(),
            rows.clone(),
            next.clone(),
            origin.clone(),
            opts.clone(),
            pool.clone(),
            never.clone(),
            shared_session.clone(),
            grep_match.clone(),
            grep_extract.clone(),
            baseline.clone(),
        );
        handles.push(std::thread::spawn(move || {
            let agent = crate::http::agent_for_url(false, &opts, &origin).ok();
            loop {
                let i = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if i >= total {
                    break;
                }
                let (payload, raw) = plan.request(i);
                let (method, path, _, body) = crate::http::parse_raw_request(&raw);
                let mut headers = crate::intruder::dispatch_headers(&raw, update_host);
                let path = if path.starts_with('/') { path } else { format!("/{path}") };
                let full = format!("{origin}{path}");
                let (session_active, sent_gen) = session.as_ref().map_or((false, 0u64), |s| {
                    let mgr = s.lock().unwrap_or_else(|e| e.into_inner());
                    if mgr.has_active_rule(crate::session::SessionTool::Intruder, &full) {
                        (true, mgr.prepare_request(crate::session::SessionTool::Intruder, &full, &mut headers))
                    } else {
                        (false, 0)
                    }
                });
                let mut r = pool.send(&never, || match &agent {
                    Some(a) => crate::http::send_with(a, &method, &full, &headers, &body, true, &opts),
                    None => crate::http::send(&method, &full, &headers, &body, false, true, &opts),
                });
                if session_active {
                    if let Some(sess) = session.as_ref() {
                        let should_retry = crate::session::on_response_shared(
                            sess,
                            crate::session::SessionTool::Intruder,
                            &full,
                            &r,
                            sent_gen,
                            &opts,
                            Some(&never),
                        )
                        .unwrap_or(false);
                        if should_retry {
                            sess.lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .prepare_request(crate::session::SessionTool::Intruder, &full, &mut headers);
                            r = pool.send(&never, || match &agent {
                                Some(a) => crate::http::send_with(a, &method, &full, &headers, &body, true, &opts),
                                None => crate::http::send(&method, &full, &headers, &body, false, true, &opts),
                            });
                        }
                    }
                }
                let elapsed_ms = r.elapsed.as_millis();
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
                let extracts: Vec<(String, String)> = grep_extract
                    .iter()
                    .map(|rule| (rule.display_name().to_string(), rule.extract(&resp_haystack)))
                    .collect();
                let differs_from_baseline = r.error.is_none()
                    && baseline.as_ref().as_ref().is_some_and(|b| b.differs_from(&r.status, r.length, &r.body));
                let req_kept = if keep_bodies {
                    if session_active {
                        crate::insertion::PreparedRequest { method: method.clone(), url: full.clone(), headers, body }.to_raw()
                    } else {
                        raw
                    }
                } else {
                    String::new()
                };
                if !keep_bodies {
                    clear_unpersisted_result(&mut r);
                }
                rows.lock().unwrap_or_else(|e| e.into_inner()).push(IntruderRow {
                    index: i + 1,
                    payload,
                    status: r.status.clone(),
                    status_code: crate::http::status_code(&r.status),
                    length: r.length,
                    elapsed_ms,
                    differs_from_baseline,
                    grep_matches,
                    extracts,
                    error: r.error.clone(),
                    method,
                    url: full,
                    request: req_kept,
                    result: r,
                });
            }
        }));
    }
    for h in handles {
        let _ = h.join();
    }
    let mut rows = std::sync::Arc::try_unwrap(rows).map(|m| m.into_inner().unwrap_or_else(|e| e.into_inner())).unwrap_or_default();
    rows.sort_by_key(|r| r.index);

    let only_diff = parsed.has("--only-diff");
    let shown: Vec<&IntruderRow> = rows
        .iter()
        .filter(|r| keep.as_ref().map_or(true, |f| f.allows(r.status_code)))
        .filter(|r| !hide_len.contains(&r.length))
        .filter(|r| !only_diff || r.differs_from_baseline)
        .collect();

    if parsed.has("--json") {
        let items: Vec<serde_json::Value> = shown
            .iter()
            .map(|r| {
                let mut ex = serde_json::Map::new();
                for (k, v) in &r.extracts {
                    ex.insert(k.clone(), serde_json::Value::String(v.clone()));
                }
                serde_json::json!({
                    "index": r.index,
                    "payload": r.payload,
                    "status": r.status,
                    "status_code": r.status_code,
                    "length": r.length,
                    "elapsed_ms": r.elapsed_ms,
                    "differs_from_baseline": r.differs_from_baseline,
                    "grep_matches": r.grep_matches,
                    "extracts": ex,
                    "error": r.error,
                })
            })
            .collect();
        let _ = writeln!(out, "{}", serde_json::to_string_pretty(&serde_json::json!({ "results": items })).unwrap_or_else(|_| "{}".into()));
    } else {
        let has_extra = compare_baseline || !grep_match.is_empty() || !grep_extract.is_empty();
        for r in &shown {
            if has_extra {
                let diff = if r.differs_from_baseline { "DIFF" } else { "-" };
                let gm = r.grep_matches.join(",");
                let ex: Vec<String> = r.extracts.iter().map(|(k, v)| format!("{k}={v}")).collect();
                let _ = writeln!(out, "{}\t{}\t{}\t{}\t{} ms\t{}\t{}\t{}", r.index, r.payload, r.status, r.length, r.elapsed_ms, diff, gm, ex.join(" "));
            } else {
                let _ = writeln!(out, "{}\t{}\t{}\t{}\t{} ms", r.index, r.payload, r.status, r.length, r.elapsed_ms);
            }
        }
        let _ = writeln!(err, "{} of {} results shown.", shown.len(), rows.len());
    }

    if let Some((path, file)) = project.as_mut() {
        if let Some(sess) = shared_session.as_ref() {
            file.session = sess.lock().unwrap_or_else(|e| e.into_inner()).clone();
        }
        let entries = rows
            .iter()
            .map(|r| entry_of("Intruder", &r.method, &r.url, r.request.clone(), &r.result, r.elapsed_ms as u64))
            .collect();
        append_history(file, entries);
        if let Err(e) = crate::project::write(file, path) {
            return refuse(err, &format!("Couldn't save {path}: {e}"));
        }
        let _ = writeln!(err, "Saved {path}.");
    }
    if !rows.is_empty() && rows.iter().all(|r| r.error.is_some()) {
        EXIT_FAILED
    } else {
        EXIT_OK
    }
}

const DISCOVER_USAGE: &str = "\
forgeproxy discover <base-url> (--wordlist <file> | --numbers <range> | --charset <chars>) [options]

Enumerate routes and directories under <base-url> with recursion and soft-404 baseline filtering.

Options:
  --wordlist <path>      One candidate segment per line, streamed from disk.
  --numbers <range>      Numeric range FROM:TO[:STEP[:PAD]].
  --charset <chars>      Character-set combinations of lengths --length.
  --length <min[:max]>   With --charset: lengths to generate (default 1).
  --prefix <text>        With --numbers or --charset: prefix every candidate.
  --ext <csv>            Comma-separated suffixes to try (default: none, e.g. \", .json, .txt\").
  --depth <n>            Maximum directory recursion depth (default 2).
  --max-requests <n>     Maximum requests to send (default 2000).
  --threads <n>          Concurrent worker threads (default 8).
  --delay-ms <n>         Minimum delay between requests across threads.
  --retries <n>          Retries after a network failure (default 2).
  --no-backoff           Disable automatic 429/503 pause backoff.
  --project <path>       Use site-map names and session rules from this .forge file.
  --json                 Print discovered routes as JSON.
  --config <dir>         Read settings.json from here.
";

pub(super) fn sub_discover(argv: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let parsed = match SubArgs::parse(
        argv,
        &["--wordlist", "--numbers", "--charset", "--length", "--prefix", "--ext", "--depth", "--max-requests", "--threads", "--delay-ms", "--retries", "--project", "--config"],
        &["--json", "--no-backoff", "--no-sitemap"],
        &[],
    ) {
        Ok(p) => p,
        Err(e) => return refuse(err, &e),
    };
    if parsed.help {
        let _ = write!(out, "{DISCOVER_USAGE}");
        return EXIT_OK;
    }
    let Some(base_url) = parsed.positionals.first() else {
        let _ = writeln!(err, "discover needs a base URL (e.g. https://target.example/).");
        return EXIT_FAILED;
    };
    let source = match intruder_source(&parsed) {
        Ok(s) => s,
        Err(e) => return refuse(err, &e),
    };
    let extensions = parsed.value("--ext").map(crate::discovery::parse_extensions).unwrap_or_else(|| vec![String::new()]);
    let max_depth = match parsed.number("--depth", 2) {
        Ok(n) => n.min(6),
        Err(e) => return refuse(err, &e),
    };
    let max_requests = match parsed.number("--max-requests", 2_000) {
        Ok(n) => n.clamp(1, 50_000),
        Err(e) => return refuse(err, &e),
    };
    let threads = match parsed.number("--threads", 8) {
        Ok(n) => n.clamp(1, 32),
        Err(e) => return refuse(err, &e),
    };
    let settings = settings_of_config(&parsed, err);
    let pool_opts = match pool_options(&parsed, &settings, threads, settings.int_delay_ms) {
        Ok(p) => p,
        Err(e) => return refuse(err, &e),
    };
    let project = match parsed.value("--project") {
        Some(path) => match open_or_new_project(path, "Discovery run") {
            Ok(f) => Some(f),
            Err(e) => return refuse(err, &e),
        },
        None => None,
    };
    let (scope, session, sitemap_names) = match &project {
        Some(f) => {
            let mut sm = crate::target::SiteMap::default();
            for e in &f.history {
                sm.insert_url(&e.url, e.id, &e.method, Some(&e.status));
            }
            let names = if parsed.has("--no-sitemap") { Vec::new() } else { crate::discovery::site_map_names(&sm) };
            (f.target_scope.clone(), Some(Arc::new(std::sync::Mutex::new(f.session.clone()))), names)
        }
        None => (crate::scope::TargetScope::default(), None, Vec::new()),
    };
    let cfg = crate::discovery::DiscoveryConfig {
        base_url: base_url.clone(),
        source,
        list: String::new(),
        include_site_map_names: !sitemap_names.is_empty(),
        extensions,
        max_depth,
        max_requests,
        concurrency: threads,
        delay_ms: pool_opts.delay_ms,
        respect_scope: false,
        scripts: settings.scripts.clone(),
    };
    let effective_settings = project
        .as_ref()
        .map(|f| settings.with_overrides(&f.overrides))
        .unwrap_or_else(|| settings.clone());
    let opts = effective_settings.send_options();
    let hits = match crate::discovery::run_discovery(
        &cfg,
        sitemap_names,
        &scope,
        pool_opts,
        &opts,
        session,
        None,
        Arc::new(AtomicBool::new(false)),
        |_| {},
        |_, _, _| {},
    ) {
        Ok(h) => h,
        Err(e) => return refuse(err, &e),
    };
    if parsed.has("--json") {
        let _ = writeln!(out, "{}", serde_json::to_string_pretty(&serde_json::json!({ "hits": hits })).unwrap_or_else(|_| "{}".into()));
    } else {
        for h in &hits {
            let kind = if h.is_dir { "DIR" } else { "FILE" };
            let _ = writeln!(out, "{}\t{}\t{}\t{}", h.status, h.length, kind, h.url);
        }
        let _ = writeln!(err, "{} route(s) discovered.", hits.len());
    }
    EXIT_OK
}

/// One finished Intruder request, before filtering.
struct IntruderRow {
    index: usize,
    payload: String,
    status: String,
    status_code: Option<u16>,
    length: usize,
    elapsed_ms: u128,
    differs_from_baseline: bool,
    grep_matches: Vec<String>,
    extracts: Vec<(String, String)>,
    error: Option<String>,
    method: String,
    url: String,
    request: String,
    result: crate::http::SendResult,
}

/// Which status codes a `--match-status` list keeps: exact codes and `Nxx` classes.
struct StatusFilter {
    codes: std::collections::HashSet<u16>,
    classes: std::collections::HashSet<u16>,
}

impl StatusFilter {
    fn allows(&self, code: Option<u16>) -> bool {
        match code {
            Some(c) => self.codes.contains(&c) || self.classes.contains(&(c / 100)),
            // a request that never answered is kept only when nothing specific was asked for
            None => self.codes.is_empty() && self.classes.is_empty(),
        }
    }
}

fn parse_status_filter(csv: Option<&str>) -> Result<Option<StatusFilter>, String> {
    let Some(csv) = csv else { return Ok(None) };
    let mut codes = std::collections::HashSet::new();
    let mut classes = std::collections::HashSet::new();
    for token in csv.split(',').map(str::trim).filter(|t| !t.is_empty()) {
        let lower = token.to_ascii_lowercase();
        if let Some(digit) = lower.strip_suffix("xx") {
            match digit.parse::<u16>() {
                Ok(n) if (1..=5).contains(&n) => {
                    classes.insert(n);
                }
                _ => return Err(format!("--match-status: {token:?} is not a status class like 2xx.")),
            }
        } else {
            match token.parse::<u16>() {
                Ok(n) => {
                    codes.insert(n);
                }
                Err(_) => return Err(format!("--match-status: {token:?} is not a status code.")),
            }
        }
    }
    Ok(Some(StatusFilter { codes, classes }))
}

fn clear_unpersisted_result(r: &mut crate::http::SendResult) {
    r.body = String::new();
    r.headers = String::new();
    r.raw_body = None;
}

fn parse_len_filter(csv: Option<&str>) -> Result<std::collections::HashSet<usize>, String> {
    let mut set = std::collections::HashSet::new();
    if let Some(csv) = csv {
        for token in csv.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            match token.parse::<usize>() {
                Ok(n) => {
                    set.insert(n);
                }
                Err(_) => return Err(format!("--hide-length: {token:?} is not a length.")),
            }
        }
    }
    Ok(set)
}

#[cfg(test)]
mod tests {
    use super::clear_unpersisted_result;

    #[test]
    fn clear_unpersisted_result_releases_raw_body_alongside_text_fields() {
        let mut r = crate::http::SendResult {
            status: "200 OK".into(),
            version: "HTTP/1.1".into(),
            headers: "Content-Type: application/octet-stream\n".into(),
            body: "lossy-preview".into(),
            raw_body: Some(vec![0x89, 0x50, 0x4e, 0x47, 0xff, 0x00]),
            length: 6,
            mime: "application/octet-stream".into(),
            elapsed: std::time::Duration::from_millis(12),
            error: None,
        };

        clear_unpersisted_result(&mut r);

        assert!(r.body.is_empty());
        assert_eq!(r.body.capacity(), 0);
        assert!(r.headers.is_empty());
        assert_eq!(r.headers.capacity(), 0);
        assert!(r.raw_body.is_none());
        assert_eq!(r.status, "200 OK");
        assert_eq!(r.length, 6);
        assert_eq!(r.elapsed, std::time::Duration::from_millis(12));
    }
}

