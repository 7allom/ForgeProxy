use super::*;

// ---- intruder ------------------------------------------------------------

const INTRUDER_USAGE: &str = "\
forgeproxy intruder --req <file> (--wordlist <file> | --numbers <range> | --charset <chars>) [options]

Replay a request with each value of an input iteration set in its marked positions. Mark a
position by wrapping it in section signs, like id=\u{00a7}1\u{00a7}.

Options:
  --req <path>           The raw request, with \u{00a7}\u{00a7} marks. Required.
  --wordlist <path>      One value per line, read from the file as the run goes (a large
                         list is never loaded whole). Repeatable with --pitchfork/--cluster-bomb.
  --numbers <range>      The numbers FROM:TO, or FROM:TO:STEP, or FROM:TO:STEP:PAD to
                         zero-pad each to PAD digits (e.g. 1:500, 0:1000:10:4). Repeatable.
  --charset <chars>      Every string made of these characters, of the lengths --length gives. Repeatable.
  --length <min[:max]>   With --charset: the lengths to make (default 1).
  --prefix <text>        With --numbers or --charset: put this before every value.
  --target <url>         Where to send the requests. Without this the request's Host is used.
  --attack-type <kind>   sniper (default), battering-ram, pitchfork, or cluster-bomb.
  --battering-ram        Shortcut for --attack-type battering-ram.
  --pitchfork            Shortcut for --attack-type pitchfork (one input set per position).
  --cluster-bomb         Shortcut for --attack-type cluster-bomb (Cartesian product across sets).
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
  --project <path>       Stream exchanges and Intruder results directly into this .forge file.
  --json                 Print the results as JSON instead of a table.
  --config <dir>         Read settings.json from here.
";

fn parse_numbers_source(range: &str, prefix: String) -> Result<crate::intruder::InputSource, String> {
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
    Ok(crate::intruder::InputSource::Numbers { from, to, step, pad, prefix })
}

fn parse_charset_source(charset: &str, length: &str, prefix: String) -> Result<crate::intruder::InputSource, String> {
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
    Ok(crate::intruder::InputSource::Characters {
        charset: charset.to_string(),
        min_len: min,
        max_len: max,
        prefix,
    })
}

/// The single input iteration set `discover` was given: exactly one of `--wordlist`, `--numbers`
/// and `--charset`.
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
        return parse_numbers_source(range, prefix);
    }
    let charset = parsed.value("--charset").unwrap_or("");
    let length = parsed.value("--length").unwrap_or("1");
    parse_charset_source(charset, length, prefix)
}

fn parse_attack_type(parsed: &SubArgs) -> Result<crate::intruder::AttackType, String> {
    use crate::intruder::AttackType;
    let mut chosen: Vec<AttackType> = Vec::new();
    if parsed.has("--battering-ram") {
        chosen.push(AttackType::BatteringRam);
    }
    if parsed.has("--pitchfork") {
        chosen.push(AttackType::Pitchfork);
    }
    if parsed.has("--cluster-bomb") {
        chosen.push(AttackType::ClusterBomb);
    }
    if let Some(raw) = parsed.value("--attack-type") {
        let kind = match raw.trim().to_ascii_lowercase().as_str() {
            "sniper" => AttackType::Sniper,
            "battering-ram" | "battering_ram" | "batteringram" => AttackType::BatteringRam,
            "pitchfork" => AttackType::Pitchfork,
            "cluster-bomb" | "cluster_bomb" | "clusterbomb" => AttackType::ClusterBomb,
            other => {
                return Err(format!(
                    "--attack-type wants one of sniper, battering-ram, pitchfork, or cluster-bomb, not {other:?}."
                ));
            }
        };
        chosen.push(kind);
    }
    chosen.dedup();
    match chosen.len() {
        0 => Ok(AttackType::Sniper),
        1 => Ok(chosen[0]),
        _ => Err("Give only one attack type (--attack-type, --battering-ram, --pitchfork, or --cluster-bomb).".into()),
    }
}

/// Extract ordered input sources from raw `argv` so multi-set `--pitchfork` / `--cluster-bomb`
/// preserve the exact order in which `--wordlist`, `--numbers`, and `--charset` flags appeared.
fn intruder_sources_ordered(
    argv: &[String],
    parsed: &SubArgs,
    kind: crate::intruder::AttackType,
) -> Result<Vec<crate::intruder::InputSource>, String> {
    use crate::intruder::{AttackType, InputSource};
    let prefix = parsed.value("--prefix").unwrap_or("").to_string();
    let length = parsed.value("--length").unwrap_or("1");
    let mut sources = Vec::new();
    let mut kind_flags = Vec::new();
    let mut i = 0;
    while i < argv.len() {
        let arg = &argv[i];
        if arg == "--" {
            break;
        }
        let (flag, val_opt) = if let Some((k, v)) = arg.split_once('=') {
            (k, Some(v))
        } else {
            (arg.as_str(), None)
        };
        if matches!(flag, "--wordlist" | "--numbers" | "--charset") {
            let val = match val_opt {
                Some(v) => v,
                None => {
                    i += 1;
                    argv.get(i).map(String::as_str).unwrap_or("")
                }
            };
            kind_flags.push(flag);
            let src = match flag {
                "--wordlist" => InputSource::File { path: val.to_string() },
                "--numbers" => parse_numbers_source(val, prefix.clone())?,
                "--charset" => parse_charset_source(val, length, prefix.clone())?,
                _ => unreachable!(),
            };
            sources.push(src);
        }
        i += 1;
    }
    if sources.is_empty() {
        return Err("intruder needs one of --wordlist, --numbers or --charset.".to_string());
    }
    if !matches!(kind, AttackType::Pitchfork | AttackType::ClusterBomb) && sources.len() > 1 {
        let mut unique: Vec<&str> = Vec::new();
        for f in kind_flags {
            if !unique.contains(&f) {
                unique.push(f);
            }
        }
        return Err(format!(
            "Give only one of {} (or pass --pitchfork / --cluster-bomb for multiple input sets).",
            unique.join(", ")
        ));
    }
    Ok(sources)
}

pub(super) fn sub_intruder(argv: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    sub_intruder_until(argv, out, err, None)
}

pub(super) fn sub_intruder_until(
    argv: &[String],
    out: &mut dyn Write,
    err: &mut dyn Write,
    shutdown: Option<Arc<AtomicBool>>,
) -> i32 {
    let parsed = match SubArgs::parse(
        argv,
        &[
            "--req",
            "--length",
            "--prefix",
            "--target",
            "--attack-type",
            "--threads",
            "--match-status",
            "--hide-length",
            "--project",
            "--config",
            "--delay-ms",
            "--retries",
            "--attack-config",
        ],
        &[
            "--battering-ram",
            "--pitchfork",
            "--cluster-bomb",
            "--json",
            "--raw-payloads",
            "--no-backoff",
            "--baseline",
            "--only-diff",
        ],
        &["--wordlist", "--numbers", "--charset", "--grep", "--extract"],
    ) {
        Ok(p) => p,
        Err(e) => return refuse(err, &e),
    };
    if parsed.help {
        let _ = write!(out, "{INTRUDER_USAGE}");
        return EXIT_OK;
    }
    let settings = settings_of_config(&parsed, err);
    let loaded_cfg: Option<crate::intruder::AttackConfig> = match parsed.value("--attack-config") {
        Some(path) => match std::fs::read_to_string(path)
            .map_err(|e| e.to_string())
            .and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))
        {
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
            match s.source.build_with_scripts(&s.list, &settings.scripts) {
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
        let kind = match parse_attack_type(&parsed) {
            Ok(k) => k,
            Err(e) => return refuse(err, &e),
        };
        let sources = match intruder_sources_ordered(argv, &parsed, kind) {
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
        let mut sets = Vec::with_capacity(sources.len());
        for src in sources {
            match src.build_with_scripts("", &settings.scripts) {
                Ok(set) if !set.is_empty() => sets.push(set),
                Ok(_) => {
                    let _ = writeln!(err, "The input set is empty.");
                    return EXIT_FAILED;
                }
                Err(e) => return refuse(err, &e),
            }
        }
        let encoding = if parsed.has("--raw-payloads") {
            crate::intruder::PayloadEncoding::Raw
        } else {
            crate::intruder::PayloadEncoding::Auto
        };
        let plan = crate::intruder::AttackPlan::with_sets(kind, &template, sets).with_encoding(encoding);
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

    let target_opt = parsed.value("--target").or_else(|| cfg_target.as_deref().filter(|s| !s.is_empty()));
    let origin = match request_origin(&template, target_opt) {
        Ok(o) => o,
        Err(e) => return refuse(err, &e),
    };
    let plan = Arc::new(plan);
    let total = plan.len();
    if total == 0 {
        let _ = writeln!(err, "These payloads produce no requests for this attack type.");
        return EXIT_FAILED;
    }
    let _ = writeln!(err, "{} requests against {origin}...", total);

    let mut proj = match parsed.value("--project") {
        Some(path) => match ProjectSession::open(path, "Intruder run") {
            Ok(p) => Some(p),
            Err(e) => return refuse(err, &e),
        },
        None => None,
    };
    let shared_session = proj
        .as_ref()
        .map(|p| Arc::new(std::sync::Mutex::new(p.file.session.clone())));
    let effective_settings = proj
        .as_ref()
        .map(|p| settings.with_overrides(&p.file.overrides))
        .unwrap_or_else(|| settings.clone());
    let opts = effective_settings.send_options();
    let update_host = cfg_update_host.unwrap_or(settings.int_update_host);
    let workers = threads.min(total);
    let pool_settings = match pool_options(&parsed, &settings, workers, settings.int_delay_ms) {
        Ok(p) => p,
        Err(e) => return refuse(err, &e),
    };
    let stop = match shutdown {
        Some(flag) => flag,
        None => interrupt_flag(err),
    };
    let pause = Arc::new(AtomicBool::new(false));
    let extract_names: Vec<String> = grep_extract.iter().map(|r| r.display_name().to_string()).collect();
    let has_extra = compare_baseline || !grep_match.is_empty() || !grep_extract.is_empty();

    let attack_id = crate::http::now_ms();
    let use_store = proj.is_some();
    let mem_rows = Arc::new(std::sync::Mutex::new(Vec::<crate::intruder::IntResult>::new()));
    let mem_rows_cb = mem_rows.clone();
    let warnings = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let warn_cb = warnings.clone();

    let cfg = crate::intruder::IntruderRunConfig {
        attack_id,
        origin,
        plan,
        update_host,
        preserve_content_length: false,
        compare_baseline,
        grep_match,
        grep_extract,
        workers,
        pool_settings,
        send_options: opts,
        session: shared_session.clone(),
        recorder: proj.as_ref().map(|p| p.recorder(effective_settings.max_entries)),
        store: proj.as_ref().map(|p| p.store.clone()),
        stop,
        pause,
    };

    let summary = crate::intruder::run_attack(
        cfg,
        move |res| {
            // When --project is active, results stream straight into SQLite `intruder_results`
            // so RAM stays bounded regardless of run size; only buffer compact metadata rows in
            // memory when no project DB is attached.
            if !use_store {
                mem_rows_cb.lock().unwrap_or_else(|e| e.into_inner()).push(res);
            }
        },
        move |w| {
            warn_cb.lock().unwrap_or_else(|e| e.into_inner()).push(w);
        },
    );
    for w in warnings.lock().unwrap_or_else(|e| e.into_inner()).iter() {
        let _ = writeln!(err, "Warning: {w}");
    }
    if summary.stopped {
        let _ = writeln!(err, "Stopped after {} of {total} requests.", summary.completed);
    }

    let only_diff = parsed.has("--only-diff");
    let row_kept = |r: &crate::intruder::IntResult| -> bool {
        let code = crate::http::status_code(&r.status);
        keep.as_ref().map_or(true, |f| f.allows(code))
            && !hide_len.contains(&r.length)
            && (!only_diff || r.differs_from_baseline)
    };

    let mut shown_count = 0usize;
    let mut json_items: Vec<serde_json::Value> = Vec::new();
    let is_json = parsed.has("--json");
    let mut emit_row = |r: crate::intruder::IntResult| {
        if !row_kept(&r) {
            return;
        }
        shown_count += 1;
        if is_json {
            let mut ex = serde_json::Map::new();
            for (idx, name) in extract_names.iter().enumerate() {
                let val = r.extracts.get(idx).cloned().unwrap_or_default();
                ex.insert(name.clone(), serde_json::Value::String(val));
            }
            let err_opt = (!r.error.is_empty()).then_some(r.error.as_str());
            json_items.push(serde_json::json!({
                "index": r.request,
                "payload": r.payload,
                "status": r.status,
                "status_code": crate::http::status_code(&r.status),
                "length": r.length,
                "elapsed_ms": r.elapsed_ms,
                "differs_from_baseline": r.differs_from_baseline,
                "grep_matches": r.grep_matches,
                "extracts": ex,
                "error": err_opt,
            }));
        } else if has_extra {
            let diff = if r.differs_from_baseline { "DIFF" } else { "-" };
            let gm = r.grep_matches.join(",");
            let ex: Vec<String> = extract_names
                .iter()
                .enumerate()
                .map(|(idx, name)| format!("{name}={}", r.extracts.get(idx).map(String::as_str).unwrap_or("")))
                .collect();
            let _ = writeln!(
                out,
                "{}\t{}\t{}\t{}\t{} ms\t{}\t{}\t{}",
                r.request,
                r.payload,
                r.status,
                r.length,
                r.elapsed_ms,
                diff,
                gm,
                ex.join(" ")
            );
        } else {
            let _ = writeln!(out, "{}\t{}\t{}\t{}\t{} ms", r.request, r.payload, r.status, r.length, r.elapsed_ms);
        }
    };

    if let Some(p) = proj.as_ref() {
        let _ = p.store.for_each_intruder_result(
            attack_id,
            &crate::store::IntruderStoreFilter::default(),
            crate::store::IntruderStoreSort::Request,
            true,
            |stored| emit_row(crate::intruder::IntResult::from_stored(stored)),
        );
    } else {
        let mut rows = Arc::try_unwrap(mem_rows)
            .map(|m| m.into_inner().unwrap_or_else(|e| e.into_inner()))
            .unwrap_or_default();
        rows.sort_by_key(|r| r.request);
        for r in rows {
            emit_row(r);
        }
    }

    if is_json {
        let _ = writeln!(
            out,
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({ "results": json_items }))
                .unwrap_or_else(|_| "{}".into())
        );
    } else {
        let _ = writeln!(err, "{shown_count} of {} results shown.", summary.completed);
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
    if summary.completed > 0 && summary.errors == summary.completed {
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
  --no-sitemap           Don't seed additional names from the project's Site Map.
  --ignore-scope         Probe routes even if they fall outside the project's Target Scope.
  --header \"Name: value\" Send this header with every request (repeatable).
  --cookie <cookies>     Send these cookies with every request (\"a=1; b=2\").
  --proxy <url>          Route discovery traffic through an upstream proxy (http:// or socks5://).
  --insecure             Skip upstream TLS certificate verification for this run.
  --timeout <secs>       Per-request timeout in seconds (default from settings).
  --project <path>       Use site-map names, scope, and session rules from this .forge file,
                         and stream discovered exchanges into it.
  --json                 Print discovered routes as JSON.
  --config <dir>         Read settings.json from here.
";

pub(super) fn sub_discover(argv: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    sub_discover_until(argv, out, err, None)
}

pub(super) fn sub_discover_until(
    argv: &[String],
    out: &mut dyn Write,
    err: &mut dyn Write,
    shutdown: Option<Arc<AtomicBool>>,
) -> i32 {
    let parsed = match SubArgs::parse(
        argv,
        &["--wordlist", "--numbers", "--charset", "--length", "--prefix", "--ext", "--depth", "--max-requests", "--threads", "--delay-ms", "--retries", "--cookie", "--proxy", "--timeout", "--project", "--config"],
        &["--json", "--no-backoff", "--no-sitemap", "--ignore-scope", "--insecure"],
        &["--header"],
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
    let mut proj = match parsed.value("--project") {
        Some(path) => match ProjectSession::open(path, "Discovery run") {
            Ok(p) => Some(p),
            Err(e) => return refuse(err, &e),
        },
        None => None,
    };
    let (scope, shared_session, sitemap_names) = match &proj {
        Some(p) => {
            let names = if parsed.has("--no-sitemap") {
                Vec::new()
            } else {
                crate::discovery::site_map_names(&p.site_map())
            };
            (
                p.file.target_scope.clone(),
                Some(Arc::new(std::sync::Mutex::new(p.file.session.clone()))),
                names,
            )
        }
        None => (crate::scope::TargetScope::default(), None, Vec::new()),
    };
    let mut extra_headers: Vec<(String, String)> = Vec::new();
    for h in parsed.multi.get("--header").into_iter().flatten() {
        match h.split_once(':') {
            Some((k, v)) if !k.trim().is_empty() && !k.contains(char::is_whitespace) && !v.contains(['\r', '\n']) => {
                extra_headers.push((k.trim().to_string(), v.trim().to_string()));
            }
            _ => return refuse(err, &format!("--header wants \"Name: value\", not {h:?}.")),
        }
    }
    if let Some(c) = parsed.value("--cookie") {
        extra_headers.push(("Cookie".to_string(), c.trim().to_string()));
    }
    let respect_scope = !parsed.has("--ignore-scope") && (!scope.include.is_empty() || !scope.exclude.is_empty());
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
        respect_scope,
        extra_headers,
        scripts: settings.scripts.clone(),
    };
    let effective_settings = proj
        .as_ref()
        .map(|p| settings.with_overrides(&p.file.overrides))
        .unwrap_or_else(|| settings.clone());
    let mut opts = effective_settings.send_options();
    if let Some(proxy_str) = parsed.value("--proxy") {
        match super::scan_cmd::parse_cli_proxy(proxy_str) {
            Ok(p) => opts.net.upstream = p,
            Err(e) => return refuse(err, &e),
        }
    }
    if parsed.has("--insecure") {
        opts.net.verify_tls = false;
    }
    if parsed.value("--timeout").is_some() {
        let secs = match parsed.number("--timeout", 15) {
            Ok(n) => n.clamp(1, 300),
            Err(e) => return refuse(err, &e),
        };
        opts.timeout = std::time::Duration::from_secs(secs as u64);
    }
    let stop = match shutdown {
        Some(flag) => flag,
        None => interrupt_flag(err),
    };
    let hits = match crate::discovery::run_discovery(
        &cfg,
        sitemap_names,
        &scope,
        pool_opts,
        &opts,
        shared_session.clone(),
        proj.as_ref().map(|p| p.recorder(effective_settings.max_entries)),
        stop,
        |_| {},
        |_, _, _| {},
    ) {
        Ok(h) => h,
        Err(e) => return refuse(err, &e),
    };
    if let Some(p) = proj.as_mut() {
        if let Some(sess) = shared_session.as_ref() {
            p.file.session = sess.lock().unwrap_or_else(|e| e.into_inner()).clone();
        }
        if let Err(e) = p.save() {
            return refuse(err, &format!("Couldn't save {}: {e}", p.path));
        }
        let _ = writeln!(err, "Saved {}.", p.path);
    }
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

