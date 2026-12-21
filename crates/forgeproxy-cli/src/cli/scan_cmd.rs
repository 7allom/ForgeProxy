use super::*;

// ---- scan ----------------------------------------------------------------

const SCAN_USAGE: &str = "\
forgeproxy scan <url> [options]
forgeproxy scan --req <file> [<url>] [options]

Crawl and audit a URL, or audit one raw request as it is (a POST, a JSON API call, with its
cookies and headers), and report the issues found.

Options:
  --req <path>           Audit this raw request rather than a GET of the URL. It is sent to
                         the URL's origin when one is given, else to the request's own Host.
  --crawl                Follow same-site links, not just the one page.
  --profile <name>       Apply a named scan profile from --project or built-ins (Standard,
                         Quick Passive, Thorough Audit). Explicit flags override profile values.
  --intensity <level>    How hard to probe: passive, light, standard (default) or thorough.
  --login-user <name>    Submit these credentials to the first login form found, then crawl
  --login-password <pw>    authenticated (checks that the session id is rotated on login).
                         The password can come from FORGEPROXY_LOGIN_PASSWORD or
                         --login-password-file instead to keep it out of argv/shell history.
  --login-password-file <p> Read the login password from this file (trailing newline trimmed).
  --login-url <url>      Optional explicit login page URL to authenticate at before crawling.
  --login-in-indicator <s> Substring expected in the response after a successful login.
  --login-out-indicator <s> Substring indicating the session expired and needs re-login.
  --header \"Name: value\" Send this header with every request (repeatable), e.g. an API token.
  --cookie <cookies>     Start the scan with these cookies (\"a=1; b=2\"), e.g. a session.
  --include <prefix>     Add a scope include prefix rule (repeatable), e.g. https://api.test.
  --exclude <prefix>     Add a scope exclude prefix rule (repeatable), e.g. /logout.
  --proxy <url>          Route scan traffic through an upstream proxy (http:// or socks5://).
  --insecure             Skip upstream TLS certificate verification for this run.
  --timeout <secs>       Per-request timeout in seconds (default 15).
  --session-file <path>  Load a JSON SessionManager (cookie jar, login macros, session rules,
                         and user identities) for automatic session refresh and access checks.
  --compare-cookie <c>   Replay authenticated endpoints with this secondary Cookie header to
                         detect horizontal/vertical access-control flaws.
  --compare-auth <hdr>   Replay authenticated endpoints with this secondary Authorization value.
  --compare-anonymous    Replay authenticated endpoints with credentials stripped to detect
                         missing authorization.
  --depth <n>            How far to follow links when crawling (default 4).
  --max-pages <n>        Stop after this many pages (default 1500).
  --max-duration <secs>  Stop after this many seconds and flush partial results.
  --project <path>       Keep the findings and the traffic in this .forge file.
  --report <path>        Write issues to this file (.sarif, .md, .json, .xml, else HTML).
  --baseline <path>      Compare against a previous JSON or SARIF report and surface/gate only
                         new findings absent from the baseline.
  --fail-on-findings     Exit 2 when the scan reports one issue or more.
  --fail-on <severity>   Exit 2 only for issues of this severity or worse: info, low, medium, high or critical.
  --min-confidence <c>   Minimum confidence for output, --report and --fail-on: tentative, firm, certain.
  --json                 Print the findings as JSON instead of a table.
  --interactor <server>  Interactor relay for out-of-band (blind) checks. Defaults to the one
                         set in settings.json.
  --interactor-token <t> Authorization token for a relay that requires one.
  --oast-settle-ms <n>   Wait this long after the out-of-band probes before polling the relay
                         (default 2000).
  --delay-ms <n>         Wait at least this long between requests (default from settings, 0).
  --retries <n>          Try a request that got no response this many more times (default 2).
  --no-backoff           Don't pause and retry when the target answers 429 or 503.
  --from-openapi <path>  Import OpenAPI/Swagger JSON endpoints to seed the scan.
  --from-postman <path>  Import Postman Collection JSON requests to seed the scan.
  --from-har <path>      Import HAR 1.2 archive requests to seed the scan.
  --from-graphql <path>  Import GraphQL introspection schema JSON to seed the scan.
  --jwt-keys <path>      Candidate HMAC keys (one per line) for offline JWT key verification.
  --browser-crawl        Drive headless Chromium over CDP to crawl JS-rendered SPAs, capture
                         XHR/fetch requests, sync cookies, and inspect runtime DOM sinks.
  --browser-binary <p>   Path to a Chromium/Chrome executable for --browser-crawl (auto-detected
                         from PATH / standard install locations when omitted).
  --browser-login <path> JSON file of recorded browser login steps (navigate/fill/click/wait)
                         replayed over CDP before crawling.
  --config <dir>         Read settings.json from here.
";

/// The resource pool a run uses: the settings file's, with `--delay-ms`, `--retries` and
/// `--no-backoff` over it.
pub(super) fn pool_options(parsed: &SubArgs, settings: &crate::settings::UserSettings, concurrency: usize, delay_ms: u64) -> Result<crate::pool::PoolSettings, String> {
    let mut pool = settings.pool(concurrency, delay_ms);
    if parsed.value("--delay-ms").is_some() {
        pool.delay_ms = parsed.number("--delay-ms", 0)? as u64;
    }
    if parsed.value("--retries").is_some() {
        pool.retries = parsed.number("--retries", 0)? as u32;
    }
    if parsed.has("--no-backoff") {
        pool.back_off = false;
    }
    Ok(pool.clamped())
}

/// Parse a CLI upstream proxy URL (`http://[user:pass@]host:port` or `socks5://[user:pass@]host:port`).
pub(super) fn parse_cli_proxy(raw: &str) -> Result<crate::upstream::UpstreamProxyConfig, String> {
    let trimmed = raw.trim();
    let (proxy_type, rest) = if let Some(r) = trimmed.strip_prefix("http://").or_else(|| trimmed.strip_prefix("https://")) {
        (crate::upstream::UpstreamProxyType::HttpConnect, r)
    } else if let Some(r) = trimmed.strip_prefix("socks5://").or_else(|| trimmed.strip_prefix("socks5h://")) {
        (crate::upstream::UpstreamProxyType::Socks5, r)
    } else {
        return Err(format!("--proxy expects http://host:port or socks5://host:port, not {raw:?}."));
    };
    let authority = rest.split('/').next().unwrap_or("");
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, hp)) => (Some(u), hp),
        None => (None, authority),
    };
    let (host, port_opt) = crate::http::split_authority(hostport);
    if host.is_empty() {
        return Err(format!("--proxy has no host: {raw:?}."));
    }
    let port = port_opt.unwrap_or(match proxy_type {
        crate::upstream::UpstreamProxyType::Socks5 => 1080,
        _ => 8080,
    });
    let (username, password) = match userinfo {
        Some(u) => match u.split_once(':') {
            Some((user, pass)) => (user.to_string(), pass.to_string()),
            None => (u.to_string(), String::new()),
        },
        None => (String::new(), String::new()),
    };
    Ok(crate::upstream::UpstreamProxyConfig {
        enabled: true,
        proxy_type,
        host: host.to_string(),
        port,
        username,
        password,
        rules: Vec::new(),
    })
}

pub(super) fn sub_scan(argv: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    sub_scan_until(argv, out, err, None)
}

pub(super) fn sub_scan_until(
    argv: &[String],
    out: &mut dyn Write,
    err: &mut dyn Write,
    shutdown: Option<Arc<AtomicBool>>,
) -> i32 {
    let parsed = match SubArgs::parse(
        argv,
        &[
            "--depth", "--max-pages", "--max-duration", "--project", "--report", "--config", "--interactor",
            "--interactor-token", "--oast-settle-ms", "--intensity", "--login-user",
            "--login-password", "--login-password-file", "--login-url", "--login-in-indicator",
            "--login-out-indicator", "--fail-on", "--min-confidence",
            "--profile", "--baseline", "--proxy", "--timeout", "--cookie", "--delay-ms",
            "--retries", "--req", "--session-file", "--compare-cookie", "--compare-auth",
            "--from-openapi", "--from-postman", "--from-har", "--from-graphql", "--jwt-keys",
            "--browser-binary", "--browser-login",
        ],
        &[
            "--crawl", "--fail-on-findings", "--json", "--no-backoff", "--compare-anonymous",
            "--browser-crawl", "--insecure",
        ],
        &["--header", "--include", "--exclude"],
    ) {
        Ok(p) => p,
        Err(e) => return refuse(err, &e),
    };
    if parsed.help {
        let _ = write!(out, "{SCAN_USAGE}");
        return EXIT_OK;
    }
    // a raw request (--req) is audited as it is, sent to the URL's origin when one is given and
    // to its own Host otherwise; without one, the URL is fetched and audited
    let req_raw = match parsed.value("--req") {
        Some(path) => match read_request_file(path) {
            Ok(raw) => Some(raw),
            Err(e) => return refuse(err, &e),
        },
        None => None,
    };
    // Import any API/traffic seed files (--from-openapi, --from-postman, --from-har, --from-graphql)
    let mut seeds: Vec<crate::insertion::BaseRequest> = Vec::new();
    let base_hint = parsed.positionals.first().map(String::as_str);
    for (flag, fmt) in [
        ("--from-openapi", crate::api_import::ImportFormat::OpenApi),
        ("--from-postman", crate::api_import::ImportFormat::Postman),
        ("--from-har", crate::api_import::ImportFormat::Har),
        ("--from-graphql", crate::api_import::ImportFormat::GraphQlSchema),
    ] {
        if let Some(p) = parsed.value(flag) {
            match crate::api_import::import_file(Path::new(p), fmt, base_hint) {
                Ok(out_imp) => {
                    let _ = writeln!(err, "Imported {} seed request(s) from {p} ({}).", out_imp.requests.len(), out_imp.format.label());
                    seeds.extend(out_imp.requests.into_iter().map(|r| r.base));
                }
                Err(e) => return refuse(err, &format!("{flag} {p}: {e}")),
            }
        }
    }
    let jwt_keys: Vec<String> = match parsed.value("--jwt-keys") {
        Some(p) => match std::fs::read_to_string(p) {
            Ok(text) => text.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_string).collect(),
            Err(e) => return refuse(err, &format!("Couldn't read --jwt-keys {p}: {e}")),
        },
        None => Vec::new(),
    };
    let browser_login: Vec<crate::cdp::BrowserLoginStep> = match parsed.value("--browser-login") {
        Some(p) => match std::fs::read_to_string(p) {
            Ok(text) => match serde_json::from_str(&text) {
                Ok(steps) => steps,
                Err(e) => return refuse(err, &format!("Couldn't parse --browser-login {p}: {e}")),
            },
            Err(e) => return refuse(err, &format!("Couldn't read --browser-login {p}: {e}")),
        },
        None => Vec::new(),
    };
    let browser_crawl = parsed.has("--browser-crawl") || !browser_login.is_empty();
    let url: String = match (&req_raw, parsed.positionals.first()) {
        (Some(raw), target) => match request_url(raw, target.map(String::as_str)) {
            Ok(u) => u,
            Err(e) => return refuse(err, &e),
        },
        (None, Some(u)) => u.clone(),
        (None, None) => match seeds.first() {
            Some(first) => first.url.clone(),
            None => {
                let _ = writeln!(err, "scan needs a URL: forgeproxy scan <url>, --req <file>, or --from-openapi/--from-postman/--from-har.");
                return EXIT_FAILED;
            }
        },
    };
    let url = &url;
    let min_confidence = match parsed.value("--min-confidence") {
        None => crate::scan::Confidence::Tentative,
        Some(v) => match crate::scan::Confidence::parse(v) {
            Some(c) => c,
            None => return refuse(err, &format!("--min-confidence wants tentative, firm or certain, not {v:?}.")),
        },
    };
    let fail_on = match parsed.value("--fail-on") {
        None => None,
        Some(v) => match crate::scan::Severity::parse(v) {
            Some(sev) => Some(sev),
            None => return refuse(err, &format!("--fail-on wants info, low, medium, high or critical, not {v:?}.")),
        },
    };
    let baseline_keys = match parsed.value("--baseline") {
        Some(path) => match crate::export::load_baseline_keys(Path::new(path)) {
            Ok(keys) => Some(keys),
            Err(e) => return refuse(err, &e),
        },
        None => None,
    };
    // Open `--project` before running the scan so its scope and profiles are available and
    // unreadable project paths fail immediately rather than after the scan finishes.
    let mut project = match parsed.value("--project") {
        Some(path) => match ProjectSession::open(path, url) {
            Ok(s) => Some(s),
            Err(e) => return refuse(err, &e),
        },
        None => None,
    };
    let selected_profile: Option<crate::scan::ScanProfile> = match parsed.value("--profile") {
        Some(wanted) => {
            let mut candidates = project
                .as_ref()
                .map(|p| p.file.scan_profiles.clone())
                .unwrap_or_default();
            for builtin in crate::scan::ScanProfile::builtins() {
                if !candidates.iter().any(|p| p.name.eq_ignore_ascii_case(&builtin.name)) {
                    candidates.push(builtin);
                }
            }
            let found = candidates
                .iter()
                .find(|p| p.name == wanted)
                .or_else(|| candidates.iter().find(|p| p.name.eq_ignore_ascii_case(wanted)))
                .cloned();
            match found {
                Some(p) => Some(p),
                None => {
                    let names: Vec<&str> = candidates.iter().map(|p| p.name.as_str()).collect();
                    return refuse(
                        err,
                        &format!("Unknown scan profile {wanted:?}. Available: {}.", names.join(", ")),
                    );
                }
            }
        }
        None => None,
    };
    let default_limits = crate::scan::ScanLimits::default();
    let intensity = match parsed.value("--intensity") {
        None => selected_profile
            .as_ref()
            .map(|p| p.intensity)
            .unwrap_or_else(crate::checks::Intensity::default),
        Some(v) => match crate::checks::Intensity::parse(v) {
            Some(level) => level,
            None => return refuse(err, &format!("--intensity wants passive, light, standard or thorough, not {v:?}.")),
        },
    };
    let default_depth = selected_profile.as_ref().map(|p| p.depth).unwrap_or(default_limits.depth);
    let default_max_pages = selected_profile.as_ref().map(|p| p.max_pages).unwrap_or(default_limits.max_pages);
    let disabled_checks: std::collections::HashSet<String> = selected_profile
        .as_ref()
        .map(|p| p.disabled_checks.iter().cloned().collect())
        .unwrap_or_default();
    let mut limits = crate::scan::ScanLimits {
        depth: match parsed.number("--depth", default_depth) {
            Ok(n) => n,
            Err(e) => return refuse(err, &e),
        },
        max_pages: match parsed.number("--max-pages", default_max_pages) {
            Ok(n) => n.max(1),
            Err(e) => return refuse(err, &e),
        },
        oast_settle: match parsed.number("--oast-settle-ms", default_limits.oast_settle.as_millis() as usize) {
            Ok(n) => std::time::Duration::from_millis(n as u64),
            Err(e) => return refuse(err, &e),
        },
        intensity,
        pool: Default::default(),
        disabled_checks,
        ..Default::default()
    };
    // Build effective scope from --project plus any CLI --include / --exclude rules.
    let cli_includes = parsed.multi.get("--include").cloned().unwrap_or_default();
    let cli_excludes = parsed.multi.get("--exclude").cloned().unwrap_or_default();
    let effective_scope: Option<crate::scope::TargetScope> =
        if project.is_some() || !cli_includes.is_empty() || !cli_excludes.is_empty() {
            let mut sc = project.as_ref().map(|p| p.file.scope()).unwrap_or_default();
            for inc in &cli_includes {
                sc.include.push(crate::scope::ScopeRule::new(inc.clone()));
            }
            for exc in &cli_excludes {
                sc.exclude.push(crate::scope::ScopeRule::new(exc.clone()));
            }
            Some(sc)
        } else {
            None
        };
    let base_settings = settings_of_config(&parsed, err);
    let settings = project
        .as_ref()
        .map(|p| base_settings.with_overrides(&p.file.overrides))
        .unwrap_or(base_settings);
    let base_delay = selected_profile
        .as_ref()
        .map(|p| p.delay_ms)
        .unwrap_or(settings.scan_delay_ms);
    limits.pool = match pool_options(&parsed, &settings, 1, base_delay) {
        Ok(p) => p,
        Err(e) => return refuse(err, &e),
    };
    let mut opts = settings.send_options();
    if let Some(proxy_str) = parsed.value("--proxy") {
        match parse_cli_proxy(proxy_str) {
            Ok(cfg) => opts.net.upstream = cfg,
            Err(e) => return refuse(err, &e),
        }
    }
    if parsed.has("--insecure") {
        opts.net.verify_tls = false;
    }
    if parsed.value("--timeout").is_some() {
        let secs = match parsed.number("--timeout", 15) {
            Ok(n) => n.max(1) as u64,
            Err(e) => return refuse(err, &e),
        };
        opts.timeout = std::time::Duration::from_secs(secs);
    }
    let max_duration = match parsed.value("--max-duration") {
        None => None,
        Some(v) => match v.trim().parse::<u64>().ok().filter(|&s| s > 0) {
            Some(s) => Some(std::time::Duration::from_secs(s)),
            None => return refuse(err, &format!("--max-duration wants a positive number of seconds, not {v:?}.")),
        },
    };
    let crawl = parsed.has("--crawl");
    // An Interactor relay from the flag, else the one settings name; absent means no out-of-band
    // probing at all.
    let relay = parsed.value("--interactor").map(str::to_string).unwrap_or_else(|| settings.interactor_default_server.clone());
    let token = parsed.value("--interactor-token").unwrap_or("");
    let oast = crate::scan::ScanInteractor::configure(&relay, token, &opts);
    if oast.is_some() {
        let _ = writeln!(err, "Out-of-band checks via {}...", crate::interactor::server_host(&relay));
    }
    let _ = writeln!(err, "{} {url} at {} intensity...", if crawl { "Crawling and auditing" } else { "Auditing" }, limits.intensity.label().to_ascii_lowercase());
    // Stop cleanly on Ctrl+C / SIGTERM (or a caller-supplied shutdown flag / --max-duration),
    // so partial crawl/audit traffic and findings flush to --project and --report.
    let stop = shutdown.unwrap_or_else(|| proxy_cmd::interrupt_flag(err));
    let timed_out = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let timer_guard = max_duration.map(|dur| {
        let pair = std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let pair_bg = std::sync::Arc::clone(&pair);
        let stop_bg = std::sync::Arc::clone(&stop);
        let timed_out_bg = std::sync::Arc::clone(&timed_out);
        let handle = std::thread::spawn(move || {
            let (lock, cvar) = &*pair_bg;
            let mut done = lock.lock().unwrap_or_else(|e| e.into_inner());
            let deadline = std::time::Instant::now() + dur;
            while !*done {
                let Some(rem) = deadline.checked_duration_since(std::time::Instant::now()) else {
                    timed_out_bg.store(true, std::sync::atomic::Ordering::SeqCst);
                    stop_bg.store(true, std::sync::atomic::Ordering::SeqCst);
                    break;
                };
                let (guard, res) = cvar.wait_timeout(done, rem).unwrap_or_else(|e| e.into_inner());
                done = guard;
                if res.timed_out() && !*done {
                    timed_out_bg.store(true, std::sync::atomic::Ordering::SeqCst);
                    stop_bg.store(true, std::sync::atomic::Ordering::SeqCst);
                    break;
                }
            }
        });
        (pair, handle)
    });
    let proj_file = project.as_ref().map(|p| &p.file);
    let password = match parsed.value("--login-password") {
        Some(p) => p.to_string(),
        None => match parsed.value("--login-password-file") {
            Some(path) => match std::fs::read_to_string(path) {
                Ok(s) => s.trim_end_matches(['\r', '\n']).to_string(),
                Err(e) => return refuse(err, &format!("Couldn't read --login-password-file {path}: {e}")),
            },
            None => std::env::var("FORGEPROXY_LOGIN_PASSWORD")
                .ok()
                .filter(|s| !s.is_empty())
                .or_else(|| proj_file.map(|f| f.scan_login_password.clone()))
                .unwrap_or_default(),
        },
    };
    let login = crate::scan::Login {
        username: parsed
            .value("--login-user")
            .map(str::to_string)
            .or_else(|| proj_file.map(|f| f.scan_login_user.clone()))
            .unwrap_or_default(),
        password,
        login_url: parsed
            .value("--login-url")
            .map(str::to_string)
            .or_else(|| proj_file.map(|f| f.scan_login_url.clone()))
            .unwrap_or_default(),
        logged_in_indicator: parsed
            .value("--login-in-indicator")
            .map(str::to_string)
            .or_else(|| proj_file.map(|f| f.scan_login_in_indicator.clone()))
            .unwrap_or_default(),
        logged_out_indicator: parsed
            .value("--login-out-indicator")
            .map(str::to_string)
            .or_else(|| proj_file.map(|f| f.scan_login_out_indicator.clone()))
            .unwrap_or_default(),
    };
    let mut headers: Vec<(String, String)> = Vec::new();
    for h in parsed.multi.get("--header").into_iter().flatten() {
        match h.split_once(':') {
            Some((k, v)) if !k.trim().is_empty() && !k.contains(char::is_whitespace) && !v.contains(['\r', '\n']) => {
                headers.push((k.trim().to_string(), v.trim().to_string()));
            }
            _ => return refuse(err, &format!("--header wants \"Name: value\", not {h:?}.")),
        }
    }
    if let Some(c) = parsed.value("--cookie") {
        headers.push(("Cookie".to_string(), c.trim().to_string()));
    }
    let mut sess_mgr = project.as_ref().map(|p| p.file.session.clone()).unwrap_or_default();
    let mut use_session = project.is_some();
    if let Some(sf) = parsed.value("--session-file") {
        let raw = match std::fs::read_to_string(sf) {
            Ok(t) => t,
            Err(e) => return refuse(err, &format!("Couldn't read --session-file {sf}: {e}")),
        };
        let loaded: crate::session::SessionManager = match serde_json::from_str(&raw) {
            Ok(m) => m,
            Err(e) => return refuse(err, &format!("Couldn't parse --session-file {sf}: {e}")),
        };
        sess_mgr = loaded;
        use_session = true;
    }
    if parsed.value("--compare-cookie").is_some() || parsed.value("--compare-auth").is_some() {
        let headers = match parsed.value("--compare-auth").map(str::trim).filter(|s| !s.is_empty()) {
            Some(v) => vec![("Authorization".into(), v.to_string())],
            None => Vec::new(),
        };
        sess_mgr.identities.push(crate::session::UserIdentity {
            name: "Secondary".into(),
            enabled: true,
            role: "secondary".into(),
            cookie_header: parsed.value("--compare-cookie").unwrap_or("").trim().to_string(),
            headers,
            macro_name: String::new(),
        });
        use_session = true;
    }
    if parsed.has("--compare-anonymous") {
        sess_mgr.identities.push(crate::session::UserIdentity {
            name: "Anonymous".into(),
            enabled: true,
            role: "anonymous".into(),
            ..Default::default()
        });
        use_session = true;
    }
    let shared_session = use_session.then(|| std::sync::Arc::new(std::sync::Mutex::new(sess_mgr)));
    let browser_binary = parsed
        .value("--browser-binary")
        .map(str::to_string)
        .unwrap_or_else(|| settings.browser_binary.clone());
    let ctx = crate::scan::ScanContext {
        scope: effective_scope.as_ref(),
        login: login.is_set().then_some(login),
        headers,
        base: req_raw.as_deref().map(|raw| crate::insertion::BaseRequest::from_raw(url, raw)),
        session: shared_session.clone(),
        seeds,
        jwt_keys,
        browser_crawl,
        browser_binary,
        browser_login,
        browser_max_pages: 0,
        scripts: settings.scripts.clone(),
        stream_history: true,
    };
    if ctx.login.is_some() {
        let _ = writeln!(err, "Logging in at the first login form the crawl finds...");
    }
    let temp_store: Option<crate::store::Store> =
        if project.is_none() && parsed.value("--report").is_some() {
            Some(crate::store::Store::temporary())
        } else {
            None
        };
    let temp_next_id = Arc::new(std::sync::Mutex::new(0usize));
    let recorder: Option<crate::store::Recorder> = if let Some(proj) = project.as_ref() {
        Some(proj.recorder(settings.max_entries))
    } else {
        temp_store.as_ref().map(|s| {
            crate::store::Recorder::for_store(
                s.clone(),
                temp_next_id.clone(),
                settings.max_entries.clamp(
                    *crate::rules::ENTRY_LIMIT_RANGE.start(),
                    *crate::rules::ENTRY_LIMIT_RANGE.end(),
                ),
            )
        })
    };
    let mut any_ok = false;
    let mut local_to_store: Vec<usize> = Vec::new();
    let mut outcome = crate::scan::run_scan(url, crawl, limits, oast, &opts, &ctx, &stop, &mut |method, u, request, elapsed, r, site_map_eligible| {
        if r.error.is_none() {
            any_ok = true;
        }
        if let Some(rec) = recorder.as_ref() {
            let store_id = crate::store::record_bg_full_with_eligibility(
                rec,
                "Scanner",
                method,
                u,
                request.to_string(),
                elapsed,
                r,
                Some(site_map_eligible),
            );
            local_to_store.push(store_id);
        }
        let _ = writeln!(err, "  {method} {u} — {}", r.status);
    });
    let map_local_id = |local_id: usize| -> Option<usize> {
        local_id
            .checked_sub(1)
            .and_then(|idx| local_to_store.get(idx).copied())
            .filter(|&id| id > 0)
    };
    if let Some(proj) = project.as_ref() {
        for local_id in &outcome.promoted_entry_ids {
            if let Some(store_id) = map_local_id(*local_id) {
                let _ = proj.store.set_site_map_eligible(store_id, Some(true));
            }
        }
    }
    if let Some((pair, handle)) = timer_guard {
        let (lock, cvar) = &*pair;
        *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
        cvar.notify_all();
        let _ = handle.join();
    }
    if stop.load(std::sync::atomic::Ordering::Relaxed) {
        if timed_out.load(std::sync::atomic::Ordering::Relaxed) {
            let _ = writeln!(err, "Scan reached --max-duration limit; flushing partial results...");
        } else {
            let _ = writeln!(err, "Scan interrupted; flushing partial results...");
        }
    }

    // Anything the run was told to do but could not: said before the findings, so it is not
    // lost at the end of a long report.
    for w in &outcome.warnings {
        let _ = writeln!(err, "Warning: {w}");
    }
    let interactive_required = if let Some(msg) = outcome.warnings.iter().find(|w| w.starts_with("Interactive sign-in required:")) {
        let _ = writeln!(
            err,
            "Error: {msg}. Headless CLI cannot complete interactive MFA/CAPTCHA/missing-secret prompts; re-authenticate in the GUI or provide FORGEPROXY_SECRET_* env vars."
        );
        true
    } else {
        false
    };

    // Preserve mapped SQLite entry_ids for --report hydration when --project is omitted.
    let local_entry_by_fp: std::collections::HashMap<String, usize> =
        if project.is_none() && parsed.value("--report").is_some() {
            outcome
                .findings
                .iter()
                .filter_map(|f| {
                    f.entry_id
                        .and_then(map_local_id)
                        .map(|id| (crate::export::finding_fingerprint(f), id))
                })
                .collect()
        } else {
            std::collections::HashMap::new()
        };

    // Link finding entry_ids to the final SQLite entries(id) when saving to --project,
    // or clear them when no .forge store is being written.
    if project.is_some() {
        for f in &mut outcome.findings {
            f.entry_id = f.entry_id.and_then(map_local_id);
        }
    } else {
        for f in &mut outcome.findings {
            f.entry_id = None;
        }
    }

    // Apply baseline comparison and confidence threshold so stdout, --json, --report, and
    // --fail-on all observe the same filtered finding set.
    let mut reported_findings: Vec<crate::scan::Finding> = match &baseline_keys {
        Some(keys) => {
            let new_only = crate::export::diff_baseline(&outcome.findings, keys);
            let suppressed = outcome.findings.len().saturating_sub(new_only.len());
            if suppressed > 0 {
                let _ = writeln!(err, "Baseline suppressed {suppressed} existing finding(s); {} new.", new_only.len());
            }
            new_only
        }
        None => outcome.findings.clone(),
    };
    reported_findings.retain(|f| f.confidence.rank() >= min_confidence.rank());
    let report_filter = crate::export::ReportFilter {
        min_severity: crate::scan::Severity::Info,
        min_confidence,
        include_false_positives: false,
        statuses: Vec::new(),
    };

    if parsed.has("--json") {
        let _ = writeln!(out, "{}", findings_json(&reported_findings));
    } else {
        print_findings(out, &reported_findings);
    }

    if let Some(proj) = project.as_mut() {
        if let Some(sess) = shared_session.as_ref() {
            proj.file.session = sess.lock().unwrap_or_else(|e| e.into_inner()).clone();
        }
        proj.file.imported_findings =
            crate::scan::merge_findings(&proj.file.imported_findings, outcome.findings.clone());
        if let Err(e) = proj.save() {
            return refuse(err, &format!("Couldn't save {}: {e}", proj.path));
        }
        let _ = writeln!(err, "Saved {}.", proj.path);
    }
    if let Some(path) = parsed.value("--report") {
        let scope_summary = effective_scope
            .as_ref()
            .filter(|s| !s.include.is_empty())
            .map(|s| {
                s.include
                    .iter()
                    .filter(|r| r.enabled)
                    .map(|r| r.prefix.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_else(|| "Default (same-origin)".into());
        let meta = crate::export::ReportMeta {
            title: "Scan report".into(),
            target: url.clone(),
            intensity: intensity.label().into(),
            scope_summary,
            generated_at: String::new(),
        };
        let active_store = project
            .as_ref()
            .map(|p| &p.store)
            .or(temp_store.as_ref());
        let report_res = match active_store {
            Some(store) => {
                store.flush();
                let mut report_findings = reported_findings.clone();
                for f in &mut report_findings {
                    if f.request.trim().is_empty() || f.response.trim().is_empty() {
                        let id = f.entry_id.or_else(|| {
                            local_entry_by_fp
                                .get(&crate::export::finding_fingerprint(f))
                                .copied()
                        });
                        if let Some(entry) = id.and_then(|eid| store.load(eid)) {
                            crate::export::hydrate_finding_from_entry(f, &entry);
                        }
                    }
                }
                crate::export::write_report_with_options(
                    &report_findings,
                    Path::new(path),
                    &report_filter,
                    &meta,
                )
            }
            None => crate::export::write_report_with_options(
                &reported_findings,
                Path::new(path),
                &report_filter,
                &meta,
            ),
        };
        match report_res {
            Ok((fmt, count)) => {
                let _ = writeln!(err, "Wrote {} issue(s) to the {} report at {path}.", count, fmt.label());
            }
            Err(e) => return refuse(err, &format!("Couldn't write {path}: {e}")),
        }
    }

    let gate_matches = |threshold: crate::scan::Severity| -> bool {
        reported_findings.iter().any(|f| {
            !f.is_false_positive()
                && f.severity >= threshold
                && f.confidence.rank() >= min_confidence.rank()
        })
    };

    if interactive_required || !any_ok {
        EXIT_FAILED
    } else if parsed.has("--fail-on-findings") && gate_matches(crate::scan::Severity::Info) {
        EXIT_FINDINGS
    } else if let Some(threshold) = fail_on {
        // informational header findings turn up on nearly every site: a CI gate names the
        // severity that should fail the build
        if gate_matches(threshold) { EXIT_FINDINGS } else { EXIT_OK }
    } else {
        EXIT_OK
    }
}

/// The findings, as a plain table on stdout.
fn print_findings(out: &mut dyn Write, findings: &[crate::scan::Finding]) {
    if findings.is_empty() {
        let _ = writeln!(out, "No issues found.");
        return;
    }
    for f in findings {
        let _ = writeln!(
            out,
            "{}\t{}\t{}\t{}{}",
            f.severity.label(),
            f.confidence.label(),
            f.name,
            f.host,
            f.path
        );
    }
    let _ = writeln!(out, "{} {} found.", findings.len(), if findings.len() == 1 { "issue" } else { "issues" });
}

/// The findings as a JSON array.
fn findings_json(findings: &[crate::scan::Finding]) -> String {
    let items: Vec<serde_json::Value> = findings
        .iter()
        .map(|f| {
            serde_json::json!({
                "severity": f.severity.label(),
                "confidence": f.confidence.label(),
                "status": f.status.label(),
                "name": f.name,
                "scheme": f.scheme,
                "host": f.host,
                "method": f.method,
                "path": f.path,
                "point": f.point,
                "cwe": f.cwe,
                "detail": f.detail,
                "entry_id": f.entry_id,
            })
        })
        .collect();
    serde_json::to_string_pretty(&serde_json::json!({ "findings": items })).unwrap_or_else(|_| "{}".into())
}

