use super::*;

// ---- sequence ------------------------------------------------------------

const SEQUENCE_USAGE: &str = "\
forgeproxy sequence (--file <tokens> | (--url <url> | --req <file>) (--extract <what> | --cookie <name>) --count <n>) [options]

Measure the randomness of a set of tokens.

Options:
  --file <path>          A file of tokens, one per line.
  --url <url>            Collect tokens by requesting this address repeatedly.
  --req <path>           Collect tokens by replaying this raw HTTP request repeatedly.
  --target <url>         With --req: override target origin (default from Host header).
  --extract <what>       Where the token is in each response: a header name, `cookie:<name>`,
                         or a regular expression with one capture group.
  --cookie <name>        Extract the named Set-Cookie value from each response.
  --count <n>            How many tokens to collect.
  --threads <n>          Concurrent capture workers (default from settings).
  --delay-ms <n>         Minimum delay between requests across all threads.
  --retries <n>          Retries after a network failure (default from settings).
  --no-backoff           Don't pause and retry when the target answers 429 or 503.
  --project <path>       Stream captured exchanges into this .forge file.
  --json                 Print the analysis as JSON instead of a summary.
  --config <dir>         Read settings.json from here.
";

pub(super) fn sub_sequence(argv: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    sub_sequence_until(argv, out, err, None)
}

pub(super) fn sub_sequence_until(
    argv: &[String],
    out: &mut dyn Write,
    err: &mut dyn Write,
    shutdown: Option<Arc<AtomicBool>>,
) -> i32 {
    let parsed = match SubArgs::parse(
        argv,
        &[
            "--file",
            "--url",
            "--req",
            "--target",
            "--extract",
            "--cookie",
            "--count",
            "--threads",
            "--delay-ms",
            "--retries",
            "--project",
            "--config",
        ],
        &["--json", "--no-backoff"],
        &[],
    ) {
        Ok(p) => p,
        Err(e) => return refuse(err, &e),
    };
    if parsed.help {
        let _ = write!(out, "{SEQUENCE_USAGE}");
        return EXIT_OK;
    }
    let tokens: Vec<String> = if let Some(path) = parsed.value("--file") {
        match read_text_file(path, "tokens") {
            Ok(t) => crate::sequencer::tokens_from_text(&t),
            Err(e) => return refuse(err, &e),
        }
    } else if parsed.value("--url").is_some() || parsed.value("--req").is_some() {
        let location = match parse_token_location(&parsed) {
            Ok(loc) => loc,
            Err(e) => return refuse(err, &e),
        };
        let count = match parsed.number("--count", 0) {
            Ok(0) => {
                let _ = writeln!(err, "sequence needs --count <n>: how many tokens to collect.");
                return EXIT_FAILED;
            }
            Ok(n) => n,
            Err(e) => return refuse(err, &e),
        };
        let (raw_request, origin) = if let Some(req_path) = parsed.value("--req") {
            let bytes = match read_request_bytes(req_path) {
                Ok(b) => b,
                Err(e) => return refuse(err, &e),
            };
            let head_preview = String::from_utf8_lossy(crate::http::split_head_body_bytes(&bytes).0).into_owned();
            let origin = match request_origin(&head_preview, parsed.value("--target")) {
                Ok(o) => o,
                Err(e) => return refuse(err, &e),
            };
            (bytes, origin)
        } else {
            let url = parsed.value("--url").unwrap_or_default().trim();
            let (scheme, authority, path) = crate::http::url_parts(url);
            if scheme.is_empty() || authority.is_empty() {
                return refuse(err, &format!("Invalid --url {url:?}: must include http:// or https:// and a host."));
            }
            let raw = format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\n\r\n").into_bytes();
            (raw, format!("{scheme}://{authority}"))
        };
        let settings = settings_of_config(&parsed, err);
        let threads = match parsed.number("--threads", settings.sequencer_threads.max(1)) {
            Ok(n) => n.clamp(1, 50),
            Err(e) => return refuse(err, &e),
        };
        let pool_settings = match pool_options(&parsed, &settings, threads, 0) {
            Ok(p) => p,
            Err(e) => return refuse(err, &e),
        };
        let mut proj = match parsed.value("--project") {
            Some(path) => match ProjectSession::open(path, "Sequencer capture") {
                Ok(p) => Some(p),
                Err(e) => return refuse(err, &e),
            },
            None => None,
        };
        let effective_settings = proj
            .as_ref()
            .map(|p| settings.with_overrides(&p.file.overrides))
            .unwrap_or_else(|| settings.clone());
        let stop = match shutdown {
            Some(flag) => flag,
            None => interrupt_flag(err),
        };
        let collected = Arc::new(std::sync::Mutex::new(Vec::<String>::with_capacity(count.min(crate::sequencer::MAX_TOKENS))));
        let collected_cb = collected.clone();
        let cfg = crate::sequencer::SequencerCaptureConfig {
            raw_request,
            origin,
            location,
            target_samples: count,
            initial_count: 0,
            threads,
            pool_settings,
            send_options: effective_settings.send_options(),
            recorder: proj.as_ref().map(|p| p.recorder(effective_settings.max_entries)),
            stop,
        };
        let summary = crate::sequencer::run_capture(cfg, move |ev| {
            if let crate::sequencer::SequencerEvent::Token(tok) = ev {
                collected_cb.lock().unwrap_or_else(|e| e.into_inner()).push(tok);
            }
        });
        if let Some(p) = proj.as_mut() {
            if let Err(e) = p.save() {
                return refuse(err, &format!("Couldn't save {}: {e}", p.path));
            }
            let _ = writeln!(err, "Saved {}.", p.path);
        }
        let tokens = collected.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let _ = writeln!(err, "  collected {} of {count} tokens.", tokens.len());
        if tokens.is_empty() {
            let reason = if summary.stopped {
                "Stopped before any tokens were collected.".to_string()
            } else {
                "No token matched in any of the responses.".to_string()
            };
            return refuse(err, &reason);
        }
        tokens
    } else {
        let _ = writeln!(err, "sequence needs --file <tokens>, or --url/--req with --extract/--cookie and --count.");
        return EXIT_FAILED;
    };

    let Some(analysis) = crate::sequencer::analyze_tokens(&tokens) else {
        let _ = writeln!(err, "No tokens to analyse ({} collected).", tokens.len());
        return EXIT_FAILED;
    };
    if parsed.has("--json") {
        let effective: f64 = analysis.per_char_entropy.iter().sum();
        let env = serde_json::json!({
            "sample_count": analysis.sample_count,
            "min_len": analysis.min_len,
            "max_len": analysis.max_len,
            "entropy_bits_per_char": analysis.overall_entropy,
            "max_possible_bits_per_char": analysis.max_possible_entropy,
            "effective_entropy_bits": effective,
            "fips_monobit_passed": analysis.fips_monobit_passed,
            "fips_applicable": analysis.fips_applicable,
            "detected_format": format!("{:?}", analysis.detected_format),
        });
        let _ = writeln!(out, "{}", serde_json::to_string_pretty(&env).unwrap_or_else(|_| "{}".into()));
    } else {
        let _ = write!(out, "{}", crate::sequencer::analyse(&tokens));
    }
    EXIT_OK
}

fn parse_token_location(parsed: &SubArgs) -> Result<crate::sequencer::TokenLocation, String> {
    let given: Vec<&str> = ["--extract", "--cookie"]
        .into_iter()
        .filter(|o| parsed.value(o).is_some())
        .collect();
    if given.len() != 1 {
        return Err(match given.len() {
            0 => "sequence live capture needs one of --extract or --cookie.".to_string(),
            _ => format!("Give only one of {}.", given.join(", ")),
        });
    }
    if let Some(name) = parsed.value("--cookie") {
        return Ok(crate::sequencer::TokenLocation::Cookie(name.to_string()));
    }
    let extract = parsed.value("--extract").unwrap_or_default();
    if let Some(cookie) = extract.strip_prefix("cookie:") {
        Ok(crate::sequencer::TokenLocation::Cookie(cookie.trim().to_string()))
    } else if extract.contains('(') {
        Ok(crate::sequencer::TokenLocation::Regex(extract.to_string()))
    } else {
        Ok(crate::sequencer::TokenLocation::Header(extract.to_string()))
    }
}

