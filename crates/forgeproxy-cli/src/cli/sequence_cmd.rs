use super::*;

// ---- sequence ------------------------------------------------------------

const SEQUENCE_USAGE: &str = "\
forgeproxy sequence (--file <tokens> | --url <url> --extract <what> --count <n>) [options]

Measure the randomness of a set of tokens.

Options:
  --file <path>          A file of tokens, one per line.
  --url <url>            Collect tokens by requesting this address repeatedly.
  --extract <what>       Where the token is in each response: a header name, or a regular
                         expression with one capture group.
  --count <n>            How many tokens to collect from --url.
  --json                 Print the analysis as JSON instead of a summary.
  --config <dir>         Read settings.json from here.
";

pub(super) fn sub_sequence(argv: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let parsed = match SubArgs::parse(
        argv,
        &["--file", "--url", "--extract", "--count", "--config"],
        &["--json"],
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
    } else if let Some(url) = parsed.value("--url") {
        let Some(extract) = parsed.value("--extract") else {
            let _ = writeln!(err, "sequence --url needs --extract <header-or-regex> to find the token.");
            return EXIT_FAILED;
        };
        let count = match parsed.number("--count", 0) {
            Ok(0) => {
                let _ = writeln!(err, "sequence --url needs --count <n>: how many tokens to collect.");
                return EXIT_FAILED;
            }
            Ok(n) => n,
            Err(e) => return refuse(err, &e),
        };
        match collect_tokens(url, extract, count, &settings_of_config(&parsed, err), err) {
            Ok(t) => t,
            Err(e) => return refuse(err, &e),
        }
    } else {
        let _ = writeln!(err, "sequence needs either --file <tokens> or --url with --extract and --count.");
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

/// Collect `count` tokens from `url`, pulling one out of each response by `extract` -- a header
/// name, or a regular expression (anything with a capture group) read against the whole
/// response.
fn collect_tokens(
    url: &str,
    extract: &str,
    count: usize,
    settings: &crate::settings::UserSettings,
    err: &mut dyn Write,
) -> Result<Vec<String>, String> {
    let location = if extract.contains('(') {
        crate::sequencer::TokenLocation::Regex(extract.to_string())
    } else {
        crate::sequencer::TokenLocation::Header(extract.to_string())
    };
    let opts = settings.send_options();
    let mut tokens = Vec::new();
    for n in 0..count {
        let r = crate::http::send("GET", url, &[], "", false, true, &opts);
        if let Some(tok) = crate::sequencer::extract_token(&location, &r.raw_response()) {
            tokens.push(tok);
        }
        if (n + 1) % 25 == 0 || n + 1 == count {
            let _ = writeln!(err, "  collected {} of {count}...", tokens.len());
        }
    }
    if tokens.is_empty() {
        return Err(format!("No token matched {extract:?} in any of the {count} responses."));
    }
    Ok(tokens)
}

