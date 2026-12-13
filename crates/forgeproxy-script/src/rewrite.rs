//! Proxy match-and-replace rules, following the original's documented rules
//! (resources/Documentation/.../proxy/match-and-replace/creating.html) and its
//! 12 shipped default rules (ProjectDefaults.json proxy.match_replace_rules).
//!
//! - Header rules work on one header line at a time.
//! - Blank match on a header rule: the replacement is added as a new header.
//! - Blank replace on a header rule: every matching header is removed.
//! - "Regex match" treats the match as a regular expression; otherwise plain text.
//! - A request first line rule works on the request line alone ("GET /a HTTP/1.1"), so a
//!   method or path can be rewritten without touching a header that reads the same.
//! - "Case sensitive" decides how the match is compared, for regular expressions and plain
//!   text alike.

use regex::Regex;
use std::time::{Duration, Instant};

/// What a matching rule does to the text it matched.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RuleAction {
    /// Literal or regular-expression replacement, the long-standing behaviour.
    #[default]
    Replace,
    /// Pipe the matched header block or body through an external command and take its output
    /// in their place. The command is named by [`Rule::command`] and stopped after
    /// [`Rule::timeout_ms`].
    TransformCommand,
}

impl RuleAction {
    pub const ALL: [RuleAction; 2] = [RuleAction::Replace, RuleAction::TransformCommand];
    pub fn label(&self) -> &'static str {
        match self {
            RuleAction::Replace => "Replace",
            RuleAction::TransformCommand => "External command",
        }
    }
}

/// How long an External Command transform may run before it is stopped, when a rule names no
/// timeout of its own.
pub const DEFAULT_TRANSFORM_TIMEOUT_MS: u64 = 1000;

/// The most output one External Command transform may return. A process that writes more than
/// this is stopped and its output discarded, so a runaway filter cannot exhaust memory.
pub const MAX_TRANSFORM_OUTPUT: usize = 4 * 1024 * 1024;

/// Upper bound for a transform timeout (60 s) so a hand-edited project file cannot
/// disable timeout protection with `u64::MAX`.
const MAX_TRANSFORM_TIMEOUT_MS: u64 = 60_000;

/// Grace period for pipe-draining threads after a child is killed (prevents indefinite hangs
/// if a grandchild inherited stdout/stdin).
const TRANSFORM_PIPE_GRACE: Duration = Duration::from_millis(250);

#[derive(Clone, Copy, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum RuleType {
    RequestFirstLine,
    RequestHeader,
    RequestBody,
    ResponseHeader,
    ResponseBody,
}

impl RuleType {
    pub const ALL: [RuleType; 5] = [RuleType::RequestFirstLine, RuleType::RequestHeader,
        RuleType::RequestBody, RuleType::ResponseHeader, RuleType::ResponseBody];
    pub fn label(&self) -> &'static str {
        match self {
            RuleType::RequestFirstLine => "Request first line",
            RuleType::RequestHeader => "Request header",
            RuleType::RequestBody => "Request body",
            RuleType::ResponseHeader => "Response header",
            RuleType::ResponseBody => "Response body",
        }
    }
    pub fn is_header(&self) -> bool {
        matches!(self, RuleType::RequestHeader | RuleType::ResponseHeader)
    }
    pub fn is_first_line(&self) -> bool {
        matches!(self, RuleType::RequestFirstLine)
    }
    pub fn is_request(&self) -> bool {
        matches!(self, RuleType::RequestFirstLine | RuleType::RequestHeader | RuleType::RequestBody)
    }
    /// Whether a new rule of this kind starts out case sensitive. A header is matched loosely:
    /// field names are case-insensitive by definition (RFC 9110 5.1), and a request that
    /// reached the proxy over HTTP/2 has had its names lower-cased on the way. A first line or
    /// a body is matched exactly as it was typed.
    pub fn starts_case_sensitive(&self) -> bool {
        !self.is_header()
    }
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Rule {
    pub enabled: bool,
    pub kind: RuleType,
    pub regex: bool,
    pub match_text: String,
    pub replace_text: String,
    pub comment: String,
    /// Match the text exactly as typed. Rules saved before this setting existed are read as
    /// case sensitive, which is how they behaved when they were saved.
    #[serde(default = "case_sensitive_default")]
    pub case_sensitive: bool,
    /// What the rule does when it matches: a replacement, or an external command transform.
    /// Rules saved before this setting existed read back as [`RuleAction::Replace`].
    #[serde(default)]
    pub action: RuleAction,
    /// The registered program an [`RuleAction::TransformCommand`] rule runs, by its name in
    /// Settings > External tools. Empty for a replacement rule.
    ///
    /// This name is all a rule ever stores. The command line it stands for lives in the user's
    /// own settings, so a project file handed over by someone else can name a program but never
    /// supply one: a name that is not registered on this machine runs nothing.
    #[serde(default)]
    pub program: String,
    /// How long that command may run, in milliseconds, before it is stopped and the original
    /// bytes are kept. Rules saved before this setting existed read back at the default.
    #[serde(default = "transform_timeout_default")]
    pub timeout_ms: u64,
    /// When true, apply this rule only to targets matching the project's Target Scope.
    #[serde(default)]
    pub in_scope_only: bool,
    /// Optional destination host filter (`api.example.com`, `*.example.com`, or empty for any host).
    #[serde(default)]
    pub host_pattern: String,
    /// What [`program`](Rule::program) resolves to among the user's registered programs, filled
    /// in by [`resolve`] when rules are handed to whatever applies them. Never read from or
    /// written to a file, so nothing loaded from disk can set it.
    #[serde(skip)]
    pub transform: Option<Transform>,
}

/// The program and arguments an External command rule runs, taken from the user's registered
/// program of the same name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transform {
    pub command: String,
    pub args: Vec<String>,
}

/// The registered program called `name`, as a [`Transform`], or `None` when no runnable program
/// of that name is registered.
pub fn registered(tools: &[crate::tokenize::ExternalTool], name: &str) -> Option<Transform> {
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    tools
        .iter()
        .find(|t| t.name.trim() == name && t.is_runnable())
        .map(|t| Transform { command: t.command.trim().to_string(), args: crate::tokenize::tokenize(&t.args) })
}

/// `rules`, ready to apply: each External command rule has its program looked up among `tools`,
/// the user's registered programs, and every other rule carries no transform at all.
///
/// This is the only way a rule gets something to run. Rules read from a project, a settings
/// file or anywhere else arrive with none, and a rule whose program is not registered keeps
/// none, so it leaves the traffic exactly as it found it.
pub fn resolve(rules: &[Rule], tools: &[crate::tokenize::ExternalTool]) -> Vec<Rule> {
    rules
        .iter()
        .map(|r| {
            let mut r = r.clone();
            r.transform = if r.action == RuleAction::TransformCommand { registered(tools, &r.program) } else { None };
            r
        })
        .collect()
}

/// The program names enabled External command rules ask for that are not registered among
/// `tools`, each once, in rule order: what to tell the user after opening a project.
pub fn unregistered_programs(rules: &[Rule], tools: &[crate::tokenize::ExternalTool]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for r in rules.iter().filter(|r| r.enabled && r.action == RuleAction::TransformCommand) {
        let name = r.program.trim().to_string();
        if registered(tools, &name).is_none() && !out.contains(&name) {
            out.push(name);
        }
    }
    out
}

fn case_sensitive_default() -> bool {
    true
}

fn transform_timeout_default() -> u64 {
    DEFAULT_TRANSFORM_TIMEOUT_MS
}

impl Default for Rule {
    fn default() -> Self {
        Rule::new(RuleType::RequestHeader)
    }
}

impl Rule {
    /// A blank rule of this kind, with the case sensitivity that suits it.
    pub fn new(kind: RuleType) -> Rule {
        Rule {
            enabled: true,
            kind,
            regex: false,
            match_text: String::new(),
            replace_text: String::new(),
            comment: String::new(),
            case_sensitive: kind.starts_case_sensitive(),
            action: RuleAction::Replace,
            program: String::new(),
            timeout_ms: DEFAULT_TRANSFORM_TIMEOUT_MS,
            in_scope_only: false,
            host_pattern: String::new(),
            transform: None,
        }
    }

    /// True when this rule applies to `host` given whether the request URL is in Target Scope.
    pub fn applies_to(&self, host: &str, in_scope: bool) -> bool {
        if !self.enabled {
            return false;
        }
        if self.in_scope_only && !in_scope {
            return false;
        }
        let pat = self.host_pattern.trim();
        if pat.is_empty() || pat == "*" {
            return true;
        }
        let h = host.trim().split(':').next().unwrap_or(host).to_ascii_lowercase();
        let p = pat.to_ascii_lowercase();
        if let Some(suffix) = p.strip_prefix("*.") {
            h == suffix || h.ends_with(&format!(".{suffix}"))
        } else {
            h == p
        }
    }

    /// The transform timeout as a [`Duration`], clamped to 1 ms..=60 s.
    fn timeout(&self) -> Duration {
        Duration::from_millis(self.timeout_ms.clamp(1, MAX_TRANSFORM_TIMEOUT_MS))
    }

    /// Does this rule's match gate let its command run against `slice`? An empty match always
    /// does; otherwise the pattern must be found somewhere in the slice. An invalid pattern
    /// matches nothing, so the command is skipped rather than run on everything.
    fn command_gate_open(&self, slice: &str) -> bool {
        if self.match_text.is_empty() {
            return true;
        }
        matcher(self).is_some_and(|re| re.is_match(slice))
    }
}

/// Subset of `rules` whose scope and host filter match `(host, in_scope)`.
pub fn filter_for_target(rules: &[Rule], host: &str, in_scope: bool) -> Vec<Rule> {
    rules.iter().filter(|r| r.applies_to(host, in_scope)).cloned().collect()
}

/// Run `t` as a child process, write `input` to its stdin, and return what it writes to
/// stdout. Stdin and stdout are each drained on their own thread so a filter that writes a lot
/// before reading all of its input cannot deadlock against a full pipe.
///
/// The guardrails are strict: the child is killed if it outlives `timeout`, its output is
/// capped at [`MAX_TRANSFORM_OUTPUT`], and a failure to spawn, an over-cap, a timeout or a
/// non-zero exit all return `Err` so the caller can keep the original bytes.
fn run_transform(t: &Transform, timeout: Duration, input: &[u8]) -> Result<Vec<u8>, String> {
    use std::process::{Command, Stdio};
    let program = t.command.as_str();
    if program.is_empty() {
        return Err("the program has no command".to_string());
    }
    let mut child = Command::new(program)
        .args(&t.args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("could not start {program:?}: {e}"))?;

    let mut stdin = child.stdin.take().ok_or_else(|| "the command took no input".to_string())?;
    let input_owned = input.to_vec();
    let (write_tx, write_rx) = std::sync::mpsc::channel::<()>();
    std::thread::spawn(move || {
        use std::io::Write;
        let _ = stdin.write_all(&input_owned);
        drop(stdin);
        let _ = write_tx.send(());
    });

    let mut stdout = child.stdout.take().ok_or_else(|| "the command gave no output".to_string())?;
    let (read_tx, read_rx) = std::sync::mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        use std::io::Read;
        let mut buf = Vec::new();
        // one byte past the cap, so going over it can be told apart from landing exactly on it
        let _ = stdout.by_ref().take((MAX_TRANSFORM_OUTPUT as u64) + 1).read_to_end(&mut buf);
        let _ = read_tx.send(buf);
    });

    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) => {
                if start.elapsed() >= timeout {
                    break None;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = write_rx.recv_timeout(TRANSFORM_PIPE_GRACE);
                let _ = read_rx.recv_timeout(TRANSFORM_PIPE_GRACE);
                return Err(format!("{program:?} could not be waited on: {e}"));
            }
        }
    };
    let Some(status) = status else {
        // over its time: stop it and wait briefly for pipes without blocking forever on grandchildren
        let _ = child.kill();
        let _ = child.wait();
        let _ = write_rx.recv_timeout(TRANSFORM_PIPE_GRACE);
        let _ = read_rx.recv_timeout(TRANSFORM_PIPE_GRACE);
        return Err(format!("{program:?} ran longer than {} ms and was stopped", timeout.as_millis()));
    };
    let _ = write_rx.recv_timeout(TRANSFORM_PIPE_GRACE);
    let out = read_rx
        .recv_timeout(timeout.max(TRANSFORM_PIPE_GRACE))
        .map_err(|_| "the command output did not close in time".to_string())?;
    if out.len() > MAX_TRANSFORM_OUTPUT {
        return Err(format!("{program:?} wrote more than {} MiB", MAX_TRANSFORM_OUTPUT >> 20));
    }
    if !status.success() {
        let how = status.code().map(|c| format!("code {c}")).unwrap_or_else(|| "a signal".into());
        return Err(format!("{program:?} exited with {how}"));
    }
    Ok(out)
}

fn matcher(rule: &Rule) -> Option<Regex> {
    let pattern = if rule.regex { rule.match_text.clone() } else { regex::escape(&rule.match_text) };
    crate::regex_cache::get_with(&pattern, !rule.case_sensitive)
}

/// Run a header or body slice through a [`RuleAction::TransformCommand`] rule's program,
/// returning the transformed text. A rule with no resolved program (see [`resolve`]) leaves
/// the slice alone. When the gate is closed the slice is returned unchanged;
/// when the command fails, times out or over-runs its cap, the slice is kept and a concise
/// warning is pushed for the caller to log, so a bad command never drops the exchange.
fn apply_command(rule: &Rule, slice: &str, warnings: &mut Vec<String>) -> String {
    let Some(t) = rule.transform.as_ref() else { return slice.to_string() };
    if !rule.command_gate_open(slice) {
        return slice.to_string();
    }
    match run_transform(t, rule.timeout(), slice.as_bytes()) {
        Ok(out) => String::from_utf8_lossy(&out).into_owned(),
        Err(why) => {
            warnings.push(format!("the {} command was kept out ({why})", rule.kind.label().to_lowercase()));
            slice.to_string()
        }
    }
}

fn header_line_matches(existing: &str, candidate: &str) -> bool {
    let existing = existing.trim();
    let candidate = candidate.trim();
    match (existing.split_once(':'), candidate.split_once(':')) {
        (Some((ek, ev)), Some((ck, cv))) => {
            ek.trim().eq_ignore_ascii_case(ck.trim()) && ev.trim() == cv.trim()
        }
        _ => existing == candidate,
    }
}

fn apply_headers(rule: &Rule, headers: &str, warnings: &mut Vec<String>) -> String {
    if rule.action == RuleAction::TransformCommand {
        let out = apply_command(rule, headers, warnings);
        // Strip empty lines so a header command cannot smuggle a header/body separator.
        return out
            .lines()
            .map(|l| l.trim_end_matches('\r'))
            .filter(|l| !l.trim().is_empty())
            .collect::<Vec<_>>()
            .join("\n");
    }
    if rule.match_text.is_empty() {
        if rule.replace_text.is_empty() {
            return headers.to_string();
        }
        if headers.lines().any(|line| header_line_matches(line, &rule.replace_text)) {
            return headers.to_string();
        }
        let mut h = headers.trim_end_matches(['\r', '\n']).to_string();
        if !h.is_empty() {
            h.push('\n');
        }
        h.push_str(&rule.replace_text);
        return h;
    }
    let Some(re) = matcher(rule) else { return headers.to_string() };
    let mut out = Vec::new();
    for line in headers.lines() {
        if re.is_match(line) {
            if !rule.replace_text.is_empty() {
                let replaced = if rule.regex {
                    re.replace_all(line, rule.replace_text.as_str()).into_owned()
                } else {
                    re.replace_all(line, regex::NoExpand(&rule.replace_text)).into_owned()
                };
                out.push(replaced);
            } // blank replacement: the header is removed
        } else {
            out.push(line.to_string());
        }
    }
    out.join("\n")
}

fn apply_body(rule: &Rule, body: &str, warnings: &mut Vec<String>) -> String {
    if rule.action == RuleAction::TransformCommand {
        return apply_command(rule, body, warnings);
    }
    if rule.match_text.is_empty() {
        return body.to_string();
    }
    match matcher(rule) {
        Some(re) => {
            if rule.regex {
                re.replace_all(body, rule.replace_text.as_str()).into_owned()
            } else {
                re.replace_all(body, regex::NoExpand(&rule.replace_text)).into_owned()
            }
        }
        None => body.to_string(),
    }
}

/// Update a header block to frame a body of `body_len` bytes: an existing `Content-Length` is
/// corrected, and a chunked `Transfer-Encoding` is dropped (the body has been buffered and
/// transformed, so it is now framed by length). A block that named neither is left untouched
/// but for a length added when a chunked encoding was stripped.
fn reconcile_content_length(headers: &str, body_len: usize) -> String {
    let mut out = Vec::new();
    let mut had_length = false;
    let mut stripped_chunked = false;
    for line in headers.lines() {
        let key = line.split(':').next().unwrap_or("").trim().to_ascii_lowercase();
        if key == "content-length" {
            if !had_length {
                had_length = true;
                out.push(format!("Content-Length: {body_len}"));
            }
        } else if key == "transfer-encoding" {
            let val = line.split_once(':').map(|(_, v)| v).unwrap_or("");
            let rest: Vec<&str> = val
                .split(',')
                .map(str::trim)
                .filter(|t| !t.is_empty() && !t.eq_ignore_ascii_case("chunked"))
                .collect();
            if rest.len() < val.split(',').filter(|t| !t.trim().is_empty()).count() {
                stripped_chunked = true;
            }
            if !rest.is_empty() {
                out.push(format!("Transfer-Encoding: {}", rest.join(", ")));
            }
        } else {
            out.push(line.to_string());
        }
    }
    if !had_length && (stripped_chunked || (!out.is_empty() && body_len > 0)) {
        out.push(format!("Content-Length: {body_len}"));
    }
    out.join("\n")
}

/// Apply enabled request (or response) rules to (headers, body), discarding any warnings. The
/// request line is not part of either: [`apply_first_line`] handles the rules that work on it.
pub fn apply(rules: &[Rule], request: bool, headers: &str, body: &str) -> (String, String) {
    let (h, b, _) = apply_collecting(rules, request, headers, body);
    (h, b)
}

/// As [`apply`], but also returning a concise warning for each external-command transform that
/// could not run, so a caller that forwards live traffic can log them rather than lose them.
///
/// When a body command transform changes the body's byte length, the returned header block is
/// reconciled so its `Content-Length` frames the body the function returns.
pub fn apply_collecting(rules: &[Rule], request: bool, headers: &str, body: &str) -> (String, String, Vec<String>) {
    let mut h = headers.to_string();
    let mut b = body.to_string();
    let mut warnings = Vec::new();
    for r in rules.iter().filter(|r| r.enabled && r.kind.is_request() == request && !r.kind.is_first_line()) {
        if r.kind.is_header() {
            h = apply_headers(r, &h, &mut warnings);
        } else {
            b = apply_body(r, &b, &mut warnings);
        }
    }
    // a body rule (a command especially) may have changed the body's length; keep the headers
    // it is framed by honest
    if b.len() != body.len() {
        h = reconcile_content_length(&h, b.len());
    }
    (h, b, warnings)
}

/// Apply the enabled "Request first line" rules to a request line ("GET /a?b=1 HTTP/1.1").
/// Only that line is offered to them, so a path can be rewritten without a rule reaching the
/// same text in a header or in the body. External-command rules never run on the request line;
/// a command transforms a header block or a body, never the one line a method and path live on.
pub fn apply_first_line(rules: &[Rule], line: &str) -> String {
    let mut sink = Vec::new();
    let mut out = line.to_string();
    for r in rules.iter().filter(|r| r.enabled && r.kind.is_first_line() && r.action == RuleAction::Replace) {
        out = apply_body(r, &out, &mut sink);
    }
    out.replace(['\r', '\n'], "")
}

/// `raw` with its first line rewritten by the enabled "Request first line" rules; the headers
/// and the body are left exactly as they are. Used where a whole request is in hand.
pub fn apply_first_line_of(rules: &[Rule], raw: &str) -> String {
    if !rules.iter().any(|r| r.enabled && r.kind.is_first_line()) {
        return raw.to_string();
    }
    match raw.split_once('\n') {
        Some((first, rest)) => {
            // a CR belongs to the line ending, not to the HTTP version
            let (line, cr) = match first.strip_suffix('\r') {
                Some(l) => (l, "\r"),
                None => (first, ""),
            };
            format!("{}{cr}\n{rest}", apply_first_line(rules, line))
        }
        None => apply_first_line(rules, raw),
    }
}

/// The original's 12 default rules, all disabled.
pub fn defaults() -> Vec<Rule> {
    let rule = |kind: RuleType, m: &str, r: &str, c: &str| Rule {
        enabled: false,
        regex: true,
        match_text: m.into(),
        replace_text: r.into(),
        comment: c.into(),
        case_sensitive: kind.starts_case_sensitive(),
        kind,
        ..Rule::new(kind)
    };
    use RuleType::*;
    vec![
        rule(RequestHeader, "^User-Agent.*$", "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36 Edg/145.0.0.0", "Emulate Edge"),
        rule(RequestHeader, "^User-Agent.*$", "User-Agent: Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1", "Emulate iOS"),
        rule(RequestHeader, "^User-Agent.*$", "User-Agent: Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Mobile Safari/537.36", "Emulate Android"),
        rule(RequestHeader, "^If-Modified-Since.*$", "", "Require non-cached response"),
        rule(RequestHeader, "^If-None-Match.*$", "", "Require non-cached response"),
        rule(RequestHeader, "^Referer.*$", "", "Hide Referer header"),
        rule(RequestHeader, "^Accept-Encoding.*$", "", "Require non-compressed responses"),
        rule(ResponseHeader, "^Set-Cookie.*$", "", "Ignore cookies"),
        rule(RequestHeader, "^Host: foo.example.org$", "Host: bar.example.org", "Rewrite Host header"),
        rule(RequestHeader, "", "Origin: foo.example.org", "Add spoofed CORS origin"),
        rule(ResponseHeader, "^Strict\\-Transport\\-Security.*$", "", "Remove HSTS headers"),
        rule(ResponseHeader, "", "X-XSS-Protection: 0", "Disable browser XSS protection"),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::assert_table;

    fn r(kind: RuleType, regex: bool, m: &str, rep: &str) -> Rule {
        Rule { enabled: true, kind, regex, match_text: m.into(), replace_text: rep.into(), comment: String::new(), case_sensitive: true, ..Rule::new(kind) }
    }

    /// The same rule, matched loosely.
    fn ci(mut rule: Rule) -> Rule {
        rule.case_sensitive = false;
        rule
    }

    /// A first line rule sees the request line and nothing else, and every rule compares its
    /// match the way its "Case sensitive" setting says. Each case runs the rules over a line,
    /// a header block and a body at once, so a rule reaching text it has no business touching
    /// shows up as a failure on the other two.
    #[test]
    fn first_line_rules_and_case_sensitivity_matrix() {
        struct Case<'a> {
            name: &'a str,
            rules: Vec<Rule>,
            want_line: &'a str,
            want_headers: &'a str,
            want_body: &'a str,
        }
        // the same text appears in all three places, so an over-reaching rule is visible
        const LINE: &str = "GET /api/v1/users HTTP/1.1";
        const HEADERS: &str = "user-agent: curl/8.5\nReferer: https://host/api/v1/users";
        const BODY: &str = "next=/api/v1/users&role=Admin";

        let cases = [
            Case {
                name: "a first line rule rewrites the path and nothing else",
                rules: vec![r(RuleType::RequestFirstLine, false, "/api/v1/", "/api/v2/")],
                want_line: "GET /api/v2/users HTTP/1.1",
                want_headers: HEADERS,
                want_body: BODY,
            },
            Case {
                name: "and can rewrite the method",
                rules: vec![r(RuleType::RequestFirstLine, true, "^GET\\b", "POST")],
                want_line: "POST /api/v1/users HTTP/1.1",
                want_headers: HEADERS,
                want_body: BODY,
            },
            Case {
                name: "a header rule never reaches the first line",
                rules: vec![r(RuleType::RequestHeader, true, "^Referer.*$", "")],
                want_line: LINE,
                want_headers: "user-agent: curl/8.5",
                want_body: BODY,
            },
            Case {
                name: "a body rule never reaches it either",
                rules: vec![r(RuleType::RequestBody, false, "/api/v1/users", "/api/v2/users")],
                want_line: LINE,
                want_headers: HEADERS,
                want_body: "next=/api/v2/users&role=Admin",
            },
            // header field names are case-insensitive, and an HTTP/2 downgrade lower-cases them
            Case {
                name: "a loose header rule matches a lower-cased field name",
                rules: vec![ci(r(RuleType::RequestHeader, true, "^User-Agent:.*$", "User-Agent: ForgeProxy"))],
                want_line: LINE,
                want_headers: "User-Agent: ForgeProxy\nReferer: https://host/api/v1/users",
                want_body: BODY,
            },
            Case {
                name: "an exact one does not",
                rules: vec![r(RuleType::RequestHeader, true, "^User-Agent:.*$", "User-Agent: ForgeProxy")],
                want_line: LINE,
                want_headers: HEADERS,
                want_body: BODY,
            },
            Case {
                name: "an exact body rule leaves mismatched capitals alone",
                rules: vec![r(RuleType::RequestBody, false, "admin", "guest")],
                want_line: LINE,
                want_headers: HEADERS,
                want_body: BODY,
            },
            Case {
                name: "a loose one catches them",
                rules: vec![ci(r(RuleType::RequestBody, false, "admin", "guest"))],
                want_line: LINE,
                want_headers: HEADERS,
                want_body: "next=/api/v1/users&role=guest",
            },
            Case {
                name: "an exact first line rule leaves a mismatched path alone",
                rules: vec![r(RuleType::RequestFirstLine, false, "/API/V1/", "/api/v2/")],
                want_line: LINE,
                want_headers: HEADERS,
                want_body: BODY,
            },
            Case {
                name: "a loose one rewrites it",
                rules: vec![ci(r(RuleType::RequestFirstLine, false, "/API/V1/", "/api/v2/"))],
                want_line: "GET /api/v2/users HTTP/1.1",
                want_headers: HEADERS,
                want_body: BODY,
            },
            Case {
                name: "a disabled first line rule does nothing",
                rules: vec![Rule { enabled: false, ..r(RuleType::RequestFirstLine, false, "/api/v1/", "/api/v2/") }],
                want_line: LINE,
                want_headers: HEADERS,
                want_body: BODY,
            },
            Case {
                name: "response rules are left out of a request entirely",
                rules: vec![r(RuleType::ResponseBody, false, "/api/v1/users", "/gone")],
                want_line: LINE,
                want_headers: HEADERS,
                want_body: BODY,
            },
        ];

        assert_table!(cases, |idx, Case { name, rules, want_line, want_headers, want_body }| {
            let (headers, body) = apply(&rules, true, HEADERS, BODY);
            assert_eq!(apply_first_line(&rules, LINE), want_line, "case #{idx} ({name}): first line");
            assert_eq!(headers, want_headers, "case #{idx} ({name}): headers");
            assert_eq!(body, want_body, "case #{idx} ({name}): body");
        });
    }

    /// `apply_first_line_of` rewrites line one of a whole request and leaves every byte after
    /// it where it was, whichever line ending the request uses.
    #[test]
    fn rewriting_the_first_line_of_a_whole_request_matrix() {
        let rules = vec![r(RuleType::RequestFirstLine, false, "/api/v1/", "/api/v2/")];
        let cases: [(&str, &str, &str); 4] = [
            ("LF, with a header and a body that read the same",
                "GET /api/v1/users HTTP/1.1\nReferer: /api/v1/users\n\nnext=/api/v1/users",
                "GET /api/v2/users HTTP/1.1\nReferer: /api/v1/users\n\nnext=/api/v1/users"),
            ("CRLF keeps its carriage returns",
                "GET /api/v1/users HTTP/1.1\r\nHost: a.test\r\n\r\n",
                "GET /api/v2/users HTTP/1.1\r\nHost: a.test\r\n\r\n"),
            ("a request line on its own", "GET /api/v1/users HTTP/1.1", "GET /api/v2/users HTTP/1.1"),
            ("nothing to match", "GET /other HTTP/1.1\nHost: a.test\n\n", "GET /other HTTP/1.1\nHost: a.test\n\n"),
        ];
        assert_table!(cases, |idx, (what, raw, want)| {
            assert_eq!(apply_first_line_of(&rules, raw), want, "case #{idx} ({what})");
        });
    }

    /// Rules saved before "Case sensitive" existed are read back matching exactly as typed,
    /// which is how they behaved when they were saved.
    #[test]
    fn a_rule_saved_without_case_sensitivity_stays_exact() {
        let json = r#"{"enabled":true,"kind":"RequestHeader","regex":true,"match_text":"^Referer.*$","replace_text":"","comment":"old"}"#;
        let old: Rule = serde_json::from_str(json).unwrap();
        assert!(old.case_sensitive, "an older rule keeps the matching it was written for");
        // while a new rule of that kind is offered the setting that suits it
        assert!(!Rule::new(RuleType::RequestHeader).case_sensitive, "header names are matched loosely");
        assert!(Rule::new(RuleType::RequestFirstLine).case_sensitive, "a request line exactly");
        assert!(Rule::new(RuleType::RequestBody).case_sensitive, "a body exactly");
    }

    #[test]
    fn request_response_rewrite_matrix() {
        struct RewriteCase<'a> {
            name: &'a str,
            rules: Vec<Rule>,
            is_request: bool,
            headers_in: &'a str,
            body_in: &'a str,
            expected_headers: &'a str,
            expected_body: &'a str,
        }

        let cases = [
            RewriteCase {
                name: "blank match on RequestHeader appends new header",
                rules: vec![r(RuleType::RequestHeader, false, "", "X-Test: 1")],
                is_request: true,
                headers_in: "Accept: */*",
                body_in: "",
                expected_headers: "Accept: */*\nX-Test: 1",
                expected_body: "",
            },
            RewriteCase {
                name: "blank match on RequestHeader does not duplicate an identical existing header",
                rules: vec![r(RuleType::RequestHeader, false, "", "X-Forge-Test: 1")],
                is_request: true,
                headers_in: "Accept: */*\nX-Forge-Test: 1",
                body_in: "",
                expected_headers: "Accept: */*\nX-Forge-Test: 1",
                expected_body: "",
            },
            RewriteCase {
                name: "blank match deduplication compares header names case-insensitively",
                rules: vec![r(RuleType::RequestHeader, false, "", "X-Forge-Test: 1")],
                is_request: true,
                headers_in: "Accept: */*\nx-forge-test: 1",
                body_in: "",
                expected_headers: "Accept: */*\nx-forge-test: 1",
                expected_body: "",
            },
            RewriteCase {
                name: "blank match still appends when same header name carries a different value",
                rules: vec![r(RuleType::ResponseHeader, false, "", "Set-Cookie: b=2")],
                is_request: false,
                headers_in: "Set-Cookie: a=1",
                body_in: "",
                expected_headers: "Set-Cookie: a=1\nSet-Cookie: b=2",
                expected_body: "",
            },
            RewriteCase {
                name: "blank replace on RequestHeader removes matching header line",
                rules: vec![r(RuleType::RequestHeader, true, "^Referer.*$", "")],
                is_request: true,
                headers_in: "Referer: https://old.test\nAccept: */*",
                body_in: "",
                expected_headers: "Accept: */*",
                expected_body: "",
            },
            RewriteCase {
                name: "regex RequestHeader rewrites User-Agent line",
                rules: vec![r(RuleType::RequestHeader, true, "^User-Agent.*$", "User-Agent: Custom/2.0")],
                is_request: true,
                headers_in: "User-Agent: Mozilla/5.0\nAccept: */*",
                body_in: "",
                expected_headers: "User-Agent: Custom/2.0\nAccept: */*",
                expected_body: "",
            },
            RewriteCase {
                name: "request-line URL path rewrite via RequestHeader rule",
                rules: vec![r(RuleType::RequestHeader, false, "/v1/legacy", "/v2/modern")],
                is_request: true,
                headers_in: "GET /v1/legacy?id=1 HTTP/1.1\nHost: api.example.com",
                body_in: "",
                expected_headers: "GET /v2/modern?id=1 HTTP/1.1\nHost: api.example.com",
                expected_body: "",
            },
            RewriteCase {
                name: "ResponseHeader rule is skipped when evaluating a request",
                rules: vec![r(RuleType::ResponseHeader, true, "^Set-Cookie.*$", "")],
                is_request: true,
                headers_in: "Set-Cookie: a=b",
                body_in: "",
                expected_headers: "Set-Cookie: a=b",
                expected_body: "",
            },
            RewriteCase {
                name: "ResponseHeader rule removes HSTS and appends X-XSS-Protection on response",
                rules: vec![
                    r(RuleType::ResponseHeader, true, r"^Strict-Transport-Security.*$", ""),
                    r(RuleType::ResponseHeader, false, "", "X-XSS-Protection: 0"),
                ],
                is_request: false,
                headers_in: "Content-Type: text/html\nStrict-Transport-Security: max-age=31536000",
                body_in: "ok",
                expected_headers: "Content-Type: text/html\nX-XSS-Protection: 0",
                expected_body: "ok",
            },
            RewriteCase {
                name: "literal RequestBody replacement escapes regex metacharacters",
                rules: vec![r(RuleType::RequestBody, false, "a.b", "X")],
                is_request: true,
                headers_in: "",
                body_in: "a.b axb",
                expected_headers: "",
                expected_body: "X axb",
            },
            RewriteCase {
                name: "regex ResponseBody replacement updates matching tokens",
                rules: vec![r(RuleType::ResponseBody, true, r#""role"\s*:\s*"user""#, r#""role":"admin""#)],
                is_request: false,
                headers_in: "Content-Type: application/json",
                body_in: r#"{"user":"alice","role": "user"}"#,
                expected_headers: "Content-Type: application/json",
                expected_body: r#"{"user":"alice","role":"admin"}"#,
            },
        ];

        assert_table!(cases, |idx, case| {
            let (got_h, got_b) = apply(&case.rules, case.is_request, case.headers_in, case.body_in);
            assert_eq!(got_h, case.expected_headers, "case #{idx} ({}) headers", case.name);
            assert_eq!(got_b, case.expected_body, "case #{idx} ({}) body", case.name);
        });
    }

    #[test]
    fn rewrite_edge_cases_matrix() {
        let mut disabled_rule = r(RuleType::RequestHeader, false, "Host: a", "Host: b");
        disabled_rule.enabled = false;

        let binary_lossy = String::from_utf8_lossy(b"\x1f\x8b\x08\x00binary_payload_token\xff").into_owned();
        let binary_expected = binary_lossy.replace("binary_payload_token", "patched_token");

        let cases: Vec<(&str, Vec<Rule>, bool, String, String, String, String)> = vec![
            (
                "regex capture group references ($1, $2) in header rewrite",
                vec![r(RuleType::RequestHeader, true, r"^X-Env:\s*(\w+)-(\d+)$", "X-Env: $2/$1")],
                true,
                "X-Env: prod-42\nAccept: */*".into(),
                "".into(),
                "X-Env: 42/prod\nAccept: */*".into(),
                "".into(),
            ),
            (
                "regex capture group references ($1, $2) in body rewrite",
                vec![r(RuleType::RequestBody, true, r"(\w+)=(\d+)", "$1:[$2]")],
                true,
                "".into(),
                "a=10&b=20".into(),
                "".into(),
                "a:[10]&b:[20]".into(),
            ),
            (
                "literal mode preserves '$1' verbatim without capture expansion",
                vec![r(RuleType::RequestBody, false, "PRICE", "$100")],
                true,
                "".into(),
                "cost is PRICE".into(),
                "".into(),
                "cost is $100".into(),
            ),
            (
                "empty match and empty replace on header is a no-op",
                vec![r(RuleType::RequestHeader, false, "", "")],
                true,
                "Host: example.com".into(),
                "body".into(),
                "Host: example.com".into(),
                "body".into(),
            ),
            (
                "empty match on body is a no-op (never inserts between every char)",
                vec![r(RuleType::RequestBody, false, "", "INJECT")],
                true,
                "".into(),
                "body".into(),
                "".into(),
                "body".into(),
            ),
            (
                "empty replace on body deletes matched substring",
                vec![r(RuleType::RequestBody, false, "SECRET", "")],
                true,
                "".into(),
                "a=SECRET&b=1".into(),
                "".into(),
                "a=&b=1".into(),
            ),
            (
                "missing target header leaves existing headers unchanged",
                vec![r(RuleType::RequestHeader, true, "^X-NonExistent:.*$", "X-NonExistent: 1")],
                true,
                "Host: example.com\nAccept: */*".into(),
                "".into(),
                "Host: example.com\nAccept: */*".into(),
                "".into(),
            ),
            (
                "invalid regex pattern is safely ignored without panic",
                vec![r(RuleType::RequestBody, true, "(unclosed_group", "X")],
                true,
                "".into(),
                "original body".into(),
                "".into(),
                "original body".into(),
            ),
            (
                "disabled rule is skipped",
                vec![disabled_rule],
                true,
                "Host: a".into(),
                "".into(),
                "Host: a".into(),
                "".into(),
            ),
            (
                "non-UTF8 / binary lossy payload rewrites ASCII marker without panicking",
                vec![r(RuleType::RequestBody, false, "binary_payload_token", "patched_token")],
                true,
                "".into(),
                binary_lossy,
                "".into(),
                binary_expected,
            ),
        ];

        assert_table!(cases, |idx, (name, rules, is_req, h_in, b_in, exp_h, exp_b)| {
            let (got_h, got_b) = apply(&rules, is_req, &h_in, &b_in);
            assert_eq!(got_h, exp_h, "case #{idx} ({name}) headers");
            assert_eq!(got_b, exp_b, "case #{idx} ({name}) body");
        });

        // Verify shipped defaults() count and labels
        let defs = defaults();
        assert_eq!(defs.len(), 12);
        assert!(defs.iter().all(|d| !d.enabled));
        for kind in RuleType::ALL {
            assert!(!kind.label().is_empty());
        }
    }

    /// A registered program called `name` that runs `command` (the first word the program,
    /// the rest its arguments).
    fn tool(name: &str, command: &str) -> crate::tokenize::ExternalTool {
        let (program, args) = command.split_once(' ').unwrap_or((command, ""));
        crate::tokenize::ExternalTool { name: name.into(), command: program.into(), args: args.into(), ..Default::default() }
    }

    /// Build an enabled External Command rule of `kind` running `command`, resolved through a
    /// registered program the way every caller resolves rules. The tests that run one use Unix
    /// tools (`tr`, `sleep`), so it is built there only.
    #[cfg(unix)]
    fn cmd(kind: RuleType, command: &str, timeout_ms: u64) -> Rule {
        let rule = Rule { action: RuleAction::TransformCommand, program: "filter".into(), timeout_ms, ..Rule::new(kind) };
        resolve(&[rule], &[tool("filter", command)]).remove(0)
    }

    /// A rule saved before the action model existed reads back as a plain replacement with an
    /// empty command and the default timeout, so old projects behave exactly as they did.
    #[test]
    fn a_rule_saved_before_external_commands_reads_as_a_replacement() {
        let json = r#"{"enabled":true,"kind":"RequestBody","regex":false,"match_text":"a","replace_text":"b","comment":"","case_sensitive":true}"#;
        let old: Rule = serde_json::from_str(json).unwrap();
        assert_eq!(old.action, RuleAction::Replace);
        assert!(old.program.is_empty());
        assert!(old.transform.is_none());
        assert_eq!(old.timeout_ms, DEFAULT_TRANSFORM_TIMEOUT_MS);
        // and the default timeout on a fresh rule is the documented 1000 ms
        assert_eq!(Rule::new(RuleType::RequestBody).timeout_ms, 1000);
    }

    /// A fast local filter transforms the body and the returned headers are reframed: the
    /// Content-Length follows the new byte length, for a request and a response alike.
    #[cfg(unix)]
    #[test]
    fn a_command_transform_updates_the_body_and_content_length() {
        // `tr -d x` removes every 'x', so the body shrinks and its length must follow
        for request in [true, false] {
            let kind = if request { RuleType::RequestBody } else { RuleType::ResponseBody };
            let rule = cmd(kind, "tr -d x", 2000);
            let headers = "Content-Type: text/plain\nContent-Length: 7";
            let (h, b, warns) = apply_collecting(&[rule], request, headers, "xaxbxcx");
            assert_eq!(b, "abc", "the filter's output replaces the body (request={request})");
            assert!(h.contains("Content-Length: 3"), "the length was reframed: {h}");
            assert!(!h.contains("Content-Length: 7"), "the stale length is gone: {h}");
            assert!(warns.is_empty(), "a clean run warns about nothing: {warns:?}");
        }
    }

    /// A chunked response body transformed whole is reframed by length, the stale chunked
    /// Transfer-Encoding removed, when the command changes the byte count.
    #[cfg(unix)]
    #[test]
    fn a_command_transform_strips_chunked_encoding_when_it_reframes() {
        let rule = cmd(RuleType::ResponseBody, "tr -d x", 2000);
        let headers = "Content-Type: text/plain\nTransfer-Encoding: chunked";
        let (h, b, _) = apply_collecting(&[rule], false, headers, "xxhixx");
        assert_eq!(b, "hi");
        assert!(!h.to_ascii_lowercase().contains("transfer-encoding"), "chunked framing is gone: {h}");
        assert!(h.contains("Content-Length: 2"), "a length frames it instead: {h}");
    }

    /// A command that outruns its timeout is stopped promptly, the original body is kept, and a
    /// warning is recorded rather than the exchange being dropped.
    #[cfg(unix)]
    #[test]
    fn a_slow_command_times_out_and_keeps_the_original() {
        let rule = cmd(RuleType::RequestBody, "sleep 5", 120);
        let started = std::time::Instant::now();
        let (h, b, warns) = apply_collecting(&[rule], true, "Content-Length: 8", "original");
        assert!(started.elapsed() < Duration::from_secs(2), "the slow command was stopped near its timeout, not waited out");
        assert_eq!(b, "original", "the body is untouched when the command is stopped");
        assert!(h.contains("Content-Length: 8"), "and so the length header stands: {h}");
        assert_eq!(warns.len(), 1, "one warning explains the fallback");
        assert!(warns[0].contains("stopped") || warns[0].to_lowercase().contains("longer"), "{:?}", warns);
    }

    /// A command that exits non-zero, and one whose program does not exist, both fall back to
    /// the original bytes without breaking the message, each with a warning.
    #[cfg(unix)]
    #[test]
    fn a_failing_or_missing_command_falls_back_cleanly() {
        let cases: [(&str, &str); 2] = [
            ("non-zero exit", "false"),
            ("missing program", "forgeproxy_no_such_program_42"),
        ];
        assert_table!(cases, |idx, (name, command)| {
            let rule = cmd(RuleType::ResponseBody, command, 1000);
            let (h, b, warns) = apply_collecting(&[rule], false, "Content-Length: 4", "keep");
            assert_eq!(b, "keep", "case #{idx} ({name}): the body survives");
            assert!(h.contains("Content-Length: 4"), "case #{idx} ({name}): the headers survive: {h}");
            assert_eq!(warns.len(), 1, "case #{idx} ({name}): the fallback is noted, not silent");
        });
    }

    /// The match text gates a command: a non-matching gate leaves the slice alone and never
    /// starts the process, while a matching or blank gate lets it run. A header block is piped
    /// and replaced whole.
    #[cfg(unix)]
    #[test]
    fn a_command_gate_decides_whether_the_process_runs() {
        // gate matches: the whole header block is upper-cased by `tr`
        let run = cmd(RuleType::RequestHeader, "tr a-z A-Z", 2000);
        let run = Rule { match_text: "accept".into(), ..run };
        let (h, _, warns) = apply_collecting(&[run], true, "Accept: text/html\nHost: a.test", "");
        assert_eq!(h, "ACCEPT: TEXT/HTML\nHOST: A.TEST", "a matched gate runs the command on the block");
        assert!(warns.is_empty());

        // gate does not match: the command never runs, the block is untouched
        let skip = Rule { match_text: "x-absent".into(), ..cmd(RuleType::RequestHeader, "tr a-z A-Z", 2000) };
        let (h, _, _) = apply_collecting(&[skip], true, "Accept: text/html", "");
        assert_eq!(h, "Accept: text/html", "a closed gate leaves the block as it was");
    }

    /// A rule read from a file cannot carry a command line. A project written by a build that
    /// stored one in the rule (`"command"`) reads back with nothing to run, and even a rule that
    /// names a program runs nothing until that name is registered on this machine.
    #[cfg(unix)]
    #[test]
    fn a_rule_from_a_file_runs_only_a_program_registered_here() {
        let json = r#"{"enabled":true,"kind":"RequestHeader","regex":false,"match_text":"","replace_text":"","comment":"",
            "case_sensitive":false,"action":"TransformCommand","command":"tr a-z A-Z","program":"upper","timeout_ms":2000}"#;
        let loaded: Rule = serde_json::from_str(json).unwrap();
        assert!(loaded.transform.is_none(), "nothing loaded from disk has anything to run");
        // and the command line in the file is not kept anywhere
        let back = serde_json::to_string(&loaded).unwrap();
        assert!(!back.contains("tr a-z"), "a saved rule carries no command line: {back}");

        let headers = "Accept: text/html";
        let unresolved = apply_collecting(std::slice::from_ref(&loaded), true, headers, "");
        assert_eq!(unresolved.0, headers, "an unresolved rule leaves the traffic alone");

        // nothing registered under that name: still nothing runs
        let other = [tool("lower", "tr A-Z a-z")];
        let rules = resolve(std::slice::from_ref(&loaded), &other);
        assert!(rules[0].transform.is_none());
        assert_eq!(apply_collecting(&rules, true, headers, "").0, headers);
        assert_eq!(unregistered_programs(&rules, &other), vec!["upper".to_string()]);

        // registered here: the user's own command line runs, not the file's
        let mine = [tool("upper", "tr a-z A-Z")];
        let rules = resolve(std::slice::from_ref(&loaded), &mine);
        assert_eq!(apply_collecting(&rules, true, headers, "").0, "ACCEPT: TEXT/HTML");
        assert!(unregistered_programs(&rules, &mine).is_empty());
    }

    /// Only an External command rule is given a transform; a replacement rule naming a program
    /// (left over from being switched back) is not.
    #[test]
    fn only_command_rules_resolve_to_a_program() {
        let tools = [tool("upper", "tr a-z A-Z")];
        let replace = Rule { program: "upper".into(), ..Rule::new(RuleType::RequestBody) };
        assert!(resolve(&[replace], &tools)[0].transform.is_none());
        assert!(registered(&tools, "  ").is_none(), "a blank name is never a program");
        assert!(registered(&[tool("upper", "")], "upper").is_none(), "a program with no command is not runnable");
    }

    #[test]
    fn rule_scoping_gates_by_target_scope_and_host_pattern() {
        let mut r_scope = Rule::new(RuleType::RequestHeader);
        r_scope.in_scope_only = true;
        r_scope.replace_text = "X-Test: 1".into();

        let mut r_host = Rule::new(RuleType::RequestHeader);
        r_host.host_pattern = "*.internal.test".into();
        r_host.replace_text = "X-Int: 1".into();

        let rules = vec![r_scope, r_host];
        assert_eq!(filter_for_target(&rules, "api.internal.test:8443", true).len(), 2);
        assert_eq!(filter_for_target(&rules, "api.internal.test", false).len(), 1);
        assert_eq!(filter_for_target(&rules, "evil-internal.test", true).len(), 1);
        assert_eq!(filter_for_target(&rules, "other.example", false).len(), 0);
    }
}
