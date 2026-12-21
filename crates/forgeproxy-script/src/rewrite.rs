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
    /// When true, apply this rule only to targets matching the project's Target Scope.
    #[serde(default)]
    pub in_scope_only: bool,
    /// Optional destination host filter (`api.example.com`, `*.example.com`, or empty for any host).
    #[serde(default)]
    pub host_pattern: String,
}

fn case_sensitive_default() -> bool {
    true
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
            in_scope_only: false,
            host_pattern: String::new(),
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
}

/// Subset of `rules` whose scope and host filter match `(host, in_scope)`.
pub fn filter_for_target(rules: &[Rule], host: &str, in_scope: bool) -> Vec<Rule> {
    rules.iter().filter(|r| r.applies_to(host, in_scope)).cloned().collect()
}

fn matcher_with_warning(rule: &Rule) -> (Option<Regex>, Option<String>) {
    let pattern = if rule.regex { rule.match_text.clone() } else { regex::escape(&rule.match_text) };
    if let Some(re) = crate::regex_cache::get_with(&pattern, !rule.case_sensitive) {
        return (Some(re), None);
    }
    let err_msg = regex::RegexBuilder::new(&pattern)
        .case_insensitive(!rule.case_sensitive)
        .build()
        .err()
        .map(|e| {
            let label = if rule.comment.trim().is_empty() {
                "unnamed rule"
            } else {
                rule.comment.trim()
            };
            format!("Invalid regex in {} rule '{label}' ({}): {e}", rule.kind.label(), rule.match_text)
        });
    (None, err_msg)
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
    if rule.match_text.is_empty() {
        if rule.replace_text.is_empty() {
            return headers.to_string();
        }
        let replacement = rule.replace_text.replace(['\r', '\n'], "");
        if replacement.trim().is_empty() {
            return headers.to_string();
        }
        if headers.lines().any(|line| header_line_matches(line, &replacement)) {
            return headers.to_string();
        }
        let mut h = headers.trim_end_matches(['\r', '\n']).to_string();
        if !h.is_empty() {
            h.push('\n');
        }
        h.push_str(&replacement);
        return h;
    }
    let re = match matcher_with_warning(rule) {
        (Some(re), _) => re,
        (None, warn) => {
            if let Some(w) = warn {
                warnings.push(w);
            }
            return headers.to_string();
        }
    };
    let mut out = Vec::new();
    for line in headers.lines() {
        if re.is_match(line) {
            if !rule.replace_text.is_empty() {
                let replaced = if rule.regex {
                    re.replace_all(line, rule.replace_text.as_str()).into_owned()
                } else {
                    re.replace_all(line, regex::NoExpand(&rule.replace_text)).into_owned()
                };
                let sanitized = replaced.replace(['\r', '\n'], "");
                if !sanitized.trim().is_empty() {
                    out.push(sanitized);
                }
            } // blank replacement: the header is removed
        } else {
            out.push(line.to_string());
        }
    }
    out.join("\n")
}

fn apply_body(rule: &Rule, body: &str, warnings: &mut Vec<String>) -> String {
    if rule.match_text.is_empty() {
        return body.to_string();
    }
    let (re, warn) = matcher_with_warning(rule);
    match re {
        Some(re) => {
            if rule.regex {
                re.replace_all(body, rule.replace_text.as_str()).into_owned()
            } else {
                re.replace_all(body, regex::NoExpand(&rule.replace_text)).into_owned()
            }
        }
        None => {
            if let Some(w) = warn {
                warnings.push(w);
            }
            body.to_string()
        }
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

/// As [`apply`], returning any warnings alongside the rewritten headers and body.
///
/// When a body rule changes the body's byte length, the returned header block is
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
    if b.len() != body.len() {
        h = reconcile_content_length(&h, b.len());
    }
    (h, b, warnings)
}

/// Apply the enabled "Request first line" rules to a request line ("GET /a?b=1 HTTP/1.1").
/// Only that line is offered to them, so a path can be rewritten without a rule reaching the
/// same text in a header or in the body.
pub fn apply_first_line(rules: &[Rule], line: &str) -> String {
    let mut out = line.to_string();
    let mut warnings = Vec::new();
    for r in rules.iter().filter(|r| r.enabled && r.kind.is_first_line()) {
        out = apply_body(r, &out, &mut warnings);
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

        type Case = (&'static str, Vec<Rule>, bool, String, String, String, String);
        let cases: Vec<Case> = vec![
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

    /// Legacy rules saved with removed `action`/`program`/`timeout_ms` fields still
    /// deserialize cleanly as plain replacement rules.
    #[test]
    fn legacy_rule_json_with_removed_fields_deserializes_cleanly() {
        let json = r#"{"enabled":true,"kind":"RequestBody","regex":false,"match_text":"a","replace_text":"b","comment":"","case_sensitive":true,"action":"TransformCommand","program":"filter","timeout_ms":2000}"#;
        let loaded: Rule = serde_json::from_str(json).unwrap();
        assert_eq!(loaded.match_text, "a");
        assert_eq!(loaded.replace_text, "b");
        let (_, body) = apply(&[loaded], true, "", "a");
        assert_eq!(body, "b");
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

    #[test]
    fn apply_collecting_surfaces_invalid_regex_warnings() {
        let mut bad_header = r(RuleType::RequestHeader, true, "(unclosed_hdr", "X: 1");
        bad_header.comment = "Bad header rule".into();
        let bad_body = r(RuleType::RequestBody, true, "[unclosed_body", "X");
        let good_body = r(RuleType::RequestBody, false, "hello", "world");

        let (h, b, warnings) = apply_collecting(
            &[bad_header, bad_body, good_body],
            true,
            "Host: example.test",
            "hello",
        );
        assert_eq!(h, "Host: example.test");
        assert_eq!(b, "world");
        assert_eq!(warnings.len(), 2, "expected 2 warnings, got: {warnings:?}");
        assert!(warnings[0].contains("Bad header rule"), "got: {}", warnings[0]);
        assert!(warnings[0].contains("(unclosed_hdr"), "got: {}", warnings[0]);
        assert!(warnings[1].contains("Request body"), "got: {}", warnings[1]);
        assert!(warnings[1].contains("[unclosed_body"), "got: {}", warnings[1]);

        let (_, _, clean_warnings) = apply_collecting(
            &[r(RuleType::RequestBody, true, "^hello$", "hi")],
            true,
            "",
            "hello",
        );
        assert!(clean_warnings.is_empty(), "valid regex must produce no warnings: {clean_warnings:?}");
    }

    #[test]
    fn header_rules_strip_crlf_and_drop_empty_replacements() {
        let append_crlf = r(RuleType::RequestHeader, false, "", "X-One: 1\r\nX-Injected: 2");
        let (h, _, _) = apply_collecting(&[append_crlf], true, "Host: example.test", "");
        assert!(!h.contains('\r'), "appended header must not contain CR: {h:?}");
        assert_eq!(h.lines().count(), 2, "must not inject extra header line: {h:?}");

        let replace_crlf = r(RuleType::ResponseHeader, false, "Server: old", "Server: new\r\n\r\nbody");
        let (h, _, _) = apply_collecting(&[replace_crlf], false, "Server: old\nX-Keep: 1", "");
        assert!(!h.contains('\r'), "replaced header must not contain CR: {h:?}");
        assert!(
            h.lines().all(|l| !l.trim().is_empty()),
            "replaced header must not insert blank line: {h:?}"
        );
        assert_eq!(h.lines().count(), 2, "must not split header block: {h:?}");

        let empty_capture = r(RuleType::ResponseHeader, true, "^X-Drop: (.*)$", "$1");
        let (h, _, _) = apply_collecting(&[empty_capture], false, "X-Drop: \nX-Keep: 1", "");
        assert_eq!(h, "X-Keep: 1", "empty regex capture must drop header line instead of blank line");
    }
}
