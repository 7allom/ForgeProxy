//! Traffic export and clipboard interop: a recorded request as a `curl` command, history as
//! HAR 1.2 or CSV, and an issue report as HTML or XML. These are pure serializers over
//! [`HttpEntry`] and [`crate::findings::Finding`]; the UI picks files (via `rfd`) and copies text
//! to the clipboard, and the command line writes them straight to a path.

use crate::http::{EntryRow, HttpEntry};
use crate::findings::Finding;
use std::path::Path;

/// Headers a `curl` command (or HAR url) sets for itself, so repeating them is redundant or
/// wrong. `host` and `content-length` are already dropped by `parse_raw_request`.
const SKIP_HEADERS: &[&str] = &["content-length", "connection", "host", "accept-encoding"];

/// Wrap a string so a POSIX shell passes it through verbatim: single quotes, with any inner
/// single quote written as `'\''`.
fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// True when `method` is a plain ASCII HTTP method token safe to emit unquoted in a shell command.
fn is_safe_curl_method(method: &str) -> bool {
    !method.is_empty()
        && !method.starts_with('-')
        && method.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// A recorded request as a runnable `curl` command. `target_origin` ("https://host:port")
/// supplies the scheme and authority when the request line carries only a path.
pub fn to_curl(raw_request: &str, target_origin: &str) -> String {
    let (method, path, headers, body) = crate::http::parse_raw_request(raw_request);
    let url = if path.starts_with("http://") || path.starts_with("https://") {
        path
    } else {
        format!("{}{}", target_origin.trim_end_matches('/'), if path.is_empty() { "/" } else { &path })
    };
    let method_arg = if is_safe_curl_method(&method) {
        method
    } else {
        shell_quote(&method)
    };
    let url_sep = if url.starts_with('-') { "-- " } else { "" };
    // --path-as-is: curl otherwise folds `.` and `..` segments out of the path, and the command
    // would no longer send the request it was copied from
    let mut out = format!("curl --path-as-is -X {method_arg} {url_sep}{}", shell_quote(&url));
    for (k, v) in &headers {
        if SKIP_HEADERS.iter().any(|h| k.eq_ignore_ascii_case(h)) {
            continue;
        }
        out.push_str(&format!(" \\\n  -H {}", shell_quote(&format!("{k}: {v}"))));
    }
    // let curl request and transparently decode compression itself (the dropped
    // Accept-Encoding header otherwise asks for bytes curl wouldn't decode)
    if headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("accept-encoding")) {
        out.push_str(" \\\n  --compressed");
    }
    if !body.is_empty() {
        out.push_str(&format!(" \\\n  --data-raw {}", shell_quote(&body)));
    }
    out
}

/// A millisecond Unix time as an ISO-8601 instant for HAR ("1970-01-01T00:00:00.000Z").
fn iso_8601(ms: u64) -> String {
    let base = crate::codec::format_unix_utc((ms / 1000) as i64); // "YYYY-MM-DD HH:MM:SS UTC"
    let date_time = base.trim_end_matches(" UTC").replacen(' ', "T", 1);
    format!("{date_time}.{:03}Z", ms % 1000)
}

/// Headers as HAR `[{ "name", "value" }]`.
fn har_headers(headers: &[(String, String)]) -> Vec<serde_json::Value> {
    headers.iter().map(|(k, v)| serde_json::json!({ "name": k, "value": v })).collect()
}

/// A byte allowed in an HTTP header field name (an RFC 7230 token character).
fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// A line of the form `Field-Name: value`, where the name is a valid header token (no spaces,
/// quotes or braces). Body lines such as `  "basePath": "/"` or `{"a":1}` do not qualify.
fn is_header_line(line: &str) -> bool {
    match line.split_once(':') {
        Some((name, _)) => !name.is_empty() && name.bytes().all(is_token_byte),
        None => false,
    }
}

/// Split a recorded response into (headers, body). Lines are split on `\n` (trailing `\r`
/// trimmed, so CRLF/LF/mixed all work). After the status line, consecutive `Field: value`
/// lines are headers; the first blank line, or the first line that is not a valid header,
/// ends the headers and everything from there on is the body.
///
/// The non-header stop matters because proxy-recorded responses (see `proxy.rs`) have their
/// blank separator trimmed away, so the body butts directly against the headers — without the
/// token check, body lines like `"basePath": "/"` would be mis-parsed as headers.
fn split_response(response: &str) -> (Vec<(String, String)>, String) {
    let lines: Vec<&str> = response.split('\n').collect();
    let mut headers = Vec::new();
    let mut body_start = lines.len(); // no body unless a boundary is found
    let mut i = 1; // skip the status line
    while i < lines.len() {
        let line = lines[i].trim_end_matches('\r');
        if line.is_empty() {
            body_start = i + 1; // body begins after the blank line
            break;
        }
        if is_header_line(line) {
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_string(), v.trim().to_string()));
            }
            i += 1;
        } else {
            body_start = i; // this line is the first of the body
            break;
        }
    }
    let body = if body_start < lines.len() { lines[body_start..].join("\n") } else { String::new() };
    (headers, body)
}

/// [`split_response`] on a recorded message, with the body as the bytes that were recorded
/// rather than as text: a binary body comes back exactly.
fn split_response_bytes(response: &crate::http::Message) -> (Vec<(String, String)>, &[u8]) {
    let text = response.text();
    let (headers, body) = split_response(&text);
    // the body is the end of the text; the head before it is the same bytes in the message
    // whenever the head itself is UTF-8, which leaves the body's own bytes after it
    let head = &text[..text.len() - body.len()];
    let bytes = response.bytes();
    let body_bytes = if bytes.starts_with(head.as_bytes()) { &bytes[head.len()..] } else { &bytes[bytes.len().min(head.len())..] };
    (headers, body_bytes)
}

/// History as a HAR 1.2 archive (pretty-printed JSON), held in memory: for tests. The app
/// writes archives with [`HarWriter`], one entry at a time.
#[cfg(test)]
pub fn to_har(entries: &[HttpEntry]) -> Result<String, serde_json::Error> {
    let mut w = HarWriter::new(Vec::new()).map_err(serde_json::Error::io)?;
    for e in entries {
        w.add(e).map_err(serde_json::Error::io)?;
    }
    let out = w.finish().map_err(serde_json::Error::io)?;
    Ok(String::from_utf8(out).expect("serde_json writes UTF-8"))
}

/// A HAR 1.2 archive written as it goes, one entry at a time: an export of the whole store reads
/// each exchange from disk, writes it out and lets go of it, so it never holds them all.
pub struct HarWriter<W: std::io::Write> {
    out: W,
    first: bool,
}

impl<W: std::io::Write> HarWriter<W> {
    pub fn new(mut out: W) -> std::io::Result<Self> {
        let creator = serde_json::json!({ "name": "ForgeProxy", "version": env!("CARGO_PKG_VERSION") });
        write!(out, "{{\n  \"log\": {{\n    \"version\": \"1.2\",\n    \"creator\": {creator},\n    \"entries\": [")?;
        Ok(HarWriter { out, first: true })
    }

    pub fn add(&mut self, e: &HttpEntry) -> std::io::Result<()> {
        self.out.write_all(if self.first { b"\n" } else { b",\n" })?;
        self.first = false;
        serde_json::to_writer_pretty(&mut self.out, &har_entry(e)).map_err(std::io::Error::other)
    }

    pub fn finish(mut self) -> std::io::Result<W> {
        self.out.write_all(b"\n    ]\n  }\n}\n")?;
        self.out.flush()?;
        Ok(self.out)
    }
}

/// One exchange as a HAR 1.2 entry.
fn har_entry(e: &HttpEntry) -> serde_json::Value {
    let (method, _path, req_headers, req_body) = crate::http::parse_raw_request(&e.request.text());
    let url = crate::http::entry_url(e);
    // the status comes from the recorded status line ("200 OK"), not the response text;
    // connection failures and unparseable statuses report 0 rather than faking 200
    let status: i32 = e.status.split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let status_text: String = e.status.split_whitespace().skip(1).collect::<Vec<_>>().join(" ");
    let (resp_headers, resp_body) = split_response_bytes(&e.response);
    // a body that is not UTF-8 (an image, protobuf...) goes in as base64, as HAR 1.2
    // provides, so the archive carries its exact bytes rather than mojibake
    let (content_text, content_encoding): (String, Option<&str>) = match std::str::from_utf8(resp_body) {
        Ok(text) => (text.to_string(), None),
        Err(_) => (crate::codec::base64_encode(resp_body, false, true), Some("base64")),
    };
    let mut content = serde_json::json!({
        "size": resp_body.len(),
        "mimeType": e.mime,
        "text": content_text,
    });
    if let Some(enc) = content_encoding {
        content["encoding"] = serde_json::json!(enc);
    }
    let mut request = serde_json::json!({
        "method": method,
        "url": url,
        "httpVersion": e.protocol_label(),
        "cookies": [],
        "headers": har_headers(&req_headers),
        "queryString": [],
        "headersSize": -1,
        "bodySize": req_body.len(),
    });
    if !req_body.is_empty() {
        let mime = req_headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("content-type")).map(|(_, v)| v.clone()).unwrap_or_default();
        request["postData"] = serde_json::json!({ "mimeType": mime, "text": req_body });
    }
    serde_json::json!({
        "startedDateTime": iso_8601(e.time),
        // how long the request took, which is 0 for an entry that was never timed
        "time": e.elapsed_ms,
        "request": request,
        "response": {
            "status": status,
            "statusText": status_text,
            "httpVersion": e.protocol_label(),
            "cookies": [],
            "headers": har_headers(&resp_headers),
            "content": content,
            "redirectURL": "",
            "headersSize": -1,
            "bodySize": e.length,
        },
        "cache": {},
        // the whole exchange is one span here: the tools time the send and the read
        // together, and splitting that into three made-up numbers would say more
        // than is known
        "timings": { "send": -1, "wait": e.elapsed_ms, "receive": -1 },
    })
}

/// Escape one CSV field per RFC 4180 and neutralize spreadsheet formula prefixes (CWE-1236)
/// so exported traffic/notes cannot execute formulas when opened in Excel or Calc.
fn csv_field(s: &str) -> String {
    let safe = if matches!(s.as_bytes().first(), Some(b'=' | b'+' | b'-' | b'@' | b'\t' | b'\r')) {
        format!("'{s}")
    } else {
        s.to_string()
    };
    if safe.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", safe.replace('"', "\"\""))
    } else {
        safe
    }
}

/// History as CSV: `#,Time,Method,URL,Status,Length,MIME,Note`. `Note` carries the entry's
/// comment and tags (if any), lining up with the Organizer's export.
pub fn to_csv<E: std::ops::Deref<Target = EntryRow>>(entries: &[E]) -> String {
    let mut out = String::from("#,Time,Method,URL,Status,Length,MIME,Note\r\n");
    for e in entries {
        let e: &EntryRow = e;
        let cells = [
            e.id.to_string(),
            crate::codec::format_unix_utc((e.time / 1000) as i64),
            e.method.clone(),
            crate::http::entry_url(e),
            e.status.clone(),
            e.length.to_string(),
            e.mime.clone(),
            e.note_summary(),
        ];
        let row: Vec<String> = cells.iter().map(|c| csv_field(c)).collect();
        out.push_str(&row.join(","));
        out.push_str("\r\n");
    }
    out
}

// ---- issue reports ------------------------------------------------------
/// Which report to write. The one formatter serves the Dashboard's "Export report" buttons
/// and the command line's `--report`, so a report written either way reads the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportFormat {
    Html,
    Xml,
    Json,
    Sarif,
    Markdown,
}

impl ReportFormat {
    /// The format a path asks for: `.xml` writes XML, `.sarif` or `.sarif.json` writes
    /// SARIF 2.1.0, `.json` writes JSON, `.md` / `.markdown` writes Markdown, and anything else
    /// -- `.html`, another extension, or none at all -- writes HTML.
    pub fn of_path(path: &Path) -> Self {
        let lower_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.to_ascii_lowercase())
            .unwrap_or_default();
        if lower_name.ends_with(".sarif.json") {
            return ReportFormat::Sarif;
        }
        match path.extension().and_then(|e| e.to_str()) {
            Some(e) if e.eq_ignore_ascii_case("xml") => ReportFormat::Xml,
            Some(e) if e.eq_ignore_ascii_case("sarif") => ReportFormat::Sarif,
            Some(e) if e.eq_ignore_ascii_case("json") => ReportFormat::Json,
            Some(e) if e.eq_ignore_ascii_case("md") || e.eq_ignore_ascii_case("markdown") => {
                ReportFormat::Markdown
            }
            _ => ReportFormat::Html,
        }
    }

    /// The extension a report of this format is written with by default.
    pub fn extension(self) -> &'static str {
        match self {
            ReportFormat::Html => "html",
            ReportFormat::Xml => "xml",
            ReportFormat::Json => "json",
            ReportFormat::Sarif => "sarif",
            ReportFormat::Markdown => "md",
        }
    }

    /// Human-readable label for UI buttons and status lines.
    pub fn label(self) -> &'static str {
        match self {
            ReportFormat::Html => "HTML",
            ReportFormat::Xml => "XML",
            ReportFormat::Json => "JSON",
            ReportFormat::Sarif => "SARIF",
            ReportFormat::Markdown => "Markdown",
        }
    }
}

/// Criteria selecting which findings enter an exported report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportFilter {
    /// Lowest severity included (`Info` includes Critical/High/Medium/Low/Info).
    pub min_severity: crate::findings::Severity,
    /// Lowest confidence included (`Tentative` includes Certain/Firm/Tentative).
    pub min_confidence: crate::findings::Confidence,
    /// Include findings marked as `Severity::FalsePositive` or `FindingStatus::FalsePositive`.
    pub include_false_positives: bool,
    /// If non-empty, only findings whose `status` appears here are kept.
    pub statuses: Vec<crate::findings::FindingStatus>,
}

impl Default for ReportFilter {
    fn default() -> Self {
        Self::all()
    }
}

impl ReportFilter {
    /// Keep every finding unchanged (including false positives and all statuses).
    pub fn all() -> Self {
        Self {
            min_severity: crate::findings::Severity::FalsePositive,
            min_confidence: crate::findings::Confidence::Tentative,
            include_false_positives: true,
            statuses: Vec::new(),
        }
    }

    /// Default deliverable filter: excludes false positives while keeping all real severities.
    pub fn deliverable() -> Self {
        Self {
            min_severity: crate::findings::Severity::Info,
            min_confidence: crate::findings::Confidence::Tentative,
            include_false_positives: false,
            statuses: Vec::new(),
        }
    }

    /// True when `f` passes this filter.
    pub fn matches(&self, f: &Finding) -> bool {
        let is_fp = f.is_false_positive();
        if is_fp && !self.include_false_positives {
            return false;
        }
        if !is_fp && f.severity < self.min_severity {
            return false;
        }
        if f.confidence.rank() < self.min_confidence.rank() {
            return false;
        }
        if !self.statuses.is_empty() && !self.statuses.contains(&f.status) {
            return false;
        }
        true
    }
}

/// Optional scan context metadata rendered in executive report headers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReportMeta {
    pub title: String,
    pub target: String,
    pub intensity: String,
    pub scope_summary: String,
    pub generated_at: String,
}

impl ReportMeta {
    fn effective_title(&self) -> &str {
        if self.title.trim().is_empty() { "Scan report" } else { self.title.trim() }
    }

    fn effective_timestamp(&self) -> String {
        if self.generated_at.trim().is_empty() {
            crate::codec::format_unix_utc((crate::http::now_ms() / 1000) as i64)
        } else {
            self.generated_at.trim().to_string()
        }
    }
}

/// Filter `findings` according to `filter`, preserving order.
pub fn filter_findings(findings: &[Finding], filter: &ReportFilter) -> Vec<Finding> {
    findings.iter().filter(|f| filter.matches(f)).cloned().collect()
}

/// Stable fingerprint for baseline comparison and SARIF `partialFingerprints`.
/// Combines CWE, check name, normalized scheme, host, method, path, and insertion point.
pub fn finding_fingerprint(f: &Finding) -> String {
    f.dedup_key().fingerprint()
}

/// Extract baseline finding fingerprints from a previously written ForgeProxy JSON report
/// (`{"issues":[...]}`), CLI `--json` output (`{"findings":[...]}`), or SARIF 2.1.0 file.
pub fn parse_baseline_keys(raw: &str) -> Result<std::collections::HashSet<String>, String> {
    let val: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| format!("Baseline is not valid JSON/SARIF: {e}"))?;
    let mut keys = std::collections::HashSet::new();

    // 1. SARIF 2.1.0: runs[].results[]
    if let Some(runs) = val.get("runs").and_then(|v| v.as_array()) {
        for run in runs {
            if let Some(results) = run.get("results").and_then(|v| v.as_array()) {
                for r in results {
                    let raw_fp = r
                        .get("partialFingerprints")
                        .and_then(|p| p.get("primaryLocationLineHash"))
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty());
                    if let Some(fp) = raw_fp.filter(|s| s.contains("|scheme:") && s.contains("|method:")) {
                        keys.insert(fp.to_string());
                        continue;
                    }
                    let props = r.get("properties");
                    let cwe = props.and_then(|p| p.get("cwe")).and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                    let name = props
                        .and_then(|p| p.get("name"))
                        .and_then(|v| v.as_str())
                        .or_else(|| r.get("ruleId").and_then(|v| v.as_str()))
                        .unwrap_or("");
                    let loc_uri = r
                        .get("locations")
                        .and_then(|v| v.as_array())
                        .and_then(|a| a.first())
                        .and_then(|l| l.get("physicalLocation"))
                        .and_then(|pl| pl.get("artifactLocation"))
                        .and_then(|al| al.get("uri"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let (uri_scheme, uri_host, uri_path) = if loc_uri.contains("://") {
                        crate::http::url_parts(loc_uri)
                    } else {
                        (String::new(), String::new(), String::new())
                    };
                    let scheme = props
                        .and_then(|p| p.get("scheme"))
                        .and_then(|v| v.as_str())
                        .unwrap_or(&uri_scheme);
                    let host = props
                        .and_then(|p| p.get("host"))
                        .and_then(|v| v.as_str())
                        .unwrap_or(&uri_host);
                    let method = props
                        .and_then(|p| p.get("method"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let path = props
                        .and_then(|p| p.get("path"))
                        .and_then(|v| v.as_str())
                        .unwrap_or(&uri_path);
                    let point = props.and_then(|p| p.get("point")).and_then(|v| v.as_str()).unwrap_or("");
                    if !name.trim().is_empty() {
                        keys.insert(
                            crate::findings::FindingKey::from_parts(
                                cwe, name, scheme, host, method, path, point,
                            )
                            .fingerprint(),
                        );
                    } else if let Some(fp) = raw_fp {
                        keys.insert(fp.to_string());
                    }
                }
            }
        }
        return Ok(keys);
    }

    // 2. ForgeProxy JSON report (`issues`) or CLI `--json` (`findings`)
    let arr = val
        .get("issues")
        .and_then(|v| v.as_array())
        .or_else(|| val.get("findings").and_then(|v| v.as_array()))
        .or_else(|| val.as_array())
        .ok_or_else(|| "Baseline JSON contains neither SARIF 'runs', 'issues', nor 'findings'.".to_string())?;
    for item in arr {
        let cwe = item.get("cwe").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
        let name = item.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let scheme = item.get("scheme").and_then(|v| v.as_str()).unwrap_or("");
        let host = item.get("host").and_then(|v| v.as_str()).unwrap_or("");
        let method = item.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let path = item.get("path").and_then(|v| v.as_str()).unwrap_or("");
        let point = item.get("point").and_then(|v| v.as_str()).unwrap_or("");
        if !name.trim().is_empty() {
            keys.insert(
                crate::findings::FindingKey::from_parts(cwe, name, scheme, host, method, path, point)
                    .fingerprint(),
            );
        }
    }
    Ok(keys)
}

/// Read baseline fingerprints from a JSON or SARIF file on disk.
pub fn load_baseline_keys(path: &Path) -> Result<std::collections::HashSet<String>, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("Couldn't read baseline {}: {e}", path.display()))?;
    parse_baseline_keys(&raw)
}

/// Return only findings whose fingerprint is absent from `baseline`.
pub fn diff_baseline(findings: &[Finding], baseline: &std::collections::HashSet<String>) -> Vec<Finding> {
    findings
        .iter()
        .filter(|f| !baseline.contains(&finding_fingerprint(f)))
        .cloned()
        .collect()
}

/// Text that cannot be mistaken for markup or break XML 1.0 well-formedness.
fn markup_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            // XML 1.0 forbids C0 controls other than TAB (0x09), LF (0x0A), and CR (0x0D).
            '\u{0000}'..='\u{0008}' | '\u{000B}' | '\u{000C}' | '\u{000E}'..='\u{001F}' => {}
            _ => out.push(ch),
        }
    }
    out
}

/// `findings` as one report document.
/// The most of one request or response a report carries as evidence: enough to show the
/// probe and the part of the answer that proved it, without a report the size of a site.
const EVIDENCE_LIMIT: usize = 16 * 1024;

/// `s` cut to `EVIDENCE_LIMIT` bytes (on a character boundary), saying so when it was cut.
fn evidence(s: &str) -> String {
    if s.len() <= EVIDENCE_LIMIT {
        return s.to_string();
    }
    let mut cut = EVIDENCE_LIMIT;
    while !s.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}\n[... {} more bytes not included]", &s[..cut], s.len() - cut)
}

/// Render `text` as HTML-escaped markup with `spans` (`(start, end)` byte offsets) wrapped in
/// `<mark>...</mark>`. Out-of-bounds or overlapping spans are clamped safely.
fn render_highlighted_html(text: &str, spans: &[(usize, usize)]) -> String {
    let mut valid: Vec<(usize, usize)> = spans
        .iter()
        .copied()
        .filter(|&(s, e)| s < e && e <= text.len() && text.is_char_boundary(s) && text.is_char_boundary(e))
        .collect();
    if valid.is_empty() {
        return markup_escape(text);
    }
    valid.sort_unstable();
    let mut out = String::with_capacity(text.len() + valid.len() * 16);
    let mut cur = 0usize;
    for (s, e) in valid {
        if s < cur {
            continue;
        }
        out.push_str(&markup_escape(&text[cur..s]));
        out.push_str("<mark>");
        out.push_str(&markup_escape(&text[s..e]));
        out.push_str("</mark>");
        cur = e;
    }
    out.push_str(&markup_escape(&text[cur..]));
    out
}

/// Consolidated remediation group keyed by root cause across a report's findings.
struct RemediationGroup {
    root_cause: &'static str,
    highest: crate::findings::Severity,
    count: usize,
    owasp: &'static str,
    asvs: &'static str,
    locations: Vec<String>,
    advice: Vec<String>,
}

fn group_remediations(findings: &[Finding]) -> Vec<RemediationGroup> {
    let mut by_cause: std::collections::HashMap<&'static str, RemediationGroup> = std::collections::HashMap::new();
    for f in findings {
        if f.is_false_positive() {
            continue;
        }
        let st = crate::issue_defs::standards(f.cwe, f.severity);
        let grp = by_cause.entry(st.root_cause).or_insert_with(|| RemediationGroup {
            root_cause: st.root_cause,
            highest: f.severity,
            count: 0,
            owasp: st.owasp_top10,
            asvs: st.asvs,
            locations: Vec::new(),
            advice: Vec::new(),
        });
        grp.count += 1;
        if f.severity > grp.highest {
            grp.highest = f.severity;
        }
        let loc = format!("{}{}", f.host, f.path);
        if !loc.is_empty() && !grp.locations.contains(&loc) && grp.locations.len() < 12 {
            grp.locations.push(loc);
        }
        let rem = if f.remediation.trim().is_empty() {
            crate::cwe_catalog::remediation(f.cwe).unwrap_or_default()
        } else {
            f.remediation.clone()
        };
        let first_para = rem.split("\n\n").next().unwrap_or("").trim().to_string();
        if !first_para.is_empty() && !grp.advice.contains(&first_para) && grp.advice.len() < 3 {
            grp.advice.push(first_para);
        }
    }
    let mut groups: Vec<RemediationGroup> = by_cause.into_values().collect();
    groups.sort_by(|a, b| b.highest.cmp(&a.highest).then_with(|| b.count.cmp(&a.count)).then_with(|| a.root_cause.cmp(b.root_cause)));
    groups
}

/// Render a finding's stable SARIF rule identifier, e.g. `FP-CWE-79-reflected-cross-site-scripting`.
fn sarif_rule_id(f: &Finding) -> String {
    let mut slug = String::new();
    let mut last_dash = false;
    for ch in f.name.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !slug.is_empty() {
            slug.push('-');
            last_dash = true;
        }
        if slug.len() >= 48 {
            break;
        }
    }
    let slug = slug.trim_end_matches('-');
    if f.cwe == crate::findings::NO_CWE {
        format!("FP-{slug}")
    } else {
        format!("FP-CWE-{}-{slug}", f.cwe)
    }
}

/// Escape pipes and newlines for Markdown table cells.
fn md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\r', "").replace('\n', " ")
}

/// Safe fenced Markdown code block that cannot be broken by triple backticks in `text`.
fn md_code_block(lang: &str, text: &str) -> String {
    let mut fence = String::from("```");
    while text.contains(&fence) {
        fence.push('`');
    }
    format!("{fence}{lang}\n{text}\n{fence}\n")
}

/// Format `e` as a raw HTTP request string, synthesizing a minimal HTTP/1.1 request if the
/// recorded request buffer is empty or lacks a request line.
pub fn entry_raw_request(e: &HttpEntry) -> String {
    let text = e.request.text();
    let first = text.lines().next().unwrap_or("");
    if first.split_whitespace().count() >= 3 {
        return text.into_owned();
    }
    let path = if e.path.is_empty() { "/" } else { e.path.as_str() };
    format!(
        "{} {} HTTP/1.1\nHost: {}\nUser-Agent: {}\nAccept: */*\nConnection: close\n\n",
        e.method,
        path,
        e.host,
        crate::http::USER_AGENT
    )
}

/// Populate missing `scheme`, `method`, `request`, `response`, and highlight spans on `finding` from `entry`.
pub fn hydrate_finding_from_entry(finding: &mut Finding, entry: &HttpEntry) {
    if finding.scheme.trim().is_empty() {
        let s = crate::http::url_parts(&entry.url).0;
        if !s.is_empty() {
            finding.scheme = s;
        }
    }
    if finding.method.trim().is_empty() {
        let m = entry.method.trim();
        if !m.is_empty() {
            finding.method = m.to_ascii_uppercase();
        }
    }
    if finding.request.trim().is_empty() {
        finding.request = entry_raw_request(entry);
    }
    if finding.response.trim().is_empty() {
        finding.response = entry.response.text().into_owned();
    }
    finding.populate_highlights();
}

/// Return a copy of `finding` with empty `request`/`response` resolved from `store` via `entry_id`
/// and highlight spans populated.
pub fn resolve_finding_with_store(finding: &Finding, store: &crate::store::Store) -> Finding {
    let mut out = finding.clone();
    if out.request.trim().is_empty() || out.response.trim().is_empty() {
        if let Some(entry) = out.entry_id.and_then(|id| store.load(id)) {
            hydrate_finding_from_entry(&mut out, &entry);
            return out;
        }
    }
    out.populate_highlights();
    out
}

fn hydrate_filtered_with(
    mut filtered: Vec<Finding>,
    mut resolve_entry: impl FnMut(usize, &mut Finding),
) -> Vec<Finding> {
    for f in &mut filtered {
        if f.request.trim().is_empty() || f.response.trim().is_empty() {
            if let Some(eid) = f.entry_id {
                resolve_entry(eid, f);
                continue;
            }
        }
        f.populate_highlights();
    }
    filtered
}

fn hydrate_findings_from_store(filtered: Vec<Finding>, store: &crate::store::Store) -> Vec<Finding> {
    hydrate_filtered_with(filtered, |eid, f| {
        if let Some(entry) = store.load(eid) {
            hydrate_finding_from_entry(f, &entry);
        } else {
            f.populate_highlights();
        }
    })
}

fn hydrate_findings_from_entries<E: std::ops::Deref<Target = HttpEntry>>(
    filtered: Vec<Finding>,
    entries: &[E],
) -> Vec<Finding> {
    let by_id: std::collections::HashMap<usize, &HttpEntry> =
        entries.iter().map(|e| (e.id, &**e)).collect();
    hydrate_filtered_with(filtered, |eid, f| {
        if let Some(entry) = by_id.get(&eid) {
            hydrate_finding_from_entry(f, entry);
        } else {
            f.populate_highlights();
        }
    })
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn report(findings: &[Finding], fmt: ReportFormat) -> String {
    report_with_options(findings, fmt, &ReportFilter::all(), &ReportMeta::default())
}

pub fn report_with_store(
    findings: &[Finding],
    store: &crate::store::Store,
    fmt: ReportFormat,
    filter: &ReportFilter,
    meta: &ReportMeta,
) -> String {
    let resolved = hydrate_findings_from_store(filter_findings(findings, filter), store);
    report_with_options(&resolved, fmt, &ReportFilter::all(), meta)
}

pub fn report_with_entries<E: std::ops::Deref<Target = HttpEntry>>(
    findings: &[Finding],
    entries: &[E],
    fmt: ReportFormat,
    filter: &ReportFilter,
    meta: &ReportMeta,
) -> String {
    let resolved = hydrate_findings_from_entries(filter_findings(findings, filter), entries);
    report_with_options(&resolved, fmt, &ReportFilter::all(), meta)
}

pub fn report_with_options(
    findings: &[Finding],
    fmt: ReportFormat,
    filter: &ReportFilter,
    meta: &ReportMeta,
) -> String {
    let filtered = filter_findings(findings, filter);
    let findings = filtered.as_slice();
    let esc = markup_escape;
    match fmt {
        ReportFormat::Xml => {
            let mut s = String::from("<?xml version=\"1.0\"?>\n<issues>\n");
            for f in findings {
                let st = crate::issue_defs::standards(f.cwe, f.severity);
                let background = crate::cwe_catalog::lookup(f.cwe).map(|w| w.description.clone()).unwrap_or_default();
                let remediation = if f.remediation.trim().is_empty() {
                    crate::cwe_catalog::remediation(f.cwe).unwrap_or_default()
                } else {
                    f.remediation.clone()
                };
                s.push_str(&format!(
                    "  <issue>\n    <cwe>{}</cwe>\n    <name>{}</name>\n    <severity>{}</severity>\n    <confidence>{}</confidence>\n    <status>{}</status>\n    <cvss>{:.1}</cvss>\n    <cvssVector>{}</cvssVector>\n    <owasp>{}</owasp>\n    <asvs>{}</asvs>\n    <rootCause>{}</rootCause>\n    <host>{}</host>\n    <path>{}</path>\n    <point>{}</point>\n    <payload>{}</payload>\n    <notes>{}</notes>\n    <detail>{}</detail>\n    <background>{}</background>\n    <remediation>{}</remediation>\n    <request>{}</request>\n    <response>{}</response>\n  </issue>\n",
                    f.cwe, esc(&f.name), f.severity.label(), f.confidence.label(), f.status.label(),
                    st.cvss_score, esc(st.cvss_vector), esc(st.owasp_top10), esc(st.asvs), esc(st.root_cause),
                    esc(&f.host), esc(&f.path), esc(&f.point), esc(&f.payload), esc(&f.notes),
                    esc(&f.detail), esc(&background), esc(&remediation),
                    esc(&evidence(&f.request)), esc(&evidence(&f.response))));
            }
            s.push_str("</issues>\n");
            s
        }
        ReportFormat::Json => {
            let items: Vec<serde_json::Value> = findings
                .iter()
                .map(|f| {
                    let st = crate::issue_defs::standards(f.cwe, f.severity);
                    let background = crate::cwe_catalog::lookup(f.cwe).map(|w| w.description.clone()).unwrap_or_default();
                    let remediation = if f.remediation.trim().is_empty() {
                        crate::cwe_catalog::remediation(f.cwe).unwrap_or_default()
                    } else {
                        f.remediation.clone()
                    };
                    serde_json::json!({
                        "cwe": f.cwe,
                        "name": f.name,
                        "severity": f.severity.label(),
                        "original_severity": f.original_severity.map(|s| s.label()),
                        "severity_override": f.severity_override.map(|s| s.label()),
                        "confidence": f.confidence.label(),
                        "status": f.status.label(),
                        "cvss_score": st.cvss_score,
                        "cvss_vector": st.cvss_vector,
                        "owasp_top10": st.owasp_top10,
                        "asvs": st.asvs,
                        "root_cause": st.root_cause,
                        "scheme": f.scheme,
                        "host": f.host,
                        "method": f.method,
                        "path": f.path,
                        "point": f.point,
                        "payload": f.payload,
                        "notes": f.notes,
                        "detail": f.detail,
                        "background": background,
                        "remediation": remediation,
                        "request": evidence(&f.request),
                        "response": evidence(&f.response),
                        "req_highlights": f.req_highlights,
                        "resp_highlights": f.resp_highlights,
                        "entry_id": f.entry_id,
                        "fingerprint": finding_fingerprint(f),
                    })
                })
                .collect();
            let groups: Vec<serde_json::Value> = group_remediations(findings)
                .into_iter()
                .map(|g| {
                    serde_json::json!({
                        "root_cause": g.root_cause,
                        "highest_severity": g.highest.label(),
                        "count": g.count,
                        "owasp_top10": g.owasp,
                        "asvs": g.asvs,
                        "locations": g.locations,
                        "advice": g.advice,
                    })
                })
                .collect();
            serde_json::to_string_pretty(&serde_json::json!({
                "metadata": {
                    "title": meta.effective_title(),
                    "target": meta.target,
                    "intensity": meta.intensity,
                    "scope": meta.scope_summary,
                    "generated_at": meta.effective_timestamp(),
                },
                "issues": items,
                "remediation_groups": groups,
            }))
            .unwrap_or_else(|_| "{\"issues\":[]}".into())
                + "\n"
        }
        ReportFormat::Sarif => {
            let mut rules: Vec<serde_json::Value> = Vec::new();
            let mut seen_rules = std::collections::HashSet::new();
            let mut results: Vec<serde_json::Value> = Vec::new();
            for f in findings {
                let rule_id = sarif_rule_id(f);
                let st = crate::issue_defs::standards(f.cwe, f.severity);
                let background = crate::cwe_catalog::lookup(f.cwe)
                    .map(|w| w.description.clone())
                    .unwrap_or_default();
                let remediation = if f.remediation.trim().is_empty() {
                    crate::cwe_catalog::remediation(f.cwe).unwrap_or_default()
                } else {
                    f.remediation.clone()
                };
                if seen_rules.insert(rule_id.clone()) {
                    let mut tags = vec!["security".to_string(), st.owasp_top10.to_string(), format!("ASVS-{}", st.asvs)];
                    if f.cwe != crate::findings::NO_CWE {
                        tags.push(format!("external/cwe/cwe-{}", f.cwe));
                    }
                    let mut rule_obj = serde_json::json!({
                        "id": rule_id,
                        "name": f.name,
                        "shortDescription": { "text": f.name },
                        "fullDescription": { "text": if background.is_empty() { f.detail.clone() } else { background } },
                        "help": {
                            "text": if remediation.is_empty() { st.root_cause } else { remediation.as_str() },
                            "markdown": if remediation.is_empty() { st.root_cause } else { remediation.as_str() }
                        },
                        "properties": {
                            "tags": tags,
                            "security-severity": format!("{:.1}", st.cvss_score),
                            "precision": match f.confidence {
                                crate::findings::Confidence::Certain => "very-high",
                                crate::findings::Confidence::Firm => "high",
                                crate::findings::Confidence::Tentative => "medium",
                            },
                            "cvssVector": st.cvss_vector,
                            "owaspTop10": st.owasp_top10,
                            "asvs": st.asvs,
                            "rootCause": st.root_cause,
                        }
                    });
                    if let Some(help_uri) = crate::issue_defs::cwe_url(f.cwe) {
                        if let Some(obj) = rule_obj.as_object_mut() {
                            obj.insert("helpUri".into(), serde_json::Value::String(help_uri));
                        }
                    }
                    rules.push(rule_obj);
                }
                let level = match f.severity {
                    crate::findings::Severity::Critical | crate::findings::Severity::High => "error",
                    crate::findings::Severity::Medium => "warning",
                    crate::findings::Severity::Low
                    | crate::findings::Severity::Info
                    | crate::findings::Severity::FalsePositive => "note",
                };
                let uri = if f.host.is_empty() {
                    if f.path.is_empty() { "/".to_string() } else { f.path.clone() }
                } else if f.host.contains("://") {
                    if f.path.is_empty() || f.path.starts_with('/') {
                        format!("{}{}", f.host.trim_end_matches('/'), f.path)
                    } else {
                        format!("{}/{}", f.host.trim_end_matches('/'), f.path)
                    }
                } else {
                    let scheme = if f.scheme.trim().is_empty() {
                        "https"
                    } else {
                        f.scheme.trim()
                    };
                    if f.path.is_empty() || f.path.starts_with('/') {
                        format!("{scheme}://{}{}", f.host, f.path)
                    } else {
                        format!("{scheme}://{}/{}", f.host, f.path)
                    }
                };
                let mut msg = f.detail.clone();
                if !f.point.is_empty() {
                    msg.push_str(&format!(" (point: {})", f.point));
                }
                if !f.payload.is_empty() {
                    msg.push_str(&format!(" [value: {}]", f.payload));
                }
                let fp = finding_fingerprint(f);
                results.push(serde_json::json!({
                    "ruleId": rule_id,
                    "level": level,
                    "message": { "text": msg },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": uri }
                        },
                        "logicalLocations": [{
                            "name": if f.point.is_empty() { uri.clone() } else { f.point.clone() },
                            "fullyQualifiedName": uri,
                            "kind": "endpoint"
                        }]
                    }],
                    "partialFingerprints": {
                        "primaryLocationLineHash": fp
                    },
                    "properties": {
                        "cwe": f.cwe,
                        "name": f.name,
                        "severity": f.severity.label(),
                        "original_severity": f.original_severity.map(|s| s.label()),
                        "severity_override": f.severity_override.map(|s| s.label()),
                        "confidence": f.confidence.label(),
                        "status": f.status.label(),
                        "scheme": f.scheme,
                        "host": f.host,
                        "method": f.method,
                        "path": f.path,
                        "point": f.point,
                        "payload": f.payload,
                        "notes": f.notes,
                        "detail": f.detail,
                        "remediation": remediation,
                        "cvss_score": st.cvss_score,
                        "cvss_vector": st.cvss_vector,
                        "owasp_top10": st.owasp_top10,
                        "asvs": st.asvs,
                        "root_cause": st.root_cause,
                        "request": evidence(&f.request),
                        "response": evidence(&f.response),
                        "req_highlights": f.req_highlights,
                        "resp_highlights": f.resp_highlights,
                        "entry_id": f.entry_id,
                    }
                }));
            }
            let doc = serde_json::json!({
                "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                "version": "2.1.0",
                "runs": [{
                    "tool": {
                        "driver": {
                            "name": "ForgeProxy",
                            "version": env!("CARGO_PKG_VERSION"),
                            "informationUri": "https://github.com/7allom/ForgeProxy",
                            "rules": rules,
                        }
                    },
                    "properties": {
                        "title": meta.effective_title(),
                        "target": meta.target,
                        "intensity": meta.intensity,
                        "scope": meta.scope_summary,
                        "generatedAt": meta.effective_timestamp(),
                    },
                    "results": results,
                }]
            });
            serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".into()) + "\n"
        }
        ReportFormat::Markdown => {
            let mut sorted: Vec<&Finding> = findings.iter().collect();
            sorted.sort_by(|a, b| {
                b.severity
                    .cmp(&a.severity)
                    .then_with(|| a.name.cmp(&b.name))
                    .then_with(|| a.host.cmp(&b.host))
            });
            let mut s = format!("# {}\n\n", meta.effective_title());
            s.push_str(&format!("- **Generated:** {}\n", meta.effective_timestamp()));
            if !meta.target.trim().is_empty() {
                s.push_str(&format!("- **Target:** `{}`\n", meta.target.trim()));
            }
            if !meta.intensity.trim().is_empty() {
                s.push_str(&format!("- **Intensity:** {}\n", meta.intensity.trim()));
            }
            if !meta.scope_summary.trim().is_empty() {
                s.push_str(&format!("- **Scope:** {}\n", meta.scope_summary.trim()));
            }
            s.push_str("\n## Executive Summary\n\n| Severity | Issues |\n|---|---:|\n");
            for sev in [
                crate::findings::Severity::Critical,
                crate::findings::Severity::High,
                crate::findings::Severity::Medium,
                crate::findings::Severity::Low,
                crate::findings::Severity::Info,
            ] {
                let n = findings
                    .iter()
                    .filter(|f| !f.is_false_positive() && f.severity == sev)
                    .count();
                s.push_str(&format!("| {} | {n} |\n", sev.label()));
            }
            let fp_count = findings.iter().filter(|f| f.is_false_positive()).count();
            if fp_count > 0 {
                s.push_str(&format!(
                    "| {} | {fp_count} |\n",
                    crate::findings::Severity::FalsePositive.label()
                ));
            }
            s.push_str(&format!("| **Total** | **{}** |\n", findings.len()));

            let groups = group_remediations(findings);
            if !groups.is_empty() {
                s.push_str("\n## Remediation Grouped by Root Cause\n\n");
                s.push_str("| Root Cause | Highest | Issues | OWASP / ASVS | Guidance |\n|---|---|---:|---|---|\n");
                for g in &groups {
                    let advice = g.advice.first().map(String::as_str).unwrap_or("");
                    s.push_str(&format!(
                        "| {} | {} | {} | {} · {} | {} |\n",
                        md_cell(g.root_cause),
                        g.highest.label(),
                        g.count,
                        md_cell(g.owasp),
                        md_cell(g.asvs),
                        md_cell(advice)
                    ));
                }
            }

            if !sorted.is_empty() {
                s.push_str("\n## Detailed Findings\n");
            }
            for (i, f) in sorted.iter().enumerate() {
                let st = crate::issue_defs::standards(f.cwe, f.severity);
                s.push_str(&format!(
                    "\n### {}. [{}] {} — `{}{}`\n\n",
                    i + 1,
                    f.severity.label(),
                    f.name,
                    f.host,
                    f.path
                ));
                s.push_str(&format!(
                    "- **Confidence:** {} · **Status:** {}\n- **Weakness:** {}\n- **Standards:** CVSS {:.1} (`{}`) · {} · ASVS {}\n- **Root cause:** {}\n",
                    f.confidence.label(),
                    f.status.label(),
                    crate::cwe_catalog::title(f.cwe),
                    st.cvss_score,
                    st.cvss_vector,
                    st.owasp_top10,
                    st.asvs,
                    st.root_cause
                ));
                if !f.point.is_empty() {
                    s.push_str(&format!("- **Insertion point:** `{}`\n", f.point));
                }
                if !f.payload.is_empty() {
                    s.push_str(&format!("- **Value sent:** `{}`\n", f.payload));
                }
                if !f.notes.trim().is_empty() {
                    s.push_str(&format!("- **Analyst notes:** {}\n", f.notes.trim()));
                }
                if !f.detail.trim().is_empty() {
                    s.push_str(&format!("\n{}\n", f.detail.trim()));
                }
                if !f.request.is_empty() {
                    s.push_str("\n#### Request\n\n");
                    s.push_str(&md_code_block("http", &evidence(&f.request)));
                }
                if !f.response.is_empty() {
                    s.push_str("\n#### Response\n\n");
                    s.push_str(&md_code_block("http", &evidence(&f.response)));
                }
                if let Some(w) = crate::cwe_catalog::lookup(f.cwe) {
                    s.push_str(&format!("\n#### Issue Background\n\n{}\n", w.description));
                }
                let remediation = if f.remediation.trim().is_empty() {
                    crate::cwe_catalog::remediation(f.cwe).unwrap_or_default()
                } else {
                    f.remediation.clone()
                };
                if !remediation.trim().is_empty() {
                    s.push_str(&format!("\n#### Remediation\n\n{}\n", remediation.trim()));
                }
            }
            s
        }
        ReportFormat::Html => {
            let mut sorted: Vec<&Finding> = findings.iter().collect();
            sorted.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.name.cmp(&b.name)).then_with(|| a.host.cmp(&b.host)));
            let title = esc(meta.effective_title());
            let mut s = format!(
                "<!doctype html><html><head><meta charset=\"utf-8\"><title>{title}</title>\
                 <style>body{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;max-width:64em;margin:2em auto;padding:0 1.2em;color:#1f2937;line-height:1.5}}\
                 .exec-meta{{background:#f8fafc;border:1px solid #e2e8f0;border-radius:6px;padding:.8em 1em;margin:1em 0;font-size:.92em}}\
                 .summary-grid{{display:flex;gap:.8em;flex-wrap:wrap;margin:1em 0}}\
                 .card{{border:1px solid #d1d5db;border-radius:6px;padding:.6em 1em;min-width:7em;text-align:center}}\
                 .card b{{display:block;font-size:1.4em}}\
                 .finding{{border-top:1px solid #e5e7eb;padding-top:1em;margin-top:1.4em;break-inside:avoid}}\
                 pre{{white-space:pre-wrap;word-break:break-all;background:#f4f4f4;padding:.6em;max-height:24em;overflow:auto;border:1px solid #e5e7eb;border-radius:4px;font-size:.86em}}\
                 mark{{background:#fcd34d;color:#111;padding:0 2px;border-radius:2px}}\
                 table{{border-collapse:collapse;width:100%;margin:.6em 0}}td,th{{border:1px solid #ccc;padding:.35em .6em;text-align:left}}th{{background:#f8fafc}}\
                 @media print{{body{{max-width:none;margin:0;padding:0}}pre{{max-height:none;overflow:visible}}.finding{{page-break-inside:avoid}}a{{color:inherit;text-decoration:none}}}}</style>\
                 </head><body><h1>{title}</h1>\n",
            );
            // Executive summary header and metadata
            s.push_str("<div class=\"exec-meta\">");
            s.push_str(&format!("<b>Generated:</b> {}", esc(&meta.effective_timestamp())));
            if !meta.target.trim().is_empty() {
                s.push_str(&format!(" &middot; <b>Target:</b> <code>{}</code>", esc(meta.target.trim())));
            }
            if !meta.intensity.trim().is_empty() {
                s.push_str(&format!(" &middot; <b>Intensity:</b> {}", esc(meta.intensity.trim())));
            }
            if !meta.scope_summary.trim().is_empty() {
                s.push_str(&format!(" &middot; <b>Scope:</b> {}", esc(meta.scope_summary.trim())));
            }
            s.push_str(&format!(" &middot; <b>Total issues:</b> {}", findings.len()));
            s.push_str("</div>\n");

            // Executive severity summary
            let fp_count = findings.iter().filter(|f| f.is_false_positive()).count();
            s.push_str("<h2>Executive summary</h2>\n<div class=\"summary-grid\">");
            for sev in [crate::findings::Severity::Critical, crate::findings::Severity::High, crate::findings::Severity::Medium, crate::findings::Severity::Low, crate::findings::Severity::Info] {
                let n = findings.iter().filter(|f| !f.is_false_positive() && f.severity == sev).count();
                let (r, g, b) = sev.rgb();
                s.push_str(&format!(
                    "<div class=\"card\" style=\"border-top:3px solid #{r:02x}{g:02x}{b:02x}\"><b>{n}</b><span>{}</span></div>",
                    sev.label()
                ));
            }
            if fp_count > 0 {
                let (r, g, b) = crate::findings::Severity::FalsePositive.rgb();
                s.push_str(&format!(
                    "<div class=\"card\" style=\"border-top:3px solid #{r:02x}{g:02x}{b:02x}\"><b>{fp_count}</b><span>{}</span></div>",
                    crate::findings::Severity::FalsePositive.label()
                ));
            }
            s.push_str("</div>\n<table><tr><th>Severity</th><th>Issues</th></tr>");
            for sev in [crate::findings::Severity::Critical, crate::findings::Severity::High, crate::findings::Severity::Medium, crate::findings::Severity::Low, crate::findings::Severity::Info] {
                let n = findings.iter().filter(|f| !f.is_false_positive() && f.severity == sev).count();
                s.push_str(&format!("<tr><td>{}</td><td>{n}</td></tr>", sev.label()));
            }
            if fp_count > 0 {
                s.push_str(&format!(
                    "<tr><td>{}</td><td>{fp_count}</td></tr>",
                    crate::findings::Severity::FalsePositive.label()
                ));
            }
            s.push_str(&format!(
                "<tr><td><b>Total</b></td><td><b>{}</b></td></tr></table>\n",
                findings.len()
            ));
            let groups = group_remediations(findings);
            if !groups.is_empty() {
                s.push_str("<h2>Remediation grouped by root cause</h2>\n<table><tr><th>Root cause</th><th>Highest</th><th>Issues</th><th>OWASP / ASVS</th><th>Guidance</th></tr>");
                for g in &groups {
                    let advice = g.advice.first().map(String::as_str).unwrap_or("");
                    s.push_str(&format!(
                        "<tr><td><b>{}</b></td><td>{}</td><td>{}</td><td>{} · {}</td><td>{}</td></tr>",
                        esc(g.root_cause), g.highest.label(), g.count, esc(g.owasp), esc(g.asvs), esc(advice)
                    ));
                }
                s.push_str("</table>\n");
            }
            s.push_str("<h2>Contents</h2><ol>");
            for (i, f) in sorted.iter().enumerate() {
                let st = crate::issue_defs::standards(f.cwe, f.severity);
                s.push_str(&format!(
                    "<li><a href=\"#issue-{i}\">{} — {}{}</a> ({}, CVSS {:.1})</li>",
                    esc(&f.name), esc(&f.host), esc(&f.path), f.severity.label(), st.cvss_score
                ));
            }
            s.push_str("</ol>\n");
            for (i, f) in sorted.iter().enumerate() {
                let st = crate::issue_defs::standards(f.cwe, f.severity);
                let (r, g, b) = f.severity.rgb();
                s.push_str(&format!(
                    "<section class=\"finding\"><h2 id=\"issue-{i}\" style=\"color:#{r:02x}{g:02x}{b:02x}\">{} — {}</h2><p><b>Host:</b> {}{}<br><b>Confidence:</b> {} · <b>Status:</b> {}<br><b>Weakness:</b> {}<br><b>Standards:</b> CVSS {:.1} (<code>{}</code>) · {} · ASVS {}<br><b>Root cause:</b> {}</p><p>{}</p>\n",
                    esc(&f.name), f.severity.label(), esc(&f.host), esc(&f.path), f.confidence.label(), f.status.label(),
                    esc(&crate::cwe_catalog::title(f.cwe)), st.cvss_score, esc(st.cvss_vector), esc(st.owasp_top10), esc(st.asvs),
                    esc(st.root_cause), esc(&f.detail)));
                if !f.notes.trim().is_empty() {
                    s.push_str(&format!("<p><b>Analyst notes:</b> {}</p>\n", esc(&f.notes)));
                }
                if !f.point.is_empty() {
                    s.push_str(&format!("<p><b>Where:</b> {}</p>\n", esc(&f.point)));
                }
                if !f.payload.is_empty() {
                    s.push_str(&format!("<p><b>Value sent:</b> <code>{}</code></p>\n", esc(&f.payload)));
                }
                if !f.request.is_empty() {
                    let ev = evidence(&f.request);
                    s.push_str(&format!("<h3>Request</h3><pre>{}</pre>\n", render_highlighted_html(&ev, &f.req_highlights)));
                }
                if !f.response.is_empty() {
                    let ev = evidence(&f.response);
                    s.push_str(&format!("<h3>Response</h3><pre>{}</pre>\n", render_highlighted_html(&ev, &f.resp_highlights)));
                }
                if let Some(w) = crate::cwe_catalog::lookup(f.cwe) {
                    s.push_str(&format!("<h3>Issue background</h3><p>{}</p>\n", esc(&w.description)));
                }
                let remediation = if f.remediation.trim().is_empty() {
                    crate::cwe_catalog::remediation(f.cwe).unwrap_or_default()
                } else {
                    f.remediation.clone()
                };
                if !remediation.trim().is_empty() {
                    s.push_str("<h3>Remediation</h3>\n");
                    for para in remediation.split("\n\n") {
                        s.push_str(&format!("<p>{}</p>\n", esc(para)));
                    }
                }
                s.push_str("</section>\n");
            }
            s.push_str("</body></html>\n");
            s
        }
    }
}

/// Write `findings` to `path` in whichever format its extension asks for, making the folder
/// above it if it is not there yet. Returns the format written, for the line that says so.
pub fn write_report(findings: &[Finding], path: &Path) -> std::io::Result<ReportFormat> {
    let (fmt, _) = write_report_with_options(findings, path, &ReportFilter::all(), &ReportMeta::default())?;
    Ok(fmt)
}

fn write_filtered_report(
    filtered: &[Finding],
    path: &Path,
    meta: &ReportMeta,
) -> std::io::Result<(ReportFormat, usize)> {
    let fmt = ReportFormat::of_path(path);
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let doc = report_with_options(filtered, fmt, &ReportFilter::all(), meta);
    crate::paths::write_private(path, doc.as_bytes())?;
    Ok((fmt, filtered.len()))
}

/// Write filtered `findings` with executive metadata to `path`, returning `(format, written_count)`.
pub fn write_report_with_options(
    findings: &[Finding],
    path: &Path,
    filter: &ReportFilter,
    meta: &ReportMeta,
) -> std::io::Result<(ReportFormat, usize)> {
    let filtered = filter_findings(findings, filter);
    write_filtered_report(&filtered, path, meta)
}

/// Write filtered `findings`, resolving missing request/response evidence from `store` via `entry_id`.
pub fn write_report_with_store(
    findings: &[Finding],
    store: &crate::store::Store,
    path: &Path,
    filter: &ReportFilter,
    meta: &ReportMeta,
) -> std::io::Result<(ReportFormat, usize)> {
    let resolved = hydrate_findings_from_store(filter_findings(findings, filter), store);
    write_filtered_report(&resolved, path, meta)
}

/// Write filtered `findings`, resolving missing request/response evidence from `entries` via `entry_id`.
pub fn write_report_with_entries<E: std::ops::Deref<Target = HttpEntry>>(
    findings: &[Finding],
    entries: &[E],
    path: &Path,
    filter: &ReportFilter,
    meta: &ReportMeta,
) -> std::io::Result<(ReportFormat, usize)> {
    let resolved = hydrate_findings_from_entries(filter_findings(findings, filter), entries);
    write_filtered_report(&resolved, path, meta)
}

#[cfg(test)]
mod report_tests {
    use super::*;
    use crate::findings::{Confidence, Severity};
    use crate::test_utils::assert_table;

    fn finding(name: &str, host: &str, path: &str, detail: &str) -> Finding {
        Finding {
            cwe: 79,
            name: name.into(),
            severity: Severity::Medium,
            confidence: Confidence::Certain,
            host: host.into(),
            path: path.into(),
            detail: detail.into(),
            remediation: String::new(),
            request: String::new(),
            response: String::new(),
            point: String::new(),
            payload: String::new(),
            ..Default::default()
        }
    }

    /// The path decides the format: only `.xml` asks for XML, whatever its capitals.
    #[test]
    fn the_path_says_which_report_to_write_matrix() {
        let cases: [(&str, ReportFormat); 8] = [
            ("/tmp/r.xml", ReportFormat::Xml),
            ("/tmp/r.XML", ReportFormat::Xml),
            ("/tmp/r.json", ReportFormat::Json),
            ("/tmp/r.html", ReportFormat::Html),
            ("/tmp/r.htm", ReportFormat::Html),
            ("/tmp/r.txt", ReportFormat::Html),
            ("/tmp/report", ReportFormat::Html),
            ("/tmp/a.xml/report", ReportFormat::Html),
        ];
        assert_table!(cases, |idx, (path, want)| {
            assert_eq!(ReportFormat::of_path(Path::new(path)), want, "case #{idx}: {path}");
        });
        assert_eq!(ReportFormat::Xml.extension(), "xml");
        assert_eq!(ReportFormat::Html.extension(), "html");
    }

    /// Both reports carry every finding, and neither lets text through that would be read as
    /// markup.
    #[test]
    fn a_report_holds_every_finding_with_nothing_read_as_markup() {
        let findings = [
            finding("Transport protection not enforced", "shop.test", "/account", "The setting was left off."),
            finding("Reflected <input> echoed", "shop.test", "/search?q=a&b=1", "A & B <c>"),
        ];
        let html = report(&findings, ReportFormat::Html);
        assert!(html.starts_with("<!doctype html>") && html.ends_with("</html>\n"), "{html}");
        let xml = report(&findings, ReportFormat::Xml);
        assert!(xml.starts_with("<?xml version=\"1.0\"?>"), "{xml}");
        assert_eq!(xml.matches("<issue>").count(), 2, "one entry each: {xml}");
        for doc in [&html, &xml] {
            assert!(doc.contains("Transport protection not enforced"), "{doc}");
            assert!(doc.contains("Reflected &lt;input&gt; echoed"), "the angle brackets are text: {doc}");
            assert!(!doc.contains("<input>"), "and reach nothing as markup: {doc}");
            assert!(doc.contains("/search?q=a&amp;b=1"), "the ampersand too: {doc}");
        }
        assert!(xml.contains("<severity>Medium</severity>") && xml.contains("<cwe>79</cwe>"), "{xml}");
        // nothing to report is still a well-formed document
        assert!(report(&[], ReportFormat::Xml).contains("<issues>"), "an empty XML report");
        assert!(report(&[], ReportFormat::Html).contains("<h1>Scan report</h1>"), "an empty HTML report");
    }

    /// Writing one makes the folder above it, and writes exactly what the formatter produced.
    #[test]
    fn writing_a_report_makes_the_folder_it_goes_in() {
        let dir = std::env::temp_dir().join(format!("forge-report-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let findings = [finding("Folder contents listed", "shop.test", "/files/", "")];
        let path = dir.join("nested").join("deeper").join("report.xml");
        assert_eq!(write_report(&findings, &path).expect("written"), ReportFormat::Xml);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), report(&findings, ReportFormat::Xml));
        // and the same path again overwrites rather than failing
        assert!(write_report(&[], &path).is_ok());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), report(&[], ReportFormat::Xml));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The JSON report is valid JSON and carries each finding with its CWE background and
    /// remediation text pulled from the catalogue.
    #[test]
    fn json_report_carries_catalogue_text() {
        let fs = vec![finding("Reflected cross-site scripting", "a.test", "/s", "a value was reflected")];
        let out = report(&fs, ReportFormat::Json);
        let v: serde_json::Value = serde_json::from_str(&out).expect("valid JSON");
        let issue = &v["issues"][0];
        assert_eq!(issue["cwe"], 79);
        assert_eq!(issue["name"], "Reflected cross-site scripting");
        assert!(issue["background"].as_str().is_some_and(|s| !s.is_empty()), "CWE background included");
        assert!(issue["remediation"].as_str().is_some_and(|s| !s.is_empty()), "remediation included");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::{assert_table, HttpFixture};

    fn entry(id: usize, method: &str, url: &str, status: &str) -> HttpEntry {
        let is_tls = url.starts_with("https://");
        let (host, path) = crate::http::split_url(url);
        let mut e = HttpFixture::get(host, path)
            .with_method(method)
            .with_tls(is_tls)
            .with_response(status, "")
            .into_history_entry(id, "Proxy");
        e.url = url.into();
        e.mime = "text/html".into();
        e.time = 1_700_000_000_000;
        e
    }

    #[test]
    fn curl_generation_matrix() {
        struct CurlCase {
            name: &'static str,
            raw_request: String,
            target_origin: &'static str,
            must_contain: Vec<&'static str>,
            must_not_contain: Vec<&'static str>,
        }

        let post_json_fixture = HttpFixture::post("example.com", "/api/login", "{\"user\":\"root\"}")
            .with_tls(true)
            .with_header("Content-Type", "application/json")
            .with_header("X-Token", "abc");

        let cases = [
            CurlCase {
                name: "minimal GET with query params omits --data-raw and Host header",
                raw_request: "GET /search?q=1 HTTP/1.1\nHost: example.com\nAccept: */*\n\n".into(),
                target_origin: "https://example.com",
                must_contain: vec![
                    "curl --path-as-is -X GET 'https://example.com/search?q=1'",
                    "-H 'Accept: */*'",
                ],
                must_not_contain: vec!["--data-raw", "Host:", "--compressed"],
            },
            CurlCase {
                name: "POST with JSON body and custom headers drops Content-Length",
                raw_request: post_json_fixture.raw_request(),
                target_origin: "https://example.com",
                must_contain: vec![
                    "-X POST 'https://example.com/api/login'",
                    "-H 'Content-Type: application/json'",
                    "-H 'X-Token: abc'",
                    "--data-raw '{\"user\":\"root\"}'",
                ],
                must_not_contain: vec!["Content-Length"],
            },
            CurlCase {
                name: "Accept-Encoding header is replaced with --compressed flag",
                raw_request: "GET /a HTTP/1.1\nHost: example.com\nAccept-Encoding: gzip, deflate, br\nAccept: */*\n\n".into(),
                target_origin: "https://example.com",
                must_contain: vec!["--compressed", "-H 'Accept: */*'"],
                must_not_contain: vec!["Accept-Encoding"],
            },
            CurlCase {
                name: "request without Accept-Encoding omits --compressed flag",
                raw_request: "GET /a HTTP/1.1\nHost: example.com\nAccept: */*\n\n".into(),
                target_origin: "https://example.com",
                must_contain: vec!["-H 'Accept: */*'"],
                must_not_contain: vec!["--compressed"],
            },
            CurlCase {
                name: "POSIX shell escaping for single quotes in form body",
                raw_request: "POST / HTTP/1.1\nHost: a.test\n\nname=O'Brien".into(),
                target_origin: "http://a.test",
                must_contain: vec!["--data-raw 'name=O'\\''Brien'"],
                must_not_contain: vec![],
            },
            CurlCase {
                name: "crafted non-token HTTP method is shell-quoted",
                raw_request: "GET;id;# / HTTP/1.1\nHost: a.test\n\n".into(),
                target_origin: "http://a.test",
                must_contain: vec!["curl --path-as-is -X 'GET;id;#' 'http://a.test/'"],
                must_not_contain: vec!["curl --path-as-is -X GET;id;#"],
            },
            CurlCase {
                name: "dash-prefixed URL gets -- option terminator",
                raw_request: "GET -o/tmp/pwn HTTP/1.1\n\n".into(),
                target_origin: "",
                must_contain: vec!["curl --path-as-is -X GET -- '-o/tmp/pwn'"],
                must_not_contain: vec![],
            },
        ];

        assert_table!(cases, |case| {
            let cmd = to_curl(&case.raw_request, case.target_origin);
            for expected in &case.must_contain {
                assert!(cmd.contains(expected), "case '{}': expected {expected:?} in:\n{cmd}", case.name);
            }
            for forbidden in &case.must_not_contain {
                assert!(!cmd.contains(forbidden), "case '{}': unexpected {forbidden:?} in:\n{cmd}", case.name);
            }
        });
    }

    #[test]
    fn response_splitting_and_har_csv_export_matrix() {
        // 1. split_response matrix across line endings, multiline JSON, and missing blank lines
        let split_cases = [
            (
                "CRLF line endings",
                "200 OK\r\nContent-Type: application/json\r\n\r\n{\"a\":1}",
                vec![("Content-Type".to_string(), "application/json".to_string())],
                "{\"a\":1}",
            ),
            (
                "LF line endings",
                "200 OK\nContent-Type: application/json\n\n{\"a\":1}",
                vec![("Content-Type".to_string(), "application/json".to_string())],
                "{\"a\":1}",
            ),
            (
                "mixed \\n\\r\\n line endings",
                "200 OK\nContent-Type: application/json\n\r\n{\"a\":1}",
                vec![("Content-Type".to_string(), "application/json".to_string())],
                "{\"a\":1}",
            ),
            (
                "mixed \\r\\n\\n line endings",
                "200 OK\r\nContent-Type: application/json\r\n\n{\"a\":1}",
                vec![("Content-Type".to_string(), "application/json".to_string())],
                "{\"a\":1}",
            ),
            (
                "multiline JSON with colons is not mis-parsed as headers",
                "200 OK\r\nContent-Type: application/json\r\n\r\n{\n  \"user\": \"root\",\n  \"role\": \"admin\"\n}",
                vec![("Content-Type".to_string(), "application/json".to_string())],
                "{\n  \"user\": \"root\",\n  \"role\": \"admin\"\n}",
            ),
            (
                "proxy-trimmed response without blank separator stops at non-header JSON line",
                "200 OK\nserver: gunicorn\nconnection: close\n{\"basePath\": \"/\", \"host\": \"httpbin.org\"}",
                vec![
                    ("server".to_string(), "gunicorn".to_string()),
                    ("connection".to_string(), "close".to_string()),
                ],
                "{\"basePath\": \"/\", \"host\": \"httpbin.org\"}",
            ),
            (
                "header-only response without blank line has empty body",
                "200 OK\r\nContent-Type: text/html",
                vec![("Content-Type".to_string(), "text/html".to_string())],
                "",
            ),
        ];

        assert_table!(split_cases, |(name, raw, expected_headers, expected_body)| {
            let (headers, body) = split_response(raw);
            assert_eq!(headers, expected_headers, "{name}");
            assert_eq!(body, expected_body, "{name}");
        });

        // 2. HAR 1.2 serialization matrix (HTML text, binary base64, and 404 JSON body with colons)
        let mut html_entry = entry(1, "GET", "https://example.com/a", "200 OK");
        html_entry.request = "GET /a HTTP/1.1\nHost: example.com\nAccept: */*\n\n".into();
        html_entry.response = "200 OK\nContent-Type: text/html\n\n<html></html>".into();
        html_entry.length = 13;

        let mut bin_entry = entry(2, "GET", "https://example.com/img", "200 OK");
        bin_entry.mime = "image/png".into();
        let bin_body: &[u8] = &[0x89, b'P', b'N', b'G', 0x00, 0xff, 0xfe, b'd'];
        bin_entry.response = [b"200 OK\nContent-Type: image/png\n\n".as_slice(), bin_body].concat().into();

        let mut json_404_entry = entry(3, "GET", "https://example.com/a", "404 Not Found");
        json_404_entry.request = "GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n".into();
        json_404_entry.response = "404 Not Found\r\nContent-Type: application/json\r\n\r\n{\"error\": \"missing: nope\"}".into();
        json_404_entry.length = 24;

        let har_json = to_har(&[html_entry, bin_entry, json_404_entry]).expect("HAR serializes");
        let v: serde_json::Value = serde_json::from_str(&har_json).expect("HAR parses");
        assert_eq!(v["log"]["version"], "1.2");
        assert_eq!(v["log"]["creator"]["name"], "ForgeProxy");

        let entries = v["log"]["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 3);

        // Entry 0: plain text HTML
        assert_eq!(entries[0]["request"]["method"], "GET");
        assert_eq!(entries[0]["request"]["url"], "https://example.com/a");
        assert_eq!(entries[0]["response"]["status"], 200);
        assert_eq!(entries[0]["response"]["statusText"], "OK");
        assert_eq!(entries[0]["response"]["content"]["text"], "<html></html>");
        assert!(entries[0]["response"]["content"].get("encoding").is_none());
        assert!(entries[0]["startedDateTime"].as_str().unwrap().contains('T'));

        // Entry 1: a binary body goes in as base64 of its exact bytes
        assert_eq!(entries[1]["response"]["content"]["encoding"], "base64");
        assert_eq!(
            entries[1]["response"]["content"]["text"],
            crate::codec::base64_encode(bin_body, false, true)
        );
        assert_eq!(crate::codec::base64_decode(entries[1]["response"]["content"]["text"].as_str().unwrap()), bin_body, "and decodes back to them");
        assert_eq!(entries[1]["response"]["content"]["size"], bin_body.len());

        // Entry 2: 404 Not Found with colon in JSON body
        assert_eq!(entries[2]["response"]["status"], 404);
        assert_eq!(entries[2]["response"]["statusText"], "Not Found");
        assert_eq!(entries[2]["response"]["content"]["text"], "{\"error\": \"missing: nope\"}");
        let resp_headers = entries[2]["response"]["headers"].as_array().unwrap();
        assert_eq!(resp_headers.len(), 1);
        assert_eq!(resp_headers[0]["name"], "Content-Type");

        // 3. RFC 4180 CSV export escaping + CWE-1236 formula neutralization
        let mut csv_entry = entry(1, "GET", "https://example.com/a?x=1,2", "200 \"OK\", really");
        csv_entry.mime = "text/plain".into();
        csv_entry.comment = "Check auth".into();
        csv_entry.tags = vec!["idor".into()];
        let mut formula_entry = entry(2, "=CMD", "https://example.com/b", "— (connection refused)");
        formula_entry.mime = "+1+1".into();
        formula_entry.comment = "=SUM(A1:A2)".into();
        let csv = to_csv(&[csv_entry, formula_entry.clone()]);
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines[0], "#,Time,Method,URL,Status,Length,MIME,Note");
        assert!(lines[1].contains("\"https://example.com/a?x=1,2\""), "{}", lines[1]);
        assert!(lines[1].contains("\"200 \"\"OK\"\", really\""), "{}", lines[1]);
        assert!(lines[1].ends_with(",Check auth [idor]"), "{}", lines[1]);
        assert!(lines[2].contains("'=CMD"), "formula prefix neutralized: {}", lines[2]);
        assert!(lines[2].contains("'+1+1"), "plus prefix neutralized: {}", lines[2]);
        assert!(lines[2].contains("'=SUM(A1:A2)"), "note formula prefix neutralized: {}", lines[2]);

        // 4. HAR reports status 0 for unparseable/failed entries instead of faking 200
        let failed_har: serde_json::Value =
            serde_json::from_str(&to_har(&[formula_entry]).unwrap()).unwrap();
        assert_eq!(failed_har["log"]["entries"][0]["response"]["status"], 0);

        // 5. XML/HTML markup_escape strips illegal XML 1.0 control chars and escapes quotes
        let escaped = markup_escape("a\x00b\x08c\td\ne\"f'g");
        assert_eq!(escaped, "abc\td\ne&quot;f&#39;g");
    }

    #[test]
    fn every_report_format_carries_the_evidence() {
        let mut f = Finding::new(crate::findings::REFLECTED_XSS, crate::findings::Confidence::Firm, "a.test", "/s", "reflected");
        f.point = "query parameter \"q\"".into();
        f.payload = "\"<fpzmark>".into();
        f.request = "GET /s?q=x HTTP/1.1\nHost: a.test\n\n".into();
        f.response = format!("HTTP/1.1 200 OK\n\n{}", "y".repeat(EVIDENCE_LIMIT + 10));
        for fmt in [ReportFormat::Html, ReportFormat::Xml, ReportFormat::Json] {
            let r = report(std::slice::from_ref(&f), fmt);
            assert!(r.contains("GET /s?q=x"), "{fmt:?} has the request");
            assert!(r.contains("fpzmark"), "{fmt:?} has the value sent");
            assert!(r.contains("more bytes not included"), "{fmt:?} caps a long response");
        }
    }

    #[test]
    fn reports_include_cvss_owasp_asvs_highlights_and_grouped_remediation() {
        let mut f1 = Finding::new(crate::findings::REFLECTED_XSS, crate::findings::Confidence::Firm, "a.test", "/s", "reflected");
        f1.payload = "fpzmarker".into();
        f1.request = "GET /s?q=fpzmarker HTTP/1.1\nHost: a.test\n\n".into();
        f1.response = "HTTP/1.1 200 OK\n\n<p>fpzmarker</p>".into();
        f1.notes = "Verified in browser".into();
        f1.populate_highlights();
        assert_eq!(f1.req_highlights, vec![(9, 18)]);
        assert_eq!(f1.resp_highlights, vec![(20, 29)]);

        let f2 = Finding::new(crate::findings::CSP_NOT_ENFORCED, crate::findings::Confidence::Certain, "a.test", "/", "no csp");
        let f3 = Finding::new(crate::findings::PERMISSIONS_POLICY, crate::findings::Confidence::Certain, "a.test", "/", "no pp");

        let html = report(&[f1.clone(), f2.clone(), f3.clone()], ReportFormat::Html);
        assert!(html.contains("<mark>fpzmarker</mark>"), "HTML highlights matched offsets");
        assert!(html.contains("Remediation grouped by root cause"), "HTML includes grouped remediation table");
        assert!(html.contains("A03:2021 Injection") && html.contains("ASVS V5.3.3") && html.contains("CVSS 6.1"));
        assert!(html.contains("Verified in browser"));

        let json: serde_json::Value = serde_json::from_str(&report(&[f1.clone(), f2.clone(), f3.clone()], ReportFormat::Json)).unwrap();
        assert_eq!(json["issues"][0]["owasp_top10"], "A03:2021 Injection");
        assert_eq!(json["issues"][0]["asvs"], "V5.3.3");
        assert_eq!(json["issues"][0]["req_highlights"][0], serde_json::json!([9, 18]));
        let groups = json["remediation_groups"].as_array().unwrap();
        // f2 and f3 share the "HTTP Security Headers & Browser Hardening" root cause
        assert!(groups.iter().any(|g| g["root_cause"] == "HTTP Security Headers & Browser Hardening" && g["count"] == 2), "{groups:?}");

        let xml = report(&[f1], ReportFormat::Xml);
        assert!(xml.contains("<cvss>6.1</cvss>") && xml.contains("<owasp>A03:2021 Injection</owasp>") && xml.contains("<asvs>V5.3.3</asvs>"));
    }

    #[test]
    fn sarif_markdown_filtering_and_baseline_diff_work() {
        use crate::findings::{Confidence, Severity};
        assert_eq!(ReportFormat::of_path(Path::new("/tmp/out.sarif")), ReportFormat::Sarif);
        assert_eq!(ReportFormat::of_path(Path::new("/tmp/out.sarif.json")), ReportFormat::Sarif);
        assert_eq!(ReportFormat::of_path(Path::new("/tmp/out.md")), ReportFormat::Markdown);
        assert_eq!(ReportFormat::of_path(Path::new("/tmp/out.markdown")), ReportFormat::Markdown);

        let mut f_high = Finding::new(crate::findings::SQL_INJECTION, Confidence::Certain, "api.test", "/v1/items", "db error");
        f_high.point = "query parameter \"id\"".into();
        f_high.payload = "probe1".into();
        f_high.request = "GET /v1/items?id=probe1 HTTP/1.1\nHost: api.test\n\n".into();
        f_high.response = "HTTP/1.1 500 Internal Server Error\n\nsyntax error".into();
        f_high.status = crate::findings::FindingStatus::Confirmed;

        let mut f_low = Finding::new(crate::findings::HSTS_NOT_ENFORCED, Confidence::Tentative, "api.test", "/", "no hsts");
        f_low.status = crate::findings::FindingStatus::New;

        let mut f_fp = Finding::new(crate::findings::CSP_NOT_ENFORCED, Confidence::Certain, "api.test", "/", "dismissed");
        f_fp.severity = Severity::FalsePositive;
        f_fp.status = crate::findings::FindingStatus::FalsePositive;

        let all = [f_high.clone(), f_low.clone(), f_fp.clone()];
        let meta = ReportMeta {
            title: "CI Security Report".into(),
            target: "https://api.test".into(),
            intensity: "Standard".into(),
            scope_summary: "api.test".into(),
            generated_at: "2026-01-01 00:00:00 UTC".into(),
        };

        // ReportFilter: min Medium + min Firm + Confirmed only
        let filt = ReportFilter {
            min_severity: Severity::Medium,
            min_confidence: Confidence::Firm,
            include_false_positives: false,
            statuses: vec![crate::findings::FindingStatus::Confirmed],
        };
        let kept = filter_findings(&all, &filt);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].name, f_high.name);

        // SARIF 2.1.0 structure + baseline round-trip
        let sarif_str = report_with_options(&all, ReportFormat::Sarif, &ReportFilter::deliverable(), &meta);
        let sarif: serde_json::Value = serde_json::from_str(&sarif_str).expect("valid sarif json");
        assert_eq!(sarif["version"], "2.1.0");
        let results = sarif["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 2, "deliverable excludes false positives");
        assert_eq!(results[0]["level"], "error");
        let rules = sarif["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0]["properties"]["security-severity"], "9.8");

        // Markdown structure
        let md = report_with_options(&all, ReportFormat::Markdown, &ReportFilter::deliverable(), &meta);
        assert!(md.contains("# CI Security Report"));
        assert!(md.contains("## Executive Summary"));
        assert!(md.contains("## Remediation Grouped by Root Cause"));
        assert!(md.contains("```http\nGET /v1/items?id=probe1"));

        // Printable HTML executive summary
        let html = report_with_options(&all, ReportFormat::Html, &ReportFilter::deliverable(), &meta);
        assert!(html.contains("@media print"));
        assert!(html.contains("Executive summary"));
        assert!(html.contains("https://api.test"));

        // Baseline diffing from both SARIF and JSON reports
        let sarif_keys = parse_baseline_keys(&sarif_str).expect("parse sarif baseline");
        let f_new = Finding::new(crate::findings::OPEN_REDIRECT, Confidence::Firm, "api.test", "/go", "redirects");
        let current = [f_high.clone(), f_low.clone(), f_new.clone()];
        let new_only = diff_baseline(&current, &sarif_keys);
        assert_eq!(new_only.len(), 1);
        assert_eq!(new_only[0].name, f_new.name);

        let json_str = report(&[f_high.clone()], ReportFormat::Json);
        let json_keys = parse_baseline_keys(&json_str).expect("parse json baseline");
        let new_from_json = diff_baseline(&current, &json_keys);
        assert_eq!(new_from_json.len(), 2);

        // Critical severity exports cleanly across all formats
        let mut f_crit = f_high;
        f_crit.severity = Severity::Critical;
        let crit_sarif: serde_json::Value = serde_json::from_str(&report(&[f_crit.clone()], ReportFormat::Sarif)).unwrap();
        assert_eq!(crit_sarif["runs"][0]["results"][0]["level"], "error");
        assert_eq!(crit_sarif["runs"][0]["results"][0]["properties"]["severity"], "Critical");
        let crit_md = report(&[f_crit.clone()], ReportFormat::Markdown);
        assert!(crit_md.contains("| Critical | 1 |"), "{crit_md}");
        let crit_html = report(&[f_crit.clone()], ReportFormat::Html);
        assert!(crit_html.contains("<span>Critical</span>") && crit_html.contains("<td>Critical</td>"), "{crit_html}");
        let crit_json: serde_json::Value = serde_json::from_str(&report(&[f_crit.clone()], ReportFormat::Json)).unwrap();
        assert_eq!(crit_json["issues"][0]["severity"], "Critical");
        let crit_xml = report(&[f_crit], ReportFormat::Xml);
        assert!(crit_xml.contains("<severity>Critical</severity>"), "{crit_xml}");
    }

    #[test]
    fn report_with_store_resolves_passive_entry_id_across_all_formats() {
        let rec = crate::store::Recorder::new(32);
        let store = &rec.history;
        let req_raw = "POST /cb?access_token=tok123 HTTP/1.1\r\nHost: shop.test\r\nCookie: sid=old\r\n\r\nuser=alice";
        let resp_raw = "HTTP/1.1 200 OK\r\nSet-Cookie: sid=xyz; Path=/\r\nContent-Type: application/json\r\n\r\n{\"api_key\":\"sk7Qz9Lm2Xv4Rt8Wn3Pb6Yc1\"}";
        let entry_id = rec
            .record(|id| HttpEntry {
                row: EntryRow {
                    id,
                    tool: "Scanner".into(),
                    method: "POST".into(),
                    host: "shop.test".into(),
                    path: "/cb?access_token=tok123".into(),
                    status: "200 OK".into(),
                    length: resp_raw.len(),
                    mime: "application/json".into(),
                    url: "https://shop.test/cb?access_token=tok123".into(),
                    ..Default::default()
                },
                request: req_raw.into(),
                response: resp_raw.into(),
            })
            .expect("recorded");

        let mut cookie_f = Finding::new(
            crate::findings::COOKIE_NO_HTTPONLY,
            crate::findings::Confidence::Certain,
            "shop.test",
            "/cb",
            "cookie without HttpOnly",
        );
        cookie_f.point = "cookie \"sid\"".into();
        cookie_f.entry_id = Some(entry_id);

        let mut token_f = Finding::new(
            crate::findings::TOKEN_IN_URL,
            crate::findings::Confidence::Firm,
            "shop.test",
            "/cb?access_token=tok123",
            "token in query",
        );
        token_f.point = "query parameter \"access_token\"".into();
        token_f.entry_id = Some(entry_id);

        let mut missing_f = Finding::new(
            crate::findings::HSTS_NOT_ENFORCED,
            crate::findings::Confidence::Certain,
            "shop.test",
            "/",
            "no hsts",
        );
        missing_f.entry_id = Some(999_999);

        let fs = [cookie_f, token_f, missing_f];
        let filter = ReportFilter::all();
        let meta = ReportMeta::default();

        let html = report_with_store(&fs, &store, ReportFormat::Html, &filter, &meta);
        assert!(html.contains("POST /cb?access_token=tok123"), "HTML includes resolved request");
        assert!(html.contains("Set-Cookie: "), "HTML includes resolved response");
        assert!(html.contains("<mark>sid</mark>"), "HTML highlights cookie name");
        assert!(html.contains("<mark>access_token=tok123</mark>"), "HTML highlights URL param");

        let md = report_with_store(&fs, &store, ReportFormat::Markdown, &filter, &meta);
        assert!(md.contains("POST /cb?access_token=tok123"));
        assert!(md.contains("Set-Cookie: sid=xyz"));

        let json: serde_json::Value =
            serde_json::from_str(&report_with_store(&fs, &store, ReportFormat::Json, &filter, &meta)).unwrap();
        let issues = json["issues"].as_array().unwrap();
        assert_eq!(issues.len(), 3);
        let c_issue = issues.iter().find(|i| i["name"] == crate::findings::COOKIE_NO_HTTPONLY.1).unwrap();
        assert!(c_issue["request"].as_str().unwrap().contains("POST /cb?access_token=tok123"));
        assert!(c_issue["response"].as_str().unwrap().contains("Set-Cookie: sid=xyz"));
        assert!(!c_issue["resp_highlights"].as_array().unwrap().is_empty());
        let t_issue = issues.iter().find(|i| i["name"] == crate::findings::TOKEN_IN_URL.1).unwrap();
        assert!(!t_issue["req_highlights"].as_array().unwrap().is_empty());
        let m_issue = issues.iter().find(|i| i["name"] == crate::findings::HSTS_NOT_ENFORCED.1).unwrap();
        assert_eq!(m_issue["request"], "");
        assert_eq!(m_issue["response"], "");

        let sarif: serde_json::Value =
            serde_json::from_str(&report_with_store(&fs, &store, ReportFormat::Sarif, &filter, &meta)).unwrap();
        let s_res = sarif["runs"][0]["results"].as_array().unwrap();
        assert!(s_res[0]["properties"]["request"].as_str().unwrap().contains("POST /cb?access_token=tok123"));
        assert!(s_res[0]["properties"]["response"].as_str().unwrap().contains("Set-Cookie: sid=xyz"));

        let xml = report_with_store(&fs, &store, ReportFormat::Xml, &filter, &meta);
        assert!(xml.contains("POST /cb?access_token=tok123"));
        assert!(xml.contains("Set-Cookie: sid=xyz"));

        let dir = std::env::temp_dir().join(format!("forgeproxy-export-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let out_path = dir.join("out.json");
        let (fmt, count) = write_report_with_store(&fs, &store, &out_path, &filter, &meta).unwrap();
        assert_eq!(fmt, ReportFormat::Json);
        assert_eq!(count, 3);
        let written: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
        assert!(written["issues"][0]["request"].as_str().unwrap().contains("POST /cb"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn canonical_fingerprint_baseline_and_fp_summary_consistency() {
        use crate::findings::{Confidence, FindingStatus};

        // 1. Query-string variations & HOST_LEVEL + TLS_* normalize across fingerprint/baseline
        let mut hsts_run1 = Finding::new(
            crate::findings::HSTS_NOT_ENFORCED,
            Confidence::Certain,
            "Api.Test",
            "/v1/users",
            "no hsts",
        );
        hsts_run1.scheme = "https".into();
        hsts_run1.method = "GET".into();

        let mut tls_run1 = Finding::new(
            crate::findings::TLS_LEGACY_PROTOCOL,
            Confidence::Firm,
            "Api.Test",
            "/v1/users?page=1",
            "tls 1.0",
        );
        tls_run1.scheme = "https".into();
        tls_run1.method = "GET".into();

        let mut cookie_run1 = Finding::new(
            crate::findings::COOKIE_NO_HTTPONLY,
            Confidence::Certain,
            "Api.Test",
            "/items?page=1",
            "cookie",
        );
        cookie_run1.scheme = "https".into();
        cookie_run1.method = "GET".into();
        cookie_run1.point = "cookie \"sid\"".into();

        let baseline_sarif = report(&[hsts_run1, tls_run1, cookie_run1], ReportFormat::Sarif);
        let keys = parse_baseline_keys(&baseline_sarif).expect("sarif baseline parses");

        let mut hsts_run2 = Finding::new(
            crate::findings::HSTS_NOT_ENFORCED,
            Confidence::Certain,
            "api.test",
            "/different/first/path",
            "no hsts",
        );
        hsts_run2.scheme = "https".into();
        hsts_run2.method = "POST".into();

        let mut tls_run2 = Finding::new(
            crate::findings::TLS_LEGACY_PROTOCOL,
            Confidence::Firm,
            "api.test",
            "/other/path?x=9",
            "tls 1.0",
        );
        tls_run2.scheme = "https".into();
        tls_run2.method = "POST".into();

        let mut cookie_run2 = Finding::new(
            crate::findings::COOKIE_NO_HTTPONLY,
            Confidence::Certain,
            "api.test",
            "/items?page=99",
            "cookie",
        );
        cookie_run2.scheme = "https".into();
        cookie_run2.method = "GET".into();
        cookie_run2.point = "cookie \"sid\"".into();

        // Different scheme or method on an endpoint issue must NOT match baseline
        let mut cookie_post = cookie_run2.clone();
        cookie_post.method = "POST".into();
        let mut cookie_http = cookie_run2.clone();
        cookie_http.scheme = "http".into();

        let diff = diff_baseline(&[hsts_run2, tls_run2, cookie_run2, cookie_post.clone(), cookie_http.clone()], &keys);
        assert_eq!(diff.len(), 2, "only POST and http variants should remain unsuppressed: {diff:?}");

        // 2. FP consistency: status == FalsePositive with non-FP severity is excluded from
        //    group_remediations and accounted for in Markdown/HTML executive summaries.
        let f_real = Finding::new(crate::findings::SQL_INJECTION, Confidence::Certain, "api.test", "/q", "sqli");
        let mut f_fp_status_only = Finding::new(crate::findings::REFLECTED_XSS, Confidence::Firm, "api.test", "/xss", "fp");
        f_fp_status_only.status = FindingStatus::FalsePositive;

        let groups = group_remediations(&[f_real.clone(), f_fp_status_only.clone()]);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].count, 1);

        let md_with_fp = report_with_options(
            &[f_real.clone(), f_fp_status_only.clone()],
            ReportFormat::Markdown,
            &ReportFilter::all(),
            &ReportMeta::default(),
        );
        assert!(md_with_fp.contains("| High | 1 |"), "{md_with_fp}");
        assert!(md_with_fp.contains("| False positive | 1 |"), "{md_with_fp}");
        assert!(md_with_fp.contains("| **Total** | **2** |"), "{md_with_fp}");

        let html_with_fp = report_with_options(
            &[f_real.clone(), f_fp_status_only],
            ReportFormat::Html,
            &ReportFilter::all(),
            &ReportMeta::default(),
        );
        assert!(html_with_fp.contains("<tr><td>False positive</td><td>1</td></tr>"), "{html_with_fp}");
        assert!(html_with_fp.contains("<tr><td><b>Total</b></td><td><b>2</b></td></tr>"), "{html_with_fp}");

        let md_no_fp = report_with_options(
            &[f_real],
            ReportFormat::Markdown,
            &ReportFilter::deliverable(),
            &ReportMeta::default(),
        );
        assert!(!md_no_fp.contains("False positive"), "{md_no_fp}");
        assert!(md_no_fp.contains("| **Total** | **1** |"), "{md_no_fp}");
    }
}
