//! Traffic export and clipboard interop: a recorded request as a `curl` command, history as
//! HAR 1.2 or CSV, and an issue report as HTML or XML. These are pure serializers over
//! [`HttpEntry`] and [`crate::scan::Finding`]; the UI picks files (via `rfd`) and copies text
//! to the clipboard, and the command line writes them straight to a path.

use crate::http::{EntryRow, HttpEntry};
use crate::scan::Finding;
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
    let (method, path, headers, body) = crate::actions::parse_raw_request(raw_request);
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
    let (method, _path, req_headers, req_body) = crate::actions::parse_raw_request(&e.request.text());
    let url = crate::actions::entry_url(e);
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
        "httpVersion": "HTTP/1.1",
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
            "httpVersion": "HTTP/1.1",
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
            crate::actions::entry_url(e),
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
}

impl ReportFormat {
    /// The format a path asks for: `.xml` writes XML, `.json` writes JSON, and anything else --
    /// `.html`, another extension, or none at all -- writes HTML.
    pub fn of_path(path: &Path) -> Self {
        match path.extension().and_then(|e| e.to_str()) {
            Some(e) if e.eq_ignore_ascii_case("xml") => ReportFormat::Xml,
            Some(e) if e.eq_ignore_ascii_case("json") => ReportFormat::Json,
            _ => ReportFormat::Html,
        }
    }

    /// The extension a report of this format is written with by default.
    pub fn extension(self) -> &'static str {
        match self {
            ReportFormat::Html => "html",
            ReportFormat::Xml => "xml",
            ReportFormat::Json => "json",
        }
    }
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
    highest: crate::scan::Severity,
    count: usize,
    owasp: &'static str,
    asvs: &'static str,
    locations: Vec<String>,
    advice: Vec<String>,
}

fn group_remediations(findings: &[Finding]) -> Vec<RemediationGroup> {
    let mut by_cause: std::collections::HashMap<&'static str, RemediationGroup> = std::collections::HashMap::new();
    for f in findings {
        if f.severity == crate::scan::Severity::FalsePositive {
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

pub fn report(findings: &[Finding], fmt: ReportFormat) -> String {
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
                        "confidence": f.confidence.label(),
                        "status": f.status.label(),
                        "cvss_score": st.cvss_score,
                        "cvss_vector": st.cvss_vector,
                        "owasp_top10": st.owasp_top10,
                        "asvs": st.asvs,
                        "root_cause": st.root_cause,
                        "host": f.host,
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
            serde_json::to_string_pretty(&serde_json::json!({ "issues": items, "remediation_groups": groups }))
                .unwrap_or_else(|_| "{\"issues\":[]}".into())
                + "\n"
        }
        ReportFormat::Html => {
            let mut sorted: Vec<&Finding> = findings.iter().collect();
            sorted.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.name.cmp(&b.name)).then_with(|| a.host.cmp(&b.host)));
            let mut s = String::from(
                "<!doctype html><html><head><meta charset=\"utf-8\"><title>Scan report</title>\
                 <style>body{font-family:sans-serif;max-width:60em;margin:2em auto;padding:0 1em}\
                 pre{white-space:pre-wrap;word-break:break-all;background:#f4f4f4;padding:.6em;max-height:24em;overflow:auto}\
                 mark{background:#fcd34d;color:#111;padding:0 2px;border-radius:2px}\
                 table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:.2em .6em;text-align:left}</style>\
                 </head><body><h1>Scan report</h1>\n",
            );
            // the summary: how many of each severity, then an index of every issue
            s.push_str("<table><tr><th>Severity</th><th>Issues</th></tr>");
            for sev in [crate::scan::Severity::High, crate::scan::Severity::Medium, crate::scan::Severity::Low, crate::scan::Severity::Info] {
                let n = findings.iter().filter(|f| f.severity == sev).count();
                s.push_str(&format!("<tr><td>{}</td><td>{n}</td></tr>", sev.label()));
            }
            s.push_str("</table>\n");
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
                    "<h2 id=\"issue-{i}\" style=\"color:#{r:02x}{g:02x}{b:02x}\">{} — {}</h2><p><b>Host:</b> {}{}<br><b>Confidence:</b> {} · <b>Status:</b> {}<br><b>Weakness:</b> {}<br><b>Standards:</b> CVSS {:.1} (<code>{}</code>) · {} · ASVS {}<br><b>Root cause:</b> {}</p><p>{}</p>\n",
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
            }
            s.push_str("</body></html>\n");
            s
        }
    }
}

/// Write `findings` to `path` in whichever format its extension asks for, making the folder
/// above it if it is not there yet. Returns the format written, for the line that says so.
pub fn write_report(findings: &[Finding], path: &Path) -> std::io::Result<ReportFormat> {
    let fmt = ReportFormat::of_path(path);
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    crate::paths::write_private(path, report(findings, fmt).as_bytes())?;
    Ok(fmt)
}

#[cfg(test)]
mod report_tests {
    use super::*;
    use crate::scan::{Confidence, Severity};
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
        let mut f = Finding::new(crate::scan::REFLECTED_XSS, crate::scan::Confidence::Firm, "a.test", "/s", "reflected");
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
        let mut f1 = Finding::new(crate::scan::REFLECTED_XSS, crate::scan::Confidence::Firm, "a.test", "/s", "reflected");
        f1.payload = "fpzmarker".into();
        f1.request = "GET /s?q=fpzmarker HTTP/1.1\nHost: a.test\n\n".into();
        f1.response = "HTTP/1.1 200 OK\n\n<p>fpzmarker</p>".into();
        f1.notes = "Verified in browser".into();
        f1.populate_highlights();
        assert_eq!(f1.req_highlights, vec![(9, 18)]);
        assert_eq!(f1.resp_highlights, vec![(20, 29)]);

        let f2 = Finding::new(crate::scan::CSP_NOT_ENFORCED, crate::scan::Confidence::Certain, "a.test", "/", "no csp");
        let f3 = Finding::new(crate::scan::PERMISSIONS_POLICY, crate::scan::Confidence::Certain, "a.test", "/", "no pp");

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
}
