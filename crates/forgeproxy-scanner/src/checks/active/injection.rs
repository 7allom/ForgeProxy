//! In-band injection checks: a value reflected into markup, a template expression that the
//! server evaluates, a database/XPath/LDAP error drawn out, a file read through a path, and a
//! header split through CR/LF. Every vector is built at run time from its parts -- no attack
//! string is stored in the source -- and every finding is confirmed against a baseline or by an
//! exact, improbable marker before it is raised -- except where a single error message is the
//! only signal (database, XPath, LDAP errors), which is reported as tentative.

use crate::checks::active::{Baseline, Sender};
use crate::insertion::{BaseRequest, InsertionPoint, PointKind};
use crate::scan::{
    reflects_marker, sql_error_signature, Confidence, Finding, CRLF_INJECTION, INPUT_REFLECTED,
    LDAP_INJECTION, PATH_TRAVERSAL, REFLECTED_XSS, SQL_INJECTION, SSTI, XPATH_INJECTION,
};

/// Whether a response would be rendered as a document by a browser: an HTML or XHTML type, or
/// no declared type at all (which a browser sniffs). JSON, plain text, images and the like
/// echo a value without ever running it, so a reflection there is not cross-site scripting.
fn renders_as_html(r: &crate::http::SendResult) -> bool {
    if crate::checks::header_value(&r.headers, "content-disposition")
        .is_some_and(|cd| cd.split(';').next().is_some_and(|d| d.trim().eq_ignore_ascii_case("attachment")))
    {
        return false;
    }
    let nosniff = crate::checks::header_value(&r.headers, "x-content-type-options")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("nosniff"));
    match crate::checks::header_value(&r.headers, "content-type") {
        None => !nosniff,
        Some(ct) => {
            let essence = ct.split(';').next().unwrap_or("").trim();
            if essence.is_empty() {
                return !nosniff;
            }
            essence.eq_ignore_ascii_case("text/html")
                || essence.eq_ignore_ascii_case("application/xhtml+xml")
        }
    }
}

/// Elements whose content is inert raw text: markup reflected inside them is not parsed as
/// markup unless the element is closed first, which the probe does not try.
const INERT_TAGS: [&[u8]; 4] = [b"textarea", b"title", b"noscript", b"xmp"];

fn is_tag_delim(b: u8) -> bool {
    b.is_ascii_whitespace() || b == b'>' || b == b'/'
}

fn tag_name_matches_ci(bytes: &[u8], tag: &[u8]) -> bool {
    bytes.len() > tag.len()
        && bytes[..tag.len()].eq_ignore_ascii_case(tag)
        && is_tag_delim(bytes[tag.len()])
}

/// Scan `body[..at]` once without allocating, returning `(in_comment_or_inert, open_attr_quote)`.
fn scan_html_context(body: &str, at: usize) -> (bool, Option<u8>) {
    let Some(before) = body.get(..at) else {
        return (false, None);
    };
    let bytes = before.as_bytes();
    let mut i = 0;
    let mut in_comment = false;
    let mut inert_tag: Option<&'static [u8]> = None;
    let mut in_tag = false;
    let mut attr_quote: Option<u8> = None;

    while i < bytes.len() {
        if in_comment {
            if bytes[i..].starts_with(b"-->") {
                in_comment = false;
                i += 3;
            } else {
                i += 1;
            }
            continue;
        }
        if let Some(tag) = inert_tag {
            if bytes[i] == b'<'
                && bytes.get(i + 1) == Some(&b'/')
                && tag_name_matches_ci(&bytes[i + 2..], tag)
            {
                inert_tag = None;
                i += 2 + tag.len();
                in_tag = true;
                attr_quote = None;
            } else {
                i += 1;
            }
            continue;
        }
        if in_tag {
            let b = bytes[i];
            if let Some(q) = attr_quote {
                if b == q {
                    attr_quote = None;
                }
            } else if b == b'>' {
                in_tag = false;
            } else if (b == b'"' || b == b'\'')
                && bytes[..i]
                    .iter()
                    .rev()
                    .find(|c| !c.is_ascii_whitespace())
                    .copied()
                    == Some(b'=')
            {
                attr_quote = Some(b);
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'<' {
            if bytes[i..].starts_with(b"<!--") {
                in_comment = true;
                i += 4;
                continue;
            }
            if let Some(&tag) = INERT_TAGS
                .iter()
                .find(|t| tag_name_matches_ci(&bytes[i + 1..], t))
            {
                // Advance past the opening tag to avoid treating attributes inside `<textarea ...>`
                // as inert body text; only enter inert mode after the tag's closing `>`.
                let mut j = i + 1 + tag.len();
                let mut q: Option<u8> = None;
                let mut closed = false;
                while j < bytes.len() {
                    let b = bytes[j];
                    if let Some(qc) = q {
                        if b == qc {
                            q = None;
                        }
                    } else if b == b'>' {
                        closed = true;
                        j += 1;
                        break;
                    } else if (b == b'"' || b == b'\'')
                        && bytes[..j]
                            .iter()
                            .rev()
                            .find(|c| !c.is_ascii_whitespace())
                            .copied()
                            == Some(b'=')
                    {
                        q = Some(b);
                    }
                    j += 1;
                }
                if closed {
                    inert_tag = Some(tag);
                    i = j;
                    continue;
                }
                in_tag = true;
                attr_quote = q;
                i = j;
                continue;
            }
            if bytes.get(i + 1).is_some_and(|b| b.is_ascii_alphabetic() || *b == b'/') {
                in_tag = true;
                attr_quote = None;
            }
        }
        i += 1;
    }

    (in_comment || inert_tag.is_some(), if in_tag { attr_quote } else { None })
}

/// Is byte offset `at` of `body` inside an inert element or an HTML comment?
fn in_inert_context(body: &str, at: usize) -> bool {
    scan_html_context(body, at).0
}

/// When `at` lies inside a quoted attribute value of an open tag (and not inside a comment or
/// inert element), the quote character that opened that value.
fn attribute_quote(body: &str, at: usize) -> Option<char> {
    let (inert, quote) = scan_html_context(body, at);
    if inert {
        None
    } else {
        quote.map(char::from)
    }
}

fn contains_ascii_ci(haystack: &str, needle_lower: &str) -> bool {
    let hb = haystack.as_bytes();
    let nb = needle_lower.as_bytes();
    if nb.is_empty() {
        return true;
    }
    hb.windows(nb.len()).any(|w| w.eq_ignore_ascii_case(nb))
}

/// A value reflected into the page. When the markup-significant characters come back unencoded
/// in a document a browser renders, the value lands in HTML unescaped (reflected cross-site
/// scripting). A value reflected inside a quoted attribute is also tried with that quote alone,
/// which escapes the attribute even where angle brackets are encoded. Otherwise a plain marker
/// reflected and confirmed with a second is reported as the weaker "input returned" signal.
pub fn reflected(base: &BaseRequest, point: &InsertionPoint, send: &mut Sender) -> Vec<Finding> {
    reflected_filtered(base, point, &std::collections::HashSet::new(), send)
}

/// Reflected input / XSS check honoring `disabled` check names before sending probes.
pub fn reflected_filtered(
    base: &BaseRequest,
    point: &InsertionPoint,
    disabled: &std::collections::HashSet<String>,
    send: &mut Sender,
) -> Vec<Finding> {
    let check_xss = !disabled.contains(REFLECTED_XSS.1);
    let check_reflected = !disabled.contains(INPUT_REFLECTED.1);
    if !check_xss && !check_reflected {
        return Vec::new();
    }
    let n = crate::insertion::nonce();
    // the nonce wrapped in the characters that matter in HTML, assembled so no markup literal
    // is written in the source
    let probe = if check_xss {
        format!("{}{}{}{}", '"', '<', n, '>')
    } else {
        n.clone()
    };
    let r = send(&base.apply(point, &probe), true);
    if r.error.is_some() {
        return Vec::new();
    }
    let html = renders_as_html(&r);
    if check_xss && html {
        let mut matches = r.body.match_indices(&probe).peekable();
        if matches.peek().is_some() {
            let inert = matches.all(|(at, _)| in_inert_context(&r.body, at));
            let mut f = Finding::new(
                REFLECTED_XSS,
                if inert { Confidence::Tentative } else { Confidence::Firm },
                "",
                "",
                &format!(
                    "A value sent in the {} was reflected into the page with its angle brackets and quote \
                     left unencoded, so it lands in the markup unescaped. That is reflected cross-site \
                     scripting; encode the value for its output context.{}",
                    point.label(),
                    if inert {
                        " The reflection sits inside an element whose content is not parsed as markup \
                         (such as a textarea, title or comment); check whether that element can be closed."
                    } else {
                        ""
                    }
                ),
            );
            f.point = point.label();
            f.payload = probe;
            return vec![f];
        }
    }
    if reflects_marker(&r.body, &n) {
        // the marker came back but its brackets did not: if it sits inside a quoted attribute,
        // that quote alone is enough to leave the attribute and add one of its own
        if check_xss && html {
            // where a plain marker lands, without characters of the probe's own changing it
            let plain = crate::insertion::nonce();
            let located = send(&base.apply(point, &plain), true);
            if located.error.is_none() {
                let quote = located.body.match_indices(&plain).find_map(|(at, _)| attribute_quote(&located.body, at));
                if let Some(q) = quote {
                    let n2 = crate::insertion::nonce();
                    let breakout = format!("{n2}{q}");
                    let r2 = send(&base.apply(point, &breakout), true);
                    let escaped = r2.error.is_none()
                        && r2.body.match_indices(&breakout).any(|(at, _)| {
                            attribute_quote(&r2.body, at) == Some(q) && !in_inert_context(&r2.body, at)
                        });
                    if escaped {
                        let mut f = Finding::new(
                            REFLECTED_XSS,
                            Confidence::Firm,
                            "",
                            "",
                            &format!(
                                "A value sent in the {} is reflected inside a quoted HTML attribute, and the quote \
                                 character that delimits that attribute comes back unencoded. A value can close \
                                 the attribute and add an event handler of its own, which is reflected cross-site \
                                 scripting even though angle brackets are encoded. Encode quotes in attribute values.",
                                point.label()
                            ),
                        );
                        f.point = point.label();
                        f.payload = breakout;
                        return vec![f];
                    }
                }
            }
        }
        if check_reflected {
            let n2 = crate::insertion::nonce();
            let r2 = send(&base.apply(point, &n2), true);
            if r2.error.is_none() && reflects_marker(&r2.body, &n2) {
                let mut f = Finding::new(
                    INPUT_REFLECTED,
                    Confidence::Certain,
                    "",
                    "",
                    &format!(
                        "A value sent in the {} came back unchanged in the {} (encoded, or in a context \
                         where it is harmless as sent). Check how it is encoded wherever it is output.",
                        point.label(),
                        if html { "page" } else { "response, which is not served as HTML" }
                    ),
                );
                f.point = point.label();
                f.payload = n2;
                return vec![f];
            }
        }
    }
    Vec::new()
}

/// A database error message drawn out by probing `point` that the baseline did not already show.
/// A single-quoted and then a double-quoted context are tried, since a value can sit in either.
/// One probe is not confirmation, so the finding is tentative.
pub fn sql_error(base: &BaseRequest, point: &InsertionPoint, baseline: &Baseline, send: &mut Sender) -> Vec<Finding> {
    if sql_error_signature(&baseline.result.body).is_some() {
        return Vec::new();
    }
    // a quote and a parenthesis -- the characters that break an unparameterised query -- after
    // the value that was there, built from parts
    for quote in ['\'', '"'] {
        let marker = crate::insertion::nonce();
        let probe = format!("{}{}{}", marker, quote, ')');
        let r = send(&base.apply(point, &probe), true);
        if r.error.is_some() {
            continue;
        }
        let Some(sig) = sql_error_signature(&r.body) else { continue };
        let mut f = Finding::new(
            SQL_INJECTION,
            Confidence::Tentative,
            "",
            "",
            &format!(
                "Probing the {} drew a database error message ({sig}) the unmodified response did not \
                 show. That can point to SQL injection and reveals details about the database.",
                point.label()
            ),
        );
        f.point = point.label();
        f.payload = probe;
        return vec![f];
    }
    Vec::new()
}

/// A template expression the server evaluates: a product of two fixed numbers appears in the
/// response while the expression text does not, and the product was not already on the page.
pub fn ssti(base: &BaseRequest, point: &InsertionPoint, baseline: &Baseline, send: &mut Sender) -> Vec<Finding> {
    let (a, b): (u64, u64) = (7919, 7907);
    let product = (a * b).to_string();
    if baseline.result.body.contains(&product) {
        return Vec::new();
    }
    // the same arithmetic in the delimiters of the common template engines, built from parts
    let candidates = [
        format!("{}{a}{}{b}{}", "${", "*", "}"),
        format!("{}{a}{}{b}{}", "{{", "*", "}}"),
        format!("{}{a}{}{b}{}", "#{", "*", "}"),
        format!("{}{a}{}{b}{}", "<%= ", "*", " %>"),
    ];
    for expr in candidates {
        let r = send(&base.apply(point, &expr), true);
        if r.error.is_some() {
            continue;
        }
        if r.body.contains(&product) && !r.body.contains(&expr) {
            let mut f = Finding::new(
                SSTI,
                Confidence::Firm,
                "",
                "",
                &format!(
                    "A template expression sent in the {} was evaluated by the server (its arithmetic \
                     result appeared in the response while the expression itself did not). That is \
                     server-side template injection, which often leads to code execution.",
                    point.label()
                ),
            );
            f.point = point.label();
            f.payload = expr;
            return vec![f];
        }
    }
    Vec::new()
}

/// A file read through a path: a traversal vector pulls a system file whose signature the
/// baseline did not show. A Unix account file and a Windows configuration file are both tried,
/// each reached by relative traversal in a few encodings and by its absolute path.
pub fn path_traversal(base: &BaseRequest, point: &InsertionPoint, baseline: &Baseline, send: &mut Sender) -> Vec<Finding> {
    // (file path assembled at run time, signature that proves its contents came back)
    let targets = [
        // a user line ending in uid/gid 0 for root
        (["etc", "passwd"].join("/"), "(?m)^[a-z_][a-z0-9_-]*:[^:]*:0:0:"),
        // the section headers every copy of this Windows file carries
        (["windows", "win.ini"].join("/"), "(?im)^\\[(fonts|extensions|mci extensions|files)\\]"),
    ];
    for (target, signature) in targets {
        let Some(sig) = crate::regex_cache::get(signature) else { continue };
        if sig.is_match(&baseline.result.body) {
            continue;
        }
        let vectors: [(String, bool); 5] = [
            (format!("{}{target}", "../".repeat(8)), false),
            (format!("{}{target}", "..%2f".repeat(8)), true),
            (format!("{}{target}", "....//".repeat(8)), false),
            (format!("{}{}", "..\\".repeat(8), target.replace('/', "\\")), false),
            (format!("/{target}"), false),
        ];
        for (v, raw) in vectors {
            let req = if raw { base.apply_raw(point, &v) } else { base.apply(point, &v) };
            let r = send(&req, true);
            if r.error.is_some() {
                continue;
            }
            if sig.is_match(&r.body) {
                let mut f = Finding::new(
                    PATH_TRAVERSAL,
                    Confidence::Firm,
                    "",
                    "",
                    &format!(
                        "A path sent in the {} returned the contents of a system file that the \
                         unmodified response did not contain. The parameter is used to build a file path \
                         without restricting it to an allowed directory.",
                        point.label()
                    ),
                );
                f.point = point.label();
                f.payload = v;
                return vec![f];
            }
        }
    }
    Vec::new()
}

/// An XPath or LDAP error message drawn out by a metacharacter the baseline did not show.
pub fn xpath_ldap(base: &BaseRequest, point: &InsertionPoint, baseline: &Baseline, send: &mut Sender) -> Vec<Finding> {
    // XPath and LDAP are open standards (W3C / IETF), not products; the signatures are the error
    // phrasing their engines emit, with no vendor package names.
    const XPATH_SIGS: &[&str] = &[
        "xpathexception", "error parsing xpath", "xpath syntax error", "unterminated xpath",
        "xpath query failed", "invalid xpath expression",
    ];
    const LDAP_SIGS: &[&str] = &[
        "ldap: error code", "invalid dn syntax", "not a valid ldap", "ldap search filter",
        "bad search filter",
    ];
    let marker = crate::insertion::nonce();
    // a quote, a parenthesis and an asterisk: what breaks XPath and LDAP filters, built from parts
    let probe = format!("{}{}{}{}", marker, '\'', ')', '*');
    let r = send(&base.apply(point, &probe), true);
    if r.error.is_some() {
        return Vec::new();
    }

    if let Some(sig) = XPATH_SIGS
        .iter()
        .find(|s| contains_ascii_ci(&r.body, s) && !contains_ascii_ci(&baseline.result.body, s))
    {
        let mut f = Finding::new(XPATH_INJECTION, Confidence::Tentative, "", "",
            &format!("Probing the {} drew an XPath error ({sig}) the baseline did not show, which points to \
                      XPath injection.", point.label()));
        f.point = point.label();
        f.payload = probe;
        return vec![f];
    }
    if let Some(sig) = LDAP_SIGS
        .iter()
        .find(|s| contains_ascii_ci(&r.body, s) && !contains_ascii_ci(&baseline.result.body, s))
    {
        let mut f = Finding::new(LDAP_INJECTION, Confidence::Tentative, "", "",
            &format!("Probing the {} drew an LDAP error ({sig}) the baseline did not show, which points to \
                      LDAP injection.", point.label()));
        f.point = point.label();
        f.payload = probe;
        return vec![f];
    }
    Vec::new()
}

/// A response header split in through CR/LF: a header the probe smuggled into a parameter value
/// appears in the response's own headers.
pub fn crlf(base: &BaseRequest, point: &InsertionPoint, send: &mut Sender) -> Vec<Finding> {
    // only where the value is percent-encoded on the way out, so the CR/LF is the server's to
    // decode, not something that would break our own request line or header block
    if !matches!(point.kind, PointKind::Query | PointKind::Form) {
        return Vec::new();
    }
    let marker = crate::insertion::nonce();
    let header_name = format!("x-{marker}");
    // value, then CR, LF and a header line -- assembled from control characters at run time
    let probe = format!("v{}{}{header_name}: 1", '\r', '\n');
    let r = send(&base.apply(point, &probe), false);
    if r.error.is_some() {
        return Vec::new();
    }
    // the probe's header has to come back as a header of its own -- its name at the start of a
    // line -- not merely inside the value of a Location or Set-Cookie that echoes the URL
    let split = r
        .headers
        .split(['\r', '\n'])
        .any(|l| l.split_once(':').is_some_and(|(k, _)| k.eq_ignore_ascii_case(&header_name)));
    if split {
        let mut f = Finding::new(
            CRLF_INJECTION,
            Confidence::Firm,
            "",
            "",
            &format!(
                "A CR/LF sequence sent in the {} caused a header the probe supplied to appear in the \
                 response's own headers. That is HTTP response header injection (response splitting).",
                point.label()
            ),
        );
        f.point = point.label();
        f.payload = probe;
        return vec![f];
    }
    Vec::new()
}

/// Measure how long one prepared request takes, in seconds: the exchange as the client timed
/// it, not the call, which may also hold a wait the resource pool put before the request (a
/// delay between requests, or a pause the target asked for) and would read as a slow response.
/// A sender that doesn't time its exchanges (a test's) is measured around the call instead.
/// Returns `None` if the request failed with a transport or timeout error.
fn timed(send: &mut Sender, req: &crate::insertion::PreparedRequest) -> Option<f64> {
    let t0 = std::time::Instant::now();
    let r = send(req, true);
    if r.error.is_some() {
        return None;
    }
    Some(if r.elapsed.is_zero() { t0.elapsed() } else { r.elapsed }.as_secs_f64())
}

/// Time-based injection: a payload that makes the back end wait, confirmed by the response taking
/// at least the delay longer than an un-delayed baseline, and repeated so a one-off slow response
/// does not count. Only runs at the Thorough intensity, since each probe costs the delay.
pub fn timing(
    base: &BaseRequest,
    point: &InsertionPoint,
    intensity: crate::checks::Intensity,
    send: &mut Sender,
) -> Vec<Finding> {
    timing_filtered(base, point, intensity, &std::collections::HashSet::new(), send)
}

/// Time-based injection check honoring `disabled` check names before sending baseline or delay
/// probes.
pub fn timing_filtered(
    base: &BaseRequest,
    point: &InsertionPoint,
    intensity: crate::checks::Intensity,
    disabled: &std::collections::HashSet<String>,
    send: &mut Sender,
) -> Vec<Finding> {
    let check_sql = !disabled.contains(crate::scan::TIMED_SQL_INJECTION.1);
    let check_cmd = !disabled.contains(crate::scan::TIMED_COMMAND_INJECTION.1);
    if intensity < crate::checks::Intensity::Thorough || (!check_sql && !check_cmd) {
        return Vec::new();
    }
    // a five-second delay beats ordinary jitter; the response must beat the baseline by at least
    // 3.5s, twice, to count
    timing_probe(base, point, send, 5, 3.5, check_sql, check_cmd)
}

/// The timing check with the delay and confirmation threshold as parameters, so it can be tested
/// with a small, fast delay.
fn timing_probe(
    base: &BaseRequest,
    point: &InsertionPoint,
    send: &mut Sender,
    delay_s: u64,
    threshold: f64,
    check_sql: bool,
    check_cmd: bool,
) -> Vec<Finding> {
    // median of three ordinary requests: a single spike on an endpoint whose latency wanders
    // won't inflate the baseline, and an errored baseline aborts instead of skewing comparisons
    let base_req = base.apply(point, "1");
    let mut base_samples = [0.0_f64; 3];
    for slot in &mut base_samples {
        let Some(t) = timed(send, &base_req) else {
            return Vec::new();
        };
        *slot = t;
    }
    base_samples.sort_by(|a, b| a.total_cmp(b));
    let baseline = base_samples[1];

    // database sleep calls and a shell sleep, each composed at run time around the delay so no
    // whole vector is written as a literal in the source
    type Vector = fn(u64) -> String;
    let sql: [Vector; 3] = [
        |d| format!("1{} AND {}({d}){}", '\'', "SLEEP", "-- -"),
        |d| format!("1{}||{}({d}){}", '\'', "pg_sleep", "-- -"),
        |d| format!("1 {}({d})", "SLEEP"),
    ];
    let cmd: [Vector; 2] = [
        |d| format!("1{} {} {d}", ';', "sleep"),
        |d| format!("1{}{}{} {d})", '$', '(', "sleep"),
    ];
    let mut vectors: Vec<(crate::scan::IssueDef, Vector)> = Vec::new();
    if check_sql {
        vectors.extend(sql.iter().map(|&v| (crate::scan::TIMED_SQL_INJECTION, v)));
    }
    if check_cmd {
        vectors.extend(cmd.iter().map(|&v| (crate::scan::TIMED_COMMAND_INJECTION, v)));
    }

    for (def, vector) in vectors {
        let payload = vector(delay_s);
        let probe_req = base.apply(point, &payload);
        let Some(dt) = timed(send, &probe_req) else {
            continue;
        };
        if dt - baseline < threshold {
            continue;
        }
        // confirm: the delay reproduces...
        let Some(again) = timed(send, &probe_req) else {
            continue;
        };
        if again - baseline < threshold {
            continue;
        }
        // ...and the same vector asking for no delay at all comes back at ordinary speed, so
        // it is the delay value that the back end acted on, not the shape of the request
        let Some(control) = timed(send, &base.apply(point, &vector(0))) else {
            continue;
        };
        if control - baseline >= threshold {
            continue;
        }
        let mut f = Finding::new(
            def,
            Confidence::Firm,
            "",
            "",
            &format!(
                "A payload sent in the {} made the response take about {delay_s} seconds longer than the \
                 baseline, twice over, while the same payload asking for no delay came back at ordinary \
                 speed. The back end executed the delay, which confirms {} injection even though nothing \
                 is shown in the response.",
                point.label(),
                if def.0 == crate::scan::TIMED_SQL_INJECTION.0 { "SQL" } else { "OS command" },
            ),
        );
        f.point = point.label();
        f.payload = payload;
        return vec![f];
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::SendResult;
    use crate::insertion::{BaseRequest, PreparedRequest};

    /// A timing check reads how long the exchange itself took, so a wait the resource pool put
    /// before the request (a delay, a pause for a 429) can't pass for a payload that slept.
    #[test]
    fn a_pool_wait_is_not_a_slow_response() {
        let req = PreparedRequest { method: "GET".into(), url: "http://a.test/".into(), headers: Vec::new(), body: String::new() };
        let mut waited_then_fast = |_: &PreparedRequest, _: bool| {
            std::thread::sleep(std::time::Duration::from_millis(300));
            SendResult { elapsed: std::time::Duration::from_millis(10), ..ok() }
        };
        let took = super::timed(&mut waited_then_fast, &req).expect("no error");
        assert!(took < 0.05, "the exchange's own time, not the call's: {took}");
        // a sender that doesn't time its exchanges is measured around the call
        let mut untimed = |_: &PreparedRequest, _: bool| {
            std::thread::sleep(std::time::Duration::from_millis(60));
            ok()
        };
        assert!(super::timed(&mut untimed, &req).expect("no error") >= 0.05);
    }

    fn ok() -> SendResult {
        SendResult {
            status: "200 OK".into(),
            version: "HTTP/1.1".into(),
            body: "ok".into(),
            raw_body: None,
            elapsed: Default::default(),
            headers: String::new(),
            length: 2,
            mime: "text/html".into(),
            error: None,
        }
    }

    #[test]
    fn timing_fires_only_when_a_sleep_payload_delays_the_response() {
        let base = BaseRequest::get("https://a.test/?q=1");
        let point = base.points().into_iter().next().unwrap();
        // a server that pauses briefly when the value carries a sleep call
        let mut slow = |p: &PreparedRequest, _f: bool| {
            let v = crate::codec::url_decode(p.url.split_once("q=").map(|x| x.1).unwrap_or(""));
            // a server that waits only when asked to wait for a non-zero time
            let low = v.to_ascii_lowercase();
            if let Some(at) = low.find("sleep") {
                let digits: String = low[at..].chars().skip_while(|c| !c.is_ascii_digit()).take_while(char::is_ascii_digit).collect();
                if digits.parse::<u64>().unwrap_or(0) > 0 {
                    std::thread::sleep(std::time::Duration::from_millis(60));
                }
            }
            ok()
        };
        // a short per-probe delay and a 30ms threshold keep the test fast while exercising the logic
        let f = timing_probe(&base, &point, &mut slow, 1, 0.03, true, true);
        assert_eq!(f.len(), 1, "a reproduced delay is reported");
        assert_eq!(f[0].cwe, crate::scan::TIMED_SQL_INJECTION.0);

        // a server that never pauses raises nothing
        let mut fast = |_: &PreparedRequest, _f: bool| ok();
        assert!(timing_probe(&base, &point, &mut fast, 1, 0.03, true, true).is_empty());
    }

    #[test]
    fn timing_is_skipped_below_thorough() {
        let base = BaseRequest::get("https://a.test/?q=1");
        let point = base.points().into_iter().next().unwrap();
        let mut calls = 0;
        let mut send = |_: &PreparedRequest, _f: bool| {
            calls += 1;
            ok()
        };
        assert!(timing(&base, &point, crate::checks::Intensity::Standard, &mut send).is_empty());
        assert_eq!(calls, 0, "no timing probes below Thorough");
    }

    /// A response with the given content type, header block and body.
    fn typed(ct: Option<&str>, body: String) -> SendResult {
        SendResult {
            status: "200 OK".into(),
            version: "HTTP/1.1".into(),
            length: body.len(),
            body,
            raw_body: None,
            elapsed: Default::default(),
            headers: ct.map(|c| format!("content-type: {c}\n")).unwrap_or_default(),
            mime: String::new(),
            error: None,
        }
    }

    fn q(p: &PreparedRequest) -> String {
        crate::codec::url_decode(p.url.split_once("q=").map(|x| x.1).unwrap_or(""))
    }

    #[test]
    fn a_json_echo_is_input_returned_not_cross_site_scripting() {
        let base = BaseRequest::get("https://a.test/api?q=1");
        let point = base.points().into_iter().next().unwrap();
        let mut json = |p: &PreparedRequest, _f: bool| typed(Some("application/json"), format!("{{\"q\":\"{}\"}}", q(p)));
        let f = reflected(&base, &point, &mut json);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].cwe, crate::scan::INPUT_REFLECTED.0, "JSON is never rendered as markup");
        // no content type at all is sniffed by browsers, so it still counts
        let mut bare = |p: &PreparedRequest, _f: bool| typed(None, format!("<p>{}</p>", q(p)));
        assert_eq!(reflected(&base, &point, &mut bare)[0].cwe, crate::scan::REFLECTED_XSS.0);
    }

    #[test]
    fn a_reflection_inside_a_textarea_is_tentative() {
        let base = BaseRequest::get("https://a.test/s?q=1");
        let point = base.points().into_iter().next().unwrap();
        let mut srv = |p: &PreparedRequest, _f: bool| typed(Some("text/html"), format!("<textarea>{}</textarea>", q(p)));
        let f = reflected(&base, &point, &mut srv);
        assert_eq!(f[0].cwe, crate::scan::REFLECTED_XSS.0);
        assert_eq!(f[0].confidence, Confidence::Tentative);
    }

    #[test]
    fn an_unencoded_quote_in_an_attribute_is_cross_site_scripting() {
        let base = BaseRequest::get("https://a.test/s?q=1");
        let point = base.points().into_iter().next().unwrap();
        // angle brackets encoded, quotes left alone, value placed in a double-quoted attribute
        let mut srv = |p: &PreparedRequest, _f: bool| {
            let v = q(p).replace('<', "&lt;").replace('>', "&gt;");
            typed(Some("text/html"), format!("<input value=\"{v}\">"))
        };
        let f = reflected(&base, &point, &mut srv);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].cwe, crate::scan::REFLECTED_XSS.0, "{f:?}");
        // with the quote encoded too, it is only reflected
        let mut safe = |p: &PreparedRequest, _f: bool| {
            let v = q(p).replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;");
            typed(Some("text/html"), format!("<input value=\"{v}\">"))
        };
        let mut reflected_findings = reflected(&base, &point, &mut safe);
        assert_eq!(reflected_findings[0].cwe, crate::scan::INPUT_REFLECTED.0);
        let mut last_req = String::new();
        let mut last_resp = String::new();
        let mut capture_srv = |p: &PreparedRequest, _f: bool| {
            let r = safe(p, false);
            last_req = p.to_raw();
            last_resp = r.raw_response();
            r
        };
        reflected_findings = reflected(&base, &point, &mut capture_srv);
        assert_eq!(reflected_findings.len(), 1);
        let mut f = reflected_findings.pop().unwrap();
        f.request = last_req;
        f.response = last_resp;
        assert!(f.request.contains(&f.payload), "request must carry stored payload {}", f.payload);
        assert!(f.response.contains(&f.payload), "response must carry stored payload {}", f.payload);
        f.populate_highlights();
        assert_eq!(f.req_highlights.len(), 1);
        assert_eq!(f.resp_highlights.len(), 1);
        let (rs, re) = f.req_highlights[0];
        let (ps, pe) = f.resp_highlights[0];
        assert_eq!(&f.request[rs..re], f.payload);
        assert_eq!(&f.response[ps..pe], f.payload);
    }

    #[test]
    fn a_redirect_that_echoes_the_url_is_not_header_injection() {
        let base = BaseRequest::get("https://a.test/r?q=1");
        let point = base.points().into_iter().next().unwrap();
        // the whole (encoded) request URL comes back in Location: the probe's header name is in
        // a header value, never a header of its own
        let mut srv = |p: &PreparedRequest, _f: bool| SendResult {
            status: "302 Found".into(),
            version: "HTTP/1.1".into(),
            body: String::new(),
            raw_body: None,
            elapsed: Default::default(),
            headers: format!("location: {}\n", p.url),
            length: 0,
            mime: String::new(),
            error: None,
        };
        assert!(crlf(&base, &point, &mut srv).is_empty());
    }

    #[test]
    fn path_traversal_finds_the_windows_file_too() {
        let base = BaseRequest::get("https://a.test/f?q=home");
        let point = base.points().into_iter().next().unwrap();
        let baseline = Baseline::single(ok());
        let mut srv = |p: &PreparedRequest, _f: bool| {
            let v = q(p).to_ascii_lowercase().replace('\\', "/");
            if v.contains("windows/win.ini") { typed(Some("text/plain"), "; for 16-bit app support\n[fonts]\n".into()) } else { ok() }
        };
        let f = path_traversal(&base, &point, &baseline, &mut srv);
        assert_eq!(f.len(), 1);
    }

    #[test]
    fn a_slow_endpoint_that_ignores_the_delay_value_is_not_reported() {
        let base = BaseRequest::get("https://a.test/?q=1");
        let point = base.points().into_iter().next().unwrap();
        // every request mentioning the function is slow, whatever delay it asks for: the
        // zero-delay control is just as slow, so nothing is confirmed
        let mut srv = |p: &PreparedRequest, _f: bool| {
            if q(p).to_ascii_lowercase().contains("sleep") {
                std::thread::sleep(std::time::Duration::from_millis(60));
            }
            ok()
        };
        assert!(timing_probe(&base, &point, &mut srv, 1, 0.03, true, true).is_empty());
    }

    #[test]
    fn renders_as_html_checks_mime_essence_nosniff_and_attachment() {
        let mut r = typed(Some("text/html; charset=utf-8"), String::new());
        assert!(renders_as_html(&r));
        r = typed(Some("application/xhtml+xml; charset=utf-8"), String::new());
        assert!(renders_as_html(&r));
        r = typed(Some("text/plain; profile=\"text/html\""), String::new());
        assert!(!renders_as_html(&r), "parameter substring must not match HTML");
        r = typed(None, String::new());
        assert!(renders_as_html(&r));
        r.headers = "x-content-type-options: nosniff\n".into();
        assert!(!renders_as_html(&r), "missing Content-Type with nosniff is not sniffed as HTML");
        r.headers = "content-type:   \nx-content-type-options: nosniff\n".into();
        assert!(!renders_as_html(&r), "empty Content-Type with nosniff is not sniffed as HTML");
        r.headers = "content-type: text/html\ncontent-disposition: attachment; filename=\"a.html\"\n".into();
        assert!(!renders_as_html(&r), "attachment download is not rendered as HTML");
    }

    #[test]
    fn html_context_handles_comments_tag_boundaries_and_quoted_brackets() {
        let comment_then_div = "<!-- <textarea> --><div>ECHO</div>";
        let at = comment_then_div.find("ECHO").unwrap();
        assert!(!in_inert_context(comment_then_div, at));

        let prefix_tag = "<titlediv>ECHO</titlediv>";
        let at = prefix_tag.find("ECHO").unwrap();
        assert!(!in_inert_context(prefix_tag, at));

        let inside_textarea = "<TEXTAREA rows=\"3\" data-x=\">\">ECHO</textarea>";
        let at = inside_textarea.find("ECHO").unwrap();
        assert!(in_inert_context(inside_textarea, at));

        let attr_with_gt = "<a title=\"a > b\" href=\"ECHO\">x</a>";
        let at = attr_with_gt.find("ECHO").unwrap();
        assert_eq!(attribute_quote(attr_with_gt, at), Some('"'));

        let attr_with_lt = "<a title=\"a < b\" href='ECHO'>x</a>";
        let at = attr_with_lt.find("ECHO").unwrap();
        assert_eq!(attribute_quote(attr_with_lt, at), Some('\''));

        let in_comment_attr = "<!-- <input value=\"ECHO\"> -->";
        let at = in_comment_attr.find("ECHO").unwrap();
        assert_eq!(attribute_quote(in_comment_attr, at), None);

        assert!(!in_inert_context("abc", 99));
        assert_eq!(attribute_quote("abc", 99), None);
    }

    #[test]
    fn reflected_uses_all_occurrences_for_inert_grading() {
        let base = BaseRequest::get("https://a.test/s?q=1");
        let point = base.points().into_iter().next().unwrap();
        let mut srv = |p: &PreparedRequest, _f: bool| {
            let v = q(p);
            typed(Some("text/html"), format!("<textarea>{v}</textarea><div>{v}</div>"))
        };
        let f = reflected(&base, &point, &mut srv);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].cwe, crate::scan::REFLECTED_XSS.0);
        assert_eq!(f[0].confidence, Confidence::Firm, "active second reflection must stay Firm");
    }

    #[test]
    fn crlf_handles_bare_cr_and_rejects_whitespace_before_colon() {
        let base = BaseRequest::get("https://a.test/r?q=1");
        let point = base.points().into_iter().next().unwrap();

        let mut bare_cr = |p: &PreparedRequest, _f: bool| {
            let injected = q(p);
            SendResult {
                headers: format!("content-type: text/plain\r{injected}\r\n"),
                ..ok()
            }
        };
        let f = crlf(&base, &point, &mut bare_cr);
        assert_eq!(f.len(), 1, "bare CR header split should be detected");

        let mut padded_name = |p: &PreparedRequest, _f: bool| {
            let injected = q(p).replace('\n', "\n  ");
            SendResult {
                headers: format!("content-type: text/plain\n{injected}\n"),
                ..ok()
            }
        };
        assert!(
            crlf(&base, &point, &mut padded_name).is_empty(),
            "leading whitespace before header name is not a valid header line"
        );
    }

    #[test]
    fn xpath_ldap_checks_baseline_and_errors() {
        let base = BaseRequest::get("https://a.test/x?q=1");
        let point = base.points().into_iter().next().unwrap();
        let clean_base = Baseline::single(ok());
        let mut xpath_err = |_: &PreparedRequest, _f: bool| {
            typed(Some("text/plain"), "Fatal: XPathException near token".into())
        };
        let f = xpath_ldap(&base, &point, &clean_base, &mut xpath_err);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].cwe, crate::scan::XPATH_INJECTION.0);

        let noisy_base = Baseline::single(typed(Some("text/plain"), "XPathException".into()));
        assert!(xpath_ldap(&base, &point, &noisy_base, &mut xpath_err).is_empty());

        let mut transport_err = |_: &PreparedRequest, _f: bool| SendResult {
            error: Some("timeout".into()),
            body: "XPathException".into(),
            ..ok()
        };
        assert!(xpath_ldap(&base, &point, &clean_base, &mut transport_err).is_empty());
    }

    #[test]
    fn timing_ignores_errors_and_uses_median_baseline() {
        let base = BaseRequest::get("https://a.test/?q=1");
        let point = base.points().into_iter().next().unwrap();

        // Two slow transport errors followed by a fast control must not trigger a finding.
        let mut slow_errors = |p: &PreparedRequest, _f: bool| {
            let v = q(p).to_ascii_lowercase();
            if v.contains("sleep") && !v.contains("(0)") && !v.contains(" 0") {
                SendResult {
                    elapsed: std::time::Duration::from_secs(6),
                    error: Some("read timed out".into()),
                    ..ok()
                }
            } else {
                SendResult {
                    elapsed: std::time::Duration::from_millis(20),
                    ..ok()
                }
            }
        };
        assert!(timing_probe(&base, &point, &mut slow_errors, 5, 3.5, true, true).is_empty());

        // Single spike in the 3 baseline probes must not blind a real delay (median = 20ms).
        let mut baseline_idx = 0usize;
        let mut spiky_baseline = |p: &PreparedRequest, _f: bool| {
            let v = q(p).to_ascii_lowercase();
            if v == "1" {
                baseline_idx += 1;
                let ms = if baseline_idx == 2 { 5000 } else { 20 };
                SendResult {
                    elapsed: std::time::Duration::from_millis(ms),
                    ..ok()
                }
            } else if v.contains("sleep") && !v.contains("(0)") && !v.contains(" 0") {
                SendResult {
                    elapsed: std::time::Duration::from_millis(5050),
                    ..ok()
                }
            } else {
                SendResult {
                    elapsed: std::time::Duration::from_millis(20),
                    ..ok()
                }
            }
        };
        let f = timing_probe(&base, &point, &mut spiky_baseline, 5, 3.5, true, true);
        assert_eq!(f.len(), 1, "median baseline should ignore one outlier spike");
    }
}
