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
    match crate::checks::header_value(&r.headers, "content-type") {
        None => true,
        Some(ct) => {
            let ct = ct.to_ascii_lowercase();
            ct.trim().is_empty() || ct.contains("text/html") || ct.contains("application/xhtml")
        }
    }
}

/// Elements and constructs whose content is inert text: markup reflected inside them is not
/// parsed as markup unless the element is closed first, which the probe does not try.
const INERT: [(&str, &str); 5] =
    [("<textarea", "</textarea"), ("<title", "</title"), ("<!--", "-->"), ("<noscript", "</noscript"), ("<xmp", "</xmp")];

/// Is byte offset `at` of `body` inside an inert element or an HTML comment?
fn in_inert_context(body: &str, at: usize) -> bool {
    let before = body[..at].to_ascii_lowercase();
    INERT.iter().any(|(open, close)| match (before.rfind(open), before.rfind(close)) {
        (Some(o), Some(c)) => o > c,
        (Some(_), None) => true,
        _ => false,
    })
}

/// When `at` lies inside a quoted attribute value of an open tag, the quote character that
/// opened that value.
fn attribute_quote(body: &str, at: usize) -> Option<char> {
    let before = &body[..at];
    let tag_open = before.rfind('<')?;
    if before.rfind('>').is_some_and(|close| close > tag_open) {
        return None;
    }
    let inside = &before[tag_open..];
    // the last `=` followed by a quote opens the value the marker sits in, provided that
    // quote has not been closed again before the marker
    let eq = inside.rfind(['"', '\''])?;
    let quote = inside[eq..].chars().next()?;
    let opened = inside[..eq].trim_end().ends_with('=');
    (opened && !inside[eq + 1..].contains(quote)).then_some(quote)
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
    let html = renders_as_html(&r);
    if check_xss && html {
        if let Some(at) = r.body.find(&probe) {
            let inert = in_inert_context(&r.body, at);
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
            let quote = located.body.match_indices(&plain).find_map(|(at, _)| attribute_quote(&located.body, at));
            if let Some(q) = quote {
                let n2 = crate::insertion::nonce();
                let breakout = format!("{n2}{q}");
                let r2 = send(&base.apply(point, &breakout), true);
                let escaped = r2.body.match_indices(&breakout).any(|(at, _)| attribute_quote(&r2.body, at).is_some());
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
        if check_reflected {
            let n2 = crate::insertion::nonce();
            if reflects_marker(&send(&base.apply(point, &n2), true).body, &n2) {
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
    let base_low = baseline.result.body.to_ascii_lowercase();
    let marker = crate::insertion::nonce();
    // a quote, a parenthesis and an asterisk: what breaks XPath and LDAP filters, built from parts
    let probe = format!("{}{}{}{}", marker, '\'', ')', '*');
    let body = send(&base.apply(point, &probe), true).body.to_ascii_lowercase();

    if let Some(sig) = XPATH_SIGS.iter().find(|s| body.contains(**s) && !base_low.contains(**s)) {
        let mut f = Finding::new(XPATH_INJECTION, Confidence::Tentative, "", "",
            &format!("Probing the {} drew an XPath error ({sig}) the baseline did not show, which points to \
                      XPath injection.", point.label()));
        f.point = point.label();
        f.payload = probe;
        return vec![f];
    }
    if let Some(sig) = LDAP_SIGS.iter().find(|s| body.contains(**s) && !base_low.contains(**s)) {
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
    // the probe's header has to come back as a header of its own -- its name at the start of a
    // line -- not merely inside the value of a Location or Set-Cookie that echoes the URL
    let split = r.headers.lines().any(|l| l.split_once(':').is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case(&header_name)));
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
fn timed(send: &mut Sender, req: &crate::insertion::PreparedRequest) -> f64 {
    let t0 = std::time::Instant::now();
    let r = send(req, true);
    if r.elapsed.is_zero() { t0.elapsed() } else { r.elapsed }.as_secs_f64()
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
    // the slowest of three ordinary requests: a single fast sample on an endpoint whose latency
    // wanders would make any slow response look like a delay the probe caused
    let baseline = (0..3).map(|_| timed(send, &base.apply(point, "1"))).fold(0.0_f64, f64::max);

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
        let dt = timed(send, &base.apply(point, &payload));
        if dt - baseline < threshold {
            continue;
        }
        // confirm: the delay reproduces...
        let again = timed(send, &base.apply(point, &payload));
        if again - baseline < threshold {
            continue;
        }
        // ...and the same vector asking for no delay at all comes back at ordinary speed, so
        // it is the delay value that the back end acted on, not the shape of the request
        let control = timed(send, &base.apply(point, &vector(0)));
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
        let took = super::timed(&mut waited_then_fast, &req);
        assert!(took < 0.05, "the exchange's own time, not the call's: {took}");
        // a sender that doesn't time its exchanges is measured around the call
        let mut untimed = |_: &PreparedRequest, _: bool| {
            std::thread::sleep(std::time::Duration::from_millis(60));
            ok()
        };
        assert!(super::timed(&mut untimed, &req) >= 0.05);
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
}
