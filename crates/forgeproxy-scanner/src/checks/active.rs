//! Active checks: they probe a target by substituting values into a request's insertion points
//! (`crate::insertion`) and reading what comes back, or by requesting well-known endpoints. Each
//! makes traffic, so the engine gates them by scan [`Intensity`](crate::checks::Intensity) and
//! every check confirms a signal -- against a baseline, with a second probe, or by an exact,
//! unmistakable marker -- before it reports, to keep the noise low.

pub mod injection;
pub mod files;
pub mod routing;
pub mod apis;
pub mod tls;

use crate::insertion::{BaseRequest, PreparedRequest};
use crate::scan::{
    CORS_ORIGIN_REFLECTED, CRLF_INJECTION, EXPOSED_FILE, Finding, HOST_HEADER_INJECTION,
    HTTP_VERB_TAMPERING, INPUT_REFLECTED, LDAP_INJECTION, OPEN_REDIRECT, PATH_TRAVERSAL,
    PROTOTYPE_POLLUTION, REFLECTED_XSS, SQL_INJECTION, SSTI, TIMED_COMMAND_INJECTION,
    TIMED_SQL_INJECTION, XPATH_INJECTION,
};
#[cfg(test)]
use crate::scan::{
    GRAPHQL_ALIAS_LIMIT, GRAPHQL_BATCHING, GRAPHQL_CSRF, GRAPHQL_FIELD_SUGGESTIONS,
    GRAPHQL_INTROSPECTION,
};

/// How a check sends a prepared request: the engine records the exchange, applies any rate
/// limit, and returns the response. `follow` chooses whether redirects are followed -- a check
/// that needs to read a Location or the raw response headers asks for `false`. A check calls
/// this and reads the result; it never builds a client of its own.
pub type Sender<'a> = dyn FnMut(&PreparedRequest, bool) -> crate::http::SendResult + 'a;

/// Two unmodified samples of the base request, so a check can distinguish stable content from
/// rotating tokens (timestamps, nonces, ads) and measure response similarity reliably.
pub struct Baseline {
    pub result: crate::http::SendResult,
    pub second: Option<crate::http::SendResult>,
}

/// Normalized line-similarity ratio in `[0.0, 1.0]` between two response bodies using `similar`.
pub fn body_similarity(a: &str, b: &str) -> f64 {
    if a == b {
        return 1.0;
    }
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    let diff = similar::TextDiff::from_lines(a, b);
    diff.ratio() as f64
}

impl Baseline {
    /// Build a single-sample baseline (handy for unit tests).
    #[cfg(test)]
    pub fn single(result: crate::http::SendResult) -> Self {
        Baseline { result, second: None }
    }

    /// Fetch the base request twice, unmodified, following redirects as a browser would.
    pub fn capture(base: &BaseRequest, send: &mut Sender) -> Self {
        let req = PreparedRequest {
            method: base.method.clone(),
            url: base.url.clone(),
            headers: base.headers.clone(),
            body: base.body.clone(),
        };
        let first = send(&req, true);
        let second = send(&req, true);
        Baseline { result: first, second: Some(second) }
    }

    /// The baseline's own internal stability (`1.0` for completely static pages, lower when
    /// rotating tokens or timestamps shift between identical requests).
    pub fn stability(&self) -> f64 {
        match &self.second {
            Some(s) => body_similarity(&self.result.body, &s.body),
            None => 1.0,
        }
    }

    /// Whether `candidate` differs meaningfully from the baseline beyond normal dynamic jitter.
    pub fn differs_from(&self, candidate: &crate::http::SendResult) -> bool {
        if crate::http::status_code(&self.result.status) != crate::http::status_code(&candidate.status) {
            return true;
        }
        let stab = self.stability();
        let sim = body_similarity(&self.result.body, &candidate.body);
        // Require similarity to drop clearly below the page's own natural baseline variance
        sim + 0.08 < stab
    }
}

/// Probe one captured request at the given intensity: every insertion point is fuzzed by the
/// in-band checks, and the request as a whole by the checks that target a header. `host`/`path`
/// locate the findings. Returns findings; the caller consolidates.
#[cfg_attr(not(test), allow(dead_code))]
pub fn audit_in_band(
    base: &BaseRequest,
    host: &str,
    path: &str,
    intensity: crate::checks::Intensity,
    send: &mut Sender,
) -> Vec<Finding> {
    let never_stop = std::sync::atomic::AtomicBool::new(false);
    let empty = std::collections::HashSet::new();
    audit_in_band_with_stop(base, host, path, intensity, &never_stop, &mut Default::default(), &empty, send)
}

/// The most recent exchange a check made through a [`Sender`], kept so the finding it raises can
/// carry the request that triggered it and the response that proved it.
type LastExchange = std::cell::RefCell<Option<(String, String)>>;

/// Give each finding that has no evidence yet the exchange that was made last: the probe whose
/// response the check confirmed on.
fn with_evidence(mut found: Vec<Finding>, last: &LastExchange) -> Vec<Finding> {
    if let Some((req, resp)) = last.borrow().as_ref() {
        for f in found.iter_mut().filter(|f| f.request.is_empty()) {
            f.request = req.clone();
            f.response = resp.clone();
        }
    }
    found
}

/// Probe one captured request at the given intensity, checking `stop` between insertion points
/// and gating heavier checks to `Standard`+ so `Light` stays meaningfully faster.
///
/// `host_wide_done` holds the origins whose host-wide checks (the Host header, prototype
/// pollution) have already run in this scan: they test the server, not this request, so they run
/// once per origin rather than once per audited request.
#[allow(clippy::too_many_arguments)]
pub fn audit_in_band_with_stop(
    base: &BaseRequest,
    host: &str,
    path: &str,
    intensity: crate::checks::Intensity,
    stop: &std::sync::atomic::AtomicBool,
    host_wide_done: &mut std::collections::HashSet<String>,
    disabled: &std::collections::HashSet<String>,
    send: &mut Sender,
) -> Vec<Finding> {
    use std::sync::atomic::Ordering;
    if intensity <= crate::checks::Intensity::PassiveOnly || stop.load(Ordering::Relaxed) {
        return Vec::new();
    }
    let en = |def: crate::scan::IssueDef| !disabled.contains(def.1);
    let check_reflected = en(REFLECTED_XSS) || en(INPUT_REFLECTED);
    let check_sqli = en(SQL_INJECTION);
    let check_redirect = en(OPEN_REDIRECT);
    let check_ssti = intensity >= crate::checks::Intensity::Standard && en(SSTI);
    let check_traversal = intensity >= crate::checks::Intensity::Standard && en(PATH_TRAVERSAL);
    let check_xpath_ldap =
        intensity >= crate::checks::Intensity::Standard && (en(XPATH_INJECTION) || en(LDAP_INJECTION));
    let check_crlf = intensity >= crate::checks::Intensity::Standard && en(CRLF_INJECTION);
    let check_timing = intensity >= crate::checks::Intensity::Thorough
        && (en(TIMED_SQL_INJECTION) || en(TIMED_COMMAND_INJECTION));
    let check_host_header = en(HOST_HEADER_INJECTION);
    let check_cors = en(CORS_ORIGIN_REFLECTED);
    let check_proto = intensity >= crate::checks::Intensity::Thorough && en(PROTOTYPE_POLLUTION);
    let check_verb = intensity >= crate::checks::Intensity::Standard && en(HTTP_VERB_TAMPERING);

    let any_point_check = check_reflected
        || check_sqli
        || check_redirect
        || check_ssti
        || check_traversal
        || check_xpath_ldap
        || check_crlf
        || check_timing;
    let any_host_check = check_host_header || check_cors || check_proto;
    if !any_point_check && !any_host_check && !check_verb {
        return Vec::new();
    }

    // A request with no insertion point of its own is still probed through one appended query
    // parameter, so a parameterless page is audited as it was before the point model. Findings
    // on it say the parameter was the scanner's, not the application's.
    let owned;
    let added = base.points().is_empty();
    let target = if added {
        let url = if base.url.contains('?') { format!("{}&q=1", base.url) } else { format!("{}?q=1", base.url) };
        owned = BaseRequest { method: base.method.clone(), url, headers: base.headers.clone(), body: base.body.clone(), custom_points: Vec::new() };
        &owned
    } else {
        base
    };

    let last: LastExchange = std::cell::RefCell::new(None);
    let mut send = |p: &PreparedRequest, follow: bool| {
        let r = send(p, follow);
        *last.borrow_mut() = Some((p.to_raw(), r.raw_response()));
        r
    };
    let send: &mut Sender = &mut send;

    let needs_baseline = check_sqli || check_ssti || check_traversal || check_xpath_ldap || check_verb;
    let baseline = needs_baseline.then(|| Baseline::capture(target, send));
    let mut out = Vec::new();
    if any_point_check {
        for point in target.points() {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            if check_reflected {
                out.extend(with_evidence(injection::reflected_filtered(target, &point, disabled, send), &last));
            }
            if check_sqli {
                if let Some(ref base_snap) = baseline {
                    out.extend(with_evidence(injection::sql_error(target, &point, base_snap, send), &last));
                }
            }
            if check_redirect {
                out.extend(with_evidence(routing::open_redirect(target, &point, send), &last));
            }
            if check_ssti && !stop.load(Ordering::Relaxed) {
                if let Some(ref base_snap) = baseline {
                    out.extend(with_evidence(injection::ssti(target, &point, base_snap, send), &last));
                }
            }
            if check_traversal && !stop.load(Ordering::Relaxed) {
                if let Some(ref base_snap) = baseline {
                    out.extend(with_evidence(injection::path_traversal(target, &point, base_snap, send), &last));
                }
            }
            if check_xpath_ldap && !stop.load(Ordering::Relaxed) {
                if let Some(ref base_snap) = baseline {
                    out.extend(with_evidence(injection::xpath_ldap(target, &point, base_snap, send), &last));
                }
            }
            if check_crlf && !stop.load(Ordering::Relaxed) {
                out.extend(with_evidence(injection::crlf(target, &point, send), &last));
            }
            if check_timing && !stop.load(Ordering::Relaxed) {
                out.extend(with_evidence(injection::timing_filtered(target, &point, intensity, disabled, send), &last));
            }
        }
    }
    // Extended structural insertion points (URL path segments & filename, parameter names, whole
    // body) and header-borne injection points run at Standard+ so Light stays fast.
    if intensity >= crate::checks::Intensity::Standard && !stop.load(Ordering::Relaxed) {
        if check_reflected || check_sqli || check_ssti || check_traversal {
            for point in base.extended_points() {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                if check_reflected {
                    out.extend(with_evidence(injection::reflected_filtered(base, &point, disabled, send), &last));
                }
                if check_sqli {
                    if let Some(ref base_snap) = baseline {
                        out.extend(with_evidence(injection::sql_error(base, &point, base_snap, send), &last));
                    }
                }
                if check_ssti {
                    if let Some(ref base_snap) = baseline {
                        out.extend(with_evidence(injection::ssti(base, &point, base_snap, send), &last));
                    }
                }
                if check_traversal {
                    if let Some(ref base_snap) = baseline {
                        out.extend(with_evidence(injection::path_traversal(base, &point, base_snap, send), &last));
                    }
                }
            }
        }
        if check_reflected || check_sqli || check_ssti {
            for point in base.injectable_header_points() {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                if check_reflected {
                    out.extend(with_evidence(injection::reflected_filtered(base, &point, disabled, send), &last));
                }
                if check_sqli {
                    if let Some(ref base_snap) = baseline {
                        out.extend(with_evidence(injection::sql_error(base, &point, base_snap, send), &last));
                    }
                }
                if check_ssti {
                    if let Some(ref base_snap) = baseline {
                        out.extend(with_evidence(injection::ssti(base, &point, base_snap, send), &last));
                    }
                }
            }
        }
    }
    // Host-wide checks: the Host header a back end may trust, active CORS origin reflection,
    // and (at Thorough) a prototype-polluting parameter whose effect shows on a later request.
    if any_host_check && !stop.load(Ordering::Relaxed) {
        let origin = crate::scan::origin_of_url(&target.url).map(|(s, h, p)| format!("{s}://{h}:{p}")).unwrap_or_default();
        if host_wide_done.insert(origin) {
            if check_host_header {
                out.extend(with_evidence(routing::host_header(target, send), &last));
            }
            if check_cors && !stop.load(Ordering::Relaxed) {
                out.extend(with_evidence(routing::cors_reflection(target, send), &last));
            }
            // a successful pollution probe changes the running server for everyone, so it waits for
            // the intensity whose description says the scan may change the target's state
            if check_proto && !stop.load(Ordering::Relaxed) {
                out.extend(with_evidence(routing::prototype_pollution(target, send), &last));
            }
        }
    }
    if check_verb && !stop.load(Ordering::Relaxed) {
        if let Some(ref base_snap) = baseline {
            out.extend(with_evidence(routing::verb_tampering(base, base_snap, send), &last));
        }
    }

    for f in out.iter_mut() {
        f.host = host.to_string();
        f.path = path.to_string();
        if added && f.point.starts_with("query parameter \"q\"") {
            f.point = "query parameter \"q\" (added by the scanner; the page takes no parameters)".into();
        }
    }
    out
}

/// Probe the target as an endpoint, not through its parameters: look for sensitive files served
/// near its path, and -- when it looks like a GraphQL endpoint -- whether introspection and
/// query batching are open. Runs once per scanned start URL.
#[cfg_attr(not(test), allow(dead_code))]
pub fn audit_endpoint(
    start: &str,
    host: &str,
    path: &str,
    intensity: crate::checks::Intensity,
    send: &mut Sender,
) -> Vec<Finding> {
    let never_stop = std::sync::atomic::AtomicBool::new(false);
    let empty = std::collections::HashSet::new();
    audit_endpoint_scoped(start, host, path, intensity, &|_| true, &never_stop, &empty, send)
}

#[allow(clippy::too_many_arguments)]
pub fn audit_endpoint_scoped(
    start: &str,
    host: &str,
    path: &str,
    intensity: crate::checks::Intensity,
    in_scope: &dyn Fn(&str) -> bool,
    stop: &std::sync::atomic::AtomicBool,
    disabled: &std::collections::HashSet<String>,
    send: &mut Sender,
) -> Vec<Finding> {
    use std::sync::atomic::Ordering;
    if intensity <= crate::checks::Intensity::PassiveOnly || stop.load(Ordering::Relaxed) {
        return Vec::new();
    }
    let check_files = !disabled.contains(EXPOSED_FILE.1);
    let last: LastExchange = std::cell::RefCell::new(None);
    let mut send = |p: &PreparedRequest, follow: bool| {
        let r = send(p, follow);
        *last.borrow_mut() = Some((p.to_raw(), r.raw_response()));
        r
    };
    let mut out = Vec::new();
    // each exposed file carries the exchange that found it already
    if check_files {
        out.extend(files::exposed_files_scoped_with_stop(start, in_scope, stop, &mut send));
        if intensity >= crate::checks::Intensity::Standard && !stop.load(Ordering::Relaxed) {
            out.extend(files::backup_copies_with_stop(start, in_scope, stop, &mut send));
        }
    }
    if !stop.load(Ordering::Relaxed) {
        out.extend(with_evidence(apis::graphql_filtered(start, disabled, &mut send), &last));
    }
    for f in out.iter_mut() {
        if f.host.is_empty() {
            f.host = host.to_string();
        }
        if f.path.is_empty() {
            f.path = path.to_string();
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::SendResult;
    use crate::insertion::BaseRequest;

    /// Build a response with the given status line, header block and body.
    fn resp(status: &str, headers: &str, body: &str) -> SendResult {
        SendResult {
            status: status.into(),
            version: "HTTP/1.1".into(),
            body: body.into(),
            raw_body: None,
            elapsed: Default::default(),
            headers: headers.into(),
            length: body.len(),
            mime: "text/html".into(),
            error: None,
        }
    }

    /// The decoded value a prepared request carries for query parameter `name`.
    fn query_value(p: &PreparedRequest, name: &str) -> String {
        let Some((_, q)) = p.url.split_once('?') else { return String::new() };
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == name {
                    return crate::codec::url_decode(v);
                }
            }
        }
        String::new()
    }

    fn one_query_point(url: &str) -> (BaseRequest, crate::insertion::InsertionPoint) {
        let base = BaseRequest::get(url);
        let point = base.points().into_iter().next().expect("a query point");
        (base, point)
    }

    #[test]
    fn reflected_xss_fires_only_when_markup_comes_back_unencoded() {
        let (base, point) = one_query_point("https://a.test/s?q=x");
        // a server that echoes the value verbatim into the page
        let mut raw = |p: &PreparedRequest, _f: bool| resp("200 OK", "", &format!("<p>{}</p>", query_value(p, "q")));
        let f = injection::reflected(&base, &point, &mut raw);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].cwe, crate::scan::REFLECTED_XSS.0, "verbatim reflection is XSS");

        // a server that HTML-encodes the value falls back to the weaker reflection signal
        let mut enc = |p: &PreparedRequest, _f: bool| {
            let v = query_value(p, "q").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;");
            resp("200 OK", "", &format!("<p>{v}</p>"))
        };
        let f = injection::reflected(&base, &point, &mut enc);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].cwe, crate::scan::INPUT_REFLECTED.0, "encoded reflection is the weaker signal");

        // a server that does not reflect at all reports nothing
        let mut none = |_: &PreparedRequest, _f: bool| resp("200 OK", "", "<p>static</p>");
        assert!(injection::reflected(&base, &point, &mut none).is_empty());
    }

    #[test]
    fn ssti_fires_when_the_expression_is_evaluated() {
        let (base, point) = one_query_point("https://a.test/s?q=x");
        let baseline = Baseline::single(resp("200 OK", "", "hello"));
        let product = (7919u64 * 7907).to_string();
        // a server that evaluates a template expression returns the product, not the expression
        let mut evalr = |p: &PreparedRequest, _f: bool| {
            let v = query_value(p, "q");
            if v.contains('*') && (v.contains("${") || v.contains("{{") || v.contains("#{") || v.contains("<%")) {
                resp("200 OK", "", &format!("result {product}"))
            } else {
                resp("200 OK", "", "no")
            }
        };
        let f = injection::ssti(&base, &point, &baseline, &mut evalr);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].cwe, crate::scan::SSTI.0);

        // a server that echoes the expression unchanged did not evaluate it: no finding
        let mut echo = |p: &PreparedRequest, _f: bool| resp("200 OK", "", &query_value(p, "q"));
        assert!(injection::ssti(&base, &point, &baseline, &mut echo).is_empty());
    }

    #[test]
    fn path_traversal_fires_on_a_passwd_signature_absent_from_baseline() {
        let (base, point) = one_query_point("https://a.test/file?q=home");
        let baseline = Baseline::single(resp("200 OK", "", "a normal page"));
        let mut server = |p: &PreparedRequest, _f: bool| {
            if query_value(p, "q").contains("etc/passwd") {
                resp("200 OK", "", "root:x:0:0:root:/root:/bin/bash\n")
            } else {
                resp("200 OK", "", "a normal page")
            }
        };
        let f = injection::path_traversal(&base, &point, &baseline, &mut server);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].cwe, crate::scan::PATH_TRAVERSAL.0);
    }

    #[test]
    fn crlf_fires_when_the_smuggled_header_appears_in_the_response() {
        let (base, point) = one_query_point("https://a.test/r?q=x");
        // a server that decodes CR/LF in the value into its own response headers
        let mut server = |p: &PreparedRequest, _f: bool| {
            let v = query_value(p, "q");
            // the smuggled header is everything after the CR/LF
            let header_echo = v.split("\r\n").nth(1).unwrap_or("");
            resp("200 OK", &format!("content-type: text/html\n{header_echo}\n"), "ok")
        };
        let f = injection::crlf(&base, &point, &mut server);
        assert_eq!(f.len(), 1, "a reflected injected header is response splitting");
        assert_eq!(f[0].cwe, crate::scan::CRLF_INJECTION.0);
    }

    #[test]
    fn open_redirect_fires_when_location_points_at_the_canary_host() {
        let (base, point) = one_query_point("https://a.test/go?q=home");
        let mut server = |p: &PreparedRequest, _f: bool| {
            let v = query_value(p, "q");
            // redirect straight to whatever host the value named
            if v.starts_with("https://") {
                resp("302 Found", &format!("location: {v}\n"), "")
            } else {
                resp("200 OK", "", "ok")
            }
        };
        let f = routing::open_redirect(&base, &point, &mut server);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].cwe, crate::scan::OPEN_REDIRECT.0);

        // a redirect that stays on the site is not an open redirect
        let mut safe = |_: &PreparedRequest, _f: bool| resp("302 Found", "location: /home\n", "");
        assert!(routing::open_redirect(&base, &point, &mut safe).is_empty());
    }

    #[test]
    fn host_header_injection_fires_when_the_forwarded_host_is_reflected() {
        let base = BaseRequest::get("https://a.test/reset");
        let mut server = |p: &PreparedRequest, _f: bool| {
            let fwd = p.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("x-forwarded-host")).map(|(_, v)| v.clone()).unwrap_or_default();
            resp("200 OK", "", &format!("<a href=\"https://{fwd}/next\">continue</a>"))
        };
        let f = routing::host_header(&base, &mut server);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].cwe, crate::scan::HOST_HEADER_INJECTION.0);
    }

    #[test]
    fn exposed_files_fire_on_signature_not_on_a_soft_error_page() {
        let mut server = |p: &PreparedRequest, _f: bool| {
            if p.url.ends_with("/.git/HEAD") {
                resp("200 OK", "", "ref: refs/heads/main\n")
            } else if p.url.ends_with("/.env") {
                // a soft-404 HTML page must not count
                resp("200 OK", "", "<html><body>Not found</body></html>")
            } else {
                resp("404 Not Found", "", "nope")
            }
        };
        let f = files::exposed_files("https://a.test/app", &mut server);
        assert_eq!(f.len(), 1, "only the real metadata file, not the HTML soft error");
        assert_eq!(f[0].cwe, crate::scan::EXPOSED_FILE.0);
    }

    #[test]
    fn graphql_checks_only_run_on_a_graphql_endpoint() {
        // not a GraphQL path: nothing is sent
        let mut never = |_: &PreparedRequest, _f: bool| resp("200 OK", "", "{}");
        assert!(apis::graphql("https://a.test/api/users", &mut never).is_empty());

        // introspection open and batching honoured
        let mut server = |p: &PreparedRequest, _f: bool| {
            if p.body.contains("__schema") {
                resp("200 OK", "", r#"{"data":{"__schema":{"types":[{"name":"Query"}]}}}"#)
            } else if p.body.trim_start().starts_with('[') {
                resp("200 OK", "", r#"[{"data":{"__typename":"Query"}},{"data":{"__typename":"Query"}}]"#)
            } else {
                resp("200 OK", "", "{}")
            }
        };
        let f = apis::graphql("https://a.test/graphql", &mut server);
        let cwes: Vec<u32> = f.iter().map(|x| x.cwe).collect();
        assert!(cwes.contains(&crate::scan::GRAPHQL_INTROSPECTION.0), "introspection reported: {cwes:?}");
        assert!(cwes.contains(&crate::scan::GRAPHQL_BATCHING.0), "batching reported: {cwes:?}");
    }

    #[test]
    fn passive_only_intensity_sends_no_active_probes() {
        let base = BaseRequest::get("https://a.test/?q=1");
        let mut calls = 0;
        let mut send = |_: &PreparedRequest, _f: bool| {
            calls += 1;
            resp("200 OK", "", "x")
        };
        let f = audit_in_band(&base, "a.test", "/", crate::checks::Intensity::PassiveOnly, &mut send);
        assert!(f.is_empty());
        assert_eq!(calls, 0, "passive-only makes no active requests");
    }

    #[test]
    fn active_findings_carry_the_exchange_that_proved_them() {
        let base = BaseRequest::get("https://a.test/s?q=x");
        let mut srv = |p: &PreparedRequest, _f: bool| resp("200 OK", "content-type: text/html\n", &format!("<p>{}</p>", query_value(p, "q")));
        let f = audit_in_band(&base, "a.test", "/s", crate::checks::Intensity::Light, &mut srv);
        let xss = f.iter().find(|f| f.cwe == crate::scan::REFLECTED_XSS.0).expect("reflected XSS");
        assert!(xss.request.starts_with("GET /s?q="), "{}", xss.request);
        assert!(xss.response.contains(&xss.payload), "the response shows the reflection");
    }

    #[test]
    fn host_wide_checks_run_once_per_origin() {
        let never = std::sync::atomic::AtomicBool::new(false);
        let mut done = std::collections::HashSet::new();
        let mut host_probes = 0;
        let mut srv = |p: &PreparedRequest, _f: bool| {
            if p.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("x-forwarded-host")) {
                host_probes += 1;
            }
            resp("200 OK", "", "x")
        };
        for page in ["https://a.test/one?a=1", "https://a.test/two?b=1"] {
            audit_in_band_with_stop(&BaseRequest::get(page), "a.test", "/", crate::checks::Intensity::Light, &never, &mut done, &Default::default(), &mut srv);
        }
        assert_eq!(host_probes, 1);
    }

    #[test]
    fn double_baseline_tolerates_dynamic_jitter_and_detects_real_diffs() {
        let mut n = 0usize;
        let mut srv = |_: &PreparedRequest, _f: bool| {
            n += 1;
            resp("200 OK", "", &format!("header\nbody line 1\nbody line 2\nbody line 3\nbody line 4\ntoken={n}\nfooter\n"))
        };
        let b = Baseline::capture(&BaseRequest::get("https://a.test/"), &mut srv);
        assert!(b.stability() > 0.7 && b.stability() < 1.0);
        let same_shape = resp("200 OK", "", "header\nbody line 1\nbody line 2\nbody line 3\nbody line 4\ntoken=99\nfooter\n");
        assert!(!b.differs_from(&same_shape), "single dynamic token line stays within baseline variance");
        let very_different = resp("200 OK", "", "access denied\n");
        assert!(b.differs_from(&very_different), "completely different body is detected");
    }

    #[test]
    fn active_cors_reflection_reports_reflected_origin() {
        let base = BaseRequest::get("https://api.test/me");
        let mut reflecting = |p: &PreparedRequest, _f: bool| {
            let orig = p.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("origin")).map(|(_, v)| v.clone()).unwrap_or_default();
            resp("200 OK", &format!("access-control-allow-origin: {orig}\naccess-control-allow-credentials: true\n"), "{}")
        };
        let f = routing::cors_reflection(&base, &mut reflecting);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].cwe, crate::scan::CORS_ORIGIN_REFLECTED.0);
        assert_eq!(f[0].severity, crate::scan::Severity::High);

        let mut strict = |_: &PreparedRequest, _f: bool| resp("200 OK", "access-control-allow-origin: https://trusted.test\n", "{}");
        assert!(routing::cors_reflection(&base, &mut strict).is_empty());
    }

    #[test]
    fn verb_tampering_detects_alternate_method_and_override() {
        let base = BaseRequest::get("https://a.test/admin");
        let baseline = Baseline::single(resp("403 Forbidden", "", "denied"));
        let mut bypass = |p: &PreparedRequest, _f: bool| {
            if p.method == "POST" { resp("200 OK", "", "secret dashboard") } else { resp("403 Forbidden", "", "denied") }
        };
        let f = routing::verb_tampering(&base, &baseline, &mut bypass);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].cwe, crate::scan::HTTP_VERB_TAMPERING.0);
    }

    #[test]
    fn verb_tampering_skips_405_strips_post_headers_and_uses_safe_override() {
        // 405 Method Not Allowed on GET with 200 on POST is normal REST behavior, not an ACL bypass.
        let get_base = BaseRequest::get("https://a.test/items");
        let b405 = Baseline::single(resp("405 Method Not Allowed", "", "method not allowed"));
        let mut rest_srv = |p: &PreparedRequest, _f: bool| {
            if p.method == "POST" { resp("200 OK", "", "created") } else { resp("405 Method Not Allowed", "", "") }
        };
        assert!(routing::verb_tampering(&get_base, &b405, &mut rest_srv).is_empty());

        // Switching a 403 POST to GET must strip stale Content-Length and Content-Type.
        let post_403 = BaseRequest {
            method: "POST".into(),
            url: "https://a.test/admin".into(),
            headers: vec![
                ("Content-Type".into(), "application/json".into()),
                ("Content-Length".into(), "9".into()),
            ],
            body: r#"{"a":"b"}"#.into(),
            custom_points: Vec::new(),
        };
        let b403 = Baseline::single(resp("403 Forbidden", "", "denied"));
        let mut seen_get_headers = Vec::new();
        let mut check_strip = |p: &PreparedRequest, _f: bool| {
            if p.method == "GET" {
                seen_get_headers = p.headers.clone();
            }
            resp("403 Forbidden", "", "denied")
        };
        let _ = routing::verb_tampering(&post_403, &b403, &mut check_strip);
        assert!(!seen_get_headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("content-length")));
        assert!(!seen_get_headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("content-type")));

        // On a 200 POST, method-override must send GET (never DELETE) and detect divergence.
        let post_200 = BaseRequest {
            method: "POST".into(),
            url: "https://a.test/submit".into(),
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: r#"{"ok":true}"#.into(),
            custom_points: Vec::new(),
        };
        let b200 = Baseline::single(resp("200 OK", "", "created"));
        let mut override_seen = String::new();
        let mut override_srv = |p: &PreparedRequest, _f: bool| {
            override_seen = p
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("x-http-method-override"))
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            resp("405 Method Not Allowed", "", "not allowed")
        };
        let found = routing::verb_tampering(&post_200, &b200, &mut override_srv);
        assert_eq!(override_seen, "GET");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].payload, "GET");
    }

    #[test]
    fn backup_copies_reports_real_bak_and_skips_soft_404() {
        let mut srv = |p: &PreparedRequest, _f: bool| {
            if p.url.ends_with("/config.php.bak") {
                resp("200 OK", "", "<?php $db = 'x';")
            } else {
                resp("404 Not Found", "", "missing")
            }
        };
        let f = files::backup_copies("https://a.test/config.php", &|_| true, &mut srv);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].cwe, crate::scan::EXPOSED_FILE.0);
    }

    #[test]
    fn disabled_active_checks_send_zero_probes() {
        let never = std::sync::atomic::AtomicBool::new(false);
        let all_in_band: std::collections::HashSet<String> = [
            REFLECTED_XSS.1,
            INPUT_REFLECTED.1,
            SQL_INJECTION.1,
            OPEN_REDIRECT.1,
            SSTI.1,
            PATH_TRAVERSAL.1,
            XPATH_INJECTION.1,
            LDAP_INJECTION.1,
            CRLF_INJECTION.1,
            TIMED_SQL_INJECTION.1,
            TIMED_COMMAND_INJECTION.1,
            HOST_HEADER_INJECTION.1,
            CORS_ORIGIN_REFLECTED.1,
            PROTOTYPE_POLLUTION.1,
            HTTP_VERB_TAMPERING.1,
        ]
        .into_iter()
        .map(str::to_string)
        .collect();

        let calls = std::cell::Cell::new(0usize);
        let mut counting_srv = |_: &PreparedRequest, _: bool| {
            calls.set(calls.get() + 1);
            resp("200 OK", "", "ok")
        };
        let mut done = std::collections::HashSet::new();
        let base = BaseRequest::get("https://a.test/search?q=1");
        assert!(audit_in_band_with_stop(
            &base,
            "a.test",
            "/search",
            crate::checks::Intensity::Thorough,
            &never,
            &mut done,
            &all_in_band,
            &mut counting_srv,
        )
        .is_empty());
        assert_eq!(calls.get(), 0, "all in-band checks disabled must send 0 probes");

        let all_endpoint: std::collections::HashSet<String> = [
            EXPOSED_FILE.1,
            GRAPHQL_INTROSPECTION.1,
            GRAPHQL_FIELD_SUGGESTIONS.1,
            GRAPHQL_BATCHING.1,
            GRAPHQL_ALIAS_LIMIT.1,
            GRAPHQL_CSRF.1,
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        assert!(audit_endpoint_scoped(
            "https://a.test/graphql",
            "a.test",
            "/graphql",
            crate::checks::Intensity::Thorough,
            &|_| true,
            &never,
            &all_endpoint,
            &mut counting_srv,
        )
        .is_empty());
        assert_eq!(calls.get(), 0, "all endpoint checks disabled must send 0 probes");

        // Selective disable: prototype pollution, timing, host-header, CORS, and verb tampering
        let selective: std::collections::HashSet<String> = [
            PROTOTYPE_POLLUTION.1,
            TIMED_SQL_INJECTION.1,
            TIMED_COMMAND_INJECTION.1,
            HOST_HEADER_INJECTION.1,
            CORS_ORIGIN_REFLECTED.1,
            HTTP_VERB_TAMPERING.1,
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        let mut seen = Vec::new();
        let mut rec_srv = |p: &PreparedRequest, _: bool| {
            seen.push((p.method.clone(), p.url.clone(), p.headers.clone()));
            resp("200 OK", "", "ok")
        };
        let mut done2 = std::collections::HashSet::new();
        let _ = audit_in_band_with_stop(
            &base,
            "a.test",
            "/search",
            crate::checks::Intensity::Thorough,
            &never,
            &mut done2,
            &selective,
            &mut rec_srv,
        );
        assert!(!seen.is_empty(), "enabled checks still run");
        assert!(!seen.iter().any(|(_, u, _)| u.contains("__proto__")));
        assert!(!seen.iter().any(|(_, u, _)| u.to_ascii_lowercase().contains("sleep")));
        assert!(!seen.iter().any(|(_, _, h)| h.iter().any(|(k, _)| k.eq_ignore_ascii_case("x-forwarded-host"))));
        assert!(!seen.iter().any(|(_, _, h)| h.iter().any(|(k, _)| k.eq_ignore_ascii_case("origin"))));
        assert!(!seen.iter().any(|(m, _, _)| m != "GET"));
    }
}
