//! Routing and request-shaping checks: a redirect that will send a user to any host, a Host
//! header the back end echoes into links, and a parameter that pollutes a shared object. Each
//! uses a fresh canary host or marker so a match is unmistakable.

use crate::checks::active::Sender;
use crate::checks::header_value;
use crate::insertion::{BaseRequest, InsertionPoint, PreparedRequest};
use crate::scan::{Confidence, Finding, HOST_HEADER_INJECTION, OPEN_REDIRECT, PROTOTYPE_POLLUTION};

/// The authority (host[:port]) a redirect Location points at, ignoring a query that merely
/// contains a URL. `None` when the Location is not absolute or protocol-relative.
fn redirect_host(loc: &str) -> Option<String> {
    let loc = loc.trim();
    let rest = loc
        .strip_prefix("https://")
        .or_else(|| loc.strip_prefix("http://"))
        .or_else(|| loc.strip_prefix("//"))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    Some(authority.to_ascii_lowercase())
}

/// The URL a page sends the browser on to without an HTTP redirect: a `<meta http-equiv=refresh>`
/// target, or a script assigning the location. `None` when the body does neither.
fn body_redirect_targets(body: &str) -> Vec<String> {
    let low = body.to_ascii_lowercase();
    let mut out = Vec::new();
    // <meta http-equiv="refresh" content="0; url=https://host/">
    let mut from = 0;
    while let Some(at) = low[from..].find("http-equiv") {
        let at = from + at;
        let end = low[at..].find('>').map_or(low.len(), |e| at + e);
        let tag = &body[at..end];
        if tag.to_ascii_lowercase().contains("refresh") {
            if let Some(u) = tag.to_ascii_lowercase().find("url=") {
                let rest = tag[u + 4..].trim_start_matches(['\'', '"', ' ']);
                let url: String = rest.chars().take_while(|c| !matches!(c, '\'' | '"' | ' ' | '>')).collect();
                out.push(url);
            }
        }
        from = end;
    }
    // location = "...", location.href = '...', location.assign("..."), location.replace("...")
    for key in ["location.href", "location.assign(", "location.replace(", "location ="] {
        let mut from = 0;
        while let Some(at) = low[from..].find(key) {
            let at = from + at + key.len();
            let rest = body[at..].trim_start_matches([' ', '=', '(']);
            if let Some(q @ ('"' | '\'')) = rest.chars().next() {
                let url: String = rest[1..].chars().take_while(|c| *c != q).collect();
                out.push(url);
            }
            from = at;
        }
    }
    out
}

/// A parameter whose value becomes a redirect target for any host: the response redirects to a
/// canary host the probe supplied, with an HTTP `Location`, a meta refresh or a script.
pub fn open_redirect(base: &BaseRequest, point: &InsertionPoint, send: &mut Sender) -> Vec<Finding> {
    let canary = format!("{}.example", crate::insertion::nonce());
    let target = format!("https://{canary}/");
    let r = send(&base.apply(point, &target), false);
    let via_location = header_value(&r.headers, "location").is_some_and(|loc| redirect_host(&loc).as_deref() == Some(canary.as_str()));
    let via_page = !via_location
        && body_redirect_targets(&r.body).iter().any(|u| redirect_host(u).as_deref() == Some(canary.as_str()));
    if via_location || via_page {
        let mut f = Finding::new(
            OPEN_REDIRECT,
            Confidence::Firm,
            "",
            "",
            &format!(
                "The {} is used as a redirect target without restriction: the response {} to a host the \
                 request supplied. An attacker can send a user from this site to any host, which aids \
                 phishing.",
                point.label(),
                if via_location { "redirected" } else { "sent the browser on (with a meta refresh or a script)" }
            ),
        );
        f.point = point.label();
        f.payload = target;
        return vec![f];
    }
    Vec::new()
}

/// Whether `canary` appears in `body` as the host of a URL (an absolute or protocol-relative
/// link, a form action, a script source), rather than just somewhere in the text: an error page
/// that prints the host it was asked for is not a back end building links from it.
fn canary_in_url(body: &str, canary: &str) -> bool {
    body.match_indices(canary).any(|(at, _)| body[..at].ends_with("//"))
}

/// A Host (or forwarded-host) header the back end trusts to build absolute URLs: the canary host
/// the probe supplied comes back in a redirect Location or a link in the body. The two headers
/// are tried apart, so the finding says which one the back end trusts.
pub fn host_header(base: &BaseRequest, send: &mut Sender) -> Vec<Finding> {
    let hp = base.header_point("Host");
    for header in ["X-Forwarded-Host", "Host"] {
        let canary = format!("{}.example", crate::insertion::nonce());
        let req: PreparedRequest = if header == "Host" {
            base.apply(&hp, &canary)
        } else {
            let mut req = PreparedRequest {
                method: base.method.clone(),
                url: base.url.clone(),
                headers: base.headers.clone(),
                body: base.body.clone(),
            };
            req.headers.push((header.into(), canary.clone()));
            req
        };
        let r = send(&req, false);
        let in_location = header_value(&r.headers, "location").is_some_and(|l| redirect_host(&l).as_deref() == Some(canary.as_str()));
        let in_body = canary_in_url(&r.body, &canary);
        if in_location || in_body {
            let mut f = Finding::new(
                HOST_HEADER_INJECTION,
                if in_location { Confidence::Firm } else { Confidence::Tentative },
                "",
                "",
                &format!(
                    "The server used a {header} value the request supplied to build {}. A back end that \
                     trusts this header to build absolute URLs can be made to point password-reset and \
                     other links at an attacker's host.",
                    if in_location { "a redirect" } else { "a link in the page" }
                ),
            );
            f.point = format!("\"{header}\" header");
            f.payload = canary;
            return vec![f];
        }
    }
    Vec::new()
}

/// A parameter that pollutes a shared object's prototype: after a request carrying a
/// `__proto__` entry with a canary value -- in the query string, and in a JSON body when the
/// request has one -- a fresh request to the same page reflects that value, which it did not
/// before. A successful probe changes the running server for every user, so the engine runs this
/// only at the most thorough intensity.
pub fn prototype_pollution(base: &BaseRequest, send: &mut Sender) -> Vec<Finding> {
    let clean = PreparedRequest {
        method: base.method.clone(),
        url: base.url.clone(),
        headers: base.headers.clone(),
        body: base.body.clone(),
    };
    let marker = crate::insertion::nonce();
    if send(&clean, true).body.contains(&marker) {
        return Vec::new();
    }
    let mut attempts: Vec<(PreparedRequest, String)> = Vec::new();
    // __proto__[<marker>]=<marker>, appended raw so the brackets reach the parser
    let sep = if base.url.contains('?') { '&' } else { '?' };
    let entry = format!("__proto__[{marker}]={marker}");
    attempts.push((PreparedRequest { url: format!("{}{sep}{entry}", base.url), ..clean.clone() }, entry));
    // the same entry merged into a JSON object body
    if base.body_kind() == crate::insertion::BodyKind::Json {
        if let Ok(serde_json::Value::Object(mut map)) = serde_json::from_str::<serde_json::Value>(&base.body) {
            let mut inner = serde_json::Map::new();
            inner.insert(marker.clone(), serde_json::Value::String(marker.clone()));
            map.insert("__proto__".into(), serde_json::Value::Object(inner));
            let body = serde_json::Value::Object(map).to_string();
            let mut req = PreparedRequest { body: body.clone(), ..clean.clone() };
            for (k, v) in req.headers.iter_mut() {
                if k.eq_ignore_ascii_case("content-length") {
                    *v = body.len().to_string();
                }
            }
            attempts.push((req, format!("JSON body {{\"__proto__\":{{\"{marker}\":\"{marker}\"}}}}")));
        }
    }
    for (poisoned, shown) in attempts {
        send(&poisoned, true);
        // a clean request afterwards: if the canary now appears, a shared prototype was polluted
        if send(&clean, true).body.contains(&marker) {
            let mut f = Finding::new(
                PROTOTYPE_POLLUTION,
                Confidence::Tentative,
                "",
                "",
                "After a request carrying a __proto__ entry, a later clean request reflected the value it \
                 set. That suggests request input is merged into a shared object's prototype (prototype \
                 pollution), which can change application behaviour for every request. The value set by \
                 this probe may persist in the server process until it restarts.",
            );
            f.payload = shown;
            return vec![f];
        }
    }
    Vec::new()
}
