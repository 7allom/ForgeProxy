//! Passive checks on the flags carried by Set-Cookie headers.

use crate::checks::{header_lines, PassiveCtx};
use crate::scan::{
    Confidence, Finding, COOKIE_BROAD_SCOPE, COOKIE_NO_HTTPONLY, COOKIE_PREFIX_INVALID,
    TLS_COOKIE_NO_SECURE,
};

/// Attribute tokens after the first `;` of a `Set-Cookie` header (lowercased, trimmed).
fn cookie_attrs(line: &str) -> Vec<String> {
    let val = line.split_once(':').map(|(_, v)| v).unwrap_or(line);
    val.split(';').skip(1).map(|a| a.trim().to_ascii_lowercase()).collect()
}

/// The cookie's name: the part of its first `name=value` pair before the `=`.
fn cookie_name(line: &str) -> String {
    let val = line.split_once(':').map(|(_, v)| v).unwrap_or(line);
    val.split(';').next().unwrap_or("").split('=').next().unwrap_or("").trim().to_string()
}

/// Whether a cookie looks like it carries a session or credential: a name that says so, or a
/// long value with the randomness of a token. Preference, consent and CSRF double-submit cookies
/// are meant to be read by scripts and do not need HttpOnly.
fn looks_like_session(line: &str) -> bool {
    let name = cookie_name(line).to_ascii_lowercase();
    const HINTS: [&str; 9] = ["sess", "sid", "auth", "token", "jwt", "login", "remember", "credential", "identity"];
    if name.contains("csrf") || name.contains("xsrf") {
        return false;
    }
    if HINTS.iter().any(|h| name.contains(h)) {
        return true;
    }
    let val = line.split_once(':').map(|(_, v)| v).unwrap_or(line);
    let value = val.split(';').next().unwrap_or("").split_once('=').map(|(_, v)| v.trim()).unwrap_or("");
    value.len() >= 20 && crate::checks::entropy(value) >= 3.5
}

/// Each Set-Cookie line is checked for the Secure flag (over HTTPS) and the HttpOnly flag, in
/// that order, so a cookie missing both raises both findings. Each finding names its cookie, so
/// two cookies with the same fault stay two findings.
pub fn cookie_flags(ctx: &PassiveCtx) -> Vec<Finding> {
    let mut out = Vec::new();
    for cookie in header_lines(ctx.headers, "set-cookie") {
        let attrs = cookie_attrs(cookie);
        let name = cookie_name(cookie);
        let has_secure = attrs.iter().any(|a| a == "secure");
        let has_httponly = attrs.iter().any(|a| a == "httponly");
        if ctx.secure && !has_secure {
            let mut f = Finding::new(
                TLS_COOKIE_NO_SECURE,
                Confidence::Firm,
                ctx.host,
                ctx.path,
                &format!(
                    "The cookie \"{name}\" was set over HTTPS without the Secure flag, so it may also be sent \
                     over an unencrypted connection."
                ),
            );
            f.point = format!("cookie \"{name}\"");
            out.push(f);
        }
        if !has_httponly {
            let session = looks_like_session(cookie);
            let mut f = Finding::new(
                COOKIE_NO_HTTPONLY,
                if session { Confidence::Firm } else { Confidence::Tentative },
                ctx.host,
                ctx.path,
                &format!(
                    "The cookie \"{name}\" was set without the HttpOnly flag, so page scripts can read it, which \
                     makes it easier to steal through cross-site scripting.{}",
                    if session { "" } else { " It does not look like a session cookie; if scripts are meant to read it, this is expected." }
                ),
            );
            if !session {
                f.severity = crate::scan::Severity::Info;
            }
            f.point = format!("cookie \"{name}\"");
            out.push(f);
        }
    }
    out
}

/// A cookie set without a SameSite attribute, so a browser's default may still attach it to
/// cross-site requests, which helps cross-site request forgery.
pub fn cookie_samesite(ctx: &PassiveCtx) -> Vec<crate::scan::Finding> {
    let mut out = Vec::new();
    for cookie in crate::checks::header_lines(ctx.headers, "set-cookie") {
        let attrs = cookie_attrs(cookie);
        let has_samesite = attrs.iter().any(|a| a == "samesite" || a.starts_with("samesite="));
        if !has_samesite {
            let name = cookie_name(cookie);
            let mut f = crate::scan::Finding::new(
                crate::scan::COOKIE_NO_SAMESITE,
                crate::scan::Confidence::Firm,
                ctx.host,
                ctx.path,
                &format!(
                    "The cookie \"{name}\" was set without a SameSite attribute. Setting SameSite=Lax or Strict \
                     stops the cookie riding along on cross-site requests, which blunts cross-site request forgery."
                ),
            );
            f.point = format!("cookie \"{name}\"");
            out.push(f);
        }
    }
    out
}

/// Check cookie naming prefix invariants (`__Host-`, `__Secure-`) and overly broad `Domain=`
/// scoping that exposes cookies to sibling subdomains.
pub fn cookie_prefixes_and_scope(ctx: &PassiveCtx) -> Vec<Finding> {
    let mut out = Vec::new();
    let req_host = ctx.host.split(':').next().unwrap_or(ctx.host).trim_end_matches('.').to_ascii_lowercase();
    for cookie in header_lines(ctx.headers, "set-cookie") {
        let attrs = cookie_attrs(cookie);
        let name = cookie_name(cookie);
        let has_secure = attrs.iter().any(|a| a == "secure");
        let domain = attrs.iter().find_map(|a| a.strip_prefix("domain=")).map(|d| d.trim().trim_start_matches('.').to_string());
        let path = attrs.iter().find_map(|a| a.strip_prefix("path=")).map(|p| p.trim().to_string());

        if name.starts_with("__Host-") {
            let mut missing = Vec::new();
            if !has_secure {
                missing.push("Secure");
            }
            if path.as_deref() != Some("/") {
                missing.push("Path=/");
            }
            if domain.is_some() {
                missing.push("no Domain attribute");
            }
            if !missing.is_empty() {
                let mut f = Finding::new(
                    COOKIE_PREFIX_INVALID,
                    Confidence::Certain,
                    ctx.host,
                    ctx.path,
                    &format!(
                        "The cookie \"{name}\" uses the __Host- prefix without satisfying RFC 6265bis \
                         requirements ({}). Browsers reject malformed __Host- cookies.",
                        missing.join(", ")
                    ),
                );
                f.point = format!("cookie \"{name}\"");
                out.push(f);
            }
        } else if name.starts_with("__Secure-") && !has_secure {
            let mut f = Finding::new(
                COOKIE_PREFIX_INVALID,
                Confidence::Certain,
                ctx.host,
                ctx.path,
                &format!(
                    "The cookie \"{name}\" uses the __Secure- prefix without the Secure attribute. \
                     Browsers reject __Secure- cookies that omit Secure."
                ),
            );
            f.point = format!("cookie \"{name}\"");
            out.push(f);
        }

        if let Some(ref dom) = domain {
            // A cookie whose Domain is a parent domain strictly shorter than the host (e.g.
            // `example.com` set from `app.example.com`) is sent to every sibling subdomain.
            if !dom.is_empty() && !req_host.is_empty() && req_host != *dom && req_host.ends_with(&format!(".{dom}")) {
                let mut f = Finding::new(
                    COOKIE_BROAD_SCOPE,
                    Confidence::Firm,
                    ctx.host,
                    ctx.path,
                    &format!(
                        "The cookie \"{name}\" sets Domain={dom}, wider than the serving host {req_host}. \
                         Every subdomain under {dom} receives this cookie; omit Domain to host-lock it."
                    ),
                );
                f.point = format!("cookie \"{name}\"");
                out.push(f);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_cookies_are_told_from_script_readable_ones() {
        assert!(looks_like_session("Set-Cookie: PHPSESSID=abc"));
        assert!(looks_like_session("Set-Cookie: x=Zq8vN2mPa7Lr4tY9wB1cK6hJ"));
        assert!(!looks_like_session("Set-Cookie: XSRF-TOKEN=Zq8vN2mPa7Lr4tY9wB1cK6hJ"));
        assert!(!looks_like_session("Set-Cookie: theme=dark"));
    }

    #[test]
    fn each_cookie_is_its_own_finding() {
        let ctx = PassiveCtx::new("a.test", "/", true, "Set-Cookie: a=1\nSet-Cookie: b=2", "");
        let f = cookie_flags(&ctx);
        let points: Vec<&str> = f.iter().map(|f| f.point.as_str()).collect();
        assert!(points.contains(&"cookie \"a\"") && points.contains(&"cookie \"b\""), "{points:?}");
    }

    #[test]
    fn cookie_prefixes_and_broad_domain_are_checked() {
        let bad = PassiveCtx::new(
            "app.example.com",
            "/",
            true,
            "Set-Cookie: __Host-sid=1; Path=/app; Domain=example.com\nSet-Cookie: __Secure-tok=2",
            "",
        );
        let f = cookie_prefixes_and_scope(&bad);
        assert!(f.iter().any(|x| x.name == COOKIE_PREFIX_INVALID.1 && x.point.contains("__Host-sid")));
        assert!(f.iter().any(|x| x.name == COOKIE_PREFIX_INVALID.1 && x.point.contains("__Secure-tok")));
        assert!(f.iter().any(|x| x.name == COOKIE_BROAD_SCOPE.1 && x.point.contains("__Host-sid")));

        let good = PassiveCtx::new("app.example.com", "/", true, "Set-Cookie: __Host-sid=1; Secure; Path=/", "");
        assert!(cookie_prefixes_and_scope(&good).is_empty());
    }
}
