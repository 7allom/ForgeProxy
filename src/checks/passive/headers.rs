//! Passive checks on transport, framing and caching response headers.

use crate::checks::{header_lines, header_present, PassiveCtx};
use crate::scan::{
    Confidence, Finding, CACHEABLE_HTTPS, CSP_NOT_ENFORCED, FRAMEABLE, HSTS_NOT_ENFORCED,
};

/// The shortest HSTS lifetime worth the name: a day. `max-age=0` switches HSTS off, and a few
/// seconds protects nothing.
const MIN_HSTS_AGE: u64 = 86_400;

/// An HTTPS response that does not pin itself to HTTPS with Strict-Transport-Security, or pins
/// itself for too short a time to protect anything.
pub fn hsts(ctx: &PassiveCtx) -> Vec<Finding> {
    if !ctx.secure {
        return Vec::new();
    }
    let detail = match header_value(ctx.headers, "strict-transport-security") {
        None => "The HTTPS response did not set a Strict-Transport-Security header, so a browser may be \
                 downgraded to plain HTTP by a network attacker."
            .to_string(),
        Some(v) => {
            let age = v
                .split(';')
                .filter_map(|d| d.trim().split_once('='))
                .find(|(k, _)| k.trim().eq_ignore_ascii_case("max-age"))
                .and_then(|(_, a)| a.trim().trim_matches('"').parse::<u64>().ok());
            match age {
                Some(a) if a >= MIN_HSTS_AGE => return Vec::new(),
                Some(a) => format!(
                    "The Strict-Transport-Security header sets max-age={a}, which {}. Use a max-age of \
                     at least a year.",
                    if a == 0 { "switches HSTS off" } else { "expires too soon to protect returning visitors" }
                ),
                None => format!("The Strict-Transport-Security header ({v}) has no valid max-age, so browsers ignore it."),
            }
        }
    };
    vec![Finding::new(HSTS_NOT_ENFORCED, Confidence::Certain, ctx.host, ctx.path, &detail)]
}

/// A response with no Content-Security-Policy to limit where scripts load from.
pub fn csp(ctx: &PassiveCtx) -> Vec<Finding> {
    // a policy delivered in the page itself counts as well as one in a header
    let meta_policy = ctx.lbody.contains("http-equiv=\"content-security-policy\"")
        || ctx.lbody.contains("http-equiv='content-security-policy'");
    if ctx.is_document() && !header_present(ctx.headers, "content-security-policy") && !meta_policy {
        return vec![Finding::new(
            CSP_NOT_ENFORCED,
            Confidence::Certain,
            ctx.host,
            ctx.path,
            "No Content-Security-Policy header was present. A policy limits the damage of \
             cross-site scripting by restricting where scripts may load from.",
        )];
    }
    Vec::new()
}

/// A response that may be framed by another site, with neither X-Frame-Options nor a
/// frame-ancestors directive to stop it.
pub fn frameable(ctx: &PassiveCtx) -> Vec<Finding> {
    if !ctx.is_document() {
        return Vec::new();
    }
    let has_frame_ancestors = header_lines(ctx.headers, "content-security-policy")
        .iter()
        .any(|l| l.to_ascii_lowercase().contains("frame-ancestors"));
    // only DENY and SAMEORIGIN are honoured: ALLOW-FROM is obsolete and ignored by current
    // browsers, and anything else is invalid
    let xfo_ok = header_value(ctx.headers, "x-frame-options").is_some_and(|v| {
        let v = v.trim().to_ascii_lowercase();
        v == "deny" || v == "sameorigin"
    });
    if !(xfo_ok || has_frame_ancestors) {
        return vec![Finding::new(
            FRAMEABLE,
            Confidence::Firm,
            ctx.host,
            ctx.path,
            "The response can be shown inside a frame on another site, so it may be open to \
             clickjacking unless framing is restricted.",
        )];
    }
    Vec::new()
}

/// An HTTPS response that caches may keep because Cache-Control: no-store was not set. Only
/// responses that look user-specific count -- a document or API answer that sets a cookie, or
/// is not marked public -- since caching a public stylesheet or image is the point of caching.
pub fn cacheable_https(ctx: &PassiveCtx) -> Vec<Finding> {
    if ctx.secure {
        let cc = header_lines(ctx.headers, "cache-control").join(" ").to_ascii_lowercase();
        let ct = header_value(ctx.headers, "content-type").unwrap_or_default().to_ascii_lowercase();
        let dynamic = ctx.is_document() || ct.contains("json") || ct.contains("xml");
        let sets_cookie = header_present(ctx.headers, "set-cookie");
        let kept_private = cc.contains("no-store") || (cc.contains("private") && !sets_cookie);
        if !kept_private && !cc.contains("public") && (dynamic || sets_cookie) {
            return vec![Finding::new(
                CACHEABLE_HTTPS,
                Confidence::Certain,
                ctx.host,
                ctx.path,
                "The HTTPS response may be kept by caches because Cache-Control: no-store was not \
                 set, so sensitive content could be left on disk.",
            )];
        }
    }
    Vec::new()
}

use crate::checks::{has_version_number, header_value};
use crate::scan::{
    CONTENT_TYPE_OPTIONS, CORS_CREDENTIALED_ORIGIN, CORS_PERMISSIVE, REFERRER_POLICY, VERSION_BANNER,
};

/// A response that does not pin its declared content type, so a browser may sniff a different
/// one and, for example, run an uploaded file as script.
pub fn content_type_options(ctx: &PassiveCtx) -> Vec<Finding> {
    match header_value(ctx.headers, "x-content-type-options") {
        Some(v) if v.eq_ignore_ascii_case("nosniff") => Vec::new(),
        _ => vec![Finding::new(
            CONTENT_TYPE_OPTIONS,
            Confidence::Certain,
            ctx.host,
            ctx.path,
            "The response did not send X-Content-Type-Options: nosniff, so a browser may ignore the \
             declared type and sniff another, which can turn a benign file into executable script.",
        )],
    }
}

/// A cross-origin resource sharing policy that is open to any site, or that shares credentialed
/// responses with a named origin.
pub fn cors(ctx: &PassiveCtx) -> Vec<Finding> {
    let Some(acao) = header_value(ctx.headers, "access-control-allow-origin") else {
        return Vec::new();
    };
    let credentials = header_value(ctx.headers, "access-control-allow-credentials")
        .map(|v| v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let acao = acao.trim();
    if acao.eq_ignore_ascii_case("null") {
        return vec![Finding::new(
            CORS_PERMISSIVE,
            Confidence::Firm,
            ctx.host,
            ctx.path,
            "Access-Control-Allow-Origin is \"null\", which sandboxed frames and local files can claim, \
             so they can read this response. Name the origins that need access instead.",
        )];
    }
    if acao == "*" {
        // browsers never send credentials to a wildcard, so this only exposes what is public
        // anyway -- worth knowing about, not a vulnerability on its own
        let mut f = Finding::new(
            CORS_PERMISSIVE,
            Confidence::Firm,
            ctx.host,
            ctx.path,
            "Access-Control-Allow-Origin is open to any site, so a page on another origin can read \
             this response. Browsers send no credentials with a wildcard, so this matters only if the \
             response holds data that is not meant to be public (for example on an internal network).",
        );
        f.severity = crate::scan::Severity::Info;
        return vec![f];
    }
    if credentials {
        return vec![Finding::new(
            CORS_CREDENTIALED_ORIGIN,
            Confidence::Tentative,
            ctx.host,
            ctx.path,
            "The response shares a credentialed body across origins with a named origin. Confirm the \
             allowed origin is fixed and trusted, not reflected from the request.",
        )];
    }
    Vec::new()
}

/// A response with no Referrer-Policy, so the full URL (which may hold identifiers) can leak to
/// other sites in the Referer header.
pub fn referrer_policy(ctx: &PassiveCtx) -> Vec<Finding> {
    let meta = ctx.lbody.contains("name=\"referrer\"") || ctx.lbody.contains("name='referrer'");
    if ctx.is_document() && header_value(ctx.headers, "referrer-policy").is_none() && !meta {
        return vec![Finding::new(
            REFERRER_POLICY,
            Confidence::Firm,
            ctx.host,
            ctx.path,
            "No Referrer-Policy was set. Current browsers default to sending only the origin to other \
             sites, but older ones send the full URL in the Referer header, leaking anything it \
             contains. Set an explicit policy such as strict-origin-when-cross-origin.",
        )];
    }
    Vec::new()
}

/// A Server or framework header that names a software version, which helps an attacker match
/// the target to known weaknesses.
pub fn version_banner(ctx: &PassiveCtx) -> Vec<Finding> {
    for name in ["server", "x-powered-by", "x-aspnet-version", "x-runtime"] {
        if let Some(v) = header_value(ctx.headers, name) {
            if has_version_number(&v) {
                return vec![Finding::new(
                    VERSION_BANNER,
                    Confidence::Firm,
                    ctx.host,
                    ctx.path,
                    &format!(
                        "A response header named a software version ({name}: {v}). Removing version numbers \
                         from banners makes it harder to match the server to published weaknesses."
                    ),
                )];
            }
        }
    }
    Vec::new()
}
