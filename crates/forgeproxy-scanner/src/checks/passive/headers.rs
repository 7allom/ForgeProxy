//! Passive checks on transport, framing and caching response headers.

use crate::checks::{header_lines, header_present, PassiveCtx};
use crate::scan::{
    Confidence, Finding, CACHEABLE_HTTPS, CROSS_ORIGIN_ISOLATION, CSP_NOT_ENFORCED, CSP_WEAK,
    FRAMEABLE, HSTS_NOT_ENFORCED, PERMISSIONS_POLICY,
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

/// Extract `<meta http-equiv="Content-Security-Policy" content="...">` policy text if present.
/// `low` must be the ASCII-lowercased view of `body` (e.g. `PassiveCtx::lbody`).
fn meta_csp_content(body: &str, low: &str) -> Option<String> {
    let mut from = 0;
    while let Some(rel) = low[from..].find("<meta") {
        let start = from + rel;
        let end = low[start..].find('>').map(|e| start + e + 1).unwrap_or(body.len());
        let tag = &body[start..end];
        let tag_low = &low[start..end];
        if tag_low.contains("content-security-policy") && !tag_low.contains("report-only") {
            if let Some(c) = tag_low.find("content=") {
                let rest = tag[c + 8..].trim_start();
                let val = match rest.chars().next() {
                    Some(q @ ('"' | '\'')) => rest[1..].split(q).next().unwrap_or(""),
                    _ => rest.split(|ch: char| ch.is_whitespace() || ch == '>').next().unwrap_or(""),
                };
                if !val.trim().is_empty() {
                    return Some(val.trim().to_string());
                }
            }
        }
        from = end;
    }
    None
}

/// Inspect a CSP policy string and return concrete weaknesses found in its directives.
fn analyze_csp_weaknesses(policy: &str) -> Vec<String> {
    let mut directives: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
    for part in policy.split(';') {
        let mut tokens = part.split_whitespace();
        let Some(name) = tokens.next() else { continue };
        let vals: Vec<String> = tokens.map(|t| t.to_ascii_lowercase()).collect();
        directives.entry(name.to_ascii_lowercase()).or_insert(vals);
    }
    let script_vals = directives.get("script-src").or_else(|| directives.get("default-src"));
    let mut issues = Vec::new();
    if let Some(vals) = script_vals {
        let has_nonce_or_hash = vals.iter().any(|v| v.starts_with("'nonce-") || v.starts_with("'sha256-") || v.starts_with("'sha384-") || v.starts_with("'sha512-"));
        let has_strict_dynamic = vals.iter().any(|v| v == "'strict-dynamic'");
        if vals.iter().any(|v| v == "'unsafe-inline'") && !has_nonce_or_hash {
            issues.push("script-src/default-src allows 'unsafe-inline' without a nonce or hash".into());
        }
        if vals.iter().any(|v| v == "'unsafe-eval'") {
            issues.push("script-src/default-src allows 'unsafe-eval'".into());
        }
        if vals.iter().any(|v| v == "*" || v == "http:" || v == "https:") && !has_strict_dynamic {
            issues.push("script-src/default-src uses a wildcard or broad scheme source".into());
        }
        if vals.iter().any(|v| v == "data:") {
            issues.push("script-src/default-src allows data: URIs".into());
        }
    } else {
        issues.push("policy defines neither script-src nor default-src".into());
    }
    if !directives.contains_key("object-src") && !directives.get("default-src").is_some_and(|v| v.iter().any(|t| t == "'none'")) {
        issues.push("missing object-src 'none' directive".into());
    }
    if !directives.contains_key("base-uri") {
        issues.push("missing base-uri directive".into());
    }
    issues
}

/// A response with no enforced Content-Security-Policy, or with weak CSP directives.
pub fn csp(ctx: &PassiveCtx) -> Vec<Finding> {
    if !ctx.is_document() {
        return Vec::new();
    }
    let header_policies: Vec<String> = header_lines(ctx.headers, "content-security-policy")
        .into_iter()
        .filter_map(|l| l.split_once(':').map(|(_, v)| v.trim().to_string()))
        .filter(|v| !v.is_empty())
        .collect();
    let meta_policy = meta_csp_content(ctx.body, &ctx.lbody);
    let report_only = header_present(ctx.headers, "content-security-policy-report-only");

    if header_policies.is_empty() && meta_policy.is_none() {
        let detail = if report_only {
            "Only Content-Security-Policy-Report-Only was set; browsers log violations without \
             enforcing restrictions. Add an enforced Content-Security-Policy header once tested."
        } else {
            "No Content-Security-Policy header was present. A policy limits the damage of \
             cross-site scripting by restricting where scripts may load from."
        };
        return vec![Finding::new(CSP_NOT_ENFORCED, Confidence::Certain, ctx.host, ctx.path, detail)];
    }

    let combined = if !header_policies.is_empty() {
        header_policies.join("; ")
    } else {
        meta_policy.unwrap_or_default()
    };
    let weaknesses = analyze_csp_weaknesses(&combined);
    if !weaknesses.is_empty() {
        let mut f = Finding::new(
            CSP_WEAK,
            Confidence::Firm,
            ctx.host,
            ctx.path,
            &format!(
                "Content-Security-Policy is present but contains weak directives: {}. Tighten script \
                 sources with nonces or hashes and restrict object-src and base-uri.",
                weaknesses.join("; ")
            ),
        );
        f.point = "Content-Security-Policy".into();
        return vec![f];
    }
    Vec::new()
}

/// An HTML document that does not declare a Permissions-Policy header to restrict browser features.
pub fn permissions_policy(ctx: &PassiveCtx) -> Vec<Finding> {
    if !ctx.is_document() {
        return Vec::new();
    }
    if header_present(ctx.headers, "permissions-policy") || header_present(ctx.headers, "feature-policy") {
        return Vec::new();
    }
    vec![Finding::new(
        PERMISSIONS_POLICY,
        Confidence::Certain,
        ctx.host,
        ctx.path,
        "The response did not set a Permissions-Policy header to restrict access to sensitive \
         browser APIs (camera, microphone, geolocation, payment). Set an explicit policy disabling \
         unused features.",
    )]
}

/// An HTML document missing cross-origin isolation headers (COOP / COEP / CORP).
pub fn cross_origin_isolation(ctx: &PassiveCtx) -> Vec<Finding> {
    if !ctx.is_document() {
        return Vec::new();
    }
    let has_coop = header_present(ctx.headers, "cross-origin-opener-policy");
    let has_coep = header_present(ctx.headers, "cross-origin-embedder-policy");
    let has_corp = header_present(ctx.headers, "cross-origin-resource-policy");
    if has_coop && has_coep && has_corp {
        return Vec::new();
    }
    let mut missing = Vec::new();
    if !has_coop {
        missing.push("Cross-Origin-Opener-Policy");
    }
    if !has_coep {
        missing.push("Cross-Origin-Embedder-Policy");
    }
    if !has_corp {
        missing.push("Cross-Origin-Resource-Policy");
    }
    vec![Finding::new(
        CROSS_ORIGIN_ISOLATION,
        Confidence::Certain,
        ctx.host,
        ctx.path,
        &format!(
            "The response does not set full cross-origin isolation headers (missing: {}). Setting \
             COOP, COEP, and CORP helps isolate the browsing context against cross-origin leaks.",
            missing.join(", ")
        ),
    )]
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

/// A cross-origin resource sharing policy that is open to any site, carries duplicate
/// Access-Control-Allow-Origin headers, or shares credentialed responses with a named origin.
pub fn cors(ctx: &PassiveCtx) -> Vec<Finding> {
    let acaos: Vec<String> = header_lines(ctx.headers, "access-control-allow-origin")
        .into_iter()
        .filter_map(|l| l.split_once(':').map(|(_, v)| v.trim().to_string()))
        .filter(|v| !v.is_empty())
        .collect();
    if acaos.is_empty() {
        return Vec::new();
    }
    let credentials = header_value(ctx.headers, "access-control-allow-credentials")
        .map(|v| v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let mut out = Vec::new();
    if acaos.len() > 1 {
        let mut f = Finding::new(
            CORS_PERMISSIVE,
            Confidence::Firm,
            ctx.host,
            ctx.path,
            &format!(
                "Multiple Access-Control-Allow-Origin headers were returned ({}). Duplicate CORS \
                 origin headers indicate proxy/application misconfiguration.",
                acaos.join(", ")
            ),
        );
        f.severity = crate::scan::Severity::Low;
        out.push(f);
    }
    for acao in &acaos {
        if acao.eq_ignore_ascii_case("null") {
            out.push(Finding::new(
                CORS_PERMISSIVE,
                Confidence::Firm,
                ctx.host,
                ctx.path,
                "Access-Control-Allow-Origin is \"null\", which sandboxed frames and local files can claim, \
                 so they can read this response. Name the origins that need access instead.",
            ));
            return out;
        }
        if acao == "*" {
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
            out.push(f);
            return out;
        }
    }
    if credentials {
        out.push(Finding::new(
            CORS_CREDENTIALED_ORIGIN,
            Confidence::Tentative,
            ctx.host,
            ctx.path,
            &format!(
                "The response shares a credentialed body across origins with \"{}\". Confirm the \
                 allowed origin is fixed and trusted, not reflected from the request.",
                acaos[0]
            ),
        ));
    }
    out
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csp_distinguishes_report_only_weak_and_strong_policies() {
        let ro = PassiveCtx::new("a.test", "/", true, "Content-Type: text/html\nContent-Security-Policy-Report-Only: default-src 'self'", "<html></html>");
        let f_ro = csp(&ro);
        assert_eq!(f_ro.len(), 1);
        assert_eq!(f_ro[0].name, CSP_NOT_ENFORCED.1);
        assert!(f_ro[0].detail.contains("Report-Only"));

        let weak = PassiveCtx::new("a.test", "/", true, "Content-Type: text/html\nContent-Security-Policy: default-src 'self' 'unsafe-inline'", "<html></html>");
        let f_weak = csp(&weak);
        assert_eq!(f_weak.len(), 1);
        assert_eq!(f_weak[0].name, CSP_WEAK.1);

        let strong = PassiveCtx::new(
            "a.test",
            "/",
            true,
            "Content-Type: text/html\nContent-Security-Policy: default-src 'none'; script-src 'nonce-abc123'; object-src 'none'; base-uri 'self'",
            "<html></html>",
        );
        assert!(csp(&strong).is_empty(), "strict nonce-based policy passes");
    }

    #[test]
    fn permissions_policy_and_cross_origin_isolation_check_html_documents() {
        let bare = PassiveCtx::new("a.test", "/", true, "Content-Type: text/html", "<html></html>");
        assert_eq!(permissions_policy(&bare).len(), 1);
        assert_eq!(cross_origin_isolation(&bare).len(), 1);

        let full = PassiveCtx::new(
            "a.test",
            "/",
            true,
            "Content-Type: text/html\nPermissions-Policy: camera=()\nCross-Origin-Opener-Policy: same-origin\nCross-Origin-Embedder-Policy: require-corp\nCross-Origin-Resource-Policy: same-origin",
            "<html></html>",
        );
        assert!(permissions_policy(&full).is_empty());
        assert!(cross_origin_isolation(&full).is_empty());
    }
}
