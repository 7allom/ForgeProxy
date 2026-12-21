//! Passive checks for information left in a response body: directory listings, password
//! fields, and disclosed email addresses or private IP addresses.

use crate::checks::PassiveCtx;
use crate::scan::{
    Confidence, Finding, CLEARTEXT_PASSWORD, DIRECTORY_LISTING, EMAIL_DISCLOSED,
    PASSWORD_AUTOCOMPLETE, PRIVATE_IP_DISCLOSED,
};

/// A body that reads like an automatic directory index.
pub fn directory_listing(ctx: &PassiveCtx) -> Vec<Finding> {
    // the phrase has to be the page's title or heading, as server-generated indexes put it; the
    // same words in an article or a link text are not an index
    let titled = ["<title>index of /", "<h1>index of /", "<title>directory listing for /", "<h1>directory listing for /"]
        .iter()
        .any(|m| ctx.lbody.contains(m));
    if titled {
        return vec![Finding::new(
            DIRECTORY_LISTING,
            Confidence::Firm,
            ctx.host,
            ctx.path,
            "The response looks like an automatic directory listing, which can reveal files that \
             were not meant to be public.",
        )];
    }
    Vec::new()
}

/// A password field that lets the browser store the value, or that is served over plain HTTP so
/// the value would travel unencrypted. Both are reported for one field when both apply, in that
/// order.
pub fn password_fields(ctx: &PassiveCtx) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut has_password = false;
    let mut any_autocomplete_enabled = false;
    let low = &ctx.lbody;
    let mut i = 0;
    while i < low.len() {
        let Some(rel) = low[i..].find("<input") else { break };
        let start = i + rel;
        let end = low[start..].find('>').map(|e| start + e + 1).unwrap_or(low.len());
        let tag = &low[start..end];
        i = end;
        let is_pw = tag.contains("type=\"password\"")
            || tag.contains("type='password'")
            || tag.contains("type=password ")
            || tag.contains("type=password>")
            || tag.contains("type=password/");
        if is_pw {
            has_password = true;
            let ac_off = tag.contains("autocomplete=\"off\"")
                || tag.contains("autocomplete='off'")
                || tag.contains("autocomplete=off")
                || tag.contains("autocomplete=\"new-password\"")
                || tag.contains("autocomplete='new-password'");
            if !ac_off {
                any_autocomplete_enabled = true;
            }
        }
    }
    if has_password {
        // `autocomplete="off"` on the form covers the fields inside it
        let form_off = ctx.lbody.contains("<form") && (ctx.lbody.contains("autocomplete=\"off\"") || ctx.lbody.contains("autocomplete='off'"));
        if any_autocomplete_enabled && !form_off {
            out.push(Finding::new(
                PASSWORD_AUTOCOMPLETE,
                Confidence::Certain,
                ctx.host,
                ctx.path,
                "A password box did not turn off autocomplete, so the browser may store the value.",
            ));
        }
        // the password travels wherever the form submits it, which is not always where the page
        // came from: judge each password form by its own action
        let page = format!("{}://{}{}", if ctx.secure { "https" } else { "http" }, ctx.host, ctx.path);
        let forms: Vec<_> = crate::crawler::parse_forms(&page, ctx.body).into_iter().filter(|f| f.has_password()).collect();
        let detail = match forms.iter().find(|f| f.action.to_ascii_lowercase().starts_with("http://")) {
            Some(form) => Some(format!(
                "A form with a password box submits to {} over plain HTTP, so the password would be sent \
                 unencrypted.",
                form.action
            )),
            // a password box outside any form is sent by script, from a page that itself came
            // over plain HTTP and can be rewritten in transit
            None if forms.is_empty() && !ctx.secure => Some(
                "A page served over plain HTTP contains a password box, so the password can be read or the \
                 page altered in transit."
                    .to_string(),
            ),
            None => None,
        };
        if let Some(detail) = detail {
            out.push(Finding::new(CLEARTEXT_PASSWORD, Confidence::Certain, ctx.host, ctx.path, &detail));
        }
    }
    out
}

/// Email addresses disclosed in the body.
pub fn email_disclosed(ctx: &PassiveCtx) -> Vec<Finding> {
    let found = emails(ctx.body);
    if !found.is_empty() {
        return vec![Finding::new(
            EMAIL_DISCLOSED,
            Confidence::Firm,
            ctx.host,
            ctx.path,
            &format!(
                "The response contained email addresses ({}), which can help an attacker with phishing or \
                 password guessing.",
                found.join(", ")
            ),
        )];
    }
    Vec::new()
}

/// A private (RFC 1918), link-local or carrier-grade NAT IP address disclosed in the body.
pub fn private_ip_disclosed(ctx: &PassiveCtx) -> Vec<Finding> {
    let found = private_ips(ctx.body);
    if !found.is_empty() {
        return vec![Finding::new(
            PRIVATE_IP_DISCLOSED,
            Confidence::Firm,
            ctx.host,
            ctx.path,
            &format!("The response mentioned internal IP addresses ({}), which leaks network layout.", found.join(", ")),
        )];
    }
    Vec::new()
}

/// File extensions that follow an `@` in asset names (`logo@2x.png`) and package specifiers,
/// and so are never an email address's top-level domain.
const NOT_TLDS: [&str; 16] = ["png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "js", "mjs", "css", "map", "json", "html", "php", "txt", "woff"];

/// The distinct email addresses in `s` (at most five): a local part, then a domain of dotted
/// labels ending in an alphabetic top-level domain that is not a file extension. Retina asset
/// names (`logo@2x.png`) and versioned package specifiers (`name@1.2.3`) do not qualify.
fn emails(s: &str) -> Vec<String> {
    let Some(re) = crate::regex_cache::get(r"(?i)\b[a-z0-9][a-z0-9._%+-]*@(?:[a-z0-9-]+\.)+([a-z]{2,24})\b") else { return Vec::new() };
    let mut out: Vec<String> = Vec::new();
    for c in re.captures_iter(s) {
        let tld = c.get(1).map_or("", |m| m.as_str()).to_ascii_lowercase();
        let addr = c.get(0).map_or("", |m| m.as_str()).to_ascii_lowercase();
        if NOT_TLDS.contains(&tld.as_str()) || out.contains(&addr) {
            continue;
        }
        out.push(addr);
        if out.len() == 5 {
            break;
        }
    }
    out
}

/// The distinct internal IPv4 addresses in `s` (at most five): RFC 1918, link-local and
/// carrier-grade NAT. A dotted run longer than four parts (a version number) is not an address.
fn private_ips(s: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for tok in s.split(|c: char| !(c.is_ascii_digit() || c == '.')) {
        let tok = tok.trim_matches('.');
        let parts: Vec<&str> = tok.split('.').collect();
        if parts.len() != 4 || !parts.iter().all(|p| !p.is_empty() && p.len() <= 3 && p.parse::<u8>().is_ok()) {
            continue;
        }
        let a: u8 = parts[0].parse().unwrap_or(0);
        let b: u8 = parts[1].parse().unwrap_or(0);
        let internal = a == 10
            || (a == 192 && b == 168)
            || (a == 172 && (16..=31).contains(&b))
            || (a == 169 && b == 254)
            || (a == 100 && (64..=127).contains(&b));
        if internal && !out.iter().any(|x| x == tok) {
            out.push(tok.to_string());
            if out.len() == 5 {
                break;
            }
        }
    }
    out
}

use crate::scan::{
    JWT_UNPROTECTED, JWT_UNSIGNED, SECRET_IN_RESPONSE, SOURCE_MAP_EXPOSED, STACK_TRACE, TOKEN_IN_URL,
};

/// Parameter names that should never travel in a URL, where they are logged and leak in Referer.
const SENSITIVE_PARAMS: &[&str] = &[
    "token", "access_token", "id_token", "refresh_token", "apikey", "api_key", "session",
    "sessionid", "sid", "password", "passwd", "pwd", "secret", "otp",
];

/// A sensitive-looking parameter carried in the query string rather than the body or a header.
pub fn token_in_url(ctx: &PassiveCtx) -> Vec<Finding> {
    let Some((_, query)) = ctx.path.split_once('?') else { return Vec::new() };
    let query = query.split('#').next().unwrap_or(query);
    for pair in query.split('&') {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        if !value.is_empty() && SENSITIVE_PARAMS.contains(&name.to_ascii_lowercase().as_str()) {
            let mut f = Finding::new(
                TOKEN_IN_URL,
                Confidence::Firm,
                ctx.host,
                ctx.path,
                &format!(
                    "Sensitive query parameter \"{name}\" was carried in the URL query string, where \
                     servers and proxies log it and it leaks to other sites in the Referer header. \
                     Send such values in the request body or a header instead."
                ),
            );
            f.point = format!("query parameter \"{name}\"");
            return vec![f];
        }
    }
    Vec::new()
}

/// Candidate JSON Web Tokens in a block of text: runs that start `eyJ` (the Base64URL of `{"`),
/// which every JWT header begins with, kept whole through their dot-separated segments.
fn find_jwts(text: &str) -> Vec<&str> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(rel) = text[i..].find("eyJ") {
        let start = i + rel;
        let mut end = start;
        while end < bytes.len() {
            let c = bytes[end];
            if c.is_ascii_alphanumeric() || c == b'-' || c == b'_' || c == b'.' {
                end += 1;
            } else {
                break;
            }
        }
        out.push(&text[start..end]);
        i = end.max(start + 1);
    }
    out
}

/// A web token whose header says it is unsigned (`alg: none`) or that carries an empty signature,
/// found in the body or a Set-Cookie value -- a token a server accepting it would trust without
/// verifying who issued it.
pub fn jwt_weakness(ctx: &PassiveCtx) -> Vec<Finding> {
    let cookies = crate::checks::header_lines(ctx.headers, "set-cookie");
    let tokens = find_jwts(ctx.body)
        .into_iter()
        .chain(cookies.iter().flat_map(|line| find_jwts(line)));
    let mut out = Vec::new();
    let (mut unsigned, mut unprotected) = (false, false);
    for tok in tokens {
        let parts: Vec<&str> = tok.split('.').collect();
        if parts.len() < 2 {
            continue;
        }
        let Some(raw) = crate::codec::base64url_decode(parts[0]) else { continue };
        let Ok(hdr) = serde_json::from_slice::<serde_json::Value>(&raw) else { continue };
        let alg = hdr.get("alg").and_then(|a| a.as_str()).unwrap_or_default();
        if alg.eq_ignore_ascii_case("none") {
            if !unsigned {
                unsigned = true;
                out.push(Finding::new(
                    JWT_UNSIGNED,
                    Confidence::Firm,
                    ctx.host,
                    ctx.path,
                    "The response handed out a web token declaring alg: none (no signature). If the server also \
                     accepts such tokens back, it trusts their contents without checking who issued them; \
                     check by sending a modified token.",
                ));
            }
        } else if parts.len() == 3 && parts[2].is_empty() && !unprotected {
            unprotected = true;
            out.push(Finding::new(
                JWT_UNPROTECTED,
                Confidence::Firm,
                ctx.host,
                ctx.path,
                "A web token names a signature algorithm but carries no signature. Its contents are not \
                 protected against tampering.",
            ));
        }
    }
    out
}

fn redact_secret(raw: &str) -> String {
    if raw.len() >= 8 && raw.is_char_boundary(4) && raw.is_char_boundary(raw.len() - 2) {
        format!("{}…{}", &raw[..4], &raw[raw.len() - 2..])
    } else {
        "***".into()
    }
}

fn extract_line_snippet(body: &str, byte_pos: usize, max_chars: usize) -> String {
    let pos = byte_pos.min(body.len());
    let pos = body.floor_char_boundary(pos);
    let line_start = body[..pos].rfind('\n').map_or(0, |i| i + 1);
    let line_end = body[pos..].find(['\r', '\n']).map_or(body.len(), |i| pos + i);
    let line = body[line_start..line_end].trim();
    if line.chars().count() <= max_chars {
        line.to_string()
    } else {
        let prefix: String = line.chars().take(max_chars).collect();
        format!("{prefix}…")
    }
}

/// A credential left in a response: a PEM private-key block, or a secret-named field assigned a
/// long, non-placeholder value.
pub fn secret_in_response(ctx: &PassiveCtx) -> Vec<Finding> {
    if ctx.lbody.contains("-----begin") && ctx.lbody.contains("private key-----") {
        let header = ctx
            .lbody
            .find("-----begin")
            .filter(|&p| ctx.body.is_char_boundary(p))
            .map(|p| extract_line_snippet(ctx.body, p, 80))
            .unwrap_or_else(|| "-----BEGIN ... PRIVATE KEY-----".into());
        let mut f = Finding::new(
            SECRET_IN_RESPONSE,
            Confidence::Firm,
            ctx.host,
            ctx.path,
            &format!(
                "A PEM private-key block ({header}) was present in the response. A private key must \
                 never be served to clients; rotate it and remove it from the response."
            ),
        );
        f.point = "PEM private key".to_string();
        return vec![f];
    }
    let pattern = r#"(password|passwd|secret|api[_-]?key|access[_-]?key|client[_-]?secret|private[_-]?key)["']?\s*[:=]\s*["']([A-Za-z0-9+/_\-]{16,})["']"#;
    if let Some(re) = crate::regex_cache::get_with(pattern, true) {
        for caps in re.captures_iter(ctx.body) {
            let field_name = caps.get(1).map(|m| m.as_str()).unwrap_or_default();
            let raw = caps.get(2).map(|m| m.as_str()).unwrap_or_default();
            let value = raw.to_ascii_lowercase();
            let placeholder = ["example", "changeme", "your", "xxxx", "placeholder", "redacted", "dummy", "test", "none", "null"]
                .iter()
                .any(|p| value.contains(p));
            // a real key is random: it mixes letters with digits and has high entropy, where a
            // label or a message key ("PasswordRequiredMessage") is a readable word run
            let mixed = raw.bytes().any(|b| b.is_ascii_digit()) && raw.bytes().any(|b| b.is_ascii_alphabetic());
            if !placeholder && mixed && crate::checks::entropy(raw) >= 3.5 {
                let redacted = redact_secret(raw);
                let mut f = Finding::new(
                    SECRET_IN_RESPONSE,
                    Confidence::Tentative,
                    ctx.host,
                    ctx.path,
                    &format!(
                        "Secret-named field \"{field_name}\" in the response was assigned a long, \
                         credential-shaped value ({redacted}). If it is a real key or password, move it \
                         server-side and rotate it."
                    ),
                );
                f.point = format!("response field \"{field_name}\"");
                return vec![f];
            }
        }
    }
    Vec::new()
}

/// A reference to a JavaScript source map, which can hand an attacker the original source.
pub fn source_map(ctx: &PassiveCtx) -> Vec<Finding> {
    if ctx.lbody.contains("sourcemappingurl=") {
        return vec![Finding::new(
            SOURCE_MAP_EXPOSED,
            Confidence::Firm,
            ctx.host,
            ctx.path,
            "The response referenced a source map. If the .map file is reachable it reveals the original, \
             unminified source; do not ship source maps to production clients.",
        )];
    }
    Vec::new()
}

/// A stack trace or debug error in the body, which leaks internal paths, versions and logic.
// Brand-neutral markers of a stack trace or debug error, naming no language or framework.
const TRACE_SIGNATURES: &[&str] = &[
    "traceback (most recent call last)",
    "exception in thread \"",
    "stack trace:",
    "nullreferenceexception",
    "fatal error: uncaught",
    "unhandled exception at",
];

pub fn stack_trace(ctx: &PassiveCtx) -> Vec<Finding> {
    // a call frame: "at name (file:line)" or "at pkg.Class.method(File.ext:line)" at the start
    // of an indented line -- not merely a line that begins with the word "at"
    let sig_pos = TRACE_SIGNATURES
        .iter()
        .filter_map(|s| ctx.lbody.find(s).filter(|&p| ctx.body.is_char_boundary(p)))
        .min();
    let frame_pos = crate::regex_cache::get(r"(?m)^\s+at [\w$.<>/]+ ?\(?[^\s()]*:\d+")
        .and_then(|re| re.find(ctx.body))
        .map(|m| {
            let matched = m.as_str();
            let lead = matched.len() - matched.trim_start().len();
            m.start() + lead
        });
    if let Some(pos) = sig_pos.or(frame_pos) {
        let snippet = extract_line_snippet(ctx.body, pos, 120);
        return vec![Finding::new(
            STACK_TRACE,
            Confidence::Firm,
            ctx.host,
            ctx.path,
            &format!(
                "The response contained a stack trace or debug error message (`{snippet}`), which leaks \
                 internal file paths, software versions and application logic. Return a generic error \
                 page instead."
            ),
        )];
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asset_names_and_package_versions_are_not_emails() {
        assert!(emails("<img src=logo@2x.png> react@18.2.0 @babel/core").is_empty());
        assert_eq!(emails("write to Ops.Team@corp.example.com"), vec!["ops.team@corp.example.com"]);
    }

    #[test]
    fn version_numbers_are_not_internal_addresses() {
        assert!(private_ips("version 10.2.0.0.1 and 8.8.8.8").is_empty());
        assert_eq!(private_ips("upstream 10.0.0.5 and 169.254.169.254"), vec!["10.0.0.5", "169.254.169.254"]);
    }

    #[test]
    fn prose_starting_with_at_is_not_a_stack_trace() {
        let prose = PassiveCtx::new("a.test", "/", true, "", "<p>\n    at the end of the day</p>");
        assert!(stack_trace(&prose).is_empty());
        let js = PassiveCtx::new("a.test", "/", true, "", "Error: x\n    at render (app.js:10:5)");
        let js_findings = stack_trace(&js);
        assert_eq!(js_findings.len(), 1);
        assert!(js_findings[0].detail.contains("at render (app.js:10:5)"), "{}", js_findings[0].detail);

        let py = PassiveCtx::new("a.test", "/", true, "", "Traceback (most recent call last):\n  File \"srv.py\", line 3");
        let py_findings = stack_trace(&py);
        assert_eq!(py_findings.len(), 1);
        assert!(py_findings[0].detail.contains("Traceback (most recent call last):"), "{}", py_findings[0].detail);
    }

    #[test]
    fn a_message_key_is_not_a_secret() {
        let label = PassiveCtx::new("a.test", "/", true, "", r#"{"password":"PasswordRequiredMessage"}"#);
        assert!(secret_in_response(&label).is_empty());
        let raw_secret = "sk7Qz9Lm2Xv4Rt8Wn3Pb6Yc1";
        let body = format!(r#"{{"api_key":"{raw_secret}"}}"#);
        let key = PassiveCtx::new("a.test", "/", true, "", &body);
        let fs = secret_in_response(&key);
        assert_eq!(fs.len(), 1);
        assert_eq!(fs[0].point, "response field \"api_key\"");
        assert!(fs[0].detail.contains("api_key"), "{}", fs[0].detail);
        assert!(fs[0].detail.contains("sk7Q…c1"), "{}", fs[0].detail);
        assert!(!fs[0].detail.contains(raw_secret), "full secret must not be repeated in detail");

        let pem = PassiveCtx::new("a.test", "/", true, "", "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA");
        let pem_fs = secret_in_response(&pem);
        assert_eq!(pem_fs.len(), 1);
        assert_eq!(pem_fs[0].point, "PEM private key");
        assert!(pem_fs[0].detail.contains("-----BEGIN RSA PRIVATE KEY-----"), "{}", pem_fs[0].detail);
    }

    #[test]
    fn token_in_url_names_matched_parameter() {
        let ctx = PassiveCtx::new("a.test", "/cb?next=/home&access_token=secret999&v=1", true, "", "ok");
        let fs = token_in_url(&ctx);
        assert_eq!(fs.len(), 1);
        assert_eq!(fs[0].point, "query parameter \"access_token\"");
        assert!(fs[0].detail.contains("access_token"), "{}", fs[0].detail);
        assert!(!fs[0].detail.contains("secret999"), "token value should not leak into detail");
    }

    #[test]
    fn jwt_weakness_scans_body_and_set_cookie_without_body_clone() {
        // alg:none header = eyJhbGciOiJub25lIn0
        let body_ctx = PassiveCtx::new("a.test", "/", true, "", "token=eyJhbGciOiJub25lIn0.e30.");
        assert!(jwt_weakness(&body_ctx).iter().any(|f| f.cwe == JWT_UNSIGNED.0));
        let cookie_ctx = PassiveCtx::new(
            "a.test",
            "/",
            true,
            "Set-Cookie: sid=eyJhbGciOiJub25lIn0.e30.",
            "ok",
        );
        assert!(jwt_weakness(&cookie_ctx).iter().any(|f| f.cwe == JWT_UNSIGNED.0));
    }

    #[test]
    fn a_page_over_http_posting_to_https_is_not_cleartext() {
        let body = r#"<form action="https://a.test/login" method=post><input type=password name=p></form>"#;
        let ctx = PassiveCtx::new("a.test", "/", false, "", body);
        assert!(!password_fields(&ctx).iter().any(|f| f.cwe == CLEARTEXT_PASSWORD.0));
        let ctx = PassiveCtx::new("a.test", "/", false, "", r#"<form method=post><input type=password name=p></form>"#);
        assert!(password_fields(&ctx).iter().any(|f| f.cwe == CLEARTEXT_PASSWORD.0));
    }
}
