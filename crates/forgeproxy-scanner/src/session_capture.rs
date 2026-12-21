//! Session artifact extraction from HTTP history, multi-request Login Macro synthesis,
//! and OAuth2 token macro presets.

use crate::auth::{AuthScheme, PlatformAuthRule};
use crate::insertion::BaseRequest;
use crate::session::{
    CookieEntry, CookieJar, ExtractorTarget, LoginMacro, MacroExtractor, MacroStep, SessionManager,
    SessionRule, UserIdentity,
};
use std::collections::BTreeSet;

const AUTH_HEADER_NAMES: &[&str] = &[
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-access-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-session-token",
];

const VOLATILE_MACRO_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "connection",
    "keep-alive",
    "transfer-encoding",
    "accept-encoding",
    "cookie",
    "upgrade-insecure-requests",
    "priority",
    "te",
];

/// Auth artifacts extracted from a single HTTP request/response exchange.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CapturedSessionArtifacts {
    pub host: String,
    pub scheme_is_https: bool,
    pub path: String,
    pub cookies: Vec<CookieEntry>,
    pub bearer_token: Option<String>,
    pub basic_auth: Option<(String, String)>,
    pub api_key_headers: Vec<(String, String)>,
}

impl CapturedSessionArtifacts {
    /// True when no cookies, bearer token, basic auth, or API-key headers were detected.
    pub fn is_empty(&self) -> bool {
        self.cookies.is_empty()
            && self.bearer_token.is_none()
            && self.basic_auth.is_none()
            && self.api_key_headers.is_empty()
    }

    /// True when a Bearer token or API-key header was captured (used to default `Use as session…`
    /// to Project `Overrides.platform_auth`).
    pub fn has_header_token(&self) -> bool {
        self.bearer_token.is_some() || !self.api_key_headers.is_empty()
    }
}

/// Destination for [`apply_captured_to_session`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionCaptureTarget {
    /// Merge cookies into `SessionManager.cookie_jar`, ensure an enabled `SessionRule` for `host`,
    /// and store any Bearer/API-key headers in `SessionManager.vars` + `SessionRule.inject_headers`.
    SessionRuleAndVars { rule_name: String, host_pattern: String },
    /// Create a new [`UserIdentity`] or update an existing one by index.
    UserIdentity { existing_idx: Option<usize>, name: String, role: String },
}

fn split_response_head(raw_response: &str) -> &str {
    if let Some(pos) = raw_response.find("\r\n\r\n") {
        &raw_response[..pos]
    } else if let Some(pos) = raw_response.find("\n\n") {
        &raw_response[..pos]
    } else {
        raw_response
    }
}

fn normalized_host(url: &str) -> String {
    let (host_port, _) = crate::http::split_url(url);
    crate::http::split_host_port(&host_port)
        .0
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase()
}

fn parse_request_cookies(raw_cookie: &str, host: &str, secure: bool) -> Vec<CookieEntry> {
    let mut out = Vec::new();
    for pair in raw_cookie.split(';') {
        let pair = pair.trim();
        let Some((name, value)) = pair.split_once('=') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if name.is_empty() || value.is_empty() {
            continue;
        }
        out.push(CookieEntry {
            name: name.to_string(),
            value: value.to_string(),
            domain: host.to_string(),
            path: "/".into(),
            secure,
            http_only: false,
        });
    }
    out
}

/// Extract cookies, Bearer/Basic `Authorization`, and common API-key/CSRF headers from a single
/// HTTP exchange.
pub fn extract_session_from_request(
    url: &str,
    raw_request: &str,
    raw_response: Option<&str>,
) -> CapturedSessionArtifacts {
    let base = BaseRequest::from_raw(url, raw_request);
    let scheme_is_https = base.url.trim().to_ascii_lowercase().starts_with("https://");
    let host = normalized_host(&base.url);
    let (_, path) = crate::http::split_url(&base.url);

    let mut jar = CookieJar::default();
    if !host.is_empty() {
        for (k, v) in &base.headers {
            if k.eq_ignore_ascii_case("cookie") {
                for entry in parse_request_cookies(v, &host, scheme_is_https) {
                    jar.entries.push(entry);
                }
            }
        }
    }
    if let Some(resp) = raw_response {
        let head = split_response_head(resp);
        jar.ingest_set_cookie(&base.url, head);
    }

    let mut bearer_token: Option<String> = None;
    let mut basic_auth: Option<(String, String)> = None;
    let mut api_key_headers: Vec<(String, String)> = Vec::new();

    for (k, v) in &base.headers {
        let name = k.trim();
        let val = v.trim();
        if name.is_empty() || val.is_empty() {
            continue;
        }
        if name.eq_ignore_ascii_case("authorization") {
            let low = val.to_ascii_lowercase();
            if low == "bearer" || low == "basic" {
                continue;
            }
            if let Some(rest) = val.get(7..).filter(|_| low.starts_with("bearer ")) {
                let tok = rest.trim();
                if !tok.is_empty() {
                    bearer_token = Some(tok.to_string());
                }
            } else if let Some(rest) = val.get(6..).filter(|_| low.starts_with("basic ")) {
                let b64 = rest.trim();
                let decoded = crate::codec::base64_decode(b64);
                if !decoded.is_empty() {
                    let text = String::from_utf8_lossy(&decoded);
                    if let Some((u, p)) = text.split_once(':') {
                        basic_auth = Some((u.to_string(), p.to_string()));
                    }
                }
            } else {
                api_key_headers.push((name.to_string(), val.to_string()));
            }
        } else if AUTH_HEADER_NAMES.iter().any(|h| name.eq_ignore_ascii_case(h)) {
            api_key_headers.push((name.to_string(), val.to_string()));
        }
    }

    CapturedSessionArtifacts {
        host,
        scheme_is_https,
        path,
        cookies: jar.entries,
        bearer_token,
        basic_auth,
        api_key_headers,
    }
}

fn upsert_cookie_entries(jar: &mut CookieJar, entries: &[CookieEntry]) {
    for entry in entries {
        let domain = crate::session::normalize_cookie_domain(&entry.domain);
        if entry.name.trim().is_empty() || domain.is_empty() {
            continue;
        }
        let mut normalized = entry.clone();
        normalized.domain = domain;
        if let Some(existing) = jar.entries.iter_mut().find(|c| {
            c.name == normalized.name
                && crate::session::normalize_cookie_domain(&c.domain) == normalized.domain
                && c.path == normalized.path
        }) {
            *existing = normalized;
        } else {
            jar.entries.push(normalized);
        }
    }
}

fn sanitize_var_key(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_').to_string();
    if trimmed.is_empty() {
        "token".into()
    } else {
        trimmed
    }
}

/// Apply `artifacts` into `mgr` according to `target` (`SessionRule + vars` or `UserIdentity`).
pub fn apply_captured_to_session(
    mgr: &mut SessionManager,
    target: SessionCaptureTarget,
    artifacts: &CapturedSessionArtifacts,
) {
    match target {
        SessionCaptureTarget::SessionRuleAndVars { rule_name, host_pattern } => {
            upsert_cookie_entries(&mut mgr.cookie_jar, &artifacts.cookies);

            let mut inject_headers: Vec<(String, String)> = Vec::new();
            if let Some(tok) = &artifacts.bearer_token {
                mgr.vars.insert("access_token".into(), tok.clone());
                inject_headers.push(("Authorization".into(), "Bearer {{access_token}}".into()));
            } else if let Some((user, pass)) = &artifacts.basic_auth {
                let encoded = crate::codec::base64_encode(format!("{user}:{pass}").as_bytes(), false, true);
                mgr.vars.insert("basic_auth".into(), encoded);
                inject_headers.push(("Authorization".into(), "Basic {{basic_auth}}".into()));
            }
            for (hname, hval) in &artifacts.api_key_headers {
                let var = sanitize_var_key(hname);
                mgr.vars.insert(var.clone(), hval.clone());
                inject_headers.push((hname.clone(), format!("{{{{{var}}}}}")));
            }

            let pat = if host_pattern.trim().is_empty() {
                if artifacts.host.is_empty() { "*".into() } else { artifacts.host.clone() }
            } else {
                host_pattern.trim().to_string()
            };
            let name = if rule_name.trim().is_empty() {
                format!("Session ({pat})")
            } else {
                rule_name.trim().to_string()
            };

            if let Some(existing) = mgr.rules.iter_mut().find(|r| r.host_pattern == pat) {
                existing.enabled = true;
                if !artifacts.cookies.is_empty() {
                    existing.use_cookie_jar = true;
                }
                for (k, tmpl) in inject_headers {
                    if let Some((_, slot)) = existing.inject_headers.iter_mut().find(|(ek, _)| ek.eq_ignore_ascii_case(&k)) {
                        *slot = tmpl;
                    } else {
                        existing.inject_headers.push((k, tmpl));
                    }
                }
            } else {
                mgr.rules.push(SessionRule {
                    name,
                    enabled: true,
                    host_pattern: pat,
                    use_cookie_jar: !artifacts.cookies.is_empty(),
                    inject_headers,
                    ..Default::default()
                });
            }
        }
        SessionCaptureTarget::UserIdentity { existing_idx, name, role } => {
            let cookie_header = artifacts
                .cookies
                .iter()
                .map(|c| format!("{}={}", c.name, c.value))
                .collect::<Vec<_>>()
                .join("; ");
            let mut headers: Vec<(String, String)> = Vec::new();
            if let Some(tok) = &artifacts.bearer_token {
                headers.push(("Authorization".into(), format!("Bearer {tok}")));
            } else if let Some((user, pass)) = &artifacts.basic_auth {
                let encoded = crate::codec::base64_encode(format!("{user}:{pass}").as_bytes(), false, true);
                headers.push(("Authorization".into(), format!("Basic {encoded}")));
            }
            for (hname, hval) in &artifacts.api_key_headers {
                if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(hname)) {
                    headers.push((hname.clone(), hval.clone()));
                }
            }

            if let Some(id) = existing_idx.and_then(|idx| mgr.identities.get_mut(idx)) {
                id.enabled = true;
                if !cookie_header.is_empty() {
                    id.cookie_header = cookie_header;
                }
                for (k, v) in headers {
                    if let Some((_, existing_v)) = id.headers.iter_mut().find(|(ek, _)| ek.eq_ignore_ascii_case(&k)) {
                        *existing_v = v;
                    } else {
                        id.headers.push((k, v));
                    }
                }
            } else {
                let id_name = if name.trim().is_empty() {
                    format!("User {}", mgr.identities.len() + 1)
                } else {
                    name.trim().to_string()
                };
                let id_role = if role.trim().is_empty() { "captured".into() } else { role.trim().to_string() };
                mgr.identities.push(UserIdentity {
                    name: id_name,
                    enabled: true,
                    role: id_role,
                    cookie_header,
                    headers,
                    macro_name: String::new(),
                });
            }
        }
    }
}

/// Build [`PlatformAuthRule`] entries for Project `Overrides.platform_auth` from captured Bearer
/// and/or API-key headers.
pub fn platform_auth_rules_from_captured(
    host_pattern: &str,
    bearer_token: Option<&str>,
    api_key_headers: &[(String, String)],
) -> Vec<PlatformAuthRule> {
    let host = host_pattern.trim().to_string();
    let mut rules = Vec::new();
    if let Some(tok) = bearer_token.map(str::trim).filter(|s| !s.is_empty()) {
        rules.push(PlatformAuthRule {
            enabled: true,
            host: host.clone(),
            path_prefix: String::new(),
            scheme: AuthScheme::Bearer,
            token: tok.to_string(),
            overwrite_existing: true,
            ..Default::default()
        });
    }
    for (hname, hval) in api_key_headers {
        let hname = hname.trim();
        let hval = hval.trim();
        if hname.is_empty() || hval.is_empty() {
            continue;
        }
        rules.push(PlatformAuthRule {
            enabled: true,
            host: host.clone(),
            path_prefix: String::new(),
            scheme: AuthScheme::ApiKey,
            header_name: hname.to_string(),
            token: hval.to_string(),
            overwrite_existing: true,
            ..Default::default()
        });
    }
    rules
}

// ---- Multi-request Login Macro Builder -----------------------------------------------------

/// Output of [`build_login_macro_from_exchanges`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MacroBuildResult {
    pub login_macro: LoginMacro,
    pub notes: Vec<String>,
    pub suggested_rule: SessionRule,
}

fn is_volatile_macro_header(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    VOLATILE_MACRO_HEADERS.iter().any(|h| *h == low)
        || low.starts_with("sec-fetch-")
        || low.starts_with("sec-ch-")
}

fn split_response_parts(raw: &str) -> (&str, &str) {
    if let Some(pos) = raw.find("\r\n\r\n") {
        (&raw[..pos], &raw[pos + 4..])
    } else if let Some(pos) = raw.find("\n\n") {
        (&raw[..pos], &raw[pos + 2..])
    } else {
        (raw, "")
    }
}

fn url_decode_form(s: &str) -> String {
    let plus_spaces = s.replace('+', " ");
    crate::codec::url_decode(&plus_spaces)
}

fn extract_dynamic_candidates(step: &MacroStep) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (k, v) in &step.headers {
        let low = k.trim().to_ascii_lowercase();
        let is_token_hdr = low == "authorization" || AUTH_HEADER_NAMES.iter().any(|h| *h == low);
        if is_token_hdr {
            let val = v.trim();
            let raw_val = val
                .strip_prefix("Bearer ")
                .or_else(|| val.strip_prefix("bearer "))
                .unwrap_or(val)
                .trim();
            if raw_val.len() >= 8 {
                out.push((sanitize_var_key(k), raw_val.to_string()));
            }
        }
    }

    let body = step.body.trim();
    if body.is_empty() {
        return out;
    }

    if body.starts_with('{') || body.starts_with('[') {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(body) {
            collect_json_candidates(&v, "", &mut out);
        }
    } else if body.contains('=') {
        for pair in body.split('&') {
            let Some((k, v)) = pair.split_once('=') else { continue };
            let key = url_decode_form(k.trim());
            let val = url_decode_form(v.trim());
            if val.len() >= 8 && looks_like_dynamic_field(&key) {
                out.push((sanitize_var_key(&key), val));
            }
        }
    }
    out
}

fn looks_like_dynamic_field(key: &str) -> bool {
    let low = key.to_ascii_lowercase();
    ["csrf", "xsrf", "token", "nonce", "state", "authenticity", "verification", "code", "secret"]
        .iter()
        .any(|kw| low.contains(kw))
}

fn collect_json_candidates(v: &serde_json::Value, prefix: &str, out: &mut Vec<(String, String)>) {
    if let serde_json::Value::Object(map) = v {
        for (k, val) in map {
            let hint = if prefix.is_empty() { k.clone() } else { format!("{prefix}_{k}") };
            match val {
                serde_json::Value::String(s) if s.len() >= 8 && looks_like_dynamic_field(k) => {
                    out.push((sanitize_var_key(&hint), s.clone()));
                }
                serde_json::Value::Object(_) => collect_json_candidates(val, &hint, out),
                _ => {}
            }
        }
    }
}

fn find_json_pointer_for_value(v: &serde_json::Value, target: &str, path: &str) -> Option<String> {
    match v {
        serde_json::Value::String(s) if s == target => Some(if path.is_empty() { "/".into() } else { path.to_string() }),
        serde_json::Value::Object(map) => {
            for (k, val) in map {
                let escaped = k.replace('~', "~0").replace('/', "~1");
                let next = format!("{path}/{escaped}");
                if let Some(found) = find_json_pointer_for_value(val, target, &next) {
                    return Some(found);
                }
            }
            None
        }
        serde_json::Value::Array(arr) => {
            for (idx, val) in arr.iter().enumerate() {
                let next = format!("{path}/{idx}");
                if let Some(found) = find_json_pointer_for_value(val, target, &next) {
                    return Some(found);
                }
            }
            None
        }
        _ => None,
    }
}

fn find_value_in_response(raw_resp: &str, needle: &str) -> Option<(ExtractorTarget, String)> {
    let (head, body) = split_response_parts(raw_resp);
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(body.trim()) {
        if let Some(ptr) = find_json_pointer_for_value(&v, needle, "") {
            return Some((ExtractorTarget::JsonPointer, ptr));
        }
    }
    for line in head.lines() {
        let Some((k, v)) = line.split_once(':') else { continue };
        let k = k.trim();
        let v = v.trim();
        if k.eq_ignore_ascii_case("set-cookie") {
            continue;
        }
        let cleaned = v
            .strip_prefix("Bearer ")
            .or_else(|| v.strip_prefix("bearer "))
            .unwrap_or(v)
            .trim();
        if cleaned == needle || v == needle {
            return Some((ExtractorTarget::Header, k.to_string()));
        }
    }

    if body.contains(needle) {
        let escaped = regex::escape(needle);
        // Prefer HTML <input ... name="X" ... value="needle"> or <meta name="X" content="needle">
        for pat in [
            format!(r#"name=["']([^"']+)["'][^>]*value=["']{escaped}["']"#),
            format!(r#"value=["']{escaped}["'][^>]*name=["']([^"']+)["']"#),
            format!(r#"<meta[^>]*name=["']([^"']+)["'][^>]*content=["']{escaped}["']"#),
        ] {
            if let Some(re) = crate::regex_cache::get(&pat) {
                if let Some(caps) = re.captures(body) {
                    if let Some(field) = caps.get(1).map(|m| m.as_str()) {
                        let candidate_regex = if pat.contains("value=") && pat.starts_with("name=") {
                            format!(r#"name=["']{}["'][^>]*value=["']([^"']+)["']"#, regex::escape(field))
                        } else if pat.starts_with("value=") {
                            format!(r#"value=["']([^"']+)["'][^>]*name=["']{}["']"#, regex::escape(field))
                        } else {
                            format!(r#"<meta[^>]*name=["']{}["'][^>]*content=["']([^"']+)["']"#, regex::escape(field))
                        };
                        if let Some(ver_re) = crate::regex_cache::get(&candidate_regex) {
                            if ver_re
                                .captures(body)
                                .and_then(|c| c.get(1))
                                .is_some_and(|m| m.as_str() == needle)
                            {
                                return Some((ExtractorTarget::BodyRegex, candidate_regex));
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

fn replace_literal_in_step(step: &mut MacroStep, literal: &str, var_name: &str) {
    let placeholder = format!("{{{{{var_name}}}}}");
    for (_, v) in &mut step.headers {
        if v.contains(literal) {
            *v = v.replace(literal, &placeholder);
        }
    }
    if step.body.contains(literal) {
        step.body = step.body.replace(literal, &placeholder);
    } else {
        let encoded = crate::codec::url_encode(literal, false);
        if encoded != literal && step.body.contains(&encoded) {
            step.body = step.body.replace(&encoded, &placeholder);
        }
    }
}

fn unique_var_name(used: &mut BTreeSet<String>, base: &str) -> String {
    if used.insert(base.to_string()) {
        return base.to_string();
    }
    for i in 2..=99 {
        let cand = format!("{base}_{i}");
        if used.insert(cand.clone()) {
            return cand;
        }
    }
    format!("{base}_{}", used.len() + 1)
}

/// Synthesize a [`LoginMacro`] and suggested [`SessionRule`] from an ordered slice of
/// `(url, raw_request, raw_response)` exchanges (typically 1–8 chronologically sorted HTTP history
/// items). Out-of-scope IdP/SSO hosts are preserved in the macro steps while the suggested
/// [`SessionRule`] scopes to the last (target app) host.
pub fn build_login_macro_from_exchanges(
    name: &str,
    exchanges: &[(&str, &str, Option<&str>)],
) -> MacroBuildResult {
    let macro_name = if name.trim().is_empty() {
        "CapturedLogin".into()
    } else {
        name.trim().to_string()
    };

    let mut steps: Vec<MacroStep> = Vec::with_capacity(exchanges.len());
    let mut responses: Vec<&str> = Vec::with_capacity(exchanges.len());
    for &(url, raw_req, raw_resp) in exchanges {
        let base = BaseRequest::from_raw(url, raw_req);
        let headers = base
            .headers
            .into_iter()
            .filter(|(k, _)| !is_volatile_macro_header(k))
            .collect();
        steps.push(MacroStep {
            method: base.method,
            url: base.url,
            headers,
            body: base.body,
            extractors: Vec::new(),
        });
        responses.push(raw_resp.unwrap_or(""));
    }

    let mut used_vars: BTreeSet<String> = BTreeSet::new();
    let mut notes: Vec<String> = Vec::new();

    // Correlate dynamic values in step j back to earlier step i < j responses.
    for j in 1..steps.len() {
        let candidates = extract_dynamic_candidates(&steps[j]);
        for (hint, literal) in candidates {
            let mut matched = false;
            for i in (0..j).rev() {
                if let Some((target, pattern)) = find_value_in_response(responses[i], &literal) {
                    let var_name = if let Some(existing) = steps[i]
                        .extractors
                        .iter()
                        .find(|e| e.target == target && e.pattern == pattern)
                    {
                        existing.var_name.clone()
                    } else {
                        let v = unique_var_name(&mut used_vars, &hint);
                        steps[i].extractors.push(MacroExtractor {
                            var_name: v.clone(),
                            target,
                            pattern: pattern.clone(),
                        });
                        v
                    };
                    replace_literal_in_step(&mut steps[j], &literal, &var_name);
                    notes.push(format!(
                        "Step {} -> Step {}: extracted {{{{{var_name}}}}} via {}.",
                        i + 1,
                        j + 1,
                        target.label()
                    ));
                    matched = true;
                    break;
                }
            }
            if !matched {
                notes.push(format!(
                    "Step {}: field '{hint}' looks dynamic but was not found in earlier responses.",
                    j + 1
                ));
            }
        }
    }

    // Inspect the final step's response for auth/CSRF tokens to inject via SessionRule.
    let mut inject_headers: Vec<(String, String)> = Vec::new();
    if let (Some(last_step), Some(&last_resp)) = (steps.last_mut(), responses.last()) {
        let (head, body) = split_response_parts(last_resp);
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(body.trim()) {
            for (json_key, var_base, header_name, is_bearer) in [
                ("access_token", "access_token", Some("Authorization"), true),
                ("token", "access_token", Some("Authorization"), true),
                ("jwt", "access_token", Some("Authorization"), true),
                ("id_token", "id_token", None, false),
                ("csrf_token", "csrf_token", Some("X-CSRF-Token"), false),
                ("csrfToken", "csrf_token", Some("X-CSRF-Token"), false),
                ("refresh_token", "refresh_token", None, false),
            ] {
                if let Some(val) = v.get(json_key).and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
                    let _ = val;
                    let ptr = format!("/{json_key}");
                    if !last_step.extractors.iter().any(|e| e.pattern == ptr) {
                        let var = unique_var_name(&mut used_vars, var_base);
                        last_step.extractors.push(MacroExtractor {
                            var_name: var.clone(),
                            target: ExtractorTarget::JsonPointer,
                            pattern: ptr,
                        });
                        if let Some(hname) = header_name {
                            if !inject_headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(hname)) {
                                let tmpl = if is_bearer {
                                    format!("Bearer {{{{{var}}}}}")
                                } else {
                                    format!("{{{{{var}}}}}")
                                };
                                inject_headers.push((hname.to_string(), tmpl));
                            }
                        }
                        notes.push(format!("Final step: added JSON pointer extractor for {{{{{var}}}}}."));
                    }
                }
            }
        }
        for line in head.lines() {
            let Some((k, v)) = line.split_once(':') else { continue };
            let k = k.trim();
            let v = v.trim();
            if k.eq_ignore_ascii_case("authorization") && !v.is_empty() {
                let var = unique_var_name(&mut used_vars, "auth_token");
                last_step.extractors.push(MacroExtractor {
                    var_name: var.clone(),
                    target: ExtractorTarget::Header,
                    pattern: k.to_string(),
                });
                if !inject_headers.iter().any(|(hk, _)| hk.eq_ignore_ascii_case("authorization")) {
                    inject_headers.push(("Authorization".into(), format!("{{{{{var}}}}}")));
                }
            } else if (k.eq_ignore_ascii_case("x-csrf-token") || k.eq_ignore_ascii_case("x-xsrf-token"))
                && !v.is_empty()
            {
                let var = unique_var_name(&mut used_vars, "csrf_token");
                last_step.extractors.push(MacroExtractor {
                    var_name: var.clone(),
                    target: ExtractorTarget::Header,
                    pattern: k.to_string(),
                });
                if !inject_headers.iter().any(|(hk, _)| hk.eq_ignore_ascii_case(k)) {
                    inject_headers.push((k.to_string(), format!("{{{{{var}}}}}")));
                }
            }
        }
    }

    let host_pattern = steps
        .last()
        .map(|s| normalized_host(&s.url))
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "*".into());

    let suggested_rule = SessionRule {
        name: format!("{macro_name} rule"),
        enabled: true,
        host_pattern,
        macro_name: macro_name.clone(),
        apply_scanner: true,
        apply_repeater: true,
        apply_intruder: true,
        use_cookie_jar: true,
        invalid_status_codes: vec![401],
        invalid_location_contains: "/login".into(),
        invalid_body_contains: String::new(),
        inject_headers,
    };

    MacroBuildResult {
        login_macro: LoginMacro::new_http(macro_name, steps),
        notes,
        suggested_rule,
    }
}

// ---- S6: OAuth2 Token Macro Preset ---------------------------------------------------------

/// Supported OAuth2 grant templates for [`oauth2_token_macro_preset`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OAuth2GrantPreset {
    #[default]
    RefreshToken,
    ClientCredentials,
}

impl OAuth2GrantPreset {
    pub fn label(self) -> &'static str {
        match self {
            OAuth2GrantPreset::RefreshToken => "refresh_token",
            OAuth2GrantPreset::ClientCredentials => "client_credentials",
        }
    }
}

/// Build a 1-step OAuth2 token [`LoginMacro`], bound [`SessionRule`], and initial placeholder
/// variables (`Vec<(key, value)>`). Uses placeholder values rather than real secrets.
pub fn oauth2_token_macro_preset(
    macro_name: &str,
    token_url: &str,
    host_pattern: &str,
    grant: OAuth2GrantPreset,
) -> (LoginMacro, SessionRule, Vec<(String, String)>) {
    let name = if macro_name.trim().is_empty() {
        "OAuth2Token".into()
    } else {
        macro_name.trim().to_string()
    };
    let url = if token_url.trim().is_empty() {
        "https://auth.example.com/oauth/token".into()
    } else {
        token_url.trim().to_string()
    };
    let host = if host_pattern.trim().is_empty() {
        let h = normalized_host(&url);
        if h.is_empty() { "*".into() } else { h }
    } else {
        host_pattern.trim().to_string()
    };

    let (body, extractors, initial_vars) = match grant {
        OAuth2GrantPreset::RefreshToken => (
            "grant_type=refresh_token&client_id={{client_id}}&refresh_token={{refresh_token}}".to_string(),
            vec![
                MacroExtractor {
                    var_name: "access_token".into(),
                    target: ExtractorTarget::JsonPointer,
                    pattern: "/access_token".into(),
                },
                MacroExtractor {
                    var_name: "refresh_token".into(),
                    target: ExtractorTarget::JsonPointer,
                    pattern: "/refresh_token".into(),
                },
            ],
            vec![
                ("client_id".into(), "REPLACE_WITH_CLIENT_ID".into()),
                ("refresh_token".into(), "REPLACE_WITH_REFRESH_TOKEN".into()),
            ],
        ),
        OAuth2GrantPreset::ClientCredentials => (
            "grant_type=client_credentials&client_id={{client_id}}&client_secret={{client_secret}}".to_string(),
            vec![MacroExtractor {
                var_name: "access_token".into(),
                target: ExtractorTarget::JsonPointer,
                pattern: "/access_token".into(),
            }],
            vec![
                ("client_id".into(), "REPLACE_WITH_CLIENT_ID".into()),
                ("client_secret".into(), "REPLACE_WITH_CLIENT_SECRET".into()),
            ],
        ),
    };

    let login_macro = LoginMacro::new_http(
        name.clone(),
        vec![MacroStep {
            method: "POST".into(),
            url,
            headers: vec![("Content-Type".into(), "application/x-www-form-urlencoded".into())],
            body,
            extractors,
        }],
    );

    let rule = SessionRule {
        name: format!("{name} Bearer rule"),
        enabled: true,
        host_pattern: host,
        macro_name: name,
        apply_scanner: true,
        apply_repeater: true,
        apply_intruder: true,
        use_cookie_jar: false,
        invalid_status_codes: vec![401],
        invalid_location_contains: String::new(),
        invalid_body_contains: String::new(),
        inject_headers: vec![("Authorization".into(), "Bearer {{access_token}}".into())],
    };

    (login_macro, rule, initial_vars)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::assert_table;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;

    #[test]
    fn extract_session_from_request_matrix() {
        struct Case {
            name: &'static str,
            url: &'static str,
            req: &'static str,
            resp: Option<&'static str>,
            want_cookies: usize,
            want_bearer: Option<&'static str>,
            want_api_keys: usize,
        }
        let cases = [
            Case {
                name: "cookie + set-cookie + bearer",
                url: "https://app.test/api/me",
                req: "GET /api/me HTTP/1.1\r\nHost: app.test\r\nCookie: sid=req1\r\nAuthorization: Bearer jwt_abc\r\n\r\n",
                resp: Some("HTTP/1.1 200 OK\r\nSet-Cookie: sid=resp2; Path=/; HttpOnly; Secure\r\n\r\nok"),
                want_cookies: 1,
                want_bearer: Some("jwt_abc"),
                want_api_keys: 0,
            },
            Case {
                name: "x-api-key and x-csrf-token",
                url: "https://api.test/v1/items",
                req: "POST /v1/items HTTP/1.1\r\nHost: api.test\r\nX-API-Key: k_live_99\r\nX-CSRF-Token: csrf_77\r\n\r\n",
                resp: None,
                want_cookies: 0,
                want_bearer: None,
                want_api_keys: 2,
            },
            Case {
                name: "missing and malformed headers",
                url: "https://public.test/",
                req: "GET / HTTP/1.1\r\nHost: public.test\r\nCookie: ; broken\r\nAuthorization: Bearer   \r\n\r\n",
                resp: None,
                want_cookies: 0,
                want_bearer: None,
                want_api_keys: 0,
            },
        ];

        assert_table!(cases, |idx, c| {
            let art = extract_session_from_request(c.url, c.req, c.resp);
            assert_eq!(art.cookies.len(), c.want_cookies, "case #{idx} ({})", c.name);
            assert_eq!(art.bearer_token.as_deref(), c.want_bearer, "case #{idx} ({})", c.name);
            assert_eq!(art.api_key_headers.len(), c.want_api_keys, "case #{idx} ({})", c.name);
        });
    }

    #[test]
    fn apply_captured_to_session_populates_rule_vars_and_identity() {
        let art = extract_session_from_request(
            "https://api.test/v1/me",
            "GET /v1/me HTTP/1.1\r\nHost: api.test\r\nCookie: sid=c1\r\nAuthorization: Bearer tok1\r\nX-API-Key: key1\r\n\r\n",
            None,
        );
        let mut mgr = SessionManager::default();
        apply_captured_to_session(
            &mut mgr,
            SessionCaptureTarget::SessionRuleAndVars {
                rule_name: "API".into(),
                host_pattern: "api.test".into(),
            },
            &art,
        );
        assert_eq!(mgr.cookie_jar.entries.len(), 1);
        assert_eq!(mgr.vars.get("access_token").map(String::as_str), Some("tok1"));
        assert_eq!(mgr.vars.get("x_api_key").map(String::as_str), Some("key1"));
        assert_eq!(mgr.rules[0].inject_headers.len(), 2);

        apply_captured_to_session(
            &mut mgr,
            SessionCaptureTarget::UserIdentity {
                existing_idx: None,
                name: "ServiceUser".into(),
                role: "service".into(),
            },
            &art,
        );
        assert_eq!(mgr.identities.len(), 1);
        assert_eq!(mgr.identities[0].cookie_header, "sid=c1");
        assert_eq!(
            mgr.identities[0].headers,
            vec![
                ("Authorization".into(), "Bearer tok1".into()),
                ("X-API-Key".into(), "key1".into()),
            ]
        );
    }

    #[test]
    fn build_login_macro_correlates_csrf_strips_cookie_and_replays_end_to_end() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten().take(4) {
                let Ok(rh) = stream.try_clone() else { continue };
                let mut reader = BufReader::new(rh);
                let mut first = String::new();
                if reader.read_line(&mut first).unwrap_or(0) == 0 {
                    continue;
                }
                let mut len = 0usize;
                let mut cookie = String::new();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) <= 2 {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            len = v.trim().parse().unwrap_or(0);
                        } else if k.trim().eq_ignore_ascii_case("cookie") {
                            cookie = v.trim().to_string();
                        }
                    }
                }
                let mut body = vec![0u8; len];
                if len > 0 {
                    let _ = reader.read_exact(&mut body);
                }
                let body_str = String::from_utf8_lossy(&body);
                let path = first.split_whitespace().nth(1).unwrap_or("/");
                let resp = match path {
                    "/login" => {
                        let b = r#"<form><input type="hidden" name="csrf" value="csrf_token_live_1234"></form>"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nSet-Cookie: pre=yes; Path=/\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                            b.len()
                        )
                    }
                    "/do-login" if body_str.contains("csrf=csrf_token_live_1234") && cookie.contains("pre=yes") => {
                        let b = r#"{"access_token":"jwt_replayed_999"}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nSet-Cookie: sid=logged_in; Path=/\r\nX-CSRF-Token: xsrf_9999\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                            b.len()
                        )
                    }
                    _ => "HTTP/1.1 403 Forbidden\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndeny".into(),
                };
                let mut stream = stream;
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });

        let base = format!("http://{addr}");
        let req1 = format!("GET /login HTTP/1.1\r\nHost: {addr}\r\nCookie: stale=old\r\n\r\n");
        let resp1 = "HTTP/1.1 200 OK\r\nSet-Cookie: pre=yes; Path=/\r\n\r\n<form><input type=\"hidden\" name=\"csrf\" value=\"csrf_token_live_1234\"></form>";
        let req2 = format!("POST /do-login HTTP/1.1\r\nHost: {addr}\r\nCookie: pre=yes\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=alice&csrf=csrf_token_live_1234");
        let resp2 = "HTTP/1.1 200 OK\r\nSet-Cookie: sid=logged_in; Path=/\r\nX-CSRF-Token: xsrf_9999\r\n\r\n{\"access_token\":\"jwt_replayed_999\"}";

        let built = build_login_macro_from_exchanges(
            "AppLogin",
            &[
                (&format!("{base}/login"), &req1, Some(resp1)),
                (&format!("{base}/do-login"), &req2, Some(resp2)),
            ],
        );

        assert_eq!(built.login_macro.http_steps().len(), 2);
        assert!(!built.login_macro.http_steps()[0].headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("cookie")));
        assert!(!built.login_macro.http_steps()[1].headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("cookie")));
        assert_eq!(built.login_macro.http_steps()[0].extractors[0].target, ExtractorTarget::BodyRegex);
        assert!(built.login_macro.http_steps()[1].body.contains("{{csrf}}"));
        assert!(built.suggested_rule.inject_headers.iter().any(|(k, _)| k == "Authorization"));
        assert!(built.suggested_rule.inject_headers.iter().any(|(k, _)| k == "X-CSRF-Token"));

        // Replay synthesized macro against the local TcpListener
        let mut jar = CookieJar::default();
        let vars = built.login_macro.run(&mut jar, &crate::http::SendOptions::default()).unwrap();
        assert_eq!(vars.get("access_token").map(String::as_str), Some("jwt_replayed_999"));
        assert_eq!(vars.get("csrf_token").map(String::as_str), Some("xsrf_9999"));
        assert!(jar.cookie_header_for(&format!("{base}/me")).unwrap().contains("sid=logged_in"));
    }

    #[test]
    fn oauth2_presets_and_rotating_refresh_token_round_trip() {
        let (cc_macro, cc_rule, cc_vars) = oauth2_token_macro_preset(
            "OAuthCC",
            "https://idp.test/oauth/token",
            "api.test",
            OAuth2GrantPreset::ClientCredentials,
        );
        assert!(cc_macro.http_steps()[0].body.contains("grant_type=client_credentials"));
        assert_eq!(cc_rule.inject_headers, vec![("Authorization".into(), "Bearer {{access_token}}".into())]);
        assert!(cc_vars.iter().any(|(k, _)| k == "client_secret"));

        // Local server rotating refresh_token on each POST /oauth/token
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for (idx, stream) in listener.incoming().flatten().take(2).enumerate() {
                let Ok(rh) = stream.try_clone() else { continue };
                let mut reader = BufReader::new(rh);
                let mut first = String::new();
                if reader.read_line(&mut first).unwrap_or(0) == 0 {
                    continue;
                }
                let mut len = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) <= 2 {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                let mut body = vec![0u8; len];
                if len > 0 {
                    let _ = reader.read_exact(&mut body);
                }
                let body_str = String::from_utf8_lossy(&body);
                let expected_rt = if idx == 0 { "rt_initial" } else { "rt_rotated_1" };
                let resp = if body_str.contains(&format!("refresh_token={expected_rt}")) {
                    let b = format!(
                        r#"{{"access_token":"at_{idx}","refresh_token":"rt_rotated_{}"}}"#,
                        idx + 1
                    );
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                        b.len()
                    )
                } else {
                    "HTTP/1.1 400 Bad Request\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbad".into()
                };
                let mut stream = stream;
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });

        let (rt_macro, rt_rule, _) = oauth2_token_macro_preset(
            "OAuthRT",
            &format!("http://{addr}/oauth/token"),
            "api.test",
            OAuth2GrantPreset::RefreshToken,
        );
        let mut mgr = SessionManager::default();
        mgr.vars.insert("client_id".into(), "demo_client".into());
        mgr.vars.insert("refresh_token".into(), "rt_initial".into());
        mgr.macros.push(rt_macro);
        mgr.rules.push(rt_rule);

        let opts = crate::http::SendOptions::default();
        mgr.run_macro_by_name("OAuthRT", &opts).unwrap();
        assert_eq!(mgr.vars.get("access_token").map(String::as_str), Some("at_0"));
        assert_eq!(mgr.vars.get("refresh_token").map(String::as_str), Some("rt_rotated_1"));

        // Second run must send the rotated refresh_token ("rt_rotated_1"), not "rt_initial"
        mgr.run_macro_by_name("OAuthRT", &opts).unwrap();
        assert_eq!(mgr.vars.get("access_token").map(String::as_str), Some("at_1"));
        assert_eq!(mgr.vars.get("refresh_token").map(String::as_str), Some("rt_rotated_2"));
    }

    #[test]
    fn apply_captured_to_session_persists_basic_auth_and_normalizes_cookie_domain() {
        let artifacts = CapturedSessionArtifacts {
            host: "app.example.com".into(),
            scheme_is_https: true,
            path: "/api".into(),
            cookies: vec![CookieEntry {
                name: "sid".into(),
                value: "s1".into(),
                domain: ".App.Example.COM".into(),
                path: "/".into(),
                secure: true,
                http_only: true,
            }],
            bearer_token: None,
            basic_auth: Some(("alice".into(), "secret".into())),
            api_key_headers: Vec::new(),
        };
        let expected_b64 = crate::codec::base64_encode(b"alice:secret", false, true);

        let mut mgr = SessionManager::default();
        apply_captured_to_session(
            &mut mgr,
            SessionCaptureTarget::SessionRuleAndVars {
                rule_name: "BasicRule".into(),
                host_pattern: "app.example.com".into(),
            },
            &artifacts,
        );
        assert_eq!(mgr.cookie_jar.entries[0].domain, "app.example.com");
        assert_eq!(mgr.vars.get("basic_auth").map(String::as_str), Some(expected_b64.as_str()));
        assert!(
            mgr.rules[0]
                .inject_headers
                .iter()
                .any(|(k, v)| k == "Authorization" && v == "Basic {{basic_auth}}")
        );

        apply_captured_to_session(
            &mut mgr,
            SessionCaptureTarget::UserIdentity {
                existing_idx: None,
                name: "Alice".into(),
                role: "user".into(),
            },
            &artifacts,
        );
        let expected_hdr = format!("Basic {expected_b64}");
        assert!(
            mgr.identities[0]
                .headers
                .iter()
                .any(|(k, v)| k == "Authorization" && v == &expected_hdr)
        );
    }
}
