//! GraphQL endpoint checks: whether the schema can be read by introspection, and whether the
//! endpoint runs a batch of queries in one request (which removes a natural rate limit). Both
//! only run when the target looks like a GraphQL endpoint, so no other endpoint is POSTed to.

use crate::checks::active::Sender;
use crate::insertion::{BaseRequest, PreparedRequest};
use crate::scan::{
    Confidence, Finding, GRAPHQL_ALIAS_LIMIT, GRAPHQL_BATCHING, GRAPHQL_CSRF,
    GRAPHQL_FIELD_SUGGESTIONS, GRAPHQL_INTROSPECTION, JWT_SIG_NOT_VERIFIED, JWT_WEAK_SECRET,
};

/// Whether a URL looks like a GraphQL endpoint: "graphql" anywhere in its path, or a path
/// segment named `gql`. Anything else is left alone, so no other endpoint is POSTed to.
fn looks_like_graphql(url: &str) -> bool {
    let path = crate::http::split_url(url).1.to_ascii_lowercase();
    let path = path.split(['?', '#']).next().unwrap_or("");
    path.contains("graphql") || path.split('/').any(|seg| seg == "gql")
}

/// The schema's type list from an introspection answer, when the answer really carries one:
/// `data.__schema.types` as a non-empty array. An error that merely names `__schema` (the
/// message many servers send when introspection is turned off) does not count.
fn introspected_types(body: &str) -> usize {
    serde_json::from_str::<serde_json::Value>(body.trim())
        .ok()
        .and_then(|v| v.pointer("/data/__schema/types").and_then(|t| t.as_array()).map(Vec::len))
        .unwrap_or(0)
}

/// How many operations of a batch answer actually ran: elements of a JSON array that carry
/// `data.__typename`. An array of errors that quote the field name is not a batch that ran.
fn batch_results(body: &str) -> usize {
    match serde_json::from_str::<serde_json::Value>(body.trim()) {
        Ok(serde_json::Value::Array(items)) => {
            items.iter().filter(|i| i.pointer("/data/__typename").is_some_and(|t| t.is_string())).count()
        }
        _ => 0,
    }
}

/// Count how many `a0..aN` aliased `__typename` fields came back in `data`.
fn alias_results(body: &str) -> usize {
    serde_json::from_str::<serde_json::Value>(body.trim())
        .ok()
        .and_then(|v| v.pointer("/data").and_then(|d| d.as_object()).map(|m| {
            m.iter().filter(|(k, val)| k.starts_with('a') && val.is_string()).count()
        }))
        .unwrap_or(0)
}

/// True when a GraphQL error payload offers schema field suggestions ("Did you mean ...").
fn has_field_suggestion(body: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(body.trim())
        .ok()
        .and_then(|v| v.get("errors").and_then(|e| e.as_array()).cloned())
        .is_some_and(|errs| {
            errs.iter().any(|e| {
                e.get("message")
                    .and_then(|m| m.as_str())
                    .is_some_and(|msg| msg.to_ascii_lowercase().contains("did you mean"))
            })
        })
}

/// True when a GraphQL response carries `data.__typename` as a string.
fn has_typename_data(body: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(body.trim())
        .ok()
        .and_then(|v| v.pointer("/data/__typename").and_then(|t| t.as_str()).map(|s| !s.is_empty()))
        .unwrap_or(false)
}

/// When `start` looks like a GraphQL endpoint, test introspection, field suggestions,
/// query batching, alias limits, and GET/form-encoded transport acceptance.
pub fn graphql(start: &str, send: &mut Sender) -> Vec<Finding> {
    graphql_filtered(start, &std::collections::HashSet::new(), send)
}

/// GraphQL active checks honoring `disabled` check names before sending probes.
pub fn graphql_filtered(
    start: &str,
    disabled: &std::collections::HashSet<String>,
    send: &mut Sender,
) -> Vec<Finding> {
    let check_intro = !disabled.contains(GRAPHQL_INTROSPECTION.1);
    let check_suggest = !disabled.contains(GRAPHQL_FIELD_SUGGESTIONS.1);
    let check_batch = !disabled.contains(GRAPHQL_BATCHING.1);
    let check_alias = !disabled.contains(GRAPHQL_ALIAS_LIMIT.1);
    let check_csrf = !disabled.contains(GRAPHQL_CSRF.1);
    if !looks_like_graphql(start)
        || (!check_intro && !check_suggest && !check_batch && !check_alias && !check_csrf)
    {
        return Vec::new();
    }
    let (host, path) = crate::http::split_url(start);
    let mut out = Vec::new();

    // Introspection: the standard schema query. If the schema types come back, it is open.
    let mut intro_types = 0usize;
    if check_intro {
        let intro_req = PreparedRequest {
            method: "POST".into(),
            url: start.to_string(),
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: r#"{"query":"{__schema{types{name}}}"}"#.to_string(),
        };
        let r = send(&intro_req, true);
        intro_types = introspected_types(&r.body);
        if intro_types > 0 {
            let mut f = Finding::new(
                GRAPHQL_INTROSPECTION,
                Confidence::Firm,
                &host,
                &path,
                &format!(
                    "The GraphQL endpoint answered an introspection query with its schema ({intro_types} types). \
                     Disable introspection in production unless clients require it."
                ),
            );
            f.point = "GraphQL introspection".to_string();
            f.request = intro_req.to_raw();
            f.response = r.raw_response();
            out.push(f);
        }
    }
    if check_suggest && intro_types == 0 {
        // When introspection is disabled or unavailable, check whether field suggestions still expose schema names.
        let suggest_req = PreparedRequest {
            method: "POST".into(),
            url: start.to_string(),
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: r#"{"query":"{__typname}"}"#.to_string(),
        };
        let rs = send(&suggest_req, true);
        if has_field_suggestion(&rs.body) {
            let mut f = Finding::new(
                GRAPHQL_FIELD_SUGGESTIONS,
                Confidence::Firm,
                &host,
                &path,
                "The GraphQL endpoint returns \"Did you mean\" field suggestions in validation errors \
                 even when introspection is disabled. Disable field suggestions in production.",
            );
            f.point = "GraphQL field suggestions".to_string();
            f.request = suggest_req.to_raw();
            f.response = rs.raw_response();
            out.push(f);
        }
    }

    // Batching: a JSON array of two queries.
    if check_batch {
        let batch_req = PreparedRequest {
            method: "POST".into(),
            url: start.to_string(),
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: r#"[{"query":"{__typename}"},{"query":"{__typename}"}]"#.to_string(),
        };
        let r = send(&batch_req, true);
        if batch_results(&r.body) >= 2 {
            let mut f = Finding::new(
                GRAPHQL_BATCHING,
                Confidence::Tentative,
                &host,
                &path,
                "The GraphQL endpoint ran a batch of queries sent in one request. Cap batch size and query cost.",
            );
            f.point = "GraphQL batching".to_string();
            f.request = batch_req.to_raw();
            f.response = r.raw_response();
            out.push(f);
        }
    }

    // Alias amplification: 15 aliased __typename fields in one document.
    if check_alias {
        let aliases: String = (0..15).map(|i| format!("a{i}:__typename")).collect::<Vec<_>>().join(" ");
        let alias_req = PreparedRequest {
            method: "POST".into(),
            url: start.to_string(),
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: format!(r#"{{"query":"{{{aliases}}}"}}"#),
        };
        let ra = send(&alias_req, true);
        if alias_results(&ra.body) >= 15 {
            let mut f = Finding::new(
                GRAPHQL_ALIAS_LIMIT,
                Confidence::Tentative,
                &host,
                &path,
                "The GraphQL endpoint resolved 15 aliased fields in a single operation without a limit. \
                 Enforce query cost, alias count, and nesting depth limits.",
            );
            f.point = "GraphQL aliases".to_string();
            f.request = alias_req.to_raw();
            f.response = ra.raw_response();
            out.push(f);
        }
    }

    // GET and urlencoded POST acceptance (cross-site request transport surface).
    if check_csrf {
        let sep = if start.contains('?') { '&' } else { '?' };
        let get_req = PreparedRequest {
            method: "GET".into(),
            url: format!("{start}{sep}query=%7B__typename%7D"),
            headers: Vec::new(),
            body: String::new(),
        };
        let rg = send(&get_req, true);
        let form_req = PreparedRequest {
            method: "POST".into(),
            url: start.to_string(),
            headers: vec![("Content-Type".into(), "application/x-www-form-urlencoded".into())],
            body: "query=%7B__typename%7D".to_string(),
        };
        let rf = send(&form_req, true);
        if has_typename_data(&rg.body) || has_typename_data(&rf.body) {
            let via = match (has_typename_data(&rg.body), has_typename_data(&rf.body)) {
                (true, true) => "GET query parameters and form-encoded POST bodies",
                (true, false) => "GET query parameters",
                (false, true) => "form-encoded POST bodies",
                (false, false) => unreachable!(),
            };
            let (ev_req, ev_resp) = if has_typename_data(&rf.body) { (&form_req, &rf) } else { (&get_req, &rg) };
            let mut f = Finding::new(
                GRAPHQL_CSRF,
                Confidence::Firm,
                &host,
                &path,
                &format!(
                    "The GraphQL endpoint executes queries sent via {via}. Restrict mutations and state-changing \
                     operations to application/json POST requests with anti-CSRF protection."
                ),
            );
            f.point = "GraphQL transport".to_string();
            f.request = ev_req.to_raw();
            f.response = ev_resp.raw_response();
            out.push(f);
        }
    }
    out
}

/// Inspect a compact JWS/JWT (`header.payload.sig`) and return `(alg, signing_input, sig_bytes)`.
fn parse_compact_jwt(token: &str) -> Option<(String, String, Vec<u8>)> {
    let mut parts = token.split('.');
    let h_b64 = parts.next()?;
    let p_b64 = parts.next()?;
    let s_b64 = parts.next()?;
    if parts.next().is_some() || h_b64.is_empty() || p_b64.is_empty() {
        return None;
    }
    let h_bytes = crate::codec::base64_decode(h_b64);
    let hdr: serde_json::Value = serde_json::from_slice(&h_bytes).ok()?;
    let alg = hdr.get("alg")?.as_str()?.to_string();
    let sig = crate::codec::base64_decode(s_b64);
    Some((alg, format!("{h_b64}.{p_b64}"), sig))
}

/// Check whether an HMAC-signed JWT matches any candidate key from a user-supplied key list.
pub fn check_hmac_key_list(token: &str, keys: &[String]) -> Option<String> {
    if keys.is_empty() {
        return None;
    }
    let (alg, signing_input, sig) = parse_compact_jwt(token)?;
    let hash = match alg.as_str() {
        "HS256" => crate::decoder_ops::Hash::Sha256,
        "HS384" => crate::decoder_ops::Hash::Sha384,
        "HS512" => crate::decoder_ops::Hash::Sha512,
        _ => return None,
    };
    if sig.is_empty() {
        return None;
    }
    for key in keys {
        let candidate = crate::decoder_ops::hmac_raw(hash, key.as_bytes(), signing_input.as_bytes());
        if candidate == sig {
            return Some(alg);
        }
    }
    None
}

/// Produce a token with a deliberately invalid signature byte (negative verification test).
fn invalidate_jwt_signature(token: &str) -> Option<String> {
    let mut parts = token.split('.');
    let h = parts.next()?;
    let p = parts.next()?;
    let s = parts.next()?;
    if parts.next().is_some() || s.len() < 4 {
        return None;
    }
    let mut chars: Vec<char> = s.chars().collect();
    // Flip a leading character rather than the last one, because trailing base64url characters
    // carry discarded padding bits on HS256/HS512/RS256 signatures and can decode unchanged.
    chars[0] = if chars[0] == 'A' { 'B' } else { 'A' };
    let bad_sig: String = chars.into_iter().collect();
    Some(format!("{h}.{p}.{bad_sig}"))
}

/// Audit JWTs carried in `base` (merged with `extra_headers`) for:
/// 1. Offline HMAC key hygiene against user-supplied `jwt_keys`.
/// 2. Signature verification enforcement: checks that an endpoint rejects a token whose
///    signature has been invalidated, while confirming the endpoint actually requires the token
///    (by also comparing against an unauthenticated request without the token).
pub fn jwt_active(
    base: &BaseRequest,
    extra_headers: &[(String, String)],
    jwt_keys: &[String],
    send: &mut Sender,
) -> Vec<Finding> {
    jwt_active_filtered(base, extra_headers, jwt_keys, &std::collections::HashSet::new(), send)
}

/// Active JWT audit honoring `disabled` check names before sending probes.
pub fn jwt_active_filtered(
    base: &BaseRequest,
    extra_headers: &[(String, String)],
    jwt_keys: &[String],
    disabled: &std::collections::HashSet<String>,
    send: &mut Sender,
) -> Vec<Finding> {
    let check_weak = !disabled.contains(JWT_WEAK_SECRET.1);
    let check_sig = !disabled.contains(JWT_SIG_NOT_VERIFIED.1);
    if !check_weak && !check_sig {
        return Vec::new();
    }
    let mut merged = base.headers.clone();
    for (k, v) in extra_headers {
        if !merged.iter().any(|(h, _)| h.eq_ignore_ascii_case(k)) {
            merged.push((k.clone(), v.clone()));
        }
    }
    // Locate the first signed JWT carried in Authorization: Bearer or Cookie headers.
    let mut found: Option<(usize, String, String)> = None; // (header_idx, location_label, token)
    for (idx, (k, v)) in merged.iter().enumerate() {
        if k.eq_ignore_ascii_case("authorization") {
            if let Some(tok) = v.trim().strip_prefix("Bearer ").or_else(|| v.trim().strip_prefix("bearer ")) {
                let tok = tok.trim();
                if parse_compact_jwt(tok).is_some() {
                    found = Some((idx, "Authorization header".into(), tok.to_string()));
                    break;
                }
            }
        } else if k.eq_ignore_ascii_case("cookie") {
            for part in v.split(';') {
                if let Some((cname, cval)) = part.split_once('=') {
                    let cval = cval.trim();
                    if parse_compact_jwt(cval).is_some() {
                        found = Some((idx, format!("Cookie {}", cname.trim()), cval.to_string()));
                        break;
                    }
                }
            }
            if found.is_some() {
                break;
            }
        }
    }
    let Some((hdr_idx, loc_label, token)) = found else {
        return Vec::new();
    };
    let (host, path) = crate::http::split_url(&base.url);
    let mut out = Vec::new();

    let baseline_req = PreparedRequest {
        method: base.method.clone(),
        url: base.url.clone(),
        headers: merged.clone(),
        body: base.body.clone(),
    };

    // 1. Offline HMAC key-hygiene check against user-supplied key list.
    let mut weak_secret_idx = None;
    if check_weak {
        if let Some(alg) = check_hmac_key_list(&token, jwt_keys) {
            let mut f = Finding::new(
                JWT_WEAK_SECRET,
                Confidence::Certain,
                &host,
                &path,
                &format!(
                    "The {alg} web token carried in {loc_label} verified against a candidate key from \
                     the configured key list. Rotate the signing key to a high-entropy random secret \
                     or migrate to asymmetric signing."
                ),
            );
            f.point = loc_label.clone();
            f.request = baseline_req.to_raw();
            if let Some(pos) = f.request.find(&token) {
                f.req_highlights.push((pos, pos + token.len()));
            }
            weak_secret_idx = Some(out.len());
            out.push(f);
        }
    }

    if !check_sig {
        return out;
    }

    // 2. Signature enforcement check: compare valid baseline vs missing token vs invalid signature.
    let Some(bad_tok) = invalidate_jwt_signature(&token) else {
        return out;
    };
    let r_base = send(&baseline_req, false);
    if let Some(idx) = weak_secret_idx {
        out[idx].response = r_base.raw_response();
    }
    let base_code = crate::http::status_code(&r_base.status);
    if !matches!(base_code, Some(200..=299)) {
        return out;
    }

    // Remove the token completely to confirm the endpoint actually enforces authentication.
    let mut no_tok_hdrs = merged.clone();
    if no_tok_hdrs[hdr_idx].0.eq_ignore_ascii_case("authorization") {
        no_tok_hdrs.remove(hdr_idx);
    } else {
        no_tok_hdrs[hdr_idx].1 = no_tok_hdrs[hdr_idx].1.replace(&token, "");
    }
    let r_anon = send(
        &PreparedRequest {
            method: base.method.clone(),
            url: base.url.clone(),
            headers: no_tok_hdrs,
            body: base.body.clone(),
        },
        false,
    );
    let anon_rejected = !matches!(crate::http::status_code(&r_anon.status), Some(200..=299))
        || crate::checks::active::body_similarity(&r_base.body, &r_anon.body) < 0.85;
    if !anon_rejected {
        // Public endpoint that returns the same 2xx regardless of authentication.
        return out;
    }

    let mut bad_hdrs = merged;
    bad_hdrs[hdr_idx].1 = bad_hdrs[hdr_idx].1.replace(&token, &bad_tok);
    let bad_req = PreparedRequest {
        method: base.method.clone(),
        url: base.url.clone(),
        headers: bad_hdrs,
        body: base.body.clone(),
    };
    let r_bad = send(&bad_req, false);
    if crate::http::status_code(&r_bad.status) == base_code
        && crate::checks::active::body_similarity(&r_base.body, &r_bad.body) >= 0.90
    {
        let mut f = Finding::new(
            JWT_SIG_NOT_VERIFIED,
            Confidence::Firm,
            &host,
            &path,
            &format!(
                "The endpoint requires a web token in {loc_label} (rejecting unauthenticated requests) \
                 but accepted a token whose cryptographic signature was invalidated. Always verify \
                 token signatures with an explicit algorithm allowlist before trusting claims."
            ),
        );
        f.point = loc_label;
        f.request = bad_req.to_raw();
        f.response = r_bad.raw_response();
        out.push(f);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_disabled_introspection_error_is_not_an_open_schema() {
        let disabled = r#"{"errors":[{"message":"GraphQL introspection is not allowed, but the query contained __schema or __type"}]}"#;
        assert_eq!(introspected_types(disabled), 0);
        assert_eq!(introspected_types(r#"{"data":{"__schema":{"types":[{"name":"Query"}]}}}"#), 1);
    }

    #[test]
    fn an_array_of_errors_is_not_a_batch_that_ran() {
        let errors = r#"[{"errors":[{"message":"Cannot query field __typename"}]},{"errors":[{"message":"__typename"}]}]"#;
        assert_eq!(batch_results(errors), 0);
        assert_eq!(batch_results(r#"[{"data":{"__typename":"Query"}},{"data":{"__typename":"Query"}}]"#), 2);
    }

    #[test]
    fn graphql_endpoints_are_recognised_by_path() {
        assert!(looks_like_graphql("https://a.test/graphql"));
        assert!(looks_like_graphql("https://a.test/api/gql"));
        assert!(!looks_like_graphql("https://a.test/api/users?q=graphql"));
    }

    #[test]
    fn graphql_deeper_checks_detect_suggestions_aliases_and_csrf() {
        let mut srv = |req: &PreparedRequest, _: bool| {
            let body = if req.body.contains("__schema") {
                r#"{"errors":[{"message":"introspection disabled"}]}"#.to_string()
            } else if req.body.contains("__typname") {
                r#"{"errors":[{"message":"Cannot query field __typname. Did you mean __typename?"}]}"#.to_string()
            } else if req.body.contains("a14:__typename") {
                let mut m = serde_json::Map::new();
                for i in 0..15 {
                    m.insert(format!("a{i}"), serde_json::Value::String("Query".into()));
                }
                serde_json::json!({ "data": m }).to_string()
            } else if req.method == "GET" && req.url.contains("__typename") {
                r#"{"data":{"__typename":"Query"}}"#.to_string()
            } else {
                r#"{"errors":[]}"#.to_string()
            };
            crate::http::SendResult {
                status: "200 OK".into(), version: "HTTP/1.1".into(), body: body.clone(), raw_body: None,
                elapsed: Default::default(), headers: String::new(), length: body.len(), mime: "application/json".into(), error: None,
            }
        };
        let findings = graphql("https://api.test/graphql", &mut srv);
        assert!(findings.iter().any(|f| f.name == GRAPHQL_FIELD_SUGGESTIONS.1));
        assert!(findings.iter().any(|f| f.name == GRAPHQL_ALIAS_LIMIT.1));
        assert!(findings.iter().any(|f| f.name == GRAPHQL_CSRF.1));
    }

    #[test]
    fn jwt_active_detects_weak_hmac_key_and_unverified_signature() {
        let h = crate::codec::base64_encode(br#"{"alg":"HS256","typ":"JWT"}"#, true, false);
        let p = crate::codec::base64_encode(br#"{"sub":"42"}"#, true, false);
        let signing = format!("{h}.{p}");
        let sig_bytes = crate::decoder_ops::hmac_raw(crate::decoder_ops::Hash::Sha256, b"sample-test-key", signing.as_bytes());
        let s = crate::codec::base64_encode(&sig_bytes, true, false);
        let tok = format!("{signing}.{s}");

        assert_eq!(check_hmac_key_list(&tok, &["wrong".into(), "sample-test-key".into()]), Some("HS256".into()));
        assert_eq!(check_hmac_key_list(&tok, &["wrong".into()]), None);

        let base = BaseRequest {
            method: "GET".into(),
            url: "https://api.test/me".into(),
            headers: vec![("Authorization".into(), format!("Bearer {tok}"))],
            body: String::new(),
            custom_points: Vec::new(),
        };
        // Endpoint requires Bearer header to be present, but never verifies signature
        let mut srv = |req: &PreparedRequest, _: bool| {
            let has_auth = req.headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("authorization") && v.starts_with("Bearer "));
            let (status, body) = if has_auth { ("200 OK", r#"{"user":"alice"}"#) } else { ("401 Unauthorized", "denied") };
            crate::http::SendResult {
                status: status.into(), version: "HTTP/1.1".into(), body: body.into(), raw_body: None,
                elapsed: Default::default(), headers: String::new(), length: body.len(), mime: "application/json".into(), error: None,
            }
        };
        let findings = jwt_active(&base, &[], &["sample-test-key".into()], &mut srv);
        let weak = findings.iter().find(|f| f.name == JWT_WEAK_SECRET.1).expect("weak secret finding");
        assert!(weak.request.contains(&tok), "weak secret request should carry valid token");
        assert!(!weak.request.contains("url-encoded"), "unexpected request");
        assert!(weak.response.contains(r#"{"user":"alice"}"#), "weak secret response should carry baseline response");
        assert!(!weak.req_highlights.is_empty(), "weak secret should highlight token in request");
        let sig = findings.iter().find(|f| f.name == JWT_SIG_NOT_VERIFIED.1).expect("unverified signature finding");
        assert!(!sig.request.contains(&tok), "unverified signature request should carry invalidated token");
        assert_ne!(weak.request, sig.request);
    }

    #[test]
    fn graphql_introspection_and_batching_carry_own_exchanges() {
        let mut srv = |req: &PreparedRequest, _: bool| {
            let body = if req.body.contains("__schema") {
                r#"{"data":{"__schema":{"types":[{"name":"Query"}]}}}"#.to_string()
            } else if req.body.trim_start().starts_with('[') {
                r#"[{"data":{"__typename":"Query"}},{"data":{"__typename":"Query"}}]"#.to_string()
            } else if req.method == "POST" && req.headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("content-type") && v.contains("x-www-form-urlencoded")) {
                r#"{"data":{"__typename":"Query"}}"#.to_string()
            } else {
                r#"{"errors":[]}"#.to_string()
            };
            crate::http::SendResult {
                status: "200 OK".into(), version: "HTTP/1.1".into(), body: body.clone(), raw_body: None,
                elapsed: Default::default(), headers: String::new(), length: body.len(), mime: "application/json".into(), error: None,
            }
        };
        let findings = graphql("https://api.test/graphql", &mut srv);
        let intro = findings.iter().find(|f| f.name == GRAPHQL_INTROSPECTION.1).expect("introspection");
        assert!(intro.request.contains("__schema"), "{}", intro.request);
        assert!(!intro.request.contains("x-www-form-urlencoded"), "{}", intro.request);
        assert!(intro.response.contains("__schema"), "{}", intro.response);

        let batch = findings.iter().find(|f| f.name == GRAPHQL_BATCHING.1).expect("batching");
        assert!(batch.request.contains(r#"[{"query":"{__typename}""#), "{}", batch.request);
        assert!(!batch.request.contains("x-www-form-urlencoded"), "{}", batch.request);
        assert!(batch.response.contains("__typename"), "{}", batch.response);

        let csrf = findings.iter().find(|f| f.name == GRAPHQL_CSRF.1).expect("csrf");
        assert!(csrf.request.contains("x-www-form-urlencoded"), "{}", csrf.request);
    }

    #[test]
    fn disabled_graphql_and_jwt_checks_send_zero_probes() {
        let mut gql_calls = 0usize;
        let mut gql_srv = |_: &PreparedRequest, _: bool| {
            gql_calls += 1;
            crate::http::SendResult {
                status: "200 OK".into(),
                version: "HTTP/1.1".into(),
                body: r#"{"errors":[]}"#.into(),
                raw_body: None,
                elapsed: Default::default(),
                headers: String::new(),
                length: 13,
                mime: "application/json".into(),
                error: None,
            }
        };
        let all_gql: std::collections::HashSet<String> = [
            GRAPHQL_INTROSPECTION.1,
            GRAPHQL_FIELD_SUGGESTIONS.1,
            GRAPHQL_BATCHING.1,
            GRAPHQL_ALIAS_LIMIT.1,
            GRAPHQL_CSRF.1,
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        assert!(graphql_filtered("https://api.test/graphql", &all_gql, &mut gql_srv).is_empty());
        assert_eq!(gql_calls, 0, "all GraphQL checks disabled -> 0 requests");

        // Disabling only batching and CSRF still runs introspection/alias without batching/CSRF requests
        let mut partial_gql = std::collections::HashSet::new();
        partial_gql.insert(GRAPHQL_BATCHING.1.to_string());
        partial_gql.insert(GRAPHQL_CSRF.1.to_string());
        let mut seen_bodies = Vec::new();
        let mut partial_srv = |req: &PreparedRequest, _: bool| {
            seen_bodies.push((req.method.clone(), req.body.clone()));
            crate::http::SendResult {
                status: "200 OK".into(),
                version: "HTTP/1.1".into(),
                body: r#"{"errors":[]}"#.into(),
                raw_body: None,
                elapsed: Default::default(),
                headers: String::new(),
                length: 13,
                mime: "application/json".into(),
                error: None,
            }
        };
        let _ = graphql_filtered("https://api.test/graphql", &partial_gql, &mut partial_srv);
        assert!(!seen_bodies.iter().any(|(_, b)| b.trim_start().starts_with('[')));
        assert!(!seen_bodies.iter().any(|(m, b)| m == "GET" || b.contains("__typename%7D")));

        // JWT: disabling JWT_SIG_NOT_VERIFIED sends 0 network requests even when JWT_WEAK_SECRET is enabled
        let h = crate::codec::base64_encode(br#"{"alg":"HS256","typ":"JWT"}"#, true, false);
        let p = crate::codec::base64_encode(br#"{"sub":"42"}"#, true, false);
        let signing = format!("{h}.{p}");
        let sig_bytes = crate::decoder_ops::hmac_raw(crate::decoder_ops::Hash::Sha256, b"sample-test-key", signing.as_bytes());
        let tok = format!("{signing}.{}", crate::codec::base64_encode(&sig_bytes, true, false));
        let base = BaseRequest {
            method: "GET".into(),
            url: "https://api.test/me".into(),
            headers: vec![("Authorization".into(), format!("Bearer {tok}"))],
            body: String::new(),
            custom_points: Vec::new(),
        };
        let jwt_calls = std::cell::Cell::new(0usize);
        let mut jwt_srv = |_: &PreparedRequest, _: bool| {
            jwt_calls.set(jwt_calls.get() + 1);
            crate::http::SendResult {
                status: "200 OK".into(),
                version: "HTTP/1.1".into(),
                body: String::new(),
                raw_body: None,
                elapsed: Default::default(),
                headers: String::new(),
                length: 0,
                mime: "application/json".into(),
                error: None,
            }
        };
        let mut no_sig = std::collections::HashSet::new();
        no_sig.insert(JWT_SIG_NOT_VERIFIED.1.to_string());
        let found = jwt_active_filtered(&base, &[], &["sample-test-key".into()], &no_sig, &mut jwt_srv);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, JWT_WEAK_SECRET.1);
        assert_eq!(jwt_calls.get(), 0, "JWT_SIG_NOT_VERIFIED disabled -> 0 network requests");

        no_sig.insert(JWT_WEAK_SECRET.1.to_string());
        assert!(jwt_active_filtered(&base, &[], &["sample-test-key".into()], &no_sig, &mut jwt_srv).is_empty());
        assert_eq!(jwt_calls.get(), 0);
    }

    #[test]
    fn invalidate_jwt_signature_changes_decoded_bytes_for_trailing_padding() {
        // 32-byte (HS256), 64-byte (HS512), and 256-byte (RS256) zero-filled signatures all end
        // in 'A' with discarded trailing base64url padding bits.
        for len in [32usize, 64, 256] {
            let sig_b64 = crate::codec::base64_encode(&vec![0u8; len], true, false);
            assert!(sig_b64.ends_with('A'), "expected trailing 'A' for len {len}: {sig_b64}");
            let tok = format!("hdr.pay.{sig_b64}");
            let bad = invalidate_jwt_signature(&tok).expect("mutated token");
            let bad_sig = bad.rsplit('.').next().unwrap();
            assert_ne!(
                crate::codec::base64_decode(&sig_b64),
                crate::codec::base64_decode(bad_sig),
                "decoded bytes must differ for {len}-byte signature"
            );
        }
    }
}
