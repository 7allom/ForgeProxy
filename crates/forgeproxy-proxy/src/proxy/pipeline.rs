//! Unified HTTP/1.1 and HTTP/2 proxy exchange pipeline.
//!
//! Both `ws_exchange::exchange` (HTTP/1.1) and `tls_h2::serve_h2_requests` (HTTP/2) funnel
//! through [`run_exchange`] and [`record_completed`] so Match & Replace rules, Rhai traffic
//! hooks, gzip/deflate decompression, `Content-Length` reconciliation, Request/Response
//! Intercept, upstream routing, and history recording stay identical across protocols.

use super::*;

/// Client-side wire framing details carried into the unified pipeline.
#[derive(Clone, Copy, Debug)]
pub(super) enum ClientProto {
    Http1 {
        latin1: bool,
        keep_alive: bool,
        dechunked: bool,
        had_body: bool,
    },
    Http2,
}

impl ClientProto {
    fn is_h2(self) -> bool {
        matches!(self, ClientProto::Http2)
    }

    fn version_label(self) -> &'static str {
        if self.is_h2() { "HTTP/2" } else { "HTTP/1.1" }
    }

    fn latin1(self) -> bool {
        match self {
            ClientProto::Http1 { latin1, .. } => latin1,
            ClientProto::Http2 => false,
        }
    }

    fn keep_alive(self) -> bool {
        match self {
            ClientProto::Http1 { keep_alive, .. } => keep_alive,
            ClientProto::Http2 => false,
        }
    }

    fn dechunked(self) -> bool {
        match self {
            ClientProto::Http1 { dechunked, .. } => dechunked,
            ClientProto::Http2 => false,
        }
    }

    fn had_body(self) -> bool {
        match self {
            ClientProto::Http1 { had_body, .. } => had_body,
            ClientProto::Http2 => false,
        }
    }
}

/// Normalized incoming request from either the HTTP/1.1 or HTTP/2 frontend.
pub(super) struct IncomingRequest {
    pub proto: ClientProto,
    pub method: String,
    pub path: String,
    /// Newline-separated request headers (hop-by-hop stripped; includes `Host` and `Connection: close`).
    pub headers_text: String,
    pub body: Vec<u8>,
}

/// Outcome of [`run_exchange`].
#[allow(clippy::large_enum_variant)]
pub(super) enum PipelineOutcome {
    DroppedRequest { method: String, path: String },
    DroppedResponse { method: String, path: String },
    Completed(PreparedResponse),
}

/// Ready-to-send response plus metadata needed to record the exchange after transmission.
pub(super) struct PreparedResponse {
    pub first: String,
    pub status: String,
    pub status_code: u16,
    pub kept_headers: Vec<String>,
    pub body: Vec<u8>,
    pub remainder: Option<Box<dyn Read + Send>>,
    pub truncated: bool,
    pub resp_latin1: bool,
    pub upstream_h2: bool,
    pub read_timeout: Duration,
    pub body_limit: usize,
    method: String,
    path: String,
    host: String,
    edited_port: Option<u16>,
    mime: String,
    sent_at: std::time::Instant,
    raw_request: String,
    recorded_request: crate::http::Message,
}

impl PreparedResponse {
    pub(super) fn is_bodyless(&self) -> bool {
        is_bodyless_response(&self.method, self.status_code)
    }
}

fn describe_head(head_s: &str) -> (String, String) {
    let line = head_s.lines().next().unwrap_or("");
    let status = line
        .split_once(' ')
        .map(|(_, r)| r.trim().to_string())
        .unwrap_or_else(|| line.trim().to_string());
    let mime = header(head_s, "content-type")
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .to_string();
    (status, mime)
}

fn is_bodyless_response(method: &str, code: u16) -> bool {
    method.eq_ignore_ascii_case("HEAD") || (100..200).contains(&code) || code == 204 || code == 304
}

fn has_active_traffic_hook(scripts: &[crate::script::UserScript], in_scope: bool) -> bool {
    scripts.iter().any(|s| {
        s.enabled
            && s.kind == crate::script::ScriptKind::TrafficHook
            && s.permissions.read_traffic
            && s.permissions.modify_traffic
            && (!s.in_scope_only || in_scope)
    })
}

/// Reconcile `Content-Length` inside a newline-separated headers block after a body length change.
fn reconcile_headers_content_length(headers_text: &str, body_len: usize) -> String {
    let mut lines: Vec<String> = headers_text
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| {
            !l.split(':')
                .next()
                .is_some_and(|k| k.trim().eq_ignore_ascii_case("content-length"))
        })
        .map(String::from)
        .collect();
    lines.push(format!("Content-Length: {body_len}"));
    lines.join("\n")
}

/// Execute the full proxy request/response pipeline for either HTTP/1.1 or HTTP/2.
pub(super) fn run_exchange(
    sh: &Shared,
    at: &Target,
    req: IncomingRequest,
    stop: &AtomicBool,
) -> PipelineOutcome {
    let cfg = sh.config();
    let proto = req.proto;
    let is_h2 = proto.is_h2();
    let mut method = req.method;
    let mut path = if req.path.is_empty() { "/".into() } else { req.path };
    // What history records: starts as `at.host`, updated if Intercept edits Host.
    // The upstream connection ALWAYS stays with `at` (preserving virtual-host / Host-header testing).
    let mut host = at.host.clone();
    let mut edited_port: Option<u16> = None;
    let had_body = proto.had_body() || !req.body.is_empty();

    let text_body = std::str::from_utf8(&req.body).ok().map(String::from);
    let placeholder = format!(
        "[binary body: {} bytes, forwarded unchanged; edits here are ignored]",
        req.body.len()
    );

    let req_url_for_scope = at.url(&path);
    let in_scope = cfg.scope.is_in_scope(&req_url_for_scope);
    let rules_now = rewrite::filter_for_target(&cfg.rules, &at.host, in_scope);

    let (headers_text, body_text, req_warnings) = match &text_body {
        Some(t) => rewrite::apply_collecting(&rules_now, true, &req.headers_text, t),
        None => {
            let (h, _, w) = rewrite::apply_collecting(&rules_now, true, &req.headers_text, "");
            (h, placeholder.clone(), w)
        }
    };
    for w in &req_warnings {
        log_warning(&sh.events, format!("Match & Replace: {w} on {method} {}", at.url(&path)));
    }

    let mut req_body_mutated_by_script = false;
    let (headers_text, body_text) = if cfg.scripts.is_empty() {
        (headers_text, body_text)
    } else {
        let before_len = body_text.len();
        let (h, b, script_msgs) = match &text_body {
            Some(_) => {
                let res = crate::script::run_request_hooks_full(
                    &cfg.scripts,
                    &req_url_for_scope,
                    in_scope,
                    &method,
                    &path,
                    &headers_text,
                    &body_text,
                );
                method = res.method;
                path = res.path;
                (res.headers, res.body, res.messages)
            }
            None => {
                let res = crate::script::run_request_hooks_full(
                    &cfg.scripts,
                    &req_url_for_scope,
                    in_scope,
                    &method,
                    &path,
                    &headers_text,
                    "",
                );
                method = res.method;
                path = res.path;
                (res.headers, body_text, res.messages)
            }
        };
        for msg in script_msgs {
            log(&sh.events, msg);
        }
        let h = if text_body.is_some() && b.len() != before_len {
            req_body_mutated_by_script = true;
            reconcile_headers_content_length(&h, b.len())
        } else {
            h
        };
        (h, b)
    };

    let first_line = rewrite::apply_first_line(&rules_now, &format!("{method} {path} {}", proto.version_label()));
    let mut raw = format!("{first_line}\n{headers_text}\n\n{body_text}");
    if let Some(f) = crate::http::request_facts(&raw) {
        (method, path) = (f.method, f.path);
    }

    let mut intercept_this_response = false;
    if should_hold_with(sh, &cfg, &path, &at.url(&path)) {
        let note = if is_h2 { "HTTP/2".into() } else { String::new() };
        let decision = hold_item(sh, HeldKind::Request, raw.clone(), at.url(&path), note, stop);
        let forwarded = match decision {
            Some(Decision::Forward(edited)) => Some(edited),
            Some(Decision::ForwardAndInterceptResponse(edited)) => {
                intercept_this_response = true;
                Some(edited)
            }
            _ => None,
        };
        match forwarded {
            Some(edited) => {
                raw = edited;
                // A hand-edited request line or Host header goes out on the wire and is reflected
                // in history/Site Map metadata, while the socket target stays pinned to `at`.
                if let Some(f) = crate::http::request_facts(&raw) {
                    (method, path) = (f.method, f.path);
                    if !f.host.is_empty() {
                        let (h, p) = crate::http::split_authority(&f.host);
                        host = h.trim_start_matches('[').trim_end_matches(']').to_string();
                        edited_port = p;
                    }
                }
                if cfg.fix_length && text_body.is_some() {
                    raw = crate::http::sync_content_length(raw);
                }
            }
            None => {
                return PipelineOutcome::DroppedRequest { method, path };
            }
        }
    }

    // Build upstream wire request (CRLF, sanitized headers, reconciled Content-Length).
    let (rhead, rbody) = crate::http::split_head_body(&raw);
    let body_bytes: Vec<u8> = if text_body.is_some() {
        rbody.as_bytes().to_vec()
    } else {
        req.body.clone()
    };
    let should_fix_req_cl = cfg.fix_length || proto.dechunked() || req_body_mutated_by_script;
    let mut head_lines = rhead.lines().map(|l| l.trim_end_matches('\r'));
    let raw_req_line = strip_controls(head_lines.next().unwrap_or(""));
    let wire_req_line = if is_h2 {
        // Upstream may negotiate HTTP/1.1; H2 upstream parses method/path from this line too.
        format!("{} {} HTTP/1.1", strip_controls(&method), strip_controls(&path))
    } else {
        raw_req_line
    };
    let mut out_head = vec![wire_req_line];
    for l in head_lines {
        if should_fix_req_cl
            && l.split(':')
                .next()
                .is_some_and(|k| k.trim().eq_ignore_ascii_case("content-length"))
        {
            continue;
        }
        match sanitize_header_line(l) {
            Some(clean) => {
                if clean != l {
                    log_warning(&sh.events, format!("Removed control characters from a header of {method} {}", at.url(&path)));
                }
                out_head.push(clean);
            }
            None => log_warning(
                &sh.events,
                format!(
                    "Dropped a malformed header line from {method} {}: {:?}",
                    at.url(&path),
                    l.chars().take(80).collect::<String>()
                ),
            ),
        }
    }
    if should_fix_req_cl && (!body_bytes.is_empty() || had_body) {
        out_head.push(format!("Content-Length: {}", body_bytes.len()));
    }
    let mut wire = crate::codec::encode_header_text(&out_head.join("\r\n"), proto.latin1());
    wire.extend_from_slice(b"\r\n\r\n");
    wire.extend_from_slice(&body_bytes);

    let fail = |msg: String| {
        log_error(&sh.events, msg.clone());
        let h = if is_h2 {
            "HTTP/2 502 Bad Gateway\r\ncontent-type: text/plain\r\n".to_string()
        } else {
            format!(
                "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n",
                msg.len()
            )
        };
        (
            crate::http::CONNECTION_FAILED.to_string(),
            h,
            msg.into_bytes(),
            "text/plain".to_string(),
            None,
            false,
        )
    };

    let has_resp_scripts = has_active_traffic_hook(&cfg.scripts, in_scope);
    let sent_at = std::time::Instant::now();
    type UpstreamParts = (String, String, Vec<u8>, String, Option<Box<dyn Read + Send>>, bool);
    let (status, resp_head, resp_body, mut mime, mut remainder, resp_latin1): UpstreamParts =
        match send_upstream_authed(sh, &cfg, at, &wire, &method, &path, method.eq_ignore_ascii_case("HEAD")) {
        Ok(Upstream::Complete(buf)) => {
            let mut res = crate::codec::normalize_response(crate::codec::HttpResponse::parse(&buf));
            let head_s0 = res.head_text();
            let (_, mime0) = describe_head(&head_s0);
            let body_rules = rules_now
                .iter()
                .any(|r| r.enabled && !r.kind.is_request() && !r.kind.is_header() && !r.kind.is_first_line());
            let will_intercept_resp = intercept_this_response || should_hold_response_with(sh, &cfg, &mime0, &at.url(&path));
            if body_rules || will_intercept_resp || has_resp_scripts {
                if let Some(plain) = res.header("content-encoding").and_then(|ce| crate::http::unpack_body(ce, &res.body)) {
                    res.headers
                        .retain(|(k, _)| !k.eq_ignore_ascii_case("content-encoding") && !k.eq_ignore_ascii_case("content-length"));
                    res.headers.push(("Content-Length".into(), plain.len().to_string()));
                    res.body = plain;
                }
            }
            let head_s = res.head_text();
            let (st, m) = describe_head(&head_s);
            (st, head_s, res.body, m, None, res.latin1)
        }
        Ok(Upstream::Large(prefix, unread)) => {
            let prefix = crate::codec::skip_interim(&prefix).to_vec();
            match prefix.windows(4).position(|w| w == b"\r\n\r\n") {
                Some(i) => {
                    let (head_s, latin1) = crate::codec::decode_header_bytes(&prefix[..i + 4]);
                    let (st, m) = describe_head(&head_s);
                    (st, head_s, prefix[i + 4..].to_vec(), m, Some(unread), latin1)
                }
                None => fail(format!(
                    "The response head from {}:{} is larger than {} MiB",
                    at.host,
                    at.port,
                    MAX_BUFFERED >> 20
                )),
            }
        }
        Err(msg) => fail(msg),
    };

    // For HTTP/2 clients, drain any remaining large upstream stream up to body_limit into memory.
    let mut resp_body = resp_body;
    let truncated = if is_h2 {
        if let Some(rem) = remainder.take() {
            let cap = cfg.body_limit.max(MAX_BUFFERED as usize);
            let mut extra = Vec::new();
            let _ = rem.take(cap.saturating_sub(resp_body.len()) as u64).read_to_end(&mut extra);
            resp_body.extend_from_slice(&extra);
            resp_body.len() >= cap
        } else {
            false
        }
    } else {
        remainder.is_some()
    };

    let resp_head_lf = resp_head.replace("\r\n", "\n");
    let (first_resp, rest_resp) = resp_head_lf
        .trim_end()
        .split_once('\n')
        .unwrap_or((resp_head_lf.trim_end(), ""));
    let text_or_bytes = if !truncated {
        String::from_utf8(resp_body).map_err(|e| e.into_bytes())
    } else {
        Err(resp_body)
    };
    let mut resp_body_mutated_by_script = false;
    let mut mutated_status: Option<String> = None;
    let (rest2, mut resp_body) = match text_or_bytes {
        Ok(text) => {
            let (h, b, warns) = rewrite::apply_collecting(&rules_now, false, rest_resp, &text);
            for w in &warns {
                log_warning(&sh.events, format!("Match & Replace: {w} on the response to {method} {}", at.url(&path)));
            }
            let (h, b) = if cfg.scripts.is_empty() {
                (h, b)
            } else {
                let before_len = b.len();
                let res = crate::script::run_response_hooks_full(
                    &cfg.scripts,
                    &req_url_for_scope,
                    in_scope,
                    first_resp,
                    &h,
                    &b,
                );
                if res.status != first_resp {
                    mutated_status = Some(res.status);
                }
                for msg in res.messages {
                    log(&sh.events, msg);
                }
                if res.body.len() != before_len {
                    resp_body_mutated_by_script = true;
                }
                (res.headers, res.body)
            };
            (h, b.into_bytes())
        }
        Err(resp_body) => {
            let (h, _, warns) = rewrite::apply_collecting(&rules_now, false, rest_resp, "");
            for w in &warns {
                log_warning(&sh.events, format!("Match & Replace: {w} on the response to {method} {}", at.url(&path)));
            }
            let h = if cfg.scripts.is_empty() {
                h
            } else {
                let res = crate::script::run_response_hooks_full(
                    &cfg.scripts,
                    &req_url_for_scope,
                    in_scope,
                    first_resp,
                    &h,
                    "",
                );
                if res.status != first_resp {
                    mutated_status = Some(res.status);
                }
                for msg in res.messages {
                    log(&sh.events, msg);
                }
                res.headers
            };
            (h, resp_body)
        }
    };

    let (first_resp, mut status) = if let Some(new_st) = mutated_status {
        let new_first = if new_st.len() >= 5 && new_st[..5].eq_ignore_ascii_case("HTTP/") {
            new_st
        } else {
            let prefix = first_resp.split_whitespace().next().unwrap_or(proto.version_label());
            format!("{prefix} {new_st}")
        };
        let (st, _) = describe_head(&new_first);
        (new_first, st)
    } else {
        (first_resp.to_string(), status)
    };

    let mut kept_resp: Vec<String> = rest2
        .lines()
        .filter_map(|l| sanitize_header_line(l.trim_end_matches('\r')))
        .collect();

    let code: u16 = status.split_whitespace().next().and_then(|c| c.parse().ok()).unwrap_or(0);
    let bodyless = is_bodyless_response(&method, code);

    // Reconcile Content-Length when Rhai on_response mutated the response body length.
    if !truncated && resp_body_mutated_by_script && !bodyless {
        kept_resp.retain(|l| {
            !l.split(':')
                .next()
                .is_some_and(|k| k.trim().eq_ignore_ascii_case("content-length"))
        });
        kept_resp.push(format!("Content-Length: {}", resp_body.len()));
    }
    // For truncated H2 responses, avoid sending a mismatched content-length header.
    if is_h2 && truncated {
        kept_resp.retain(|l| {
            !l.split(':')
                .next()
                .is_some_and(|k| k.trim().eq_ignore_ascii_case("content-length"))
        });
    }

    if !is_h2 {
        if truncated {
            kept_resp.retain(|l| !l.to_ascii_lowercase().starts_with("connection:"));
            kept_resp.push("Connection: close".into());
        } else if proto.keep_alive() {
            let has_cl = kept_resp
                .iter()
                .any(|l| l.split(':').next().is_some_and(|k| k.trim().eq_ignore_ascii_case("content-length")));
            let chunked = kept_resp.iter().any(|l| {
                l.to_ascii_lowercase().starts_with("transfer-encoding:")
                    && l.to_ascii_lowercase().contains("chunked")
            });
            kept_resp.retain(|l| !l.to_ascii_lowercase().starts_with("connection:"));
            if !has_cl && !chunked && !bodyless {
                kept_resp.push(format!("Content-Length: {}", resp_body.len()));
            }
            kept_resp.push("Connection: keep-alive".into());
        }
    }

    let mut first = first_resp.to_string();
    if !truncated && (intercept_this_response || should_hold_response_with(sh, &cfg, &mime, &at.url(&path))) {
        let resp_text = std::str::from_utf8(&resp_body).ok().map(String::from);
        let resp_placeholder = format!(
            "[binary response body: {} bytes, forwarded unchanged; edits here are ignored]",
            resp_body.len()
        );
        let body_shown = resp_text.as_deref().unwrap_or(&resp_placeholder);
        let resp_raw = if kept_resp.is_empty() {
            format!("{}\n\n{body_shown}", strip_controls(&first))
        } else {
            format!("{}\n{}\n\n{body_shown}", strip_controls(&first), kept_resp.join("\n"))
        };
        let note = if is_h2 {
            format!("HTTP/2 {method} {path}")
        } else {
            format!("{method} {path}")
        };
        match hold_item(sh, HeldKind::Response, resp_raw, at.url(&path), note, stop) {
            Some(Decision::Forward(edited)) | Some(Decision::ForwardAndInterceptResponse(edited)) => {
                let (ehead, ebody) = crate::http::split_head_body(&edited);
                let mut elines = ehead.lines().map(|l| l.trim_end_matches('\r'));
                if let Some(new_first) = elines.next().filter(|s| !s.trim().is_empty()) {
                    first = strip_controls(new_first);
                }
                if resp_text.is_some() {
                    resp_body = ebody.as_bytes().to_vec();
                }
                let new_code: u16 = first
                    .split_whitespace()
                    .nth(1)
                    .and_then(|c| c.parse().ok())
                    .unwrap_or(code);
                let new_bodyless = is_bodyless_response(&method, new_code);
                let fix_len = cfg.fix_length;
                kept_resp = elines
                    .filter(|l| {
                        !(fix_len
                            && resp_text.is_some()
                            && !new_bodyless
                            && l.split(':')
                                .next()
                                .is_some_and(|k| k.trim().eq_ignore_ascii_case("content-length")))
                    })
                    .filter_map(sanitize_header_line)
                    .collect();
                if fix_len && resp_text.is_some() && !new_bodyless {
                    kept_resp.push(format!("Content-Length: {}", resp_body.len()));
                }
                let rebuilt = format!("{first}\n{}", kept_resp.join("\n"));
                let (new_status, new_mime) = describe_head(&rebuilt);
                status = new_status;
                mime = new_mime;
            }
            _ => {
                return PipelineOutcome::DroppedResponse { method, path };
            }
        }
    } else if truncated && intercept_this_response {
        log_warning(
            &sh.events,
            format!("Response to {method} {} was streamed (too large to buffer for Intercept).", at.url(&path)),
        );
    }

    let upstream_h2 = first.starts_with("HTTP/2 ");
    let status_code: u16 = status
        .split_whitespace()
        .next()
        .and_then(|c| c.parse().ok())
        .unwrap_or(502);

    let recorded_request: crate::http::Message = match &text_body {
        Some(_) => raw.clone().into(),
        None => match raw.strip_suffix(placeholder.as_str()) {
            Some(head_prefix) => [head_prefix.as_bytes(), &req.body].concat().into(),
            None => raw.clone().into(),
        },
    };

    PipelineOutcome::Completed(PreparedResponse {
        first,
        status,
        status_code,
        kept_headers: kept_resp,
        body: resp_body,
        remainder,
        truncated,
        resp_latin1,
        upstream_h2,
        read_timeout: cfg.read_timeout(),
        body_limit: cfg.body_limit.max(1),
        method,
        path,
        host,
        edited_port,
        mime,
        sent_at,
        raw_request: raw,
        recorded_request,
    })
}

/// Record a completed exchange into HTTP history (shared by H1.1 and H2 frontends).
pub(super) fn record_completed(
    sh: &Shared,
    at: &Target,
    resp: PreparedResponse,
    final_head: &str,
    client_is_h2: bool,
    streamed: u64,
) {
    let length = resp.body.len() + streamed as usize;
    let (shown_head, shown_body) = recorded_response(final_head, &resp.body, resp.truncated, length, resp.body_limit);
    let url = if resp.host == at.host && resp.edited_port.is_none() {
        at.url(&resp.path)
    } else {
        Target {
            https: at.https,
            host: resp.host.clone(),
            port: resp.edited_port.unwrap_or(at.port),
        }
        .url(&resp.path)
    };
    let elapsed_ms = resp.sent_at.elapsed().as_millis() as u64;
    let graphql = crate::graphql::operation_label(&resp.raw_request);
    let protocol = if client_is_h2 || resp.upstream_h2 {
        "HTTP/2".into()
    } else {
        "HTTP/1.1".into()
    };
    sh.recorder().record(|id| HttpEntry {
        row: EntryRow {
            id,
            tool: "Proxy".into(),
            method: resp.method,
            host: resp.host,
            path: resp.path,
            status: resp.status,
            length,
            mime: resp.mime,
            url,
            truncated: resp.truncated,
            time: crate::http::now_ms(),
            elapsed_ms,
            graphql,
            protocol,
            site_map_eligible: Some(true),
            ..Default::default()
        },
        request: resp.recorded_request,
        response: [format!("{shown_head}\n\n").into_bytes(), shown_body].concat().into(),
    });
}
