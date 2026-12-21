use super::*;

/// One out-of-band canary: where it was planted, what a callback on it would prove, and the
/// exchange that planted it. The relay reports an interaction under the correlation id carried
/// in `unique_id`, which is what matches a returned interaction back to this probe.
#[derive(Clone)]
pub(super) struct OobProbe {
    unique_id: String,
    def: (u32, &'static str, Severity),
    fix: &'static str,
    host: String,
    path: String,
    vector: String,
    request: String,
}

/// One request made while planting canaries, handed back so the caller can fold it into the
/// scan's own history exactly like any other audit request.
pub struct ProbeExchange {
    pub method: String,
    pub url: String,
    /// The request as sent: request line, headers and body.
    pub request: String,
    pub elapsed: std::time::Duration,
    pub result: crate::http::SendResult,
}

/// The out-of-band wiring for one scan: a prepared relay session, the server to reach it at,
/// and the canaries planted so far. Built only when a relay is configured; absent otherwise,
/// so a scan with no relay issues no out-of-band probes at all.
pub struct ScanInteractor {
    server: String,
    token: String,
    session: crate::interactor::OastSession,
    probes: Vec<OobProbe>,
    /// Something about the relay the run should say out loud (registration refused, say).
    pub note: Option<String>,
}

/// The most insertion points one scan plants canaries in: each costs two requests and two
/// payloads the relay has to keep.
const MAX_OOB_POINTS: usize = 100;

impl ScanInteractor {
    /// Build the OAST wiring for a scan, or `None` when no relay is configured so the caller
    /// skips out-of-band probing cleanly. The session key is generated and the session
    /// **registered with the relay here**, before anything is planted: a relay that keeps
    /// interactions only for sessions it knows would otherwise drop every callback that arrives
    /// before the first poll. A relay that offers no registration is polled the plain way.
    pub fn configure(server: &str, token: &str, opts: &crate::http::SendOptions) -> Option<Self> {
        let server = server.trim();
        if server.is_empty() {
            return None;
        }
        let token = token.trim().to_string();
        let (session, note) = match crate::interactor::register_first_available(None, server, &token, opts) {
            Ok((s, note)) => (s, (!note.is_empty()).then_some(note)),
            Err(m) => {
                let first = crate::interactor::candidate_servers(server).into_iter().next().unwrap_or_else(|| server.to_string());
                let mut fallback = crate::interactor::OastSession::begin(&first);
                let _ = fallback.prepare();
                (
                    fallback,
                    Some(format!(
                        "The Interactor relay did not accept a session ({m}); out-of-band callbacks may not be collected."
                    )),
                )
            }
        };
        let active_server = session.server.clone();
        Some(Self { server: active_server, token, session, probes: Vec::new(), note })
    }

    /// Mint a fresh canary payload and the correlation id it will be reported under.
    pub(super) fn mint(&mut self) -> (String, String) {
        let payload = self.session.new_payload("", true);
        let unique_id = self.session.payloads.last().map(|p| p.unique_id.clone()).unwrap_or_default();
        (unique_id, payload)
    }

    pub(super) fn remember(&mut self, unique_id: String, def: (u32, &'static str, Severity), host: &str, path: &str, vector: &str, request: String) {
        self.probes.push(OobProbe { unique_id, fix: fix_for(def), def, host: host.into(), path: path.into(), vector: vector.into(), request });
    }

    /// Send one probe with the scan's session cookies, timed, and hand the exchange back.
    pub(super) fn fire(req: crate::insertion::PreparedRequest, cookies: &[(String, String)], net: &ScanNet<'_>) -> ProbeExchange {
        let mut req = req;
        if !req.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("cookie")) {
            req.headers.extend(cookies.iter().cloned());
        }
        let result = net.pool.send_with_pause(net.stop, net.pause, || {
            net.agent.send(&req.method, &req.url, &req.headers, &req.body, true)
        });
        ProbeExchange { method: req.method.clone(), url: req.url.clone(), request: req.to_raw(), elapsed: result.elapsed, result }
    }

    /// Plant out-of-band canaries: in the forwarding headers and an XML body of the start URL,
    /// and in every insertion point of the audited requests (a URL-shaped canary for a back end
    /// that fetches it, and a command-substitution canary for one that runs it), carrying the
    /// scan's session cookies so the authenticated part of the site is reached too. Each
    /// exchange is returned for the caller to record.
    pub fn plant(
        &mut self,
        start: &str,
        targets: &[&crate::insertion::BaseRequest],
        cookies: &[(String, String)],
        disabled: &std::collections::HashSet<String>,
        net: &ScanNet<'_>,
    ) -> Vec<ProbeExchange> {
        use std::sync::atomic::Ordering;
        let check_ssrf = !disabled.contains(BLIND_SSRF.1);
        let check_xxe = !disabled.contains(BLIND_XXE.1);
        let check_cmd = !disabled.contains(OOB_COMMAND_INJECTION.1);
        let (host, path) = crate::http::split_url(start);
        let mut out = Vec::new();
        if net.stop.load(Ordering::Relaxed) || (!check_ssrf && !check_xxe && !check_cmd) {
            return out;
        }
        let get = |url: &str, headers: Vec<(String, String)>| crate::insertion::PreparedRequest {
            method: "GET".into(),
            url: url.to_string(),
            headers,
            body: String::new(),
        };

        // Blind SSRF, forwarding headers: a canary URL in X-Forwarded-Host and Referer, which
        // a back-end that trusts those headers may fetch.
        if check_ssrf {
            let (uid, payload) = self.mint();
            let canary_url = format!("http://{payload}/");
            let ex = Self::fire(get(start, vec![("X-Forwarded-Host".into(), payload.clone()), ("Referer".into(), canary_url)]), cookies, net);
            self.remember(uid, BLIND_SSRF, &host, &path, "X-Forwarded-Host and Referer forwarding headers", ex.request.clone());
            out.push(ex);
            if net.stop.load(Ordering::Relaxed) {
                return out;
            }
        }

        // Blind XXE: an XML body declaring an external entity that points at the relay.
        if check_xxe {
            let (uid, payload) = self.mint();
            let body = xxe_probe_body(&payload);
            let req = crate::insertion::PreparedRequest {
                method: "POST".into(),
                url: start.to_string(),
                headers: vec![("Content-Type".into(), "application/xml".into())],
                body,
            };
            let ex = Self::fire(req, cookies, net);
            self.remember(uid, BLIND_XXE, &host, &path, "XML request body external entity", ex.request.clone());
            out.push(ex);
        }

        // Every insertion point of the audited requests: the place a real parameter takes a URL
        // or reaches a shell is one the application chose, not a name guessed for it. Also
        // includes XML endpoints' own external-entity probes and extended path/header points
        // within the per-scan cap.
        let mut planted = 0;
        let mut xml_urls_probed = std::collections::HashSet::from([start.to_string()]);
        'targets: for target in targets {
            if net.stop.load(Ordering::Relaxed) {
                break;
            }
            let (thost, tpath) = crate::http::split_url(&target.url);
            if check_xxe && target.body_kind() == crate::insertion::BodyKind::Xml && xml_urls_probed.insert(target.url.clone()) && planted < MAX_OOB_POINTS {
                planted += 1;
                let (uid, payload) = self.mint();
                let mut hdrs = target.headers.clone();
                if !hdrs.iter().any(|(k, _)| k.eq_ignore_ascii_case("content-type")) {
                    hdrs.push(("Content-Type".into(), "application/xml".into()));
                }
                let req = crate::insertion::PreparedRequest {
                    method: target.method.clone(),
                    url: target.url.clone(),
                    headers: hdrs,
                    body: xxe_probe_body(&payload),
                };
                let ex = Self::fire(req, cookies, net);
                self.remember(uid, BLIND_XXE, &thost, &tpath, "XML request body external entity", ex.request.clone());
                out.push(ex);
            }
            if !check_ssrf && !check_cmd {
                continue;
            }
            for point in target.points() {
                if planted >= MAX_OOB_POINTS || net.stop.load(Ordering::Relaxed) {
                    break 'targets;
                }
                planted += 1;
                if check_ssrf {
                    let (uid, payload) = self.mint();
                    let ex = Self::fire(target.apply(&point, &format!("http://{payload}/")), cookies, net);
                    self.remember(uid, BLIND_SSRF, &thost, &tpath, &point.label(), ex.request.clone());
                    out.push(ex);
                    if net.stop.load(Ordering::Relaxed) {
                        break 'targets;
                    }
                }
                if check_cmd {
                    let (uid, payload) = self.mint();
                    let ex = Self::fire(target.apply(&point, &command_substitution_vector(&payload)), cookies, net);
                    self.remember(uid, OOB_COMMAND_INJECTION, &thost, &tpath, &point.label(), ex.request.clone());
                    out.push(ex);
                }
            }
        }
        // nothing audited takes a parameter: try the names such parameters usually have, so a
        // bare start page is still probed
        if planted == 0 && !net.stop.load(Ordering::Relaxed) {
            if check_ssrf {
                let (uid, payload) = self.mint();
                let url = add_query_param(start, "url", &format!("http://{payload}/"));
                let ex = Self::fire(get(&url, Vec::new()), cookies, net);
                self.remember(uid, BLIND_SSRF, &host, &path, "url query parameter (added by the scanner)", ex.request.clone());
                out.push(ex);
                if net.stop.load(Ordering::Relaxed) {
                    return out;
                }
            }
            if check_cmd {
                let (uid, payload) = self.mint();
                let url = add_query_param(start, "cmd", &command_substitution_vector(&payload));
                let ex = Self::fire(get(&url, Vec::new()), cookies, net);
                self.remember(uid, OOB_COMMAND_INJECTION, &host, &path, "cmd query parameter (added by the scanner)", ex.request.clone());
                out.push(ex);
            }
        }
        out
    }

    /// Poll the relay three times, a settle window apart (waking early if `stop` is set), and
    /// turn every interaction that matches a planted canary into a firm finding. A back end that
    /// fetches or resolves later -- from a queue or a scheduled job -- is still caught by the
    /// later polls.
    pub fn collect_with_stop(
        self,
        settle: std::time::Duration,
        opts: &crate::http::SendOptions,
        stop: &std::sync::atomic::AtomicBool,
    ) -> Vec<Finding> {
        use std::sync::atomic::Ordering;
        const POLLS: usize = 3;
        if self.probes.is_empty() || stop.load(Ordering::Relaxed) {
            return Vec::new();
        }
        let payloads: Vec<String> = self.session.payloads.iter().map(|p| p.payload.clone()).collect();
        let mut session = Some(self.session.clone());
        let mut hits: Vec<crate::interactor::InteractorInteraction> = Vec::new();
        for _ in 0..POLLS {
            let started = std::time::Instant::now();
            while started.elapsed() < settle {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let left = settle.saturating_sub(started.elapsed());
                std::thread::sleep(left.min(std::time::Duration::from_millis(50)));
            }
            if stop.load(Ordering::Relaxed) {
                break;
            }
            if let Ok(run) = crate::interactor::run_poll(session.clone(), &self.server, &self.token, &payloads, opts) {
                session = run.session.or(session);
                hits.extend(run.hits);
            }
        }
        let mut findings = Vec::new();
        for hit in &hits {
            let Some(probe) = self.probes.iter().find(|p| {
                !p.unique_id.is_empty() && (hit.unique_id.contains(&p.unique_id) || hit.payload.contains(&p.unique_id))
            }) else {
                continue;
            };
            let proto = crate::interactor::normalize_protocol(&hit.interaction_type);
            let proto = if proto.is_empty() { "DNS".to_string() } else { proto };
            let ip = if hit.client_ip.trim().is_empty() { "an unknown address".to_string() } else { hit.client_ip.trim().to_string() };
            let ts = if hit.timestamp.trim().is_empty() { "an unrecorded time".to_string() } else { hit.timestamp.trim().to_string() };
            let detail = format!(
                "A unique canary planted in the {vector} caused {host}{path} to make an out-of-band \
                 {proto} interaction back to the Interactor relay, from {ip} at {ts}. The callback \
                 confirms the input reached a back-end that resolved or fetched it.",
                vector = probe.vector, host = probe.host, path = probe.path,
            );
            let mut f = Finding::new(probe.def, Confidence::Firm, &probe.host, &probe.path, &detail);
            f.remediation = probe.fix.into();
            f.point = probe.vector.clone();
            f.request = probe.request.clone();
            f.response = if hit.raw_request.trim().is_empty() { hit.summary() } else { hit.raw_request.clone() };
            findings.push(f);
        }
        if let Some(active) = session.as_ref() {
            let _ = crate::interactor::deregister(active, &self.token, opts);
        }
        consolidate(findings)
    }
}

