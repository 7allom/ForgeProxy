//! Route and endpoint inventory discovery (roadmap C7).
//!
//! Iterates candidate path segments from a user-provided [`crate::intruder::InputSource`] (list,
//! number range, character set, combinations, or streamed file) and optionally from segment names
//! already observed in the [`crate::target::SiteMap`], with configurable directory recursion and
//! per-directory soft-404 baseline filtering.

use crate::http::{self, SendOptions, SendResult};
use crate::store::Recorder;
use crate::intruder::{InputSet, InputSource};
use crate::pool::{PoolSettings, ResourcePool};
use crate::scope::TargetScope;
use crate::session::{SessionManager, SessionTool};
use crate::target::{SiteMap, SiteMapNode};
use std::collections::{BTreeSet, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// Configuration for a route-inventory discovery run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveryConfig {
    pub base_url: String,
    pub source: InputSource,
    pub list: String,
    /// Also test unique segment names observed elsewhere in the site map.
    pub include_site_map_names: bool,
    /// Suffixes appended to each candidate (e.g. `""`, `".json"`, `".txt"`).
    pub extensions: Vec<String>,
    /// Maximum directory recursion depth (0 = base directory only).
    pub max_depth: usize,
    /// Safety cap on total HTTP requests sent by one run.
    pub max_requests: usize,
    pub concurrency: usize,
    pub delay_ms: u64,
    pub respect_scope: bool,
    /// Extra headers sent with every discovery request (including soft-404 baseline probes).
    pub extra_headers: Vec<(String, String)>,
    pub scripts: Vec<crate::script::UserScript>,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        DiscoveryConfig {
            base_url: "https://example.com/".into(),
            source: InputSource::List,
            list: String::new(),
            include_site_map_names: true,
            extensions: vec![String::new()],
            max_depth: 2,
            max_requests: 2_000,
            concurrency: 8,
            delay_ms: 0,
            respect_scope: true,
            extra_headers: Vec::new(),
            scripts: Vec::new(),
        }
    }
}

/// One discovered endpoint returned by [`run_discovery`].
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DiscoveryHit {
    pub url: String,
    pub status: String,
    pub status_code: u16,
    pub length: usize,
    pub mime: String,
    pub is_dir: bool,
    pub depth: usize,
    pub history_id: usize,
}

/// Per-directory baseline response for a randomly generated missing path, used to suppress
/// servers that answer 200 or uniform redirects for nonexistent routes (soft-404 detection).
#[derive(Clone, Debug, Default)]
pub struct Soft404Baseline {
    pub status_code: Option<u16>,
    pub length: usize,
    pub body_sample: String,
    pub location: Option<String>,
}

impl Soft404Baseline {
    const SAMPLE_CAP: usize = 32 * 1024;

    pub fn from_response(r: &SendResult) -> Self {
        let cap = r.body.floor_char_boundary(Self::SAMPLE_CAP.min(r.body.len()));
        let location = header_location(&r.headers);
        Soft404Baseline {
            status_code: http::status_code(&r.status),
            length: r.length,
            body_sample: r.body[..cap].to_string(),
            location,
        }
    }

    /// True when `r` behaves like a missing route under this directory's baseline.
    pub fn is_missing(&self, r: &SendResult) -> bool {
        let Some(code) = http::status_code(&r.status) else {
            return true;
        };
        if matches!(code, 404 | 410 | 400 | 429 | 500..=599) {
            return true;
        }
        let Some(base_code) = self.status_code else {
            return false;
        };
        if code != base_code {
            return false;
        }
        // For 3xx redirects, compare the redirect target directly when both carry a Location header
        if (300..400).contains(&code) {
            if let (Some(bl), Some(rl)) = (&self.location, &header_location(&r.headers)) {
                return bl == rl;
            }
        }
        let cap = r.body.floor_char_boundary(Self::SAMPLE_CAP.min(r.body.len()));
        let sample = &r.body[..cap];
        if sample == self.body_sample {
            return true;
        }
        let delta = self.length.abs_diff(r.length);
        let tol = (self.length / 20).max(24);
        delta <= tol && crate::checks::active::body_similarity(&self.body_sample, sample) >= 0.94
    }
}

fn header_location(headers: &str) -> Option<String> {
    headers.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case("location").then(|| v.trim().to_string())
    })
}

/// Extract unique, clean path segment names (and extensionless stems) observed anywhere in `map`.
pub fn site_map_names(map: &SiteMap) -> Vec<String> {
    fn walk(node: &SiteMapNode, seen: &mut BTreeSet<String>) {
        for (seg, child) in &node.children {
            let trimmed = seg.trim().trim_matches('/');
            if !trimmed.is_empty() && trimmed.len() <= 64 && !trimmed.contains(' ') {
                seen.insert(trimmed.to_string());
                if let Some((stem, _)) = trimmed.rsplit_once('.') {
                    if !stem.is_empty() {
                        seen.insert(stem.to_string());
                    }
                }
            }
            walk(child, seen);
        }
    }
    let mut seen = BTreeSet::new();
    for root in map.roots.values() {
        walk(root, &mut seen);
    }
    seen.into_iter().collect()
}

/// Parse a comma-separated extension list (e.g. `", .json, .txt"`) into normalized suffixes.
pub fn parse_extensions(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let t = part.trim();
        let ext = if t.is_empty() {
            String::new()
        } else if t.starts_with('.') {
            t.to_string()
        } else {
            format!(".{t}")
        };
        if !out.contains(&ext) {
            out.push(ext);
        }
    }
    if out.is_empty() {
        out.push(String::new());
    }
    out
}

/// Normalize a directory URL so it has no query/fragment and no trailing slash.
pub fn normalize_dir_url(url: &str) -> Result<String, String> {
    let s = url.trim();
    if !(s.starts_with("http://") || s.starts_with("https://")) {
        return Err("Base URL must start with http:// or https://".into());
    }
    let no_q = s.split(['?', '#']).next().unwrap_or(s);
    let clean = no_q.trim_end_matches('/');
    if clean.len() <= "https://".len() {
        return Err("Base URL is missing a host".into());
    }
    Ok(clean.to_string())
}

/// Combined lazy candidate source: the user's [`InputSet`] followed by optional site-map names.
struct CandidateSet {
    primary: Option<InputSet>,
    extra: Vec<String>,
}

impl CandidateSet {
    fn len(&self) -> usize {
        self.primary.as_ref().map_or(0, InputSet::len).saturating_add(self.extra.len())
    }

    fn get(&self, i: usize) -> Option<String> {
        let p_len = self.primary.as_ref().map_or(0, InputSet::len);
        if i < p_len {
            self.primary.as_ref()?.get(i)
        } else {
            self.extra.get(i - p_len).cloned()
        }
    }
}

fn looks_like_dir(candidate: &str, r: &SendResult, code: u16) -> bool {
    if candidate.ends_with('/') {
        return true;
    }
    if (300..400).contains(&code) {
        if let Some(loc) = header_location(&r.headers) {
            let loc_path = loc.split(['?', '#']).next().unwrap_or(&loc);
            if loc_path.ends_with('/') {
                return true;
            }
        }
    }
    // Plain segment without a file extension that returned 200 or 403 is a directory candidate
    !candidate.contains('.') && matches!(code, 200 | 401 | 403)
}

/// Run route-inventory discovery synchronously on the calling thread (spawn a worker thread
/// when invoking from the GUI). Reports progress and discovered endpoints via callbacks.
#[allow(clippy::too_many_arguments)]
pub fn run_discovery<FHit, FProg>(
    cfg: &DiscoveryConfig,
    site_map_candidates: Vec<String>,
    scope: &TargetScope,
    pool_opts: PoolSettings,
    send_opts: &SendOptions,
    session: Option<Arc<Mutex<SessionManager>>>,
    recorder: Option<Recorder>,
    stop: Arc<AtomicBool>,
    on_hit: FHit,
    on_progress: FProg,
) -> Result<Vec<DiscoveryHit>, String>
where
    FHit: Fn(DiscoveryHit) + Send + Sync + 'static,
    FProg: Fn(usize, usize, String) + Send + Sync + 'static,
{
    let root_dir = normalize_dir_url(&cfg.base_url)?;
    let primary = match cfg.source.build_with_scripts(&cfg.list, &cfg.scripts) {
        Ok(set) if !set.is_empty() => Some(set),
        Ok(_) => None,
        Err(e) => return Err(e),
    };
    let extra = if cfg.include_site_map_names { site_map_candidates } else { Vec::new() };
    let candidates = Arc::new(CandidateSet { primary, extra });
    if candidates.len() == 0 {
        return Err("Provide an input iteration set or enable site-map names to run discovery".into());
    }

    let extensions = Arc::new(if cfg.extensions.is_empty() { vec![String::new()] } else { cfg.extensions.clone() });
    let mut effective_pool_opts = pool_opts;
    if cfg.delay_ms > 0 {
        effective_pool_opts.delay_ms = effective_pool_opts.delay_ms.max(cfg.delay_ms);
    }
    let pool = ResourcePool::new(effective_pool_opts);
    let max_requests = cfg.max_requests.max(1);
    let sent_total = Arc::new(AtomicUsize::new(0));
    let on_hit = Arc::new(on_hit);
    let on_progress = Arc::new(on_progress);
    let hits_all = Arc::new(Mutex::new(Vec::<DiscoveryHit>::new()));

    let mut visited_dirs: HashSet<String> = HashSet::new();
    let visited_urls = Arc::new(Mutex::new(HashSet::<String>::new()));
    let mut queue: VecDeque<(String, usize)> = VecDeque::new();
    visited_dirs.insert(root_dir.clone());
    queue.push_back((root_dir, 0));

    let has_extensionless = extensions.iter().any(|e| e.is_empty());
    let has_with_ext = extensions.iter().any(|e| !e.is_empty());

    while let Some((dir_url, depth)) = queue.pop_front() {
        if stop.load(Ordering::SeqCst) || sent_total.load(Ordering::SeqCst) >= max_requests {
            break;
        }
        if cfg.respect_scope && !scope.is_in_scope(&dir_url) {
            continue;
        }

        let probe_baseline = |probe_url: String| -> Soft404Baseline {
            let mut hdrs = cfg.extra_headers.clone();
            if let Some(s) = &session {
                let mgr = s.lock().unwrap_or_else(|e| e.into_inner());
                if mgr.has_active_rule(SessionTool::Scanner, &probe_url) {
                    mgr.prepare_request(SessionTool::Scanner, &probe_url, &mut hdrs);
                }
            }
            let r = pool.send(&stop, || http::send("GET", &probe_url, &hdrs, "", false, true, send_opts));
            sent_total.fetch_add(1, Ordering::SeqCst);
            Soft404Baseline::from_response(&r)
        };
        // Probe extensionless and/or dotted random paths so SPA route fallbacks (200 index.html
        // for extensionless routes, 404 for static .txt) don't flood results with false positives.
        let bare_baseline = if has_extensionless {
            Some(Arc::new(probe_baseline(format!("{dir_url}/{}", crate::insertion::nonce()))))
        } else {
            None
        };
        let ext_baseline = if has_with_ext && !stop.load(Ordering::SeqCst) && sent_total.load(Ordering::SeqCst) < max_requests {
            Some(Arc::new(probe_baseline(format!("{dir_url}/{}.txt", crate::insertion::nonce()))))
        } else {
            None
        };
        let fallback_baseline = bare_baseline
            .clone()
            .or_else(|| ext_baseline.clone())
            .unwrap_or_else(|| Arc::new(Soft404Baseline::default()));

        if stop.load(Ordering::SeqCst) || sent_total.load(Ordering::SeqCst) >= max_requests {
            break;
        }

        let per_dir_total = candidates.len().saturating_mul(extensions.len());
        let next_idx = Arc::new(AtomicUsize::new(0));
        let discovered_dirs = Arc::new(Mutex::new(Vec::<String>::new()));
        let workers = cfg.concurrency.max(1).min(per_dir_total.max(1));
        let mut handles = Vec::with_capacity(workers);

        for _ in 0..workers {
            let dir_url = dir_url.clone();
            let candidates = candidates.clone();
            let extensions = extensions.clone();
            let bare_baseline = bare_baseline.clone();
            let ext_baseline = ext_baseline.clone();
            let fallback_baseline = fallback_baseline.clone();
            let next_idx = next_idx.clone();
            let sent_total = sent_total.clone();
            let stop = stop.clone();
            let pool = pool.clone();
            let send_opts = send_opts.clone();
            let scope = scope.clone();
            let respect_scope = cfg.respect_scope;
            let session = session.clone();
            let recorder = recorder.clone();
            let on_hit = on_hit.clone();
            let on_progress = on_progress.clone();
            let hits_all = hits_all.clone();
            let discovered_dirs = discovered_dirs.clone();
            let visited_urls = visited_urls.clone();
            let max_depth = cfg.max_depth;
            let extra_headers = cfg.extra_headers.clone();

            handles.push(std::thread::spawn(move || {
                let agent = http::agent_for_url(false, &send_opts, &dir_url).ok();
                while !stop.load(Ordering::SeqCst) {
                    let slot = next_idx.fetch_add(1, Ordering::SeqCst);
                    if slot >= per_dir_total {
                        break;
                    }
                    let c_idx = slot / extensions.len();
                    let e_idx = slot % extensions.len();
                    let Some(raw_name) = candidates.get(c_idx) else { continue };
                    let trimmed = raw_name.trim().trim_start_matches('/');
                    if trimmed.is_empty() {
                        continue;
                    }
                    let ext = &extensions[e_idx];
                    // Skip appending a second extension if the candidate already ends with it
                    let seg = if !ext.is_empty() && trimmed.ends_with(ext.as_str()) {
                        trimmed.to_string()
                    } else {
                        format!("{trimmed}{ext}")
                    };
                    let url = format!("{dir_url}/{seg}");
                    {
                        let mut seen = visited_urls.lock().unwrap_or_else(|e| e.into_inner());
                        if !seen.insert(url.clone()) {
                            continue;
                        }
                    }
                    if respect_scope && !scope.is_in_scope(&url) {
                        continue;
                    }
                    let current = sent_total.fetch_add(1, Ordering::SeqCst) + 1;
                    if current > max_requests {
                        break;
                    }

                    let mut headers = extra_headers.clone();
                    let (sess_active, sent_gen) = session.as_ref().map_or((false, 0u64), |s| {
                        let mgr = s.lock().unwrap_or_else(|e| e.into_inner());
                        if mgr.has_active_rule(SessionTool::Scanner, &url) {
                            (true, mgr.prepare_request(SessionTool::Scanner, &url, &mut headers))
                        } else {
                            (false, 0)
                        }
                    });
                    let mut r = pool.send(&stop, || match &agent {
                        Some(a) => http::send_with(a, "GET", &url, &headers, "", true, &send_opts),
                        None => http::send("GET", &url, &headers, "", false, true, &send_opts),
                    });
                    if sess_active && !stop.load(Ordering::SeqCst) {
                        if let Some(s) = &session {
                            let retry = crate::session::on_response_shared(
                                s,
                                SessionTool::Scanner,
                                &url,
                                &r,
                                sent_gen,
                                &send_opts,
                                Some(&stop),
                            )
                            .unwrap_or(false);
                            if retry {
                                s.lock().unwrap_or_else(|e| e.into_inner()).prepare_request(SessionTool::Scanner, &url, &mut headers);
                                r = pool.send(&stop, || match &agent {
                                    Some(a) => http::send_with(a, "GET", &url, &headers, "", true, &send_opts),
                                    None => http::send("GET", &url, &headers, "", false, true, &send_opts),
                                });
                            }
                        }
                    }
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    on_progress(current, max_requests, url.clone());
                    let seg_last = seg.rsplit('/').next().unwrap_or(&seg);
                    let baseline = if seg_last.contains('.') {
                        ext_baseline.as_deref().unwrap_or(&fallback_baseline)
                    } else {
                        bare_baseline.as_deref().unwrap_or(&fallback_baseline)
                    };
                    if r.error.is_some() || baseline.is_missing(&r) {
                        continue;
                    }
                    let code = http::status_code(&r.status).unwrap_or(0);
                    let is_dir = looks_like_dir(&seg, &r, code);
                    let history_id = recorder.as_ref().map_or(0, |rec| {
                        let raw_req = crate::insertion::PreparedRequest {
                            method: "GET".into(),
                            url: url.clone(),
                            headers,
                            body: String::new(),
                        }
                        .to_raw();
                        crate::store::record_bg_full_with_eligibility(
                            rec,
                            "Discovery",
                            "GET",
                            &url,
                            raw_req,
                            r.elapsed,
                            &r,
                            Some(true),
                        )
                    });
                    let hit = DiscoveryHit {
                        url: url.clone(),
                        status: r.status.clone(),
                        status_code: code,
                        length: r.length,
                        mime: r.mime.clone(),
                        is_dir,
                        depth,
                        history_id,
                    };
                    hits_all.lock().unwrap_or_else(|e| e.into_inner()).push(hit.clone());
                    on_hit(hit);
                    if is_dir && depth < max_depth {
                        let next_dir = url.trim_end_matches('/').to_string();
                        discovered_dirs.lock().unwrap_or_else(|e| e.into_inner()).push(next_dir);
                    }
                }
            }));
        }
        for h in handles {
            let _ = h.join();
        }
        let mut next_dirs = discovered_dirs.lock().unwrap_or_else(|e| e.into_inner()).clone();
        next_dirs.sort();
        next_dirs.dedup();
        for d in next_dirs {
            if visited_dirs.insert(d.clone()) {
                queue.push_back((d, depth + 1));
            }
        }
    }

    let mut out = hits_all.lock().unwrap_or_else(|e| e.into_inner()).clone();
    out.sort_by(|a, b| a.url.cmp(&b.url));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_resp(status: &str, body: &str, headers: &str) -> SendResult {
        SendResult {
            status: status.into(),
            version: "HTTP/1.1".into(),
            body: body.into(),
            raw_body: None,
            elapsed: std::time::Duration::from_millis(5),
            headers: headers.into(),
            length: body.len(),
            mime: "text/plain".into(),
            error: None,
        }
    }

    #[test]
    fn soft_404_baseline_filters_uniform_fallback_pages() {
        let base = Soft404Baseline::from_response(&mk_resp("200 OK", "Page not found on this site", ""));
        assert!(base.is_missing(&mk_resp("404 Not Found", "nope", "")));
        assert!(base.is_missing(&mk_resp("200 OK", "Page not found on this site", "")));
        assert!(!base.is_missing(&mk_resp("200 OK", "{\"service\":\"orders\",\"version\":2}", "")));

        let redir_base = Soft404Baseline::from_response(&mk_resp("302 Found", "", "Location: /home\n"));
        assert!(redir_base.is_missing(&mk_resp("302 Found", "", "Location: /home\n")));
        assert!(!redir_base.is_missing(&mk_resp("302 Found", "", "Location: /portal/\n")));
    }

    #[test]
    fn site_map_names_and_extensions_parse_cleanly() {
        let mut map = SiteMap::default();
        map.insert_url("https://app.test/v1/items/summary.json", 1, "GET", Some("200 OK"));
        let names = site_map_names(&map);
        assert!(names.contains(&"v1".to_string()));
        assert!(names.contains(&"items".to_string()));
        assert!(names.contains(&"summary.json".to_string()));
        assert!(names.contains(&"summary".to_string()));
        assert_eq!(parse_extensions(", json, .txt, json"), vec!["", ".json", ".txt"]);
    }

    #[test]
    fn discovery_recurses_and_skips_soft_404_against_loopback_server() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop_srv = Arc::new(AtomicBool::new(false));
        let stop_srv_bg = stop_srv.clone();
        let srv = std::thread::spawn(move || {
            let _ = listener.set_nonblocking(true);
            while !stop_srv_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                        let mut buf = [0u8; 2048];
                        let n = sock.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let path = req.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("/");
                        let (status, body) = match path {
                            "/v1" => ("200 OK", "directory index v1"),
                            "/v1/health.json" => ("200 OK", "{\"ok\":true}"),
                            "/status" => ("200 OK", "service ready"),
                            _ => ("200 OK", "fallback soft missing page template content"),
                        };
                        let resp = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes());
                        let _ = sock.flush();
                        let _ = sock.shutdown(std::net::Shutdown::Write);
                        let mut drain = [0u8; 64];
                        let _ = sock.read(&mut drain);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let cfg = DiscoveryConfig {
            base_url: format!("http://127.0.0.1:{port}"),
            source: InputSource::List,
            list: "v1\nstatus\nhealth\nmissing".into(),
            include_site_map_names: false,
            extensions: vec![String::new(), ".json".into()],
            max_depth: 1,
            max_requests: 100,
            concurrency: 2,
            delay_ms: 0,
            respect_scope: false,
            extra_headers: Vec::new(),
            scripts: Vec::new(),
        };
        let rec = crate::store::Recorder::new(100);
        let hits = run_discovery(
            &cfg,
            Vec::new(),
            &TargetScope::default(),
            PoolSettings { concurrency: 2, delay_ms: 0, retries: 0, back_off: false, max_backoff_secs: 0 },
            &SendOptions::default(),
            None,
            Some(rec.clone()),
            Arc::new(AtomicBool::new(false)),
            |_| {},
            |_, _, _| {},
        )
        .unwrap();
        stop_srv.store(true, Ordering::SeqCst);
        let _ = srv.join();

        let urls: Vec<String> = hits.iter().map(|h| h.url.clone()).collect();
        assert!(urls.iter().any(|u| u.ends_with("/v1")), "discovered dir /v1: {urls:?}");
        assert!(urls.iter().any(|u| u.ends_with("/status")), "discovered /status: {urls:?}");
        assert!(urls.iter().any(|u| u.ends_with("/v1/health.json")), "recursed into /v1/health.json: {urls:?}");
        assert!(!urls.iter().any(|u| u.contains("missing")), "soft-404 filtered out: {urls:?}");

        let sm = SiteMap::rebuild_from_store(&rec.history, &std::collections::HashSet::new());
        assert!(sm.contains_url(&format!("http://127.0.0.1:{port}/v1")));
        assert!(sm.contains_url(&format!("http://127.0.0.1:{port}/status")));
        assert!(sm.contains_url(&format!("http://127.0.0.1:{port}/v1/health.json")));
        assert!(!sm.contains_url(&format!("http://127.0.0.1:{port}/missing")));
        assert!(
            rec.history.rows().iter().all(|r| r.site_map_eligible == Some(true)),
            "recorded discovery hits must be explicitly tagged site_map_eligible = Some(true)"
        );
    }

    #[test]
    fn discovery_filters_spa_extensionless_soft_404_when_txt_returns_404() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop_srv = Arc::new(AtomicBool::new(false));
        let stop_srv_bg = stop_srv.clone();
        let srv = std::thread::spawn(move || {
            let _ = listener.set_nonblocking(true);
            while !stop_srv_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                        let mut buf = [0u8; 2048];
                        let n = sock.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let path = req.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("/");
                        let (status, body) = if path == "/api/health" {
                            ("200 OK", "{\"healthy\":true}")
                        } else if path.ends_with(".txt") || path.ends_with(".json") {
                            ("404 Not Found", "not found")
                        } else {
                            ("200 OK", "<html><body>SPA index fallback</body></html>")
                        };
                        let resp = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes());
                        let _ = sock.flush();
                        let _ = sock.shutdown(std::net::Shutdown::Write);
                        let mut drain = [0u8; 64];
                        let _ = sock.read(&mut drain);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let cfg = DiscoveryConfig {
            base_url: format!("http://127.0.0.1:{port}"),
            source: InputSource::List,
            list: "api/health\nmissing-route\nanother-missing".into(),
            include_site_map_names: false,
            extensions: vec![String::new(), ".json".into()],
            max_depth: 0,
            max_requests: 50,
            concurrency: 2,
            delay_ms: 0,
            respect_scope: false,
            extra_headers: Vec::new(),
            scripts: Vec::new(),
        };
        let hits = run_discovery(
            &cfg,
            Vec::new(),
            &TargetScope::default(),
            PoolSettings { concurrency: 2, delay_ms: 0, retries: 0, back_off: false, max_backoff_secs: 0 },
            &SendOptions::default(),
            None,
            None,
            Arc::new(AtomicBool::new(false)),
            |_| {},
            |_, _, _| {},
        )
        .unwrap();
        stop_srv.store(true, Ordering::SeqCst);
        let _ = srv.join();

        let urls: Vec<String> = hits.iter().map(|h| h.url.clone()).collect();
        assert_eq!(urls, vec![format!("http://127.0.0.1:{port}/api/health")]);
    }
}
