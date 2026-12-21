//! Shared headless Batch Request Runner (Intruder) execution engine used by both the desktop UI
//! and CLI. Supports `ResourcePool` pacing, cooperative stop and pause/resume, custom
//! `Content-Length` framing preservation, binary request bodies, session refresh, and streaming
//! SQLite persistence (`entries` + `intruder_results`).

use crate::http;
use crate::intruder::{
    dispatch_headers_preserving, AttackPlan, BaselineRef, GrepExtractRule, GrepMatchRule, IntResult,
};
use crate::pool::{PoolSettings, PoolStats, ResourcePool};
use crate::session::{self, SessionManager, SessionTool};
use crate::store::{self, Recorder, Store};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const PAUSE_WAKE: Duration = Duration::from_millis(50);

/// Configuration for one headless Intruder batch run.
pub struct IntruderRunConfig {
    pub attack_id: u64,
    pub origin: String,
    pub plan: Arc<AttackPlan>,
    pub update_host: bool,
    /// When true (automatically enabled if `plan.preserves_content_length()`), sends explicit
    /// `Content-Length` headers verbatim instead of recalculating from body length.
    pub preserve_content_length: bool,
    pub compare_baseline: bool,
    pub grep_match: Vec<GrepMatchRule>,
    pub grep_extract: Vec<GrepExtractRule>,
    pub workers: usize,
    pub pool_settings: PoolSettings,
    pub send_options: http::SendOptions,
    pub session: Option<Arc<Mutex<SessionManager>>>,
    pub recorder: Option<Recorder>,
    /// When set, streams each [`IntResult`] directly into SQLite `intruder_results`.
    pub store: Option<Store>,
    pub stop: Arc<AtomicBool>,
    pub pause: Arc<AtomicBool>,
}

/// Summary of a finished or stopped Intruder run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IntruderRunSummary {
    pub completed: usize,
    pub errors: usize,
    pub stopped: bool,
    pub pool_stats: PoolStats,
}

fn wait_while_paused(stop: &AtomicBool, pause: &AtomicBool) -> bool {
    while pause.load(Ordering::SeqCst) {
        if stop.load(Ordering::SeqCst) {
            return true;
        }
        std::thread::sleep(PAUSE_WAKE);
    }
    stop.load(Ordering::SeqCst)
}

/// Execute an Intruder [`AttackPlan`] across a worker pool, streaming results to `store`,
/// `recorder`, and `on_result` as each request completes.
pub fn run_attack(
    cfg: IntruderRunConfig,
    on_result: impl Fn(IntResult) + Send + Sync + 'static,
    on_warning: impl Fn(String) + Send + Sync + 'static,
) -> IntruderRunSummary {
    let total = cfg.plan.len();
    if total == 0 || cfg.stop.load(Ordering::SeqCst) {
        return IntruderRunSummary {
            completed: 0,
            errors: 0,
            stopped: cfg.stop.load(Ordering::SeqCst),
            pool_stats: PoolStats::default(),
        };
    }
    let preserve_cl = cfg.preserve_content_length || cfg.plan.preserves_content_length();
    let workers = cfg.workers.max(1).min(total);
    let pool = ResourcePool::new(cfg.pool_settings);

    let baseline: Arc<Option<BaselineRef>> = if cfg.compare_baseline && !wait_while_paused(&cfg.stop, &cfg.pause) {
        let base_raw = cfg.plan.baseline_request();
        let parts = http::parse_raw_request_bytes(base_raw.as_bytes());
        let mut headers = dispatch_headers_preserving(&base_raw, cfg.update_host, preserve_cl);
        let path = if parts.path.starts_with('/') {
            parts.path
        } else {
            format!("/{}", parts.path)
        };
        let full = format!("{}{path}", cfg.origin);
        if let Some(s) = cfg.session.as_ref() {
            let mgr = s.lock().unwrap_or_else(|e| e.into_inner());
            if mgr.has_active_rule(SessionTool::Intruder, &full) {
                mgr.prepare_request(SessionTool::Intruder, &full, &mut headers);
            }
        }
        let agent = http::agent_for_url(false, &cfg.send_options, &full);
        let r = pool.send_pausable(&cfg.stop, &cfg.pause, || match &agent {
            Ok(a) => http::send_with_bytes(
                a,
                &parts.method,
                &full,
                &headers,
                &parts.body,
                true,
                preserve_cl,
                &cfg.send_options,
                Some(&cfg.stop),
            ),
            Err(_) => http::send_raw_bytes(
                &parts.method,
                &full,
                &headers,
                &parts.body,
                http::RawSendConfig {
                    follow_redirects: false,
                    unpack: true,
                    preserve_content_length: preserve_cl,
                    cancel: Some(&cfg.stop),
                },
                &cfg.send_options,
            ),
        });
        if r.error.is_none() && !cfg.stop.load(Ordering::SeqCst) {
            Arc::new(Some(BaselineRef::from_response(&r.status, r.length, &r.body)))
        } else {
            Arc::new(None)
        }
    } else {
        Arc::new(None)
    };

    if cfg.stop.load(Ordering::SeqCst) {
        return IntruderRunSummary {
            completed: 0,
            errors: 0,
            stopped: true,
            pool_stats: pool.stats(),
        };
    }

    let next = Arc::new(AtomicUsize::new(0));
    let completed = Arc::new(AtomicUsize::new(0));
    let errors = Arc::new(AtomicUsize::new(0));
    let grep_match = Arc::new(cfg.grep_match);
    let grep_extract = Arc::new(cfg.grep_extract);
    let on_result = Arc::new(on_result);
    let on_warning = Arc::new(on_warning);

    let mut handles = Vec::with_capacity(workers);
    for _ in 0..workers {
        let plan = cfg.plan.clone();
        let origin = cfg.origin.clone();
        let opts = cfg.send_options.clone();
        let pool = pool.clone();
        let stop = cfg.stop.clone();
        let pause = cfg.pause.clone();
        let session = cfg.session.clone();
        let recorder = cfg.recorder.clone();
        let store = cfg.store.clone();
        let grep_match = grep_match.clone();
        let grep_extract = grep_extract.clone();
        let baseline = baseline.clone();
        let next = next.clone();
        let completed = completed.clone();
        let errors = errors.clone();
        let on_result = on_result.clone();
        let on_warning = on_warning.clone();
        let attack_id = cfg.attack_id;
        let update_host = cfg.update_host;

        handles.push(std::thread::spawn(move || {
            let agent = http::agent_for_url(false, &opts, &origin);
            loop {
                // Wait out any pause BEFORE claiming the next index so pausing never skips items.
                if wait_while_paused(&stop, &pause) {
                    break;
                }
                let i = next.fetch_add(1, Ordering::SeqCst);
                if i >= total {
                    break;
                }
                let (label, raw) = plan.request(i);
                let parts = http::parse_raw_request_bytes(raw.as_bytes());
                let mut headers = dispatch_headers_preserving(&raw, update_host, preserve_cl);
                let path = if parts.path.starts_with('/') {
                    parts.path
                } else {
                    format!("/{}", parts.path)
                };
                let full = format!("{origin}{path}");
                let (session_active, sent_gen) = session.as_ref().map_or((false, 0u64), |s| {
                    let mgr = s.lock().unwrap_or_else(|e| e.into_inner());
                    if mgr.has_active_rule(SessionTool::Intruder, &full) {
                        (
                            true,
                            mgr.prepare_request(SessionTool::Intruder, &full, &mut headers),
                        )
                    } else {
                        (false, 0)
                    }
                });
                let mut r = pool.send_pausable(&stop, &pause, || match &agent {
                    Ok(a) => http::send_with_bytes(
                        a,
                        &parts.method,
                        &full,
                        &headers,
                        &parts.body,
                        true,
                        preserve_cl,
                        &opts,
                        Some(&stop),
                    ),
                    Err(_) => http::send_raw_bytes(
                        &parts.method,
                        &full,
                        &headers,
                        &parts.body,
                        http::RawSendConfig {
                            follow_redirects: false,
                            unpack: true,
                            preserve_content_length: preserve_cl,
                            cancel: Some(&stop),
                        },
                        &opts,
                    ),
                });
                if session_active && !stop.load(Ordering::SeqCst) {
                    if let Some(sess) = session.as_ref() {
                        let should_retry = match session::on_response_shared(
                            sess,
                            SessionTool::Intruder,
                            &full,
                            &r,
                            sent_gen,
                            &opts,
                            Some(&stop),
                        ) {
                            Ok(v) => v,
                            Err(session::SessionRefreshError::InteractiveRequired(reason)) => {
                                pause.store(true, Ordering::SeqCst);
                                on_warning(format!("Interactive sign-in required: {reason}"));
                                false
                            }
                            Err(e) => {
                                on_warning(format!("Session rule: {e}"));
                                false
                            }
                        };
                        if should_retry && !stop.load(Ordering::SeqCst) {
                            sess.lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .prepare_request(SessionTool::Intruder, &full, &mut headers);
                            r = pool.send_pausable(&stop, &pause, || match &agent {
                                Ok(a) => http::send_with_bytes(
                                    a,
                                    &parts.method,
                                    &full,
                                    &headers,
                                    &parts.body,
                                    true,
                                    preserve_cl,
                                    &opts,
                                    Some(&stop),
                                ),
                                Err(_) => http::send_raw_bytes(
                                    &parts.method,
                                    &full,
                                    &headers,
                                    &parts.body,
                                    http::RawSendConfig {
                                        follow_redirects: false,
                                        unpack: true,
                                        preserve_content_length: preserve_cl,
                                        cancel: Some(&stop),
                                    },
                                    &opts,
                                ),
                            });
                        }
                    }
                }
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                let history_id = if let Some(rec) = &recorder {
                    let logged_msg: http::Message = if session_active {
                        let body_text = String::from_utf8_lossy(&parts.body).into_owned();
                        crate::insertion::PreparedRequest {
                            method: parts.method.clone(),
                            url: full.clone(),
                            headers: headers.clone(),
                            body: body_text,
                        }
                        .to_raw()
                        .into()
                    } else {
                        raw.into_bytes().into()
                    };
                    store::record_bg_full_message_with_eligibility(
                        rec,
                        "Intruder",
                        &parts.method,
                        &full,
                        logged_msg,
                        r.elapsed,
                        &r,
                        Some(false),
                    )
                } else {
                    0
                };
                let resp_haystack = if grep_match.is_empty() && grep_extract.is_empty() {
                    String::new()
                } else {
                    r.raw_response()
                };
                let grep_matches: Vec<String> = grep_match
                    .iter()
                    .filter(|rule| rule.matches(&resp_haystack))
                    .map(|rule| rule.display_label().to_string())
                    .collect();
                let extracts: Vec<String> = grep_extract
                    .iter()
                    .map(|rule| rule.extract(&resp_haystack))
                    .collect();
                let differs_from_baseline = r.error.is_none()
                    && baseline
                        .as_ref()
                        .as_ref()
                        .is_some_and(|b| b.differs_from(&r.status, r.length, &r.body));
                let is_err = r.error.is_some();
                let result = IntResult {
                    request: i + 1,
                    payload: label,
                    status: if is_err { String::new() } else { r.status.clone() },
                    length: r.length,
                    elapsed_ms: r.elapsed.as_millis() as u64,
                    differs_from_baseline,
                    grep_matches,
                    extracts,
                    error: r.error.clone().unwrap_or_default(),
                    history_id,
                };
                if let Some(st) = &store {
                    st.insert_intruder_result(result.to_stored(attack_id));
                }
                completed.fetch_add(1, Ordering::Relaxed);
                if is_err {
                    errors.fetch_add(1, Ordering::Relaxed);
                }
                on_result(result);
            }
        }));
    }

    for h in handles {
        let _ = h.join();
    }

    IntruderRunSummary {
        completed: completed.load(Ordering::Relaxed),
        errors: errors.load(Ordering::Relaxed),
        stopped: cfg.stop.load(Ordering::SeqCst),
        pool_stats: pool.stats(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intruder::{AttackType, InputSet};
    use std::io::{Read, Write};

    #[test]
    fn run_attack_streams_to_sqlite_preserves_marked_content_length_and_supports_pause_resume() {
        let seen_cls = Arc::new(Mutex::new(Vec::<String>::new()));
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let seen_srv = seen_cls.clone();
        let stop_srv = Arc::new(AtomicBool::new(false));
        let stop_srv_bg = stop_srv.clone();
        let srv = std::thread::spawn(move || {
            let _ = l.set_nonblocking(true);
            while !stop_srv_bg.load(Ordering::SeqCst) {
                if let Ok((mut s, _)) = l.accept() {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
                    let mut buf = Vec::with_capacity(512);
                    let mut chunk = [0u8; 512];
                    while let Ok(n) = s.read(&mut chunk) {
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n")
                            || buf.windows(2).any(|w| w == b"\n\n")
                            || buf.len() >= 4096
                        {
                            break;
                        }
                    }
                    let req = String::from_utf8_lossy(&buf);
                    if let Some(cl) = req.lines().find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().to_string())
                    }) {
                        seen_srv.lock().unwrap().push(cl);
                    }
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                } else {
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        });

        let template = "POST /cl HTTP/1.1\nHost: 127.0.0.1\nContent-Length: §5§\n\nabcdef";
        let plan = Arc::new(AttackPlan::with_sets(
            AttackType::Sniper,
            template,
            vec![InputSet::List(vec!["11".into(), "22".into(), "33".into(), "44".into()])],
        ));
        assert!(plan.preserves_content_length(), "marked Content-Length must be preserved");

        let rec = Recorder::new(50);
        let store = rec.history.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let pause = Arc::new(AtomicBool::new(true));
        let got = Arc::new(Mutex::new(Vec::<IntResult>::new()));
        let got_cb = got.clone();
        let cfg = IntruderRunConfig {
            attack_id: 42,
            origin: format!("http://127.0.0.1:{port}"),
            plan,
            update_host: true,
            preserve_content_length: false,
            compare_baseline: false,
            grep_match: Vec::new(),
            grep_extract: Vec::new(),
            workers: 2,
            pool_settings: PoolSettings { concurrency: 2, delay_ms: 0, retries: 0, back_off: false, max_backoff_secs: 5 },
            send_options: http::SendOptions::default(),
            session: None,
            recorder: Some(rec),
            store: Some(store.clone()),
            stop: stop.clone(),
            pause: pause.clone(),
        };

        let handle = std::thread::spawn(move || {
            run_attack(
                cfg,
                move |r| got_cb.lock().unwrap().push(r),
                |_| {},
            )
        });
        std::thread::sleep(Duration::from_millis(120));
        assert_eq!(got.lock().unwrap().len(), 0, "must stay paused until resumed");
        pause.store(false, Ordering::SeqCst);
        let summary = handle.join().unwrap();
        stop_srv.store(true, Ordering::SeqCst);
        let _ = srv.join();

        assert_eq!(summary.completed, 4);
        assert_eq!(summary.errors, 0);
        assert!(!summary.stopped);
        assert_eq!(store.intruder_result_counts(42), (4, 0));
        let mut cls = seen_cls.lock().unwrap().clone();
        cls.sort();
        assert_eq!(cls, vec!["11", "22", "33", "44"], "marked Content-Length values sent verbatim");
    }
}
