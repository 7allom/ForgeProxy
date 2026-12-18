//! The resource pool every automated sender goes through -- the scanner and Intruder, in the
//! app and on the command line: how many requests are in flight at once, the least time
//! between two of them, how often a request that failed on the network is tried again, and a
//! pause for everyone when the target says it is overloaded (429 Too Many Requests, 503).
//!
//! A fragile target sees the same rate whichever tool is driving it and however many workers
//! that tool runs, and a target that asks for room gets it instead of a flood of errors.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// How a pool paces what goes through it: kept in the settings, and per run on the command line.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct PoolSettings {
    /// Requests in flight at once (at least 1).
    pub concurrency: usize,
    /// Least time between the start of one request and the next, across every worker.
    pub delay_ms: u64,
    /// Further tries for a request that got no response (connection refused, reset, timed out),
    /// each after a longer wait.
    pub retries: u32,
    /// On 429 or 503, pause every request (for the `Retry-After` the target gave, or a wait
    /// that doubles each time) and try again, up to `retries` times.
    pub back_off: bool,
    /// The longest a single pause lasts, whatever the target asked for.
    pub max_backoff_secs: u64,
}

impl Default for PoolSettings {
    fn default() -> Self {
        PoolSettings { concurrency: 10, delay_ms: 0, retries: 2, back_off: true, max_backoff_secs: 30 }
    }
}

impl PoolSettings {
    /// The same, held to sensible bounds (a hand-edited settings file, a command-line value).
    pub fn clamped(mut self) -> Self {
        self.concurrency = self.concurrency.clamp(1, 50);
        self.delay_ms = self.delay_ms.min(60_000);
        self.retries = self.retries.min(10);
        self.max_backoff_secs = self.max_backoff_secs.clamp(1, 600);
        self
    }
}

/// Counts of what the pool did, for a run's summary.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PoolStats {
    /// Requests tried again after a network failure.
    pub retried: usize,
    /// Times the target answered 429 or 503 and the pool paused.
    pub throttled: usize,
}

pub struct ResourcePool {
    settings: PoolSettings,
    in_flight: Mutex<usize>,
    freed: Condvar,
    /// When the next request may start (the delay, and any pause), across every worker.
    next_start: Mutex<Instant>,
    retried: AtomicUsize,
    throttled: AtomicUsize,
}

/// The first pause after a network failure; it doubles with each further try.
const RETRY_WAIT: Duration = Duration::from_millis(500);
/// The first pause after a 429/503 that names no `Retry-After`; it doubles likewise.
const THROTTLE_WAIT: Duration = Duration::from_secs(1);
/// How often a wait looks at the stop flag.
const WAKE: Duration = Duration::from_millis(50);

impl ResourcePool {
    pub fn new(settings: PoolSettings) -> Arc<ResourcePool> {
        Arc::new(ResourcePool {
            settings: settings.clamped(),
            in_flight: Mutex::new(0),
            freed: Condvar::new(),
            next_start: Mutex::new(Instant::now()),
            retried: AtomicUsize::new(0),
            throttled: AtomicUsize::new(0),
        })
    }

    pub fn stats(&self) -> PoolStats {
        PoolStats { retried: self.retried.load(Ordering::Relaxed), throttled: self.throttled.load(Ordering::Relaxed) }
    }

    /// Send one request through the pool: `send` makes it (and is called again for each try).
    /// Returns its last result -- the response, or the failure once the tries are used up. A
    /// stop raised while it waits for its turn means it is not sent at all.
    pub fn send(&self, stop: &AtomicBool, send: impl FnMut() -> crate::http::SendResult) -> crate::http::SendResult {
        self.send_inner(stop, None, send)
    }

    /// Like [`Self::send`], additionally waiting cleanly whenever `pause` is true without holding
    /// an in-flight concurrency slot. A raised `stop` wakes paused workers immediately.
    pub fn send_pausable(
        &self,
        stop: &AtomicBool,
        pause: &AtomicBool,
        send: impl FnMut() -> crate::http::SendResult,
    ) -> crate::http::SendResult {
        self.send_inner(stop, Some(pause), send)
    }

    /// Like [`Self::send_pausable`], accepting an optional pause flag for callers whose pause
    /// control is optional.
    pub fn send_with_pause(
        &self,
        stop: &AtomicBool,
        pause: Option<&AtomicBool>,
        send: impl FnMut() -> crate::http::SendResult,
    ) -> crate::http::SendResult {
        self.send_inner(stop, pause, send)
    }

    /// Run a non-HTTP network operation (such as a raw TLS handshake or WebSocket upgrade probe)
    /// under this pool's concurrency limit, inter-request delay, backoff holds, pause, and stop
    /// semantics. Returns `None` without running `f` if `stop` is raised while waiting.
    pub fn run_pausable<T>(
        &self,
        stop: &AtomicBool,
        pause: Option<&AtomicBool>,
        f: impl FnOnce() -> T,
    ) -> Option<T> {
        Self::wait_while_paused(stop, pause);
        if stop.load(Ordering::SeqCst) {
            return None;
        }
        let _slot = self.slot(stop);
        self.wait_turn(stop, pause);
        if stop.load(Ordering::SeqCst) {
            return None;
        }
        Some(f())
    }

    fn wait_while_paused(stop: &AtomicBool, pause: Option<&AtomicBool>) {
        let Some(pause) = pause else { return };
        while pause.load(Ordering::SeqCst) && !stop.load(Ordering::SeqCst) {
            std::thread::sleep(WAKE);
        }
    }

    fn send_inner(
        &self,
        stop: &AtomicBool,
        pause: Option<&AtomicBool>,
        mut send: impl FnMut() -> crate::http::SendResult,
    ) -> crate::http::SendResult {
        let mut attempt = 0u32;
        loop {
            Self::wait_while_paused(stop, pause);
            if stop.load(Ordering::SeqCst) {
                return crate::http::SendResult::transport_error("Stopped before it was sent");
            }
            let r = {
                let _slot = self.slot(stop);
                self.wait_turn(stop, pause);
                if stop.load(Ordering::SeqCst) {
                    return crate::http::SendResult::transport_error("Stopped before it was sent");
                }
                send()
            };
            if stop.load(Ordering::SeqCst) || attempt >= self.settings.retries {
                return r;
            }
            let pause_dur = if r.error.is_some() {
                self.retried.fetch_add(1, Ordering::Relaxed);
                Some(RETRY_WAIT * 2u32.saturating_pow(attempt))
            } else if self.settings.back_off && matches!(crate::http::status_code(&r.status), Some(429 | 503)) {
                self.throttled.fetch_add(1, Ordering::Relaxed);
                Some(retry_after(&r.headers).unwrap_or(THROTTLE_WAIT * 2u32.saturating_pow(attempt)))
            } else {
                None
            };
            let Some(pause_dur) = pause_dur else { return r };
            // everyone waits: the next start is pushed back, not only this request's
            self.hold(pause_dur.min(Duration::from_secs(self.settings.max_backoff_secs)));
            attempt += 1;
        }
    }

    /// Take one of the in-flight slots, waiting for one to come free; given back when dropped.
    fn slot(&self, stop: &AtomicBool) -> Slot<'_> {
        let mut n = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
        while *n >= self.settings.concurrency && !stop.load(Ordering::SeqCst) {
            n = self.freed.wait_timeout(n, WAKE).unwrap_or_else(|e| e.into_inner()).0;
        }
        *n += 1;
        Slot(self)
    }

    /// Wait until this request may start, and push the next allowed start `delay_ms` past the
    /// actual departure time. Re-checking after sleeping avoids bursts when a worker wakes up
    /// late and ensures a backoff `hold` also pauses workers already waiting for their turn.
    fn wait_turn(&self, stop: &AtomicBool, pause: Option<&AtomicBool>) {
        let delay = Duration::from_millis(self.settings.delay_ms);
        loop {
            if stop.load(Ordering::SeqCst) {
                return;
            }
            if pause.is_some_and(|p| p.load(Ordering::SeqCst)) {
                std::thread::sleep(WAKE);
                continue;
            }
            let wait = {
                let mut next = self.next_start.lock().unwrap_or_else(|e| e.into_inner());
                let now = Instant::now();
                if now >= *next {
                    *next = now + delay;
                    return;
                }
                (*next - now).min(WAKE)
            };
            std::thread::sleep(wait);
        }
    }

    /// Push the next start back to at least `pause` from now.
    fn hold(&self, pause: Duration) {
        let mut next = self.next_start.lock().unwrap_or_else(|e| e.into_inner());
        *next = (*next).max(Instant::now() + pause);
    }
}

struct Slot<'a>(&'a ResourcePool);

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        let mut n = self.0.in_flight.lock().unwrap_or_else(|e| e.into_inner());
        *n = n.saturating_sub(1);
        self.0.freed.notify_one();
    }
}

/// A `Retry-After` of seconds in a response's header block (an HTTP date is not followed: the
/// doubling wait applies instead).
fn retry_after(headers: &str) -> Option<Duration> {
    headers.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        if !k.trim().eq_ignore_ascii_case("retry-after") {
            return None;
        }
        v.trim().parse::<u64>().ok().map(Duration::from_secs)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::SendResult;

    fn answer(status: &str, headers: &str) -> SendResult {
        SendResult { status: status.into(), version: "HTTP/1.1".into(), body: String::new(), raw_body: None, elapsed: Default::default(), headers: headers.into(), length: 0, mime: String::new(), error: None }
    }

    fn failed() -> SendResult {
        SendResult { status: "— (transport error)".into(), version: String::new(), body: String::new(), raw_body: None, elapsed: Default::default(), headers: String::new(), length: 0, mime: String::new(), error: Some("refused".into()) }
    }

    fn pool(settings: PoolSettings) -> Arc<ResourcePool> {
        ResourcePool::new(settings)
    }

    /// A network failure is tried again, waiting longer each time, until it answers or the
    /// tries run out; an answer of any other status is not tried again.
    #[test]
    fn network_failures_are_retried_and_answers_are_not() {
        let stop = AtomicBool::new(false);
        let p = pool(PoolSettings { retries: 2, ..Default::default() });
        let mut calls = 0;
        let r = p.send(&stop, || {
            calls += 1;
            if calls < 2 { failed() } else { answer("200 OK", "") }
        });
        assert_eq!((calls, r.status.as_str()), (2, "200 OK"));
        let mut calls = 0;
        let r = p.send(&stop, || {
            calls += 1;
            failed()
        });
        assert_eq!(calls, 3, "the first try and two more");
        assert!(r.error.is_some(), "and the failure is what comes back");
        let mut calls = 0;
        p.send(&stop, || {
            calls += 1;
            answer("500 Internal Server Error", "")
        });
        assert_eq!(calls, 1, "a server error is an answer");
        assert_eq!(p.stats(), PoolStats { retried: 3, throttled: 0 });
    }

    /// 429 and 503 pause the pool -- for the Retry-After the target gave -- and the request is
    /// tried again; with backing off turned off the answer is simply returned.
    #[test]
    fn throttling_pauses_for_the_time_asked() {
        let stop = AtomicBool::new(false);
        let p = pool(PoolSettings { retries: 1, ..Default::default() });
        let started = Instant::now();
        let mut calls = 0;
        let r = p.send(&stop, || {
            calls += 1;
            if calls == 1 { answer("429 Too Many Requests", "retry-after: 1\n") } else { answer("200 OK", "") }
        });
        assert_eq!((calls, r.status.as_str()), (2, "200 OK"));
        assert!(started.elapsed() >= Duration::from_millis(950), "waited what was asked: {:?}", started.elapsed());
        assert_eq!(p.stats().throttled, 1);

        let off = pool(PoolSettings { retries: 3, back_off: false, ..Default::default() });
        let mut calls = 0;
        let r = off.send(&stop, || {
            calls += 1;
            answer("503 Service Unavailable", "")
        });
        assert_eq!((calls, r.status.as_str()), (1, "503 Service Unavailable"));
        assert_eq!(retry_after("Content-Type: x\nRetry-After: 7\n"), Some(Duration::from_secs(7)));
        assert_eq!(retry_after("Retry-After: Wed, 21 Oct 2015 07:28:00 GMT\n"), None);
    }

    /// The delay spaces every start across all the workers, and no more than `concurrency`
    /// requests are ever in flight together.
    #[test]
    fn the_delay_and_the_concurrency_hold_across_workers() {
        let p = pool(PoolSettings { concurrency: 2, delay_ms: 50, ..Default::default() });
        let stop = Arc::new(AtomicBool::new(false));
        let starts = Arc::new(Mutex::new(Vec::new()));
        let (now, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let workers: Vec<_> = (0..4)
            .map(|_| {
                let (p, stop, starts, now, most) = (p.clone(), stop.clone(), starts.clone(), now.clone(), most.clone());
                std::thread::spawn(move || {
                    for _ in 0..3 {
                        p.send(&stop, || {
                            starts.lock().unwrap().push(Instant::now());
                            let n = now.fetch_add(1, Ordering::SeqCst) + 1;
                            most.fetch_max(n, Ordering::SeqCst);
                            std::thread::sleep(Duration::from_millis(60));
                            now.fetch_sub(1, Ordering::SeqCst);
                            answer("200 OK", "")
                        });
                    }
                })
            })
            .collect();
        for w in workers {
            w.join().unwrap();
        }
        assert!(most.load(Ordering::SeqCst) <= 2, "at most two in flight: {}", most.load(Ordering::SeqCst));
        let mut starts = starts.lock().unwrap().clone();
        starts.sort();
        assert_eq!(starts.len(), 12);
        let span = *starts.last().unwrap() - starts[0];
        assert!(span >= Duration::from_millis(500), "total span reflects 11 delays: {:?}", span);
        for pair in starts.windows(2) {
            assert!(pair[1] - pair[0] >= Duration::from_millis(30), "spaced by the delay: {:?}", pair[1] - pair[0]);
        }
    }

    /// Stopping ends a pause at once rather than sitting it out.
    #[test]
    fn a_stop_cuts_a_pause_short() {
        let p = pool(PoolSettings { retries: 5, max_backoff_secs: 30, ..Default::default() });
        let stop = Arc::new(AtomicBool::new(false));
        let s2 = stop.clone();
        let started = Instant::now();
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            s2.store(true, Ordering::SeqCst);
        });
        let mut calls = 0;
        p.send(&stop, || {
            calls += 1;
            answer("429 Too Many Requests", "retry-after: 30\n")
        });
        t.join().unwrap();
        assert!(started.elapsed() < Duration::from_secs(2), "stopped promptly: {:?}", started.elapsed());
        assert_eq!(calls, 1, "the try that was waiting out the pause is not made");
        let mut calls = 0;
        let r = p.send(&stop, || {
            calls += 1;
            answer("200 OK", "")
        });
        assert_eq!(calls, 0, "nothing is sent once stopped");
        assert!(r.error.is_some());
    }

    /// A backoff hold pushed while another worker is waiting for its turn delays that worker too.
    #[test]
    fn hold_pauses_workers_already_waiting() {
        let p = pool(PoolSettings { concurrency: 2, delay_ms: 250, ..Default::default() });
        let stop = Arc::new(AtomicBool::new(false));
        let entered = Arc::new(AtomicBool::new(false));
        // First request takes the immediate turn and sets next_start = now + 250ms.
        p.send(&stop, || answer("200 OK", ""));
        // Second worker starts waiting for the 250ms delay; meanwhile a hold extends the pause.
        let p2 = p.clone();
        let s2 = stop.clone();
        let e2 = entered.clone();
        let w = std::thread::spawn(move || {
            e2.store(true, Ordering::SeqCst);
            let mut at = None;
            p2.send(&s2, || {
                at = Some(Instant::now());
                answer("200 OK", "")
            });
            at.unwrap()
        });
        while !entered.load(Ordering::SeqCst) {
            std::thread::yield_now();
        }
        std::thread::sleep(Duration::from_millis(20));
        let held_at = Instant::now();
        p.hold(Duration::from_millis(350));
        let sent_at = w.join().unwrap();
        assert!(
            sent_at >= held_at + Duration::from_millis(300),
            "waiting worker respected hold: {:?} after hold",
            sent_at.saturating_duration_since(held_at)
        );
    }

    #[test]
    fn pause_holds_workers_and_resumes_or_stops_cleanly() {
        let p = pool(PoolSettings { concurrency: 2, delay_ms: 0, ..Default::default() });
        let stop = Arc::new(AtomicBool::new(false));
        let pause = Arc::new(AtomicBool::new(true));
        let sent = Arc::new(AtomicUsize::new(0));
        let (p2, s2, pa2, sent2) = (p.clone(), stop.clone(), pause.clone(), sent.clone());
        let w = std::thread::spawn(move || {
            p2.send_pausable(&s2, &pa2, || {
                sent2.fetch_add(1, Ordering::SeqCst);
                answer("200 OK", "")
            })
        });
        std::thread::sleep(Duration::from_millis(120));
        assert_eq!(sent.load(Ordering::SeqCst), 0, "worker must not send while paused");
        pause.store(false, Ordering::SeqCst);
        let r = w.join().unwrap();
        assert_eq!(r.status, "200 OK");
        assert_eq!(sent.load(Ordering::SeqCst), 1);

        // Stop wakes a paused worker immediately without sending.
        pause.store(true, Ordering::SeqCst);
        let (p3, s3, pa3, sent3) = (p.clone(), stop.clone(), pause.clone(), sent.clone());
        let started = Instant::now();
        let w2 = std::thread::spawn(move || {
            p3.send_pausable(&s3, &pa3, || {
                sent3.fetch_add(1, Ordering::SeqCst);
                answer("200 OK", "")
            })
        });
        std::thread::sleep(Duration::from_millis(80));
        stop.store(true, Ordering::SeqCst);
        let r2 = w2.join().unwrap();
        assert!(r2.error.is_some());
        assert_eq!(sent.load(Ordering::SeqCst), 1, "stopped paused worker must not send");
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn run_pausable_enforces_pause_and_stop() {
        let p = pool(PoolSettings { concurrency: 1, delay_ms: 0, ..Default::default() });
        let stop = Arc::new(AtomicBool::new(false));
        let pause = Arc::new(AtomicBool::new(true));
        let ran = Arc::new(AtomicUsize::new(0));
        let (p2, s2, pa2, ran2) = (p.clone(), stop.clone(), pause.clone(), ran.clone());
        let w = std::thread::spawn(move || {
            p2.run_pausable(&s2, Some(&pa2), || {
                ran2.fetch_add(1, Ordering::SeqCst);
                42usize
            })
        });
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(ran.load(Ordering::SeqCst), 0, "run_pausable must wait while paused");
        pause.store(false, Ordering::SeqCst);
        assert_eq!(w.join().unwrap(), Some(42));
        assert_eq!(ran.load(Ordering::SeqCst), 1);

        pause.store(true, Ordering::SeqCst);
        let (p3, s3, pa3, ran3) = (p.clone(), stop.clone(), pause.clone(), ran.clone());
        let w2 = std::thread::spawn(move || {
            p3.run_pausable(&s3, Some(&pa3), || {
                ran3.fetch_add(1, Ordering::SeqCst);
                99usize
            })
        });
        std::thread::sleep(Duration::from_millis(80));
        stop.store(true, Ordering::SeqCst);
        assert_eq!(w2.join().unwrap(), None, "stopped worker returns None without running closure");
        assert_eq!(ran.load(Ordering::SeqCst), 1);
    }
}
