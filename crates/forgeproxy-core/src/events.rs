//! Bounded in-memory event log shared across proxy, automation, and UI layers.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Info,
    Warning,
    Error,
}

impl Level {
    pub fn label(self) -> &'static str {
        match self {
            Level::Info => "Info",
            Level::Warning => "Warning",
            Level::Error => "Error",
        }
    }
}

/// One Event log line.
#[derive(Clone, Debug, PartialEq)]
pub struct Event {
    /// "HH:MM:SS", UTC.
    pub time: String,
    pub level: Level,
    pub message: String,
}

/// The Event log: the newest `MAX_EVENTS` entries (oldest dropped first).
pub type Events = Arc<Mutex<VecDeque<Event>>>;

/// Entries the Event log keeps, so a long session can't grow it without bound.
pub const MAX_EVENTS: usize = 10_000;

pub fn log(events: &Events, msg: impl Into<String>) {
    log_level(events, Level::Info, msg);
}

pub fn log_warning(events: &Events, msg: impl Into<String>) {
    log_level(events, Level::Warning, msg);
}

pub fn log_error(events: &Events, msg: impl Into<String>) {
    log_level(events, Level::Error, msg);
}

fn log_level(events: &Events, level: Level, msg: impl Into<String>) {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (h, m, s) = ((t / 3600) % 24, (t / 60) % 60, t % 60);
    // a thread that panicked holding the log mustn't take logging down with it
    let mut log = events.lock().unwrap_or_else(|e| e.into_inner());
    while log.len() >= MAX_EVENTS {
        log.pop_front();
    }
    log.push_back(Event {
        time: format!("{h:02}:{m:02}:{s:02}"),
        level,
        message: msg.into(),
    });
}
