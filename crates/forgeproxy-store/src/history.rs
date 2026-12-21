//! HTTP history filtering and sorting (Proxy > HTTP history, Logger, the site map table).
//! Both work on the rows about to be drawn; the recorded history itself is never changed
//! or reordered.

use crate::http::EntryRow;
use std::collections::HashSet;
use std::sync::{Arc, Mutex};

/// Columns the history table can be sorted by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HistorySortColumn {
    Id,
    Time,
    Tool,
    Method,
    Host,
    Path,
    Status,
    Length,
    Mime,
    Operation,
    Protocol,
    Note,
}

/// The filter ribbon's settings, and the table's sort order.
#[derive(Clone, Debug, PartialEq)]
pub struct HistoryFilter {
    pub search_term: String,
    /// `search_term` is a regular expression (case-insensitive) rather than plain text.
    pub is_regex: bool,
    /// Search the full request and response text too, not only the table's columns: a token,
    /// a parameter, a header or something in a body.
    pub search_messages: bool,
    pub only_in_scope: bool,
    /// Show only entries with a highlight colour.
    pub only_highlighted: bool,
    /// Show only entries with a comment or tag.
    pub only_annotated: bool,
    /// Hide requests for files whose extension is in Settings > Proxy > Skipped file
    /// extensions (images, scripts, style sheets, fonts...) or whose MIME type is a static
    /// media/font/stylesheet asset.
    pub hide_static_assets: bool,
    /// Hide background browser telemetry, update, and autofill traffic (e.g. Chromium/Firefox
    /// background services) unless explicitly included in Target > Scope.
    pub hide_browser_noise: bool,
    /// Hide requests that got no HTTP response (connection failed, or still waiting).
    pub hide_no_response: bool,
    pub show_2xx: bool,
    pub show_3xx: bool,
    pub show_4xx: bool,
    pub show_5xx: bool,
    /// A filter expression (see [`crate::filter`]), applied with the rest. Empty for none; one
    /// that doesn't parse is ignored until fixed, and the bar says why.
    pub expression: String,
    pub sort_column: Option<HistorySortColumn>,
    pub sort_ascending: bool,
}

impl Default for HistoryFilter {
    fn default() -> Self {
        HistoryFilter {
            search_term: String::new(),
            is_regex: false,
            search_messages: false,
            only_in_scope: false,
            only_highlighted: false,
            only_annotated: false,
            hide_static_assets: true,
            hide_browser_noise: true,
            hide_no_response: false,
            show_2xx: true,
            show_3xx: true,
            show_4xx: true,
            show_5xx: true,
            expression: String::new(),
            sort_column: Some(HistorySortColumn::Id),
            sort_ascending: true,
        }
    }
}

/// The response's status class (2 for "200 OK" and for HTTPS tunnels), or None when no
/// response came back: a connection or transport failure, or still pending.
pub fn status_class(e: &EntryRow) -> Option<u8> {
    e.status_code().map(|c| (c / 100) as u8)
}

/// Static media, font, and stylesheet MIME types hidden when `hide_static_assets` is active.
fn is_static_mime(mime: &str) -> bool {
    let m = mime.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    m.starts_with("image/")
        || m.starts_with("font/")
        || m.starts_with("audio/")
        || m.starts_with("video/")
        || matches!(
            m.as_str(),
            "text/css"
                | "application/font-woff"
                | "application/font-woff2"
                | "application/vnd.ms-fontobject"
        )
}

fn normalized_bare_host(host: &str) -> String {
    let h = host.trim().trim_start_matches('[');
    let bare = if let Some((addr, _)) = h.split_once(']') {
        addr
    } else {
        h.split(':').next().unwrap_or(h)
    };
    bare.trim_end_matches('.').to_ascii_lowercase()
}

/// Well-known browser background telemetry, update, autofill, and static CDN hosts
/// generated automatically when launching an isolated Chromium or Firefox profile.
pub fn is_browser_noise_host(host: &str) -> bool {
    let bare = normalized_bare_host(host);
    const NOISE_HOSTS: &[&str] = &[
        "clients1.google.com",
        "clients2.google.com",
        "clients4.google.com",
        "clients2.googleusercontent.com",
        "update.googleapis.com",
        "content-autofill.googleapis.com",
        "safebrowsing.googleapis.com",
        "safebrowsing-cache.google.com",
        "optimizationguide-pa.googleapis.com",
        "chromefeedcontentsuggestions-pa.googleapis.com",
        "www.gstatic.com",
        "ssl.gstatic.com",
        "fonts.gstatic.com",
        "edgedl.me.gvt1.com",
        "redirector.gvt1.com",
        "firefox.settings.services.mozilla.com",
        "detectportal.firefox.com",
        "push.services.mozilla.com",
        "shavar.services.mozilla.com",
        "incoming.telemetry.mozilla.org",
    ];
    NOISE_HOSTS.iter().any(|&noise| bare == noise)
}

/// Whether `(host, path)` is browser background noise: either a dedicated telemetry/update host
/// ([`is_browser_noise_host`]) or a narrow startup ping endpoint on a general-purpose host
/// (without hiding normal traffic to that host).
pub fn is_browser_noise(host: &str, path: &str) -> bool {
    if is_browser_noise_host(host) {
        return true;
    }
    let bare = normalized_bare_host(host);
    let path_only = path.split(['?', '#']).next().unwrap_or("").to_ascii_lowercase();
    const NOISE_ENDPOINTS: &[(&str, &str)] = &[
        ("accounts.google.com", "/listaccounts"),
        ("www.google.com", "/async/folae"),
    ];
    NOISE_ENDPOINTS.iter().any(|&(noise_host, prefix)| {
        bare == noise_host
            && (path_only == prefix
                || path_only
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('/')))
    })
}

/// A request for a static file: its path's extension is in `skip_extensions`, or its response
/// MIME type is a static media/font/stylesheet asset (when `skip_extensions` is non-empty).
pub fn is_static_asset(e: &EntryRow, skip_extensions: &[String]) -> bool {
    !crate::rules::would_intercept(&e.path, skip_extensions)
        || (!skip_extensions.is_empty() && is_static_mime(&e.mime))
}

impl HistoryFilter {
    /// Everything shows (sorting aside).
    pub fn is_default_filter(&self) -> bool {
        let d = HistoryFilter::default();
        HistoryFilter { sort_column: d.sort_column, sort_ascending: d.sort_ascending, ..self.clone() } == d
    }

    /// Back to showing everything (the sort order stays).
    pub fn reset_filter(&mut self) {
        *self = HistoryFilter { sort_column: self.sort_column, sort_ascending: self.sort_ascending, ..HistoryFilter::default() };
    }

    /// The search as a regex, when it is one and it compiles (case-insensitive).
    fn search_regex(&self) -> Option<regex::Regex> {
        crate::regex_cache::get(&format!("(?i){}", self.search_term.trim()))
    }

    /// Search is a regex that doesn't compile: it's ignored until fixed.
    pub fn regex_error(&self) -> bool {
        self.is_regex && !self.search_term.trim().is_empty() && self.search_regex().is_none()
    }

    /// The filter expression, parsed, when there is one: `Some(Err(..))` says what is wrong.
    pub fn parsed_expression(&self) -> Option<Result<Arc<crate::filter::Expr>, String>> {
        let src = self.expression.trim();
        (!src.is_empty()).then(|| crate::filter::compiled(src))
    }

    /// Does the row pass every filter? `hits` holds what the workers found in the messages:
    /// the rows whose request or response holds the search, and those an expression that reads
    /// the messages keeps (see [`BackgroundHits`]). A row's own columns are checked here.
    pub fn matches(&self, e: &EntryRow, scope: &crate::scope::TargetScope, skip_extensions: &[String], hits: &FilterHits) -> bool {
        if self.only_in_scope && !scope.is_in_scope(&crate::http::entry_url(e)) {
            return false;
        }
        if self.only_highlighted && e.highlight.is_none() {
            return false;
        }
        if self.only_annotated && !e.has_annotation() {
            return false;
        }
        if self.hide_static_assets && is_static_asset(e, skip_extensions) {
            return false;
        }
        if self.hide_browser_noise
            && is_browser_noise(&e.host, &e.path)
            && (scope.include.is_empty() || !scope.is_in_scope(&crate::http::entry_url(e)))
        {
            return false;
        }
        match status_class(e) {
            None if self.hide_no_response => return false,
            Some(2) if !self.show_2xx => return false,
            Some(3) if !self.show_3xx => return false,
            Some(4) if !self.show_4xx => return false,
            Some(5) if !self.show_5xx => return false,
            _ => {}
        }
        if let Some(Ok(expr)) = self.parsed_expression() {
            let kept = if expr.needs_messages() { hits.expression.as_ref().is_some_and(|h| h.contains(&e.id)) } else { expr.matches_row(e) };
            if !kept {
                return false;
            }
        }
        self.search_matches(e, hits.messages.as_deref())
    }

    /// The search term against method, host, path, status and MIME type: any field
    /// containing it (ignoring case), or matching it as a regex. An empty term, or a regex
    /// that doesn't compile, matches everything.
    fn search_matches(&self, e: &EntryRow, message_hits: Option<&HashSet<usize>>) -> bool {
        let q = self.search_term.trim();
        if q.is_empty() {
            return true;
        }
        let fields = [e.method.as_str(), e.host.as_str(), e.path.as_str(), e.status.as_str(), e.mime.as_str(), e.graphql.as_str(), e.comment.as_str()];
        let in_columns = if self.is_regex {
            match self.search_regex() {
                Some(re) => fields.iter().any(|f| re.is_match(f)) || e.tags.iter().any(|t| re.is_match(t)),
                None => return true,
            }
        } else {
            let q = q.to_lowercase();
            fields.iter().any(|f| contains_ignore_case(f, &q)) || e.tags.iter().any(|t| contains_ignore_case(t, &q))
        };
        in_columns || (self.search_messages && message_hits.is_some_and(|h| h.contains(&e.id)))
    }

    /// What searching inside the messages looks for, as a test on a message's bytes (read as
    /// text: bytes that are not UTF-8 count as U+FFFD). `None` when the messages are not being
    /// searched, or the search is empty or a regex that doesn't compile.
    pub fn message_matcher(&self) -> Option<impl Fn(&[u8]) -> bool + Send + 'static> {
        let q = self.search_term.trim();
        if !self.search_messages || q.is_empty() {
            return None;
        }
        let re = if self.is_regex { Some(self.search_regex()?) } else { None };
        let lower = q.to_lowercase();
        Some(move |bytes: &[u8]| {
            let text = String::from_utf8_lossy(bytes);
            match &re {
                Some(re) => re.is_match(&text),
                // ASCII-insensitive containment without lower-casing a whole message
                None => contains_ignore_case(&text, &lower),
            }
        })
    }

    /// Click on a column header: the same column flips the order, another one sorts by it
    /// ascending.
    pub fn click_column(&mut self, col: HistorySortColumn) {
        if self.sort_column == Some(col) {
            self.sort_ascending = !self.sort_ascending;
        } else {
            self.sort_column = Some(col);
            self.sort_ascending = true;
        }
    }

    /// Sort rows for display (stable; ties keep capture order).
    pub fn sort(&self, rows: &mut [Arc<EntryRow>]) {
        let Some(col) = self.sort_column else { return };
        sort_rows(rows, col, self.sort_ascending);
    }
}

/// Sort by `col`, then by id (so equal values keep a fixed order). Rows without a status
/// sort after every status code, whichever way the column is sorted.
/// Whether `hay` contains `needle_lower` (already lower-cased), ignoring the case of `hay`.
fn contains_ignore_case(hay: &str, needle_lower: &str) -> bool {
    if needle_lower.is_ascii() {
        let n = needle_lower.as_bytes();
        return n.is_empty() || hay.as_bytes().windows(n.len()).any(|w| w.eq_ignore_ascii_case(n));
    }
    hay.to_lowercase().contains(needle_lower)
}

pub fn sort_rows(rows: &mut [Arc<EntryRow>], col: HistorySortColumn, ascending: bool) {
    use std::cmp::Ordering;
    // text columns are compared by a key worked out once per row, not on every comparison
    let text_key = |e: &EntryRow| -> String {
        match col {
            HistorySortColumn::Tool => e.tool.to_lowercase(),
            HistorySortColumn::Method => e.method.to_lowercase(),
            HistorySortColumn::Host => e.host.to_lowercase(),
            HistorySortColumn::Path => e.path.to_lowercase(),
            HistorySortColumn::Mime => e.mime.to_lowercase(),
            HistorySortColumn::Protocol => e.protocol_label().to_lowercase(),
            HistorySortColumn::Note => e.note_summary().to_lowercase(),
            _ => e.graphql.to_lowercase(),
        }
    };
    let text_column = matches!(
        col,
        HistorySortColumn::Tool
            | HistorySortColumn::Method
            | HistorySortColumn::Host
            | HistorySortColumn::Path
            | HistorySortColumn::Mime
            | HistorySortColumn::Operation
            | HistorySortColumn::Protocol
            | HistorySortColumn::Note
    );
    if text_column {
        // ties stay in id order whichever way the column points
        if ascending {
            rows.sort_by_cached_key(|e| (text_key(e), e.id));
        } else {
            rows.sort_by_cached_key(|e| (std::cmp::Reverse(text_key(e)), e.id));
        }
        return;
    }
    let text = |a: &str, b: &str| a.to_lowercase().cmp(&b.to_lowercase());
    rows.sort_by(|a, b| {
        let primary = match col {
            HistorySortColumn::Id => a.id.cmp(&b.id),
            HistorySortColumn::Time => a.time.cmp(&b.time),
            HistorySortColumn::Tool => text(&a.tool, &b.tool),
            HistorySortColumn::Method => text(&a.method, &b.method),
            HistorySortColumn::Host => text(&a.host, &b.host),
            HistorySortColumn::Path => text(&a.path, &b.path),
            HistorySortColumn::Length => a.length.cmp(&b.length),
            HistorySortColumn::Mime => text(&a.mime, &b.mime),
            HistorySortColumn::Operation => text(&a.graphql, &b.graphql),
            HistorySortColumn::Protocol => text(a.protocol_label(), b.protocol_label()),
            HistorySortColumn::Note => text(&a.note_summary(), &b.note_summary()),
            HistorySortColumn::Status => match (a.status_code(), b.status_code()) {
                (Some(x), Some(y)) => x.cmp(&y),
                // no response: always last
                (Some(_), None) => return Ordering::Less,
                (None, Some(_)) => return Ordering::Greater,
                (None, None) => Ordering::Equal,
            },
        };
        let primary = if ascending { primary } else { primary.reverse() };
        primary.then(a.id.cmp(&b.id))
    });
}

/// "14:05:09" (UTC) for the Time column; empty for entries recorded before times were kept.
/// What the workers have found in the messages so far, for [`HistoryFilter::matches`].
#[derive(Clone, Default)]
pub struct FilterHits {
    /// The rows whose request or response holds the search ("Search request and response").
    pub messages: Option<Arc<HashSet<usize>>>,
    /// The rows a filter expression that reads the messages keeps.
    pub expression: Option<Arc<HashSet<usize>>>,
}

/// A question asked of every message in the traffic store -- "Search request and response", or
/// a filter expression that reads the messages. The messages are on disk, so a worker reads
/// them there and hands back the ids that answer yes; once it has read everything it carries on
/// from where it stopped as more traffic is recorded, so a live capture does not start it
/// over. Asking something else starts it again.
#[derive(Clone, Default)]
pub struct BackgroundHits(Arc<Mutex<SearchState>>);

/// The message search's worker (the filter bar's "In messages").
pub type MessageSearch = BackgroundHits;

#[derive(Default)]
struct SearchState {
    /// What the hits answer, as a key: a new key is a new question.
    key: Option<String>,
    /// Store epoch this search state belongs to, so project switches with `last_id >= searched_to` reset.
    store_epoch: u64,
    hits: Arc<HashSet<usize>>,
    /// Every entry up to this id has been read.
    searched_to: usize,
    running: bool,
    /// Counts up with every new question, so a worker still reading for an old one is ignored.
    generation: u64,
    /// Cooperative cancellation flag for the currently running worker thread.
    cancel: Arc<std::sync::atomic::AtomicBool>,
}

/// Where a search of the messages stands.
#[derive(Clone)]
pub struct MessageHits {
    pub hits: Arc<HashSet<usize>>,
    /// Still reading: more rows may yet match.
    pub searching: bool,
}

impl BackgroundHits {
    /// The ids whose messages hold `filter`'s search, as far as it has got. `None` when the
    /// messages are not being searched. `done` is called from the worker each time it
    /// finishes, so the window can redraw with what it found.
    pub fn hits(&self, filter: &HistoryFilter, store: &crate::store::Store, done: impl Fn() + Send + 'static) -> Option<MessageHits> {
        let matcher = filter.message_matcher()?;
        let key = format!("{}\u{0}{}", filter.is_regex, filter.search_term.trim());
        Some(self.ask(
            key,
            store,
            move |store, after, cancel| store.search_messages_cancellable(after, cancel, &matcher),
            done,
        ))
    }

    /// The ids `expr` (an expression that reads the messages) keeps, as far as it has got.
    pub fn expression_hits(&self, src: &str, expr: Arc<crate::filter::Expr>, store: &crate::store::Store, done: impl Fn() + Send + 'static) -> MessageHits {
        self.ask(
            src.trim().to_string(),
            store,
            move |store, after, cancel| {
                let mut found = Vec::new();
                store.for_each_where_cancellable(
                    |r| r.id > after,
                    cancel,
                    |e| {
                        if expr.matches(&e) {
                            found.push(e.id);
                        }
                    },
                );
                found
            },
            done,
        )
    }

    /// Ask the question `key` of every entry after the last one already asked; `read` does the
    /// reading on the worker, given the store, the id to start after, and a cooperative
    /// cancellation flag that flips to `true` as soon as a newer query supersedes this one.
    fn ask(
        &self,
        key: String,
        store: &crate::store::Store,
        read: impl FnOnce(&crate::store::Store, usize, &std::sync::atomic::AtomicBool) -> Vec<usize> + Send + 'static,
        done: impl Fn() + Send + 'static,
    ) -> MessageHits {
        let store_epoch = store.epoch();
        let last_id = store.rows().back().map_or(0, |r| r.id);
        let mut st = self.0.lock().unwrap_or_else(|e| e.into_inner());
        // a new question, or a store that started over (another project, or cleared)
        if st.key.as_ref() != Some(&key) || st.store_epoch != store_epoch || last_id < st.searched_to {
            st.cancel.store(true, std::sync::atomic::Ordering::Relaxed);
            st.generation += 1;
            *st = SearchState {
                key: Some(key),
                store_epoch,
                generation: st.generation,
                cancel: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                ..SearchState::default()
            };
        }
        if !st.running && st.searched_to < last_id {
            st.running = true;
            let (after, generation, cancel) = (st.searched_to, st.generation, st.cancel.clone());
            let (state, store) = (self.0.clone(), store.clone());
            std::thread::spawn(move || {
                let found = read(&store, after, &cancel);
                if cancel.load(std::sync::atomic::Ordering::Relaxed) {
                    return;
                }
                let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                if st.generation == generation {
                    let mut hits = (*st.hits).clone();
                    hits.extend(found.into_iter().filter(|id| *id <= last_id));
                    st.hits = Arc::new(hits);
                    st.searched_to = last_id;
                    st.running = false;
                    drop(st);
                    done();
                }
            });
        }
        MessageHits { hits: st.hits.clone(), searching: st.running }
    }
}

pub fn time_of_day(ms: u64) -> String {
    if ms == 0 {
        return String::new();
    }
    let full = crate::codec::format_unix_utc((ms / 1000) as i64);
    full.split(' ').nth(1).unwrap_or("").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::HttpEntry;
    use crate::scope::{ScopeRule, TargetScope};
    use crate::test_utils::{assert_table, HttpFixture};

    fn entry(id: usize, url: &str, status: &str) -> HttpEntry {
        let is_tls = url.starts_with("https://");
        let (host, path) = crate::http::split_url(url);
        let mut e = HttpFixture::get(host, path)
            .with_tls(is_tls)
            .with_response(status, "")
            .into_history_entry(id, "Proxy");
        e.url = url.into();
        e.mime = "HTML".into();
        e
    }

    fn skip() -> Vec<String> {
        crate::rules::default_skip_extensions()
    }

    fn rows() -> Vec<Arc<EntryRow>> {
        // id, status, time, length
        [
            (1, "404 Not Found", 3000, 50),
            (2, "200 OK", 1000, 900),
            (3, crate::http::CONNECTION_FAILED, 2000, 0),
            (4, "302 Found", 1000, 900),
            (5, "500 Error", 4000, 10),
        ]
        .into_iter()
        .map(|(id, status, time, length)| {
            let mut e = entry(id, "http://a.test/", status);
            e.time = time;
            e.length = length;
            Arc::new(e.row)
        })
        .collect()
    }

    fn ids(rows: &[Arc<EntryRow>]) -> Vec<usize> {
        rows.iter().map(|e| e.id).collect()
    }

    /// Every GraphQL request is the same method on the same path, so the operation is the
    /// only thing in the row that tells one apart from another: the search box has to reach it.
    #[test]
    fn the_search_box_matches_an_operation() {
        let mut e = entry(1, "http://a.test/graphql", "200 OK");
        e.graphql = "mutation SignIn".into();
        let rows = [Arc::new(e)];
        let scope = TargetScope::default();

        let f = HistoryFilter { search_term: "signin".into(), ..Default::default() };
        assert!(f.matches(&rows[0], &scope, &skip(), &Default::default()), "a search matches the operation, whatever its case");

        let mut f = f;
        f.search_term = "mutation".into();
        assert!(f.matches(&rows[0], &scope, &skip(), &Default::default()), "and matches the kind on its own");

        f.search_term = "signup".into();
        assert!(!f.matches(&rows[0], &scope, &skip(), &Default::default()), "and does not match an operation that isn't there");
    }

    /// Sorting by the operation groups a GraphQL session by what it was doing.
    #[test]
    fn rows_sort_by_their_operation() {
        let labels = ["query Me", "mutation SignIn", "", "query Cart"];
        let mut rows: Vec<Arc<EntryRow>> = labels
            .iter()
            .enumerate()
            .map(|(i, label)| {
                let mut e = entry(i + 1, "http://a.test/graphql", "200 OK");
                e.graphql = (*label).into();
                Arc::new(e.row)
            })
            .collect();
        sort_rows(&mut rows, HistorySortColumn::Operation, true);
        assert_eq!(
            rows.iter().map(|e| e.graphql.as_str()).collect::<Vec<_>>(),
            ["", "mutation SignIn", "query Cart", "query Me"],
        );
    }

    #[test]
    fn history_log_operations_matrix() {
        // 1. Entry ID sequencing & FIFO / ring buffer trimming invariants, as the store does
        // them: ids count up for the life of the project, whatever has been dropped since
        let store = crate::store::Recorder::new(5);
        let seq_ids: Vec<usize> = (0..5)
            .map(|_| store.record(|id| entry(id, "http://a.test/", "200 OK")).expect("recorded"))
            .collect();
        assert_eq!(seq_ids, vec![1, 2, 3, 4, 5]);

        struct BufferOpCase {
            name: &'static str,
            capacity: usize,
            insert_count: usize,
            clear_after: bool,
            expected_ids: Vec<usize>,
        }

        let buffer_cases = [
            BufferOpCase {
                name: "within capacity retains all entries in order",
                capacity: 5,
                insert_count: 3,
                clear_after: false,
                expected_ids: vec![1, 2, 3],
            },
            BufferOpCase {
                name: "FIFO eviction trims oldest entries when exceeding ring limit",
                capacity: 3,
                insert_count: 5,
                clear_after: false,
                expected_ids: vec![3, 4, 5],
            },
            BufferOpCase {
                name: "clear reset empties history log completely",
                capacity: 5,
                insert_count: 4,
                clear_after: true,
                expected_ids: vec![],
            },
        ];

        assert_table!(buffer_cases, |case| {
            let store = crate::store::Recorder::new(case.capacity);
            for _ in 0..case.insert_count {
                store.record(|id| entry(id, "http://a.test/", "200 OK"));
            }
            if case.clear_after {
                store.history.clear();
            }
            let log: Vec<_> = store.history.rows().iter().cloned().collect();
            assert_eq!(ids(&log), case.expected_ids, "case '{}'", case.name);
            assert_eq!(store.history.entries().len(), log.len(), "case '{}': the disk holds the same entries", case.name);
        });

        // and nothing is recorded at all, nor any id spent, while capture is paused
        let store = crate::store::Recorder::new(5);
        assert_eq!(store.record(|id| entry(id, "http://a.test/", "200 OK")), Some(1));
        store.paused.store(true, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(store.record(|id| entry(id, "http://a.test/", "200 OK")), None, "paused: not recorded");
        store.paused.store(false, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(store.record(|id| entry(id, "http://a.test/", "200 OK")), Some(2), "and no id was spent while paused");
        let kept: Vec<_> = store.history.rows().iter().cloned().collect();
        assert_eq!(ids(&kept), vec![1, 2]);

        // 2. Filter reset preserves active sort column and sort direction
        let mut f = HistoryFilter {
            search_term: "x".into(),
            only_in_scope: true,
            show_2xx: false,
            sort_column: Some(HistorySortColumn::Length),
            sort_ascending: false,
            ..Default::default()
        };
        assert!(!f.is_default_filter());
        f.reset_filter();
        assert!(f.is_default_filter());
        assert_eq!((f.sort_column, f.sort_ascending), (Some(HistorySortColumn::Length), false));

        // 3. Column click state machine transitions
        let mut click_filter = HistoryFilter::default();
        assert_eq!((click_filter.sort_column, click_filter.sort_ascending), (Some(HistorySortColumn::Id), true));
        click_filter.click_column(HistorySortColumn::Id);
        assert!(!click_filter.sort_ascending, "same column: reversed");
        click_filter.click_column(HistorySortColumn::Length);
        assert_eq!(
            (click_filter.sort_column, click_filter.sort_ascending),
            (Some(HistorySortColumn::Length), true),
            "a new column starts ascending"
        );

        // 4. Sorting matrix across columns and directions
        struct SortCase {
            name: &'static str,
            column: Option<HistorySortColumn>,
            ascending: bool,
            expected_ids: [usize; 5],
        }

        let sort_cases = [
            SortCase {
                name: "sort by status ascending places CONNECTION_FAILED last",
                column: Some(HistorySortColumn::Status),
                ascending: true,
                expected_ids: [2, 4, 1, 5, 3],
            },
            SortCase {
                name: "sort by status descending still places CONNECTION_FAILED last",
                column: Some(HistorySortColumn::Status),
                ascending: false,
                expected_ids: [5, 1, 4, 2, 3],
            },
            SortCase {
                name: "sort by time ascending preserves id order on ties",
                column: Some(HistorySortColumn::Time),
                ascending: true,
                expected_ids: [2, 4, 3, 1, 5],
            },
            SortCase {
                name: "sort by time descending preserves id order on ties",
                column: Some(HistorySortColumn::Time),
                ascending: false,
                expected_ids: [5, 1, 3, 2, 4],
            },
            SortCase {
                name: "sort by length ascending",
                column: Some(HistorySortColumn::Length),
                ascending: true,
                expected_ids: [3, 5, 1, 2, 4],
            },
            SortCase {
                name: "sort by length descending",
                column: Some(HistorySortColumn::Length),
                ascending: false,
                expected_ids: [2, 4, 1, 5, 3],
            },
            SortCase {
                name: "no sort column leaves order untouched",
                column: None,
                ascending: true,
                expected_ids: [1, 2, 3, 4, 5],
            },
        ];

        assert_table!(sort_cases, |case| {
            let history: Vec<Arc<EntryRow>> = rows();
            let mut view: Vec<Arc<EntryRow>> = history.clone();
            HistoryFilter {
                sort_column: case.column,
                sort_ascending: case.ascending,
                ..Default::default()
            }
            .sort(&mut view);
            assert_eq!(ids(&view), case.expected_ids, "case '{}'", case.name);
            assert_eq!(ids(&history), [1, 2, 3, 4, 5], "underlying history slice must stay untouched");
        });

        // 5. Time formatting matrix
        let time_cases = [
            ("zero timestamp renders empty string", 0u64, ""),
            ("epoch ms renders UTC time of day", 1_700_000_000_123u64, "22:13:20"),
        ];
        assert_table!(time_cases, |(name, ms, expected)| {
            assert_eq!(time_of_day(ms), expected, "{name}");
        });
    }

    #[test]
    fn filter_and_search_matrix() {
        let default_scope = TargetScope::default();
        let mut shop_scope = TargetScope::default();
        shop_scope.include.push(ScopeRule::new("https://shop.test/"));

        let default_skip = skip();
        let custom_json_skip = vec!["json".to_string()];

        let mut post_api_entry = HttpFixture::post("API.test", "/v1/users?id=7", "id=7")
            .with_tls(true)
            .with_response("201 Created", "created")
            .into_history_entry(1, "Proxy");
        post_api_entry.mime = "HTML".into();
        post_api_entry.length = 512;

        struct FilterCase {
            name: &'static str,
            filter: HistoryFilter,
            entry: HttpEntry,
            scope: TargetScope,
            skip_ext: Vec<String>,
            expected: bool,
        }

        let cases = [
            // Scope filtering
            FilterCase {
                name: "scope off allows in-scope entry",
                filter: HistoryFilter::default(),
                entry: entry(1, "https://shop.test/cart", "200 OK"),
                scope: shop_scope.clone(),
                skip_ext: default_skip.clone(),
                expected: true,
            },
            FilterCase {
                name: "scope off allows out-of-scope entry",
                filter: HistoryFilter::default(),
                entry: entry(2, "https://ads.test/p", "200 OK"),
                scope: shop_scope.clone(),
                skip_ext: default_skip.clone(),
                expected: true,
            },
            FilterCase {
                name: "only_in_scope allows in-scope entry",
                filter: HistoryFilter { only_in_scope: true, ..Default::default() },
                entry: entry(1, "https://shop.test/cart", "200 OK"),
                scope: shop_scope.clone(),
                skip_ext: default_skip.clone(),
                expected: true,
            },
            FilterCase {
                name: "only_in_scope rejects out-of-scope entry",
                filter: HistoryFilter { only_in_scope: true, ..Default::default() },
                entry: entry(2, "https://ads.test/p", "200 OK"),
                scope: shop_scope.clone(),
                skip_ext: default_skip.clone(),
                expected: false,
            },
            // Static asset filtering
            FilterCase {
                name: "hide_static_assets skips uppercase PNG with query string",
                filter: HistoryFilter { hide_static_assets: true, ..Default::default() },
                entry: entry(1, "https://a.test/logo.PNG?v=2", "200 OK"),
                scope: default_scope.clone(),
                skip_ext: default_skip.clone(),
                expected: false,
            },
            FilterCase {
                name: "hide_static_assets skips .js asset",
                filter: HistoryFilter { hide_static_assets: true, ..Default::default() },
                entry: entry(2, "https://a.test/app.js", "200 OK"),
                scope: default_scope.clone(),
                skip_ext: default_skip.clone(),
                expected: false,
            },
            FilterCase {
                name: "hide_static_assets keeps extensionless API route",
                filter: HistoryFilter { hide_static_assets: true, ..Default::default() },
                entry: entry(3, "https://a.test/api/users", "200 OK"),
                scope: default_scope.clone(),
                skip_ext: default_skip.clone(),
                expected: true,
            },
            FilterCase {
                name: "hide_static_assets keeps .json under default skip list",
                filter: HistoryFilter { hide_static_assets: true, ..Default::default() },
                entry: entry(4, "https://a.test/data.json", "200 OK"),
                scope: default_scope.clone(),
                skip_ext: default_skip.clone(),
                expected: true,
            },
            FilterCase {
                name: "hide_static_assets skips .json when custom skip list includes json",
                filter: HistoryFilter { hide_static_assets: true, ..Default::default() },
                entry: entry(4, "https://a.test/data.json", "200 OK"),
                scope: default_scope.clone(),
                skip_ext: custom_json_skip.clone(),
                expected: false,
            },
            FilterCase {
                name: "hide_static_assets keeps .png when custom skip list only has json",
                filter: HistoryFilter { hide_static_assets: true, ..Default::default() },
                entry: entry(1, "https://a.test/logo.png", "200 OK"),
                scope: default_scope.clone(),
                skip_ext: custom_json_skip.clone(),
                expected: true,
            },
            // Status code buckets
            FilterCase {
                name: "status bucket filter allows 200 OK when 2xx enabled",
                filter: HistoryFilter { show_3xx: false, show_5xx: false, ..Default::default() },
                entry: entry(1, "http://a.test/", "200 OK"),
                scope: default_scope.clone(),
                skip_ext: default_skip.clone(),
                expected: true,
            },
            FilterCase {
                name: "status bucket filter allows 204 No Content when 2xx enabled",
                filter: HistoryFilter { show_3xx: false, show_5xx: false, ..Default::default() },
                entry: entry(1, "http://a.test/", "204 No Content"),
                scope: default_scope.clone(),
                skip_ext: default_skip.clone(),
                expected: true,
            },
            FilterCase {
                name: "status bucket filter hides 302 Found when 3xx disabled",
                filter: HistoryFilter { show_3xx: false, show_5xx: false, ..Default::default() },
                entry: entry(1, "http://a.test/", "302 Found"),
                scope: default_scope.clone(),
                skip_ext: default_skip.clone(),
                expected: false,
            },
            FilterCase {
                name: "status bucket filter allows 404 Not Found when 4xx enabled",
                filter: HistoryFilter { show_3xx: false, show_5xx: false, ..Default::default() },
                entry: entry(1, "http://a.test/", "404 Not Found"),
                scope: default_scope.clone(),
                skip_ext: default_skip.clone(),
                expected: true,
            },
            FilterCase {
                name: "status bucket filter hides 503 Unavailable when 5xx disabled",
                filter: HistoryFilter { show_3xx: false, show_5xx: false, ..Default::default() },
                entry: entry(1, "http://a.test/", "503 Unavailable"),
                scope: default_scope.clone(),
                skip_ext: default_skip.clone(),
                expected: false,
            },
            FilterCase {
                name: "status bucket filter allows 200 (Tunnel) when 2xx enabled",
                filter: HistoryFilter { show_3xx: false, show_5xx: false, ..Default::default() },
                entry: entry(1, "http://a.test/", "200 (Tunnel)"),
                scope: default_scope.clone(),
                skip_ext: default_skip.clone(),
                expected: true,
            },
            FilterCase {
                name: "status bucket filter allows CONNECTION_FAILED when hide_no_response is false",
                filter: HistoryFilter { show_3xx: false, show_5xx: false, ..Default::default() },
                entry: entry(1, "http://a.test/", crate::http::CONNECTION_FAILED),
                scope: default_scope.clone(),
                skip_ext: default_skip.clone(),
                expected: true,
            },
            FilterCase {
                name: "hide_no_response hides CONNECTION_FAILED",
                filter: HistoryFilter { hide_no_response: true, ..Default::default() },
                entry: entry(1, "http://a.test/", crate::http::CONNECTION_FAILED),
                scope: default_scope.clone(),
                skip_ext: default_skip.clone(),
                expected: false,
            },
            // Substring & Regex search across host, method, path, status, MIME
            FilterCase {
                name: "substring search matches host case-insensitively",
                filter: HistoryFilter { search_term: "api.test".into(), is_regex: false, ..Default::default() },
                entry: post_api_entry.clone(),
                scope: default_scope.clone(),
                skip_ext: default_skip.clone(),
                expected: true,
            },
            FilterCase {
                name: "substring search matches method case-insensitively",
                filter: HistoryFilter { search_term: "post".into(), is_regex: false, ..Default::default() },
                entry: post_api_entry.clone(),
                scope: default_scope.clone(),
                skip_ext: default_skip.clone(),
                expected: true,
            },
            FilterCase {
                name: "substring search matches path case-insensitively",
                filter: HistoryFilter { search_term: "/V1/US".into(), is_regex: false, ..Default::default() },
                entry: post_api_entry.clone(),
                scope: default_scope.clone(),
                skip_ext: default_skip.clone(),
                expected: true,
            },
            FilterCase {
                name: "substring search matches status code",
                filter: HistoryFilter { search_term: "201".into(), is_regex: false, ..Default::default() },
                entry: post_api_entry.clone(),
                scope: default_scope.clone(),
                skip_ext: default_skip.clone(),
                expected: true,
            },
            FilterCase {
                name: "substring search matches MIME type case-insensitively",
                filter: HistoryFilter { search_term: "html".into(), is_regex: false, ..Default::default() },
                entry: post_api_entry.clone(),
                scope: default_scope.clone(),
                skip_ext: default_skip.clone(),
                expected: true,
            },
            FilterCase {
                name: "substring search trims surrounding whitespace",
                filter: HistoryFilter { search_term: "  users  ".into(), is_regex: false, ..Default::default() },
                entry: post_api_entry.clone(),
                scope: default_scope.clone(),
                skip_ext: default_skip.clone(),
                expected: true,
            },
            FilterCase {
                name: "substring search rejects unmatched method",
                filter: HistoryFilter { search_term: "delete".into(), is_regex: false, ..Default::default() },
                entry: post_api_entry.clone(),
                scope: default_scope.clone(),
                skip_ext: default_skip.clone(),
                expected: false,
            },
            FilterCase {
                name: "substring search treats regex brackets literally",
                filter: HistoryFilter { search_term: "v[0-9]".into(), is_regex: false, ..Default::default() },
                entry: post_api_entry.clone(),
                scope: default_scope.clone(),
                skip_ext: default_skip.clone(),
                expected: false,
            },
            FilterCase {
                name: "regex search matches path digits",
                filter: HistoryFilter { search_term: r"/v\d+/".into(), is_regex: true, ..Default::default() },
                entry: post_api_entry.clone(),
                scope: default_scope.clone(),
                skip_ext: default_skip.clone(),
                expected: true,
            },
            FilterCase {
                name: "regex search matches whole method field case-insensitively",
                filter: HistoryFilter { search_term: "^post$".into(), is_regex: true, ..Default::default() },
                entry: post_api_entry.clone(),
                scope: default_scope.clone(),
                skip_ext: default_skip.clone(),
                expected: true,
            },
            FilterCase {
                name: "regex search matches 2xx status pattern",
                filter: HistoryFilter { search_term: r"^2\d\d".into(), is_regex: true, ..Default::default() },
                entry: post_api_entry.clone(),
                scope: default_scope.clone(),
                skip_ext: default_skip.clone(),
                expected: true,
            },
            FilterCase {
                name: "regex search rejects non-matching 4xx status pattern",
                filter: HistoryFilter { search_term: r"^4\d\d".into(), is_regex: true, ..Default::default() },
                entry: post_api_entry.clone(),
                scope: default_scope.clone(),
                skip_ext: default_skip.clone(),
                expected: false,
            },
            FilterCase {
                name: "invalid regex filters nothing and allows entry through",
                filter: HistoryFilter { search_term: "(unclosed".into(), is_regex: true, ..Default::default() },
                entry: post_api_entry.clone(),
                scope: default_scope.clone(),
                skip_ext: default_skip.clone(),
                expected: true,
            },
        ];

        assert_table!(cases, |case| {
            assert_eq!(
                case.filter.matches(&case.entry, &case.scope, &case.skip_ext, &Default::default()),
                case.expected,
                "case '{}'",
                case.name
            );
        });

        assert!(HistoryFilter::default().is_default_filter());
        assert!(!HistoryFilter { hide_static_assets: false, ..Default::default() }.is_default_filter());
        assert!(!HistoryFilter { hide_browser_noise: false, ..Default::default() }.is_default_filter());
        assert!(HistoryFilter { search_term: "(unclosed".into(), is_regex: true, ..Default::default() }.regex_error());
        assert!(!HistoryFilter { search_term: "(unclosed".into(), is_regex: false, ..Default::default() }.regex_error());
    }

    #[test]
    fn default_filter_hides_browser_noise_and_static_assets() {
        let f = HistoryFilter::default();
        let scope = TargetScope::default();
        let skip = crate::rules::default_skip_extensions();
        let hits = FilterHits::default();

        for noise_url in [
            "https://clients2.google.com/service/update2/crx",
            "https://www.gstatic.com/chrome/profile/avatar",
            "https://update.googleapis.com/service/update2/json",
            "https://content-autofill.googleapis.com/v1/pages/abc",
        ] {
            let e = entry(1, noise_url, "200 OK");
            assert!(!f.matches(&e, &scope, &skip, &hits), "default filter should hide browser noise: {noise_url}");
        }

        let mut avif = entry(2, "http://127.0.0.1:3000/img/hero", "200 OK");
        avif.mime = "image/avif".into();
        assert!(!f.matches(&avif, &scope, &skip, &hits), "default filter should hide image/avif MIME");

        let mut woff2 = entry(3, "http://127.0.0.1:3000/fonts/main", "200 OK");
        woff2.mime = "font/woff2".into();
        assert!(!f.matches(&woff2, &scope, &skip, &hits), "default filter should hide font/woff2 MIME");

        let mut api = entry(4, "http://127.0.0.1:3000/api/users", "200 OK");
        api.mime = "application/json".into();
        assert!(f.matches(&api, &scope, &skip, &hits), "default filter should keep API JSON traffic");

        // Narrow host+path Chromium startup pings are hidden by default
        for startup_noise in [
            "https://www.google.com/async/folae?hl=en&async=_fmt:pb",
            "https://accounts.google.com/ListAccounts?gpsia=1&source=ChromiumBrowser",
        ] {
            let e = entry(5, startup_noise, "200 OK");
            assert!(!f.matches(&e, &scope, &skip, &hits), "default filter should hide Chromium startup ping: {startup_noise}");
        }

        // General www.google.com and accounts.google.com traffic stays visible
        for normal_google in [
            "https://www.google.com/",
            "https://www.google.com/search?q=forgeproxy",
            "https://accounts.google.com/signin",
            "https://accounts.google.com/o/oauth2/v2/auth",
        ] {
            let e = entry(6, normal_google, "200 OK");
            assert!(f.matches(&e, &scope, &skip, &hits), "default filter must keep normal path: {normal_google}");
        }

        // Explicit Target > Scope bypasses Hide noise even for narrow host+path rules
        let mut scoped = TargetScope::default();
        scoped.add("accounts.google.com");
        let list_accounts = entry(7, "https://accounts.google.com/ListAccounts?gpsia=1", "200 OK");
        assert!(f.matches(&list_accounts, &scoped, &skip, &hits), "explicit scope should bypass Hide noise");
    }

    /// The messages are on disk: "Search request and response" reads them there, on a worker,
    /// and the table then keeps the rows whose request or response holds the search.
    #[test]
    fn a_search_can_reach_inside_the_messages() {
        let mut e = crate::test_utils::HttpFixture::get("a.test", "/").into_history_entry(1, "Proxy");
        (e.method, e.host, e.path) = ("POST".into(), "a.test".into(), "/login".into());
        e.request = "POST /login HTTP/1.1\nAuthorization: Bearer tok_ABC123\n\n".into();
        e.response = [b"HTTP/1.1 200 OK\n\n\xff{\"session\":\"xyz\"}".as_slice()].concat().into();
        let mut other = crate::test_utils::HttpFixture::get("a.test", "/").into_history_entry(2, "Proxy");
        other.request = "GET / HTTP/1.1\n\n".into();
        let store = crate::store::Store::temporary();
        store.push(e);
        store.push(other);
        let scope = crate::scope::TargetScope::default();
        // waits for the worker the search starts, then filters the rows with what it found
        let shown = |f: &HistoryFilter| -> Vec<usize> {
            let search = MessageSearch::default();
            let (tx, rx) = std::sync::mpsc::channel();
            let mut hits = search.hits(f, &store, move || { let _ = tx.send(()); });
            if hits.as_ref().is_some_and(|h| h.searching) {
                rx.recv_timeout(std::time::Duration::from_secs(5)).expect("the search finishes");
                hits = search.hits(f, &store, || {});
            }
            let hits = FilterHits { messages: hits.map(|h| h.hits), ..Default::default() };
            store.rows().iter().filter(|r| f.matches(r, &scope, &[], &hits)).map(|r| r.id).collect()
        };
        let mut f = HistoryFilter { search_term: "tok_abc".into(), ..HistoryFilter::default() };
        assert_eq!(shown(&f), Vec::<usize>::new(), "the columns alone do not hold it");
        f.search_messages = true;
        assert_eq!(shown(&f), vec![1], "the request does");
        f.search_term = "SESSION".into();
        assert_eq!(shown(&f), vec![1], "and so does the response, whatever the case, binary bytes and all");
        f.search_term = r"tok_[a-z]+\d{3}".into();
        f.is_regex = true;
        assert_eq!(shown(&f), vec![1], "a regex reaches the messages too");
    }

    /// The filter bar's expression: one about the row is checked as the table filters; one that
    /// reads the messages is checked by a worker against the store; one that doesn't parse
    /// filters nothing until it is fixed.
    #[test]
    fn the_filter_expression_picks_rows() {
        let store = crate::store::Store::temporary();
        let make = |id: usize, method: &str, status: &str, resp: &str| {
            let mut e = crate::test_utils::HttpFixture::get("a.test", "/").into_history_entry(id, "Proxy");
            e.method = method.into();
            e.status = status.into();
            e.response = format!("HTTP/1.1 {status}\nSet-Cookie: {resp}\n\nbody").into();
            e
        };
        store.push(make(1, "GET", "200 OK", "sid=1; Secure"));
        store.push(make(2, "POST", "500 Error", "sid=2"));
        store.push(make(3, "POST", "200 OK", "sid=3"));
        let scope = crate::scope::TargetScope::default();
        let shown = |expression: &str| -> Vec<usize> {
            let f = HistoryFilter { expression: expression.into(), ..HistoryFilter::default() };
            let mut hits = FilterHits::default();
            if let Some(Ok(expr)) = f.parsed_expression() {
                if expr.needs_messages() {
                    let search = BackgroundHits::default();
                    let (tx, rx) = std::sync::mpsc::channel();
                    let first = search.expression_hits(&f.expression, expr.clone(), &store, move || { let _ = tx.send(()); });
                    if first.searching {
                        rx.recv_timeout(std::time::Duration::from_secs(5)).expect("the worker finishes");
                    }
                    hits.expression = Some(search.expression_hits(&f.expression, expr, &store, || {}).hits);
                }
            }
            store.rows().iter().filter(|r| f.matches(r, &scope, &[], &hits)).map(|r| r.id).collect()
        };
        assert_eq!(shown("method == POST"), vec![2, 3]);
        assert_eq!(shown("method == POST and status == 2xx"), vec![3]);
        assert_eq!(shown("not resp.header(\"Set-Cookie\") contains secure"), vec![2, 3], "read from the messages on disk");
        assert_eq!(shown("method == POST and resp.header(\"Set-Cookie\") contains sid=2"), vec![2]);
        assert_eq!(shown("method =="), vec![1, 2, 3], "an expression that doesn't parse filters nothing");
        assert!(!HistoryFilter { expression: "method == GET".into(), ..HistoryFilter::default() }.is_default_filter(), "Reset clears it");
    }

    /// Once a search has read the store it carries on from there as traffic arrives, and a
    /// store that starts over (another project) is searched afresh.
    #[test]
    fn a_message_search_follows_new_traffic() {
        let store = crate::store::Store::temporary();
        let msg = |id: usize, body: &str| {
            let mut e = crate::test_utils::HttpFixture::get("a.test", "/").into_history_entry(id, "Proxy");
            e.response = format!("HTTP/1.1 200 OK\n\n{body}").into();
            e
        };
        store.push(msg(1, "needle"));
        let f = HistoryFilter { search_term: "needle".into(), search_messages: true, ..HistoryFilter::default() };
        let search = MessageSearch::default();
        let settled = || loop {
            let h = search.hits(&f, &store, || {}).expect("searching the messages");
            if !h.searching {
                break h.hits;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        };
        assert_eq!(settled().iter().copied().collect::<Vec<_>>(), vec![1]);
        store.push(msg(2, "hay"));
        store.push(msg(3, "more needle"));
        let mut found: Vec<usize> = settled().iter().copied().collect();
        found.sort_unstable();
        assert_eq!(found, vec![1, 3], "the new entries were searched, the old hits kept");
        store.reset_temporary();
        store.push(msg(1, "hay"));
        assert!(settled().is_empty(), "a store that started over is searched afresh");
    }

    #[test]
    fn background_hits_cancels_in_flight_worker_when_superseded_by_new_query() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Barrier;

        let store = crate::store::Store::temporary();
        store.push(entry(1, "http://a.test/1", "200 OK"));
        store.push(entry(2, "http://a.test/2", "200 OK"));

        let search = BackgroundHits::default();
        let started = Arc::new(Barrier::new(2));
        let observed_cancel = Arc::new(AtomicBool::new(false));
        let worker_exited = Arc::new(Barrier::new(2));

        let s_clone = started.clone();
        let c_clone = observed_cancel.clone();
        let e_clone = worker_exited.clone();
        let first = search.ask(
            "query-1".into(),
            &store,
            move |_store, _after, cancel| {
                s_clone.wait();
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
                while !cancel.load(Ordering::Relaxed) && std::time::Instant::now() < deadline {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                c_clone.store(cancel.load(Ordering::Relaxed), Ordering::Relaxed);
                e_clone.wait();
                vec![1]
            },
            || {},
        );
        assert!(first.searching);
        started.wait();

        // Issue a new query while query-1 is still running: query-1's cancel flag must flip.
        let done_second = Arc::new(Barrier::new(2));
        let d2 = done_second.clone();
        let _second = search.ask(
            "query-2".into(),
            &store,
            move |_store, _after, _cancel| vec![2],
            move || {
                d2.wait();
            },
        );
        worker_exited.wait();
        done_second.wait();

        assert!(observed_cancel.load(Ordering::Relaxed), "superseded worker received cooperative cancellation");
        let final_hits = search.ask("query-2".into(), &store, |_, _, _| vec![2], || {});
        assert!(!final_hits.searching);
        assert_eq!(final_hits.hits.iter().copied().collect::<Vec<_>>(), vec![2]);
    }

    #[test]
    fn background_hits_resets_when_store_epoch_changes_even_with_higher_last_id() {
        let dir = std::env::temp_dir().join(format!(
            "forgeproxy-bghits-epoch-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let proj_b = dir.join("proj_b.forge");
        {
            let sb = crate::store::Store::at(&proj_b).unwrap();
            sb.push(entry(1, "https://b.test/one", "200 OK"));
            let mut e2 = entry(2, "https://b.test/two", "200 OK");
            e2.response = "alpha-in-b".into();
            sb.push(e2);
            sb.flush();
        }

        let store = crate::store::Store::temporary();
        let mut e1 = entry(1, "https://a.test/one", "200 OK");
        e1.response = "alpha-in-a".into();
        store.push(e1);
        store.flush();

        let search = BackgroundHits::default();
        let done_a = Arc::new(std::sync::Barrier::new(2));
        let da = done_a.clone();
        let _ = search.ask(
            "alpha".into(),
            &store,
            |s, after, cancel| s.search_messages_cancellable(after, cancel, |b| b.windows(5).any(|w| w == b"alpha")),
            move || { da.wait(); },
        );
        done_a.wait();
        let hits_a = search.ask("alpha".into(), &store, |_, _, _| vec![], || {});
        assert_eq!(hits_a.hits.iter().copied().collect::<Vec<_>>(), vec![1]);

        // Open project B whose last_id (2) > searched_to (1)
        store.open(&proj_b).unwrap();
        let done_b = Arc::new(std::sync::Barrier::new(2));
        let db = done_b.clone();
        let _ = search.ask(
            "alpha".into(),
            &store,
            |s, after, cancel| s.search_messages_cancellable(after, cancel, |b| b.windows(5).any(|w| w == b"alpha")),
            move || { db.wait(); },
        );
        done_b.wait();
        let hits_b = search.ask("alpha".into(), &store, |_, _, _| vec![], || {});
        assert_eq!(hits_b.hits.iter().copied().collect::<Vec<_>>(), vec![2]);

        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
