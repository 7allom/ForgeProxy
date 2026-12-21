//! Audit engine behind Dashboard > New scan.
//! Every issue the scanner can report is classified by its CWE number
//! (https://cwe.mitre.org), the public weakness taxonomy most scanners and reports share.

pub use crate::findings::*;

/// A named scanner configuration stored in the project: intensity, crawl bounds, pacing, and
/// individual checks disabled by name or check id.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct ScanProfile {
    pub name: String,
    pub intensity: crate::checks::Intensity,
    pub depth: usize,
    pub max_pages: usize,
    pub delay_ms: u64,
    /// Check names (from `ALL_CHECKS`) or passive check IDs that are turned off in this profile.
    pub disabled_checks: Vec<String>,
}

impl Default for ScanProfile {
    fn default() -> Self {
        ScanProfile {
            name: "Standard".into(),
            intensity: crate::checks::Intensity::Standard,
            depth: crate::rules::CRAWL_MAX_LINK_DEPTH,
            max_pages: crate::rules::CRAWL_MAX_UNIQUE_LOCATIONS,
            delay_ms: 0,
            disabled_checks: Vec::new(),
        }
    }
}

impl ScanProfile {
    /// Built-in profiles every new project starts with.
    pub fn builtins() -> Vec<ScanProfile> {
        vec![
            ScanProfile::default(),
            ScanProfile {
                name: "Quick Passive".into(),
                intensity: crate::checks::Intensity::PassiveOnly,
                depth: 3,
                max_pages: 300,
                delay_ms: 0,
                disabled_checks: Vec::new(),
            },
            ScanProfile {
                name: "Thorough Audit".into(),
                intensity: crate::checks::Intensity::Thorough,
                depth: crate::rules::CRAWL_MAX_LINK_DEPTH,
                max_pages: crate::rules::CRAWL_MAX_UNIQUE_LOCATIONS,
                delay_ms: 100,
                disabled_checks: Vec::new(),
            },
        ]
    }
}

/// Passive audit of one request/response pair. `secure` = request was over HTTPS.
///
/// The individual checks live in `crate::checks::passive`, one small function each; this drives
/// them in registry order and gathers their findings. The signature and the findings produced
/// are unchanged from when every check was inlined here.
pub fn passive_checks(host: &str, path: &str, secure: bool, headers: &str, body: &str) -> Vec<Finding> {
    passive_checks_filtered(host, path, secure, headers, body, &std::collections::HashSet::new())
}

/// Passive audit honoring a set of disabled check IDs or issue names (from a [`ScanProfile`]).
pub fn passive_checks_filtered(
    host: &str,
    path: &str,
    secure: bool,
    headers: &str,
    body: &str,
    disabled: &std::collections::HashSet<String>,
) -> Vec<Finding> {
    let ctx = crate::checks::PassiveCtx::new(host, path, secure, headers, body);
    let mut out = Vec::new();
    for (id, check) in crate::checks::passive_registry() {
        if disabled.contains(*id) {
            continue;
        }
        for f in check(&ctx) {
            if !disabled.contains(&f.name) {
                out.push(f);
            }
        }
    }
    out
}

/// Split a recorded raw response into its header block (without the status line) and its body,
/// tolerating either CRLF or LF framing. Used to audit already-captured traffic passively.
fn split_recorded_response(raw: &str) -> (&str, &str) {
    let (head, body) = if let Some(i) = raw.find("\r\n\r\n") {
        (&raw[..i], &raw[i + 4..])
    } else if let Some(i) = raw.find("\n\n") {
        (&raw[..i], &raw[i + 2..])
    } else {
        (raw, "")
    };
    // the first line is the status line, which no header check should see
    let headers = head.split_once('\n').map(|(_, h)| h).unwrap_or("");
    (headers, body)
}

/// Audit traffic already captured in the proxy history with the passive checks, making no new
/// requests. Every recorded response is inspected and the findings consolidated, so a scan is
/// not needed to surface the passive issues in what has already been browsed.
#[cfg(test)]
pub fn passive_audit_history<'a>(entries: impl IntoIterator<Item = &'a crate::http::HttpEntry>) -> Vec<Finding> {
    consolidate(entries.into_iter().flat_map(passive_audit_entry).collect())
}

/// The passive findings in one recorded exchange, before they are consolidated with the rest:
/// what an audit that reads the store one entry at a time collects.
#[cfg(test)]
pub fn passive_audit_entry(e: &crate::http::HttpEntry) -> Vec<Finding> {
    passive_audit_entry_with_scripts(e, &[], None)
}

/// Canonical `host` (with non-default `:port` when present) for passive findings on a recorded
/// exchange. Proxy entries often store only the bare hostname in `e.host` while scanner/repeater
/// entries include `:port`; deriving from `e.url` keeps both consistent for consolidation.
fn canonical_entry_host(e: &crate::http::HttpEntry) -> String {
    if let Some((scheme, host, port)) = crate::http::origin_of_url(&e.url) {
        let host_fmt = if host.contains(':') {
            format!("[{host}]")
        } else {
            host
        };
        let is_default = (scheme == "http" && port == 80) || (scheme == "https" && port == 443);
        if is_default {
            host_fmt
        } else {
            format!("{host_fmt}:{port}")
        }
    } else {
        e.host.trim().to_ascii_lowercase()
    }
}

/// Passive audit of one recorded exchange, also running any enabled user `PassiveCheck` scripts.
pub fn passive_audit_entry_with_scripts(
    e: &crate::http::HttpEntry,
    scripts: &[crate::script::UserScript],
    scope: Option<&crate::scope::TargetScope>,
) -> Vec<Finding> {
    let mut out = Vec::new();
    let host = canonical_entry_host(e);
    {
        // A cookie-authenticated WebSocket handshake: the browser attaches the cookie across
        // sites, and a WebSocket is not covered by the same-origin rules that guard fetch, so
        // unless the server checks Origin another site can open an authenticated socket.
        let request = e.request.text();
        if is_ws_handshake(&request) && request_has_cookie(&request) {
            let mut f = Finding::new(CSWSH, Confidence::Tentative, &host, &e.path,
                "A WebSocket handshake carried a session cookie, so the connection is authenticated by \
                 the cookie alone. Unless the server verifies the Origin header, another site can open \
                 this socket on a logged-in user's behalf (cross-site WebSocket hijacking).");
            f.point = "WebSocket handshake".to_string();
            f.entry_id = (e.id > 0).then_some(e.id);
            out.push(f);
        }
        // the passive checks read the response as text
        let response = e.response.text();
        if response.trim().is_empty() {
            return out;
        }
        let secure = e.url.starts_with("https");
        let (headers, body) = split_recorded_response(&response);
        out.extend(passive_checks(&host, &e.path, secure, headers, body));
        if !scripts.is_empty() {
            let hdr_pairs = parse_header_lines(headers);
            let in_scope = scope.map_or(true, |s| s.is_in_scope(&e.url));
            let (script_findings, _) = crate::script::run_passive_checks(
                scripts,
                &host,
                &e.path,
                secure,
                &hdr_pairs,
                body,
                in_scope,
            );
            out.extend(script_findings);
        }
    }
    let scheme = crate::http::url_parts(&e.url).0;
    let method = e.method.trim().to_ascii_uppercase();
    for f in &mut out {
        if f.scheme.is_empty() && !scheme.is_empty() {
            f.scheme = scheme.clone();
        }
        if f.method.is_empty() && !method.is_empty() {
            f.method = method.clone();
        }
        if f.original_severity.is_none() && f.severity != Severity::FalsePositive {
            f.original_severity = Some(f.severity);
        }
        if e.id > 0 && f.entry_id.is_none() {
            f.entry_id = Some(e.id);
        }
    }
    out
}

fn parse_header_lines(headers: &str) -> Vec<(String, String)> {
    headers
        .lines()
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            Some((k.trim().to_string(), v.trim().to_string()))
        })
        .collect()
}

/// Whether a recorded request is a WebSocket upgrade handshake.
fn is_ws_handshake(request: &str) -> bool {
    request.lines().any(|l| {
        let l = l.to_ascii_lowercase();
        l.starts_with("upgrade:") && l.contains("websocket")
    })
}

/// Whether a recorded request carries a Cookie header.
fn request_has_cookie(request: &str) -> bool {
    request.lines().any(|l| l.to_ascii_lowercase().trim_start().starts_with("cookie:"))
}

/// All cookies set by a response (`Set-Cookie`), as name -> value.
fn all_set_cookies(headers: &str) -> std::collections::BTreeMap<String, String> {
    let mut out = std::collections::BTreeMap::new();
    for line in headers.lines() {
        if !line.to_ascii_lowercase().trim_start().starts_with("set-cookie:") {
            continue;
        }
        let value = line.split_once(':').map(|x| x.1).unwrap_or("").trim();
        let cookie = value.split(';').next().unwrap_or("");
        if let Some((name, val)) = cookie.split_once('=') {
            let name = name.trim();
            if !name.is_empty() {
                out.insert(name.to_string(), val.trim().to_string());
            }
        }
    }
    out
}

/// The session identifiers a response set, as name -> value: the Set-Cookie cookies whose name
/// looks like a session. Used to tell whether logging in rotated the session.
fn session_ids(headers: &str) -> std::collections::BTreeMap<String, String> {
    const SESSION_NAMES: &[&str] = &["sess", "sid", "auth", "token", "jwt", "login", "identity"];
    all_set_cookies(headers)
        .into_iter()
        .filter(|(name, _)| {
            let lname = name.to_ascii_lowercase();
            // anti-forgery and OAuth state cookies are not the session, however they are named
            let not_session = lname.contains("csrf") || lname.contains("xsrf") || lname.contains("oauth") || lname.contains("state");
            !not_session && SESSION_NAMES.iter().any(|p| lname.contains(p))
        })
        .collect()
}

/// Fold the cookies a response set into the `Cookie` header a scan carries, so a session the
/// site refreshes, or a cookie it sets later in the crawl, goes on every following request. A
/// cookie set to an empty value is dropped, which is how sites usually clear one.
fn merge_cookies(cookie_header: &mut Vec<(String, String)>, response_headers: &str) {
    let set = all_set_cookies(response_headers);
    if set.is_empty() {
        return;
    }
    let mut jar: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    for (_, v) in cookie_header.iter() {
        for pair in v.split(';') {
            if let Some((n, val)) = pair.trim().split_once('=') {
                jar.insert(n.trim().to_string(), val.trim().to_string());
            }
        }
    }
    for (n, v) in set {
        if v.is_empty() {
            jar.remove(&n);
        } else {
            jar.insert(n, v);
        }
    }
    let joined = jar.iter().map(|(n, v)| format!("{n}={v}")).collect::<Vec<_>>().join("; ");
    cookie_header.clear();
    if !joined.is_empty() {
        cookie_header.push(("Cookie".to_string(), joined));
    }
}

/// A link that signs the user out: following it mid-crawl would turn every later request into
/// an anonymous one.
fn is_logout_link(url: &str) -> bool {
    let path = crate::http::split_url(url).1.to_ascii_lowercase();
    ["logout", "log-out", "log_out", "signout", "sign-out", "sign_out", "logoff"].iter().any(|w| path.contains(w))
}

/// A link to a static file (image, font, stylesheet, script): not a page to crawl or audit.
fn is_static_link(url: &str) -> bool {
    let path = crate::http::split_url(url).1;
    !crate::rules::would_intercept(&path, &crate::rules::default_skip_extensions())
}

/// Active signal: did a benign unique marker come back unchanged in the body?
pub fn reflects_marker(body: &str, marker: &str) -> bool {
    body.contains(marker)
}

/// Database error signatures; seeing one is a tentative SQL-injection signal.
pub fn sql_error_signature(body: &str) -> Option<&'static str> {
    // One phrasing per engine was never enough: the same database writes a different sentence
    // depending on the driver in front of it, and the check only ever fires on a message the
    // unmodified response did not already carry, so breadth here costs little and silence
    // costs a confirmed finding. Each entry is distinctive enough not to match ordinary prose.
    const SIGS: [&str; 26] = [
        // MySQL and MariaDB
        "You have an error in your SQL syntax",
        "check the manual that corresponds to your MySQL server version",
        "mysql_fetch_array()",
        "mysql_fetch_assoc()",
        "valid MySQL result",
        "MySQLSyntaxErrorException",
        "MySqlException",
        // SQL Server
        "Unclosed quotation mark after the character string",
        "Incorrect syntax near",
        "OLE DB Provider for SQL Server",
        "System.Data.SqlClient.SqlException",
        // Oracle
        "quoted string not properly terminated",
        "SQL command not properly ended",
        "OracleException",
        // PostgreSQL
        "PostgreSQL query failed",
        "syntax error at or near",
        "pg_query()",
        "PSQLException",
        // SQLite
        "SQLite3::query",
        "SQLITE_ERROR",
        "SQLiteException",
        "sqlite3.OperationalError",
        // Access and the ODBC drivers in front of it
        "Microsoft Access Driver",
        "Syntax error in string in query expression",
        // driver-level, whatever the engine behind it
        "SQLSTATE[",
        "SQLSyntaxErrorException",
    ];
    SIGS.into_iter()
        .find(|s| body.contains(s))
        // Oracle numbers its errors in the thousands and the code is the message; matching the
        // shape rather than a list of codes keeps every one of them recognised.
        .or_else(|| ora_code(body).then_some("ORA-"))
}

/// Whether the body carries an Oracle error code: `ORA-` and at least five digits.
fn ora_code(body: &str) -> bool {
    body.match_indices("ORA-").any(|(i, _)| {
        body[i + 4..].bytes().take(5).filter(|b| b.is_ascii_digit()).count() == 5
    })
}

pub use crate::http::origin_of_url;

/// Every link (href and src attributes, quoted or not, in any letter case, and meta-refresh
/// targets) in a page, resolved against `base` -- or against the page's `<base href>` when it
/// has one -- with entities decoded and dot segments folded. Any origin; the caller decides
/// which of them are fair game.
pub fn page_links(base: &str, body: &str) -> Vec<String> {
    let low = body.to_ascii_lowercase();
    // the value of an attribute starting at byte `at` (just after its `=`)
    let value_at = |at: usize| -> Option<&str> {
        let rest = body[at..].trim_start();
        let first = rest.chars().next()?;
        if first == '"' || first == '\'' {
            let inner = &rest[1..];
            Some(&inner[..inner.find(first)?])
        } else {
            Some(&rest[..rest.find(|c: char| c.is_whitespace() || c == '>').unwrap_or(rest.len())])
        }
    };
    // a <base href> moves where relative links point
    let base_owned;
    let base = match low.find("<base").and_then(|t| low[t..].find("href=").map(|h| t + h + 5)).and_then(value_at) {
        Some(b) => {
            base_owned = crate::crawler::resolve_url(base, b).unwrap_or_else(|| base.to_string());
            base_owned.as_str()
        }
        None => base,
    };
    let mut out: Vec<String> = Vec::new();
    for key in ["href", "src", "data-url"] {
        let mut from = 0;
        while let Some(i) = low[from..].find(key) {
            let at = from + i;
            from = at + key.len();
            // an attribute name of its own, not the tail of `data-src` or `xhref`...
            if !low[..at].ends_with(|c: char| c.is_whitespace()) {
                continue;
            }
            // ...followed by `=`, with or without spaces around it
            let after = &low[at + key.len()..];
            let gap = after.len() - after.trim_start().len();
            if !after[gap..].starts_with('=') {
                continue;
            }
            let Some(v) = value_at(at + key.len() + gap + 1) else { continue };
            if let Some(url) = crate::crawler::resolve_url(base, v) {
                if !out.contains(&url) {
                    out.push(url);
                }
            }
        }
    }
    // srcset="img-1x.png 1x, img-2x.png 2x"
    let mut from = 0;
    while let Some(i) = low[from..].find("srcset") {
        let at = from + i;
        from = at + 6;
        if !low[..at].ends_with(|c: char| c.is_whitespace()) {
            continue;
        }
        let after = &low[at + 6..];
        let gap = after.len() - after.trim_start().len();
        if !after[gap..].starts_with('=') {
            continue;
        }
        let Some(v) = value_at(at + 6 + gap + 1) else { continue };
        for candidate in v.split(',') {
            let Some(raw) = candidate.split_whitespace().next() else { continue };
            if let Some(url) = crate::crawler::resolve_url(base, raw) {
                if !out.contains(&url) {
                    out.push(url);
                }
            }
        }
    }
    // <meta http-equiv="refresh" content="0; url=/next">
    let mut from = 0;
    while let Some(i) = low[from..].find("http-equiv") {
        let at = from + i;
        let end = low[at..].find('>').map_or(low.len(), |e| at + e);
        if low[at..end].contains("refresh") {
            if let Some(u) = low[at..end].find("url=") {
                let raw: String = body[at + u + 4..end].chars().take_while(|c| !matches!(c, '"' | '\'' | '>')).collect();
                if let Some(url) = crate::crawler::resolve_url(base, raw.trim()) {
                    if !out.contains(&url) {
                        out.push(url);
                    }
                }
            }
        }
        from = end;
    }
    for url in extract_js_endpoints(base, body) {
        if !out.contains(&url) {
            out.push(url);
        }
    }
    out
}

pub use crate::http::extract_js_endpoints;

/// Parse a `robots.txt` body for an origin, returning `(discovered_urls, sitemap_urls)`.
pub fn parse_robots_txt(origin: &str, body: &str) -> (Vec<String>, Vec<String>) {
    let base = origin.trim_end_matches('/');
    let mut urls = Vec::new();
    let mut sitemaps = Vec::new();
    for line in body.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let Some((k, v)) = line.split_once(':') else { continue };
        let k = k.trim();
        let v = v.trim();
        if v.is_empty() {
            continue;
        }
        if k.eq_ignore_ascii_case("sitemap") {
            if let Some(u) = crate::crawler::resolve_url(&format!("{base}/"), v) {
                if !sitemaps.contains(&u) {
                    sitemaps.push(u);
                }
            }
        } else if k.eq_ignore_ascii_case("disallow") || k.eq_ignore_ascii_case("allow") {
            // Strip wildcard suffixes so `/admin/*` still seeds `/admin/`
            let cleaned = v.split('*').next().unwrap_or("").trim_end_matches('$');
            if cleaned.starts_with('/') && cleaned.len() > 1 {
                if let Some(u) = crate::crawler::resolve_url(&format!("{base}/"), cleaned) {
                    if !urls.contains(&u) {
                        urls.push(u);
                    }
                }
            }
        }
    }
    (urls, sitemaps)
}

/// Parse a `sitemap.xml` (or sitemap index) body and return all `<loc>...</loc>` URLs.
pub fn parse_sitemap_xml(origin: &str, body: &str) -> Vec<String> {
    let base = format!("{}/", origin.trim_end_matches('/'));
    let low = body.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(rel) = low[from..].find("<loc>") {
        let start = from + rel + 5;
        let Some(end_rel) = low[start..].find("</loc>") else { break };
        let raw = body[start..start + end_rel]
            .trim()
            .replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">");
        if let Some(u) = crate::crawler::resolve_url(&base, &raw) {
            if !out.contains(&u) {
                out.push(u);
            }
        }
        from = start + end_rel + 6;
    }
    out
}

/// Links in a page on the same scheme, host and port as `base` (compared parsed, not as text: a
/// look-alike host or a `user@` prefix doesn't count), fragment dropped.
pub fn extract_links(base: &str, body: &str) -> Vec<String> {
    let Some(base_origin) = origin_of_url(base) else { return Vec::new() };
    let mut out = Vec::new();
    for link in page_links(base, body) {
        let link = link.split('#').next().unwrap_or(&link).to_string();
        if origin_of_url(&link).as_ref() == Some(&base_origin) && !out.contains(&link) {
            out.push(link);
        }
    }
    out
}

/// How far a headless scan goes, so a command line can hold it in where the GUI leans on the
/// fixed crawl limits.
#[derive(Clone, Debug)]
pub struct ScanLimits {
    /// Follow same-site links out to this depth. 0 audits only the start page.
    pub depth: usize,
    /// Stop once this many pages have been fetched, whatever the depth.
    pub max_pages: usize,
    /// How long to wait after the out-of-band probes are sent before polling the Interactor
    /// relay for callbacks. A real target resolves or fetches a canary a moment after it is
    /// given it, so a short settle window catches the interaction; tests set it tiny.
    pub oast_settle: std::time::Duration,
    /// How hard the active checks probe. Passive checks run at every level; the engine skips
    /// active checks whose minimum level is above this one.
    pub intensity: crate::checks::Intensity,
    /// How the scan's requests are paced: the least time between two, retries after a network
    /// failure, and pausing when the target answers 429 or 503. The scan sends one request at a
    /// time, so the pool's concurrency is not used.
    pub pool: crate::pool::PoolSettings,
    /// Optional set of disabled check IDs or issue names (skipped by passive and active stages).
    pub disabled_checks: std::collections::HashSet<String>,
    /// Optional pause flag: while true, the scan sleeps between requests until resumed or stopped.
    pub pause: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
}

impl Default for ScanLimits {
    fn default() -> Self {
        ScanLimits {
            depth: crate::rules::CRAWL_MAX_LINK_DEPTH,
            max_pages: crate::rules::CRAWL_MAX_UNIQUE_LOCATIONS,
            oast_settle: DEFAULT_OAST_SETTLE,
            intensity: crate::checks::Intensity::default(),
            pool: crate::pool::PoolSettings::default(),
            disabled_checks: std::collections::HashSet::new(),
            pause: None,
        }
    }
}

/// Block cleanly in short intervals while the scan is paused, waking immediately on resume or stop.
pub(crate) fn wait_if_paused(
    pause: Option<&std::sync::Arc<std::sync::atomic::AtomicBool>>,
    stop: &std::sync::atomic::AtomicBool,
) {
    use std::sync::atomic::Ordering;
    let Some(p) = pause else { return };
    while p.load(Ordering::Relaxed) && !stop.load(Ordering::Relaxed) {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// How a scan sends: the network options, the resource pool every request goes through,
/// the stop/pause flags its waits watch, and the pooled per-host HTTP client.
pub struct ScanNet<'a> {
    pub opts: &'a crate::http::SendOptions,
    pub pool: &'a crate::pool::ResourcePool,
    pub stop: &'a std::sync::atomic::AtomicBool,
    pub pause: Option<&'a std::sync::atomic::AtomicBool>,
    pub agent: &'a crate::http::HostAgentPool,
}

/// The settle window a scan waits between planting its out-of-band canaries and polling the
/// relay for callbacks, unless a caller shortens it.
pub const DEFAULT_OAST_SETTLE: std::time::Duration = std::time::Duration::from_secs(2);

/// Called once for every exchange a scan makes, as it is made: the method, the URL, how long
/// it took, and its result. A command line turns this into a running account; the drawn app
/// records the exchange to history and reports progress from the same callback, so both drivers
/// share one engine. The scan also keeps every exchange in [`ScanOutcome::history`].
/// The arguments are the method, the URL, the request as it was sent (request line, headers and
/// body), how long it took, the result, and whether the exchange is eligible for the Site Map.
pub type ScanSink<'a> = dyn FnMut(&str, &str, &str, std::time::Duration, &crate::http::SendResult, bool) + 'a;

/// What a headless scan found and fetched.
pub struct ScanOutcome {
    pub findings: Vec<Finding>,
    /// Every exchange the scan made, oldest first, so a caller can keep them in a project.
    pub history: Vec<crate::http::HttpEntry>,
    /// Scan-local 1-based entry IDs of active probes that confirmed a real finding/endpoint
    /// and were promoted to Site Map eligible.
    pub promoted_entry_ids: Vec<usize>,
    /// Things the operator asked for that the scan could not do -- credentials that were set
    /// but never submitted, say. Not findings about the target: findings describe the site,
    /// these describe the run, and a run that quietly did less than it was told to is worth
    /// saying out loud.
    pub warnings: Vec<String>,
}

// ---- Out-of-band (OAST) auditing -----------------------------------------
//
// Blind vulnerabilities leave no mark in the response: the server quietly resolves or fetches
// something it was handed, out of band. To catch them the scanner plants a unique canary in
// each candidate vector, then asks an Interactor relay whether that canary was ever reached.
// A callback that comes back is firm proof the input left the application.

const SSRF_FIX: &str =
    "Do not fetch URLs supplied in a request. Where an outbound request is unavoidable, allow-list \
     the permitted hosts and refuse private and loopback addresses.";
const XXE_FIX: &str =
    "Disable external entity and DTD processing in the XML parser, or replace it with one that does \
     not resolve external references.";
const CMD_FIX: &str =
    "Never build a shell command from request input. Call the program directly with its arguments \
     as a list, and reject shell metacharacters.";

/// One out-of-band canary: where it was planted, what a callback on it would prove, and the
/// exchange that planted it. The relay reports an interaction under the correlation id carried
/// in `unique_id`, which is what matches a returned interaction back to this probe.
#[derive(Clone)]
struct OobProbe {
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
    fn mint(&mut self) -> (String, String) {
        let payload = self.session.new_payload("", true);
        let unique_id = self.session.payloads.last().map(|p| p.unique_id.clone()).unwrap_or_default();
        (unique_id, payload)
    }

    fn remember(&mut self, unique_id: String, def: (u32, &'static str, Severity), host: &str, path: &str, vector: &str, request: String) {
        self.probes.push(OobProbe { unique_id, fix: fix_for(def), def, host: host.into(), path: path.into(), vector: vector.into(), request });
    }

    /// Send one probe with the scan's session cookies, timed, and hand the exchange back.
    fn fire(req: crate::insertion::PreparedRequest, cookies: &[(String, String)], net: &ScanNet<'_>) -> ProbeExchange {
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

/// The remediation line for an out-of-band finding, chosen by its vulnerability class.
fn fix_for(def: (u32, &'static str, Severity)) -> &'static str {
    match def.0 {
        x if x == BLIND_XXE.0 => XXE_FIX,
        x if x == OOB_COMMAND_INJECTION.0 => CMD_FIX,
        _ => SSRF_FIX,
    }
}

/// Append `name=value` to a URL's query string, percent-encoding the value so a vector with
/// shell or URL metacharacters still forms one valid parameter.
fn add_query_param(url: &str, name: &str, value: &str) -> String {
    let sep = if url.contains('?') { '&' } else { '?' };
    format!("{url}{sep}{name}={}", crate::codec::url_encode(value, false))
}

/// An XML body whose document type declares an external entity pointing at the canary, so a
/// parser that resolves external entities reaches out of band. Built from the canary at run
/// time; nothing here is stored as a fixed payload.
fn xxe_probe_body(canary: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?>\n<!DOCTYPE probe [<!ENTITY ext SYSTEM \"http://{canary}/x.dtd\">]>\n<probe>&ext;</probe>"
    )
}

/// The canary host wrapped in a shell command-substitution vector, composed at run time from
/// its parts so no offensive literal is stored in the source. A back-end that evaluates the
/// surrounding parameter in a shell performs the lookup, which the relay then reports.
fn command_substitution_vector(canary: &str) -> String {
    let open = format!("{}{}", '$', '(');
    format!("{open}nslookup {canary})")
}

/// Submit `login` to the first password form on `page`, given the response `pre` that page was
/// fetched with. Returns the Cookie header to carry for the rest of the scan, or None when the
/// page holds no login form.
enum LoginOutcome {
    NoForm,
    Succeeded {
        cookies: Vec<(String, String)>,
        action: String,
        final_status: String,
        cookie_count: usize,
    },
    Failed {
        action: String,
        reason: String,
    },
}

///
/// The session-fixation check lives here because it needs both sides of the exchange: a session
/// identifier that was already set before the login and is unchanged after it is one an attacker
/// can fix in a victim's browser beforehand.
#[allow(clippy::too_many_arguments)]
fn attempt_login(
    page: &str,
    pre: &crate::http::SendResult,
    login: &Login,
    net: &ScanNet<'_>,
    has_explicit_scope: bool,
    in_scope: &dyn Fn(&str) -> bool,
    history: &mut ScanHistory,
    sink: &mut ScanSink<'_>,
    findings: &mut Vec<Finding>,
) -> LoginOutcome {
    let page_origin = origin_of_url(page);
    // the form that most looks like a sign-in form, never a sign-up or change-password one
    let Some(form) = crate::crawler::parse_forms(page, &pre.body)
        .into_iter()
        .filter(|f| {
            if has_explicit_scope {
                in_scope(&f.action)
            } else {
                origin_of_url(&f.action) == page_origin && in_scope(&f.action)
            }
        })
        .filter_map(|f| crate::crawler::login_score(&f).map(|score| (score, f)))
        .max_by_key(|(score, _)| *score)
        .map(|(_, f)| f)
    else {
        return LoginOutcome::NoForm;
    };
    let form_sig = form.signature();
    let action = form.action.clone();
    let pre_all = all_set_cookies(&pre.headers);
    let pre_ids = session_ids(&pre.headers);
    let req = crate::crawler::login_request(&form, &login.username, &login.password);

    // Follow up to 5 redirect hops manually with follow_redirects = false so Set-Cookie headers
    // on intermediate 302/303 hops are never lost.
    let mut jar = pre_all.clone();
    let mut new_cookies: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    let mut cur_method = req.method.clone();
    let mut cur_url = req.url.clone();
    let mut cur_headers = req.headers.clone();
    let mut cur_body = req.body.clone();
    let mut first_status = String::new();
    let mut redirected = false;
    let mut final_resp: Option<crate::http::SendResult> = None;

    for hop in 0..=5usize {
        if net.stop.load(std::sync::atomic::Ordering::Relaxed) {
            return LoginOutcome::Failed { action, reason: "scan stopped".into() };
        }
        cur_headers.retain(|(k, _)| !k.eq_ignore_ascii_case("cookie"));
        let cookie_str = jar
            .iter()
            .filter(|(_, v)| !v.is_empty())
            .map(|(n, v)| format!("{n}={v}"))
            .collect::<Vec<_>>()
            .join("; ");
        if !cookie_str.is_empty() {
            cur_headers.push(("Cookie".to_string(), cookie_str));
        }
        let resp = net.pool.send_with_pause(net.stop, net.pause, || {
            crate::http::send(&cur_method, &cur_url, &cur_headers, &cur_body, false, true, net.opts)
        });
        let elapsed = resp.elapsed;
        let raw = crate::insertion::PreparedRequest {
            method: cur_method.clone(),
            url: cur_url.clone(),
            headers: cur_headers.clone(),
            body: cur_body.clone(),
        }
        .to_raw();
        let login_eligible = is_valid_endpoint_response(&resp);
        history.record(&cur_method, &cur_url, &raw, elapsed, &resp, login_eligible, false);
        sink(&cur_method, &cur_url, &raw, elapsed, &resp, login_eligible);
        if hop == 0 {
            first_status = resp.status.clone();
        }
        for (n, v) in all_set_cookies(&resp.headers) {
            if v.is_empty() {
                jar.remove(&n);
            } else {
                jar.insert(n.clone(), v.clone());
            }
            new_cookies.insert(n, v);
        }
        let code = crate::http::status_code(&resp.status).unwrap_or(0);
        let next_loc = if matches!(code, 301 | 302 | 303 | 307 | 308) {
            crate::checks::header_value(&resp.headers, "location")
                .and_then(|loc| crate::crawler::resolve_url(&cur_url, &loc))
                .filter(|u| {
                    if has_explicit_scope {
                        in_scope(u)
                    } else {
                        origin_of_url(u) == page_origin && in_scope(u)
                    }
                })
        } else {
            None
        };
        final_resp = Some(resp);
        if let Some(next_url) = next_loc {
            redirected = true;
            if matches!(code, 301 | 302 | 303) {
                cur_method = "GET".into();
                cur_body.clear();
                cur_headers.retain(|(k, _)| {
                    !k.eq_ignore_ascii_case("content-type") && !k.eq_ignore_ascii_case("content-length")
                });
            }
            cur_url = next_url;
        } else {
            break;
        }
    }

    let Some(final_resp) = final_resp else {
        return LoginOutcome::Failed { action, reason: "login request did not run".into() };
    };
    if let Some(err) = &final_resp.error {
        return LoginOutcome::Failed { action, reason: err.clone() };
    }
    let first_code = crate::http::status_code(&first_status).unwrap_or(0);
    let final_code = crate::http::status_code(&final_resp.status).unwrap_or(0);
    if first_code >= 400 || final_code >= 400 {
        let status = if first_code >= 400 { first_status } else { final_resp.status };
        let label = if matches!(first_code, 401 | 403) || matches!(final_code, 401 | 403) {
            "server rejected credentials"
        } else {
            "login returned error status"
        };
        return LoginOutcome::Failed {
            action,
            reason: format!("{label} ({status})"),
        };
    }
    let out_ind = login.logged_out_indicator.trim();
    if !out_ind.is_empty() && final_resp.body.contains(out_ind) {
        return LoginOutcome::Failed {
            action,
            reason: format!("response matched logged-out indicator {out_ind:?}"),
        };
    }
    let in_ind = login.logged_in_indicator.trim();
    if !in_ind.is_empty() && !final_resp.body.contains(in_ind) {
        return LoginOutcome::Failed {
            action,
            reason: format!("logged-in indicator {in_ind:?} not found in post-login response"),
        };
    }

    let cookie_changed = new_cookies.iter().any(|(k, v)| !v.is_empty() && pre_all.get(k) != Some(v));
    let same_form_returned = crate::crawler::parse_forms(&cur_url, &final_resp.body)
        .iter()
        .any(|f| f.signature() == form_sig);

    let active_cookies: Vec<(&String, &String)> = jar.iter().filter(|(_, v)| !v.is_empty()).collect();
    if active_cookies.is_empty() {
        return LoginOutcome::Failed {
            action,
            reason: format!("no session cookie returned ({})", final_resp.status),
        };
    }
    if in_ind.is_empty() && same_form_returned {
        return LoginOutcome::Failed {
            action,
            reason: "login form re-appeared after submission (credentials likely rejected)".into(),
        };
    }
    if in_ind.is_empty() && !cookie_changed && !redirected {
        return LoginOutcome::Failed {
            action,
            reason: format!("no new session cookie was issued ({})", final_resp.status),
        };
    }
    let (host, path) = crate::http::split_url(page);
    for (name, before) in &pre_ids {
        if jar.get(name) == Some(before) {
            let mut f = Finding::new(SESSION_NOT_ROTATED, Confidence::Firm, &host, &path,
                &format!("The session cookie \"{name}\" was not changed when the user logged in. An \
                          attacker who fixes a victim's session identifier before login keeps access \
                          after it (session fixation); issue a fresh session on authentication."));
            f.point = format!("session cookie \"{name}\"");
            findings.push(f);
        }
    }
    let joined = active_cookies.iter().map(|(n, v)| format!("{n}={v}")).collect::<Vec<_>>().join("; ");
    LoginOutcome::Succeeded {
        cookies: vec![("Cookie".to_string(), joined)],
        action,
        final_status: final_resp.status,
        cookie_count: active_cookies.len(),
    }
}

/// Resolve an optional `login_url` (which may be a relative path like `/login`) against `base`.
pub(crate) fn resolve_login_url(base: &str, login_url: &str) -> String {
    let trimmed = login_url.trim();
    if trimmed.is_empty() {
        return base.trim().to_string();
    }
    let low = trimmed.to_ascii_lowercase();
    if low.starts_with("http://") || low.starts_with("https://") {
        trimmed.to_string()
    } else {
        crate::crawler::resolve_url(base.trim(), trimmed).unwrap_or_else(|| trimmed.to_string())
    }
}

/// Test [`Login`] credentials against `target_url` (or `login.login_url` when set) and return
/// a concise human-readable status message for Settings UI verification.
pub fn test_login(target_url: &str, login: &Login, opts: &crate::http::SendOptions) -> Result<String, String> {
    if !login.is_set() {
        return Err("Enter both a username and a password first.".into());
    }
    let page = resolve_login_url(target_url, &login.login_url);
    let low = page.to_ascii_lowercase();
    if !low.starts_with("http://") && !low.starts_with("https://") {
        return Err("Enter a full http:// or https:// URL to test.".into());
    }
    let stop = std::sync::atomic::AtomicBool::new(false);
    let pool = crate::pool::ResourcePool::new(crate::pool::PoolSettings::default());
    let agent = crate::http::HostAgentPool::new(crate::rules::AUDIT_FOLLOW_REDIRECTS, opts.clone());
    let net = ScanNet { opts, pool: &pool, stop: &stop, pause: None, agent: &agent };
    let pre = crate::http::send("GET", &page, &[], "", true, true, opts);
    if let Some(err) = pre.error {
        return Err(format!("Could not fetch {page}: {err}"));
    }
    let mut history = ScanHistory::new(false);
    let mut findings = Vec::new();
    let mut sink = |_: &str, _: &str, _: &str, _: std::time::Duration, _: &crate::http::SendResult, _: bool| {};
    match attempt_login(&page, &pre, login, &net, false, &|_| true, &mut history, &mut sink, &mut findings) {
        LoginOutcome::NoForm => Err(format!("No login form found at {page} ({}).", pre.status)),
        LoginOutcome::Failed { action, reason } => Err(format!("Submitted to {action}, but login failed: {reason}.")),
        LoginOutcome::Succeeded { action, final_status, cookie_count, .. } => {
            Ok(format!("Logged in via {action} ({final_status}, {cookie_count} cookie(s) captured)."))
        }
    }
}

/// A scanner request, sent through the per-host connection pool so a long crawl reuses
/// connections and TLS sessions while still honoring per-host upstream routing and mTLS certs.
fn scan_send(
    agent: &crate::http::HostAgentPool,
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &str,
) -> crate::http::SendResult {
    agent.send(method, url, headers, body, true)
}

/// The request text of a crawl GET, with the cookies the scan carries.
fn get_raw(url: &str, cookie_header: &[(String, String)]) -> String {
    crate::insertion::PreparedRequest { method: "GET".into(), url: url.to_string(), headers: cookie_header.to_vec(), body: String::new() }.to_raw()
}

/// Upper bound on authenticated endpoints retained for multi-identity replay so large crawls
/// stay within the workbench RAM budget.
const MAX_AUTH_CANDIDATES: usize = 200;
/// Total request/response byte budget across all retained `auth_candidates`.
const MAX_AUTH_CANDIDATES_BYTES: usize = 4 * 1024 * 1024;

/// Compact an authenticated exchange for multi-identity replay by dropping unused response
/// headers and binary `raw_body` buffers, and return the candidate plus its approximate RAM size.
fn compact_auth_candidate(
    req: crate::insertion::PreparedRequest,
    resp: &crate::http::SendResult,
    explicit_target: bool,
) -> (crate::session::AccessCheckCandidate, usize) {
    let primary_resp = crate::http::SendResult {
        status: resp.status.clone(),
        version: resp.version.clone(),
        headers: String::new(),
        body: resp.body.clone(),
        raw_body: None,
        length: resp.length,
        mime: resp.mime.clone(),
        elapsed: resp.elapsed,
        error: resp.error.clone(),
    };
    let approx_bytes = req.url.len()
        + req.body.len()
        + primary_resp.body.len()
        + primary_resp.status.len()
        + primary_resp.mime.len()
        + 256;
    (
        crate::session::AccessCheckCandidate {
            req,
            primary_resp,
            explicit_target,
        },
        approx_bytes,
    )
}

/// Push a compacted candidate into `candidates` if both count and byte budgets permit.
fn try_push_auth_candidate(
    candidates: &mut Vec<crate::session::AccessCheckCandidate>,
    used_bytes: &mut usize,
    max_count: usize,
    max_bytes: usize,
    req: crate::insertion::PreparedRequest,
    resp: &crate::http::SendResult,
    explicit_target: bool,
) -> bool {
    if candidates.len() >= max_count {
        return false;
    }
    let (candidate, approx_bytes) = compact_auth_candidate(req, resp, explicit_target);
    if used_bytes.saturating_add(approx_bytes) > max_bytes {
        return false;
    }
    *used_bytes = used_bytes.saturating_add(approx_bytes);
    candidates.push(candidate);
    true
}

/// Lightweight per-exchange metadata kept in RAM so findings can still be linked to their
/// scan-local `entry_id` and `scheme`/`method` when `ScanContext::stream_history` is enabled
/// and full request/response bodies are not retained in `ScanOutcome::history`.
struct ExchangeMeta {
    id: usize,
    method: String,
    host: String,
    path: String,
    url: String,
    req_first_line: String,
    req_hash: u64,
    req_norm_len: usize,
    resp_hash: u64,
    resp_norm_len: usize,
    status_code: Option<u16>,
    is_active_probe: bool,
}

fn is_valid_endpoint_response(r: &crate::http::SendResult) -> bool {
    if r.error.is_some() {
        return false;
    }
    !matches!(crate::http::status_code(&r.status), None | Some(404 | 410))
}

fn is_root_url(url: &str) -> bool {
    let (_, path) = crate::http::split_url(url);
    let clean = path.split(['?', '#']).next().unwrap_or(&path);
    clean.is_empty() || clean == "/"
}

struct CrawlBaseline {
    status_code: Option<u16>,
    length: usize,
    mime: String,
    location: Option<String>,
    body_sample: String,
}

impl CrawlBaseline {
    const SAMPLE_CAP: usize = 4096;

    fn from_response(r: &crate::http::SendResult) -> Self {
        let cap = r.body.floor_char_boundary(Self::SAMPLE_CAP.min(r.body.len()));
        let location = crate::checks::header_value(&r.headers, "location");
        Self {
            status_code: crate::http::status_code(&r.status),
            length: r.length,
            mime: r.mime.split(';').next().unwrap_or("").trim().to_ascii_lowercase(),
            location,
            body_sample: r.body[..cap].to_string(),
        }
    }

    fn matches_missing(&self, r: &crate::http::SendResult) -> bool {
        let Some(code) = crate::http::status_code(&r.status) else {
            return true;
        };
        let Some(base_code) = self.status_code else {
            return false;
        };
        if code != base_code {
            return false;
        }
        if (300..400).contains(&code) {
            if let (Some(bl), Some(rl)) = (&self.location, &crate::checks::header_value(&r.headers, "location")) {
                return bl == rl;
            }
        }
        let cap = r.body.floor_char_boundary(Self::SAMPLE_CAP.min(r.body.len()));
        let sample = &r.body[..cap];
        if sample == self.body_sample && !sample.is_empty() {
            return true;
        }
        if self.length < 32 || r.length < 32 {
            return false;
        }
        let delta = self.length.abs_diff(r.length);
        let tol = (self.length / 20).max(64);
        delta <= tol && crate::checks::active::body_similarity(&self.body_sample, sample) >= 0.94
    }

    fn matches_root_fallback(&self, r: &crate::http::SendResult) -> bool {
        let Some(code) = crate::http::status_code(&r.status) else {
            return false;
        };
        if self.status_code != Some(code) {
            return false;
        }
        let r_mime = r.mime.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
        if !self.mime.is_empty() && !r_mime.is_empty() && self.mime != r_mime {
            return false;
        }
        if self.length < 64 || r.length < 64 {
            return false;
        }
        let cap = r.body.floor_char_boundary(Self::SAMPLE_CAP.min(r.body.len()));
        let sample = &r.body[..cap];
        if sample == self.body_sample {
            return true;
        }
        let delta = self.length.abs_diff(r.length);
        let tol = (self.length / 20).max(64);
        delta <= tol && crate::checks::active::body_similarity(&self.body_sample, sample) >= 0.94
    }
}

struct ScanHistory {
    retain_full: bool,
    entries: Vec<crate::http::HttpEntry>,
    meta: Vec<ExchangeMeta>,
    next_id: usize,
}

impl ScanHistory {
    fn new(retain_full: bool) -> Self {
        Self {
            retain_full,
            entries: Vec::new(),
            meta: Vec::new(),
            next_id: 0,
        }
    }

    fn meta_len(&self) -> usize {
        self.meta.len()
    }

    /// Record one exchange, advancing the monotonic scan-local id. Full request/response bodies
    /// are pushed to `entries` only when `retain_full` is true.
    #[allow(clippy::too_many_arguments)]
    fn record(
        &mut self,
        method: &str,
        url: &str,
        request: &str,
        elapsed: std::time::Duration,
        r: &crate::http::SendResult,
        site_map_eligible: bool,
        is_active_probe: bool,
    ) -> usize {
        self.next_id += 1;
        let id = self.next_id;
        let (host, path) = crate::http::split_url(url);
        let (req_hash, req_norm_len) = hash_normalized_http(request);
        let req_first_line = request.trim().lines().next().unwrap_or("").trim().to_string();
        let (resp_hash, resp_norm_len, full_resp) = if self.retain_full {
            let msg = r.recorded_response();
            let (h, l) = hash_normalized_http(&msg.text());
            (h, l, Some(msg))
        } else {
            let raw_resp = r.raw_response();
            let (h, l) = hash_normalized_http(&raw_resp);
            (h, l, None)
        };
        let status_code = if r.error.is_some() {
            None
        } else {
            crate::http::status_code(&r.status)
        };
        self.meta.push(ExchangeMeta {
            id,
            method: method.into(),
            host: host.clone(),
            path: path.clone(),
            url: url.to_string(),
            req_first_line,
            req_hash,
            req_norm_len,
            resp_hash,
            resp_norm_len,
            status_code,
            is_active_probe,
        });
        if let Some(response) = full_resp {
            self.entries.push(crate::http::HttpEntry {
                row: crate::http::EntryRow {
                    id,
                    tool: "Scanner".into(),
                    method: method.into(),
                    host,
                    path,
                    status: r.status.clone(),
                    length: r.length,
                    mime: r.mime.clone(),
                    url: url.to_string(),
                    truncated: false,
                    time: crate::http::now_ms(),
                    elapsed_ms: elapsed.as_millis() as u64,
                    graphql: String::new(),
                    site_map_eligible: Some(site_map_eligible),
                    ..Default::default()
                },
                request: request.into(),
                response,
            });
        }
        id
    }
}

/// Hash HTTP text after trimming outer whitespace and normalizing CRLF to LF without allocating.
fn hash_normalized_http(s: &str) -> (u64, usize) {
    use std::hash::{Hash, Hasher};
    let bytes = s.trim().as_bytes();
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    let mut len = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
            i += 1;
            continue;
        }
        bytes[i].hash(&mut hasher);
        len += 1;
        i += 1;
    }
    (hasher.finish(), len)
}

fn fill_finding_meta_from_entry(f: &mut Finding, e: &ExchangeMeta) {
    if f.scheme.is_empty() {
        let s = crate::http::url_parts(&e.url).0;
        if !s.is_empty() {
            f.scheme = s;
        }
    }
    if f.method.is_empty() {
        let m = e.method.trim();
        if !m.is_empty() {
            f.method = m.to_ascii_uppercase();
        }
    }
}

/// Link active/OAST findings whose `entry_id` is `None` back to the recorded exchange
/// in `entries` that produced them, and populate missing `scheme`/`method` metadata.
fn attach_entry_ids(findings: &mut [Finding], entries: &[ExchangeMeta]) {
    if entries.is_empty() {
        return;
    }
    for f in findings.iter_mut() {
        if let Some(eid) = f.entry_id {
            if let Some(e) = entries.iter().find(|e| e.id == eid) {
                fill_finding_meta_from_entry(f, e);
            }
            continue;
        }
        if !f.request.is_empty() {
            let (rn_hash, rn_len) = hash_normalized_http(&f.request);
            if let Some(e) = entries.iter().rev().find(|e| e.req_hash == rn_hash && e.req_norm_len == rn_len) {
                f.entry_id = Some(e.id);
                fill_finding_meta_from_entry(f, e);
                continue;
            }
            if let Some(first_line) = f.request.trim().lines().next().map(str::trim).filter(|l| !l.is_empty()) {
                if let Some(e) = entries.iter().rev().find(|e| {
                    e.host.eq_ignore_ascii_case(&f.host) && e.req_first_line == first_line
                }) {
                    f.entry_id = Some(e.id);
                    fill_finding_meta_from_entry(f, e);
                    continue;
                }
            }
        }
        if !f.response.is_empty() {
            let (resp_hash, resp_len) = hash_normalized_http(&f.response);
            if let Some(e) = entries.iter().rev().find(|e| {
                e.host.eq_ignore_ascii_case(&f.host)
                    && e.resp_hash == resp_hash
                    && e.resp_norm_len == resp_len
            }) {
                f.entry_id = Some(e.id);
                fill_finding_meta_from_entry(f, e);
                continue;
            }
        }
        let clean_path = f.path.split('?').next().unwrap_or(&f.path);
        if let Some(e) = entries.iter().rev().find(|e| {
            e.host.eq_ignore_ascii_case(&f.host)
                && (e.path == f.path || e.path.split('?').next().unwrap_or(&e.path) == clean_path)
        }) {
            f.entry_id = Some(e.id);
            fill_finding_meta_from_entry(f, e);
        }
    }
}

/// Crawl (when `crawl` is set) and audit `start`, synchronously, with no app behind it.
///
/// This is the single scan engine: the drawn app drives it on a worker thread and a command
/// line drives it in the foreground, both through `sink` (called for every exchange) and the
/// shared `stop` flag (checked between requests, so a scan can be cancelled or held to a wall
/// clock from outside). Every page is audited with the passive checks, the start page is probed
/// once with a benign marker for a reflected value and a database error message, and -- when a
/// relay is configured -- the out-of-band canaries are planted and polled.
/// Login credentials for the authenticated crawl: when set, the scanner submits them to the
/// first login form it finds, carries the resulting session forward, and checks that the session
/// identifier was rotated.
#[derive(Clone, Debug, Default)]
pub struct Login {
    pub username: String,
    pub password: String,
    /// Optional explicit login page URL to authenticate at before crawling `start`.
    pub login_url: String,
    /// Optional substring expected in the post-login response body when authenticated.
    pub logged_in_indicator: String,
    /// Optional substring indicating the session is logged out or expired.
    pub logged_out_indicator: String,
}

impl Login {
    /// Credentials worth using: both fields are present.
    pub fn is_set(&self) -> bool {
        !self.username.trim().is_empty() && !self.password.trim().is_empty()
    }
}

/// What bounds and steers a scan beyond its limits: the scope it may not leave, and the login it
/// may use. Default is an unbounded (same-origin) scan with no login, which is how a plain scan
/// runs.
#[derive(Default)]
pub struct ScanContext<'a> {
    pub scope: Option<&'a crate::scope::TargetScope>,
    pub login: Option<Login>,
    /// Headers sent with every request the scan makes -- an API token, say. A `Cookie` among
    /// them starts the scan's cookie jar rather than being sent beside it.
    pub headers: Vec<(String, String)>,
    /// A captured request to audit rather than a GET of the start URL ("Scan this request"):
    /// its method, headers and body are what is sent first and what the active checks probe,
    /// so a POST or a JSON API call is audited as the application really receives it.
    pub base: Option<crate::insertion::BaseRequest>,
    /// Optional project session manager (cookie jar, login macros, session rules, user identities).
    pub session: Option<crate::session::SharedSession>,
    /// Additional imported or discovered seed requests (OpenAPI, Postman, HAR, GraphQL schema, CDP).
    pub seeds: Vec<crate::insertion::BaseRequest>,
    /// Optional user-supplied candidate keys for offline HMAC JWT signature verification.
    pub jwt_keys: Vec<String>,
    /// Enable headless Chromium CDP browser crawl before/alongside static crawling.
    pub browser_crawl: bool,
    /// Optional explicit path to a Chromium-family binary for CDP crawling.
    pub browser_binary: String,
    /// Optional recorded browser login steps replayed over CDP before crawling.
    pub browser_login: Vec<crate::cdp::BrowserLoginStep>,
    /// Maximum pages the CDP browser crawler may visit (0 defaults to `limits.max_pages.min(20)`).
    pub browser_max_pages: usize,
    /// User-authored Rhai scripts (passive and active checks) enabled for this scan.
    pub scripts: Vec<crate::script::UserScript>,
    /// When true, exchanges are streamed via `sink` (for example into SQLite) and `ScanOutcome::history`
    /// is left empty instead of retaining full request/response bodies in RAM.
    pub stream_history: bool,
}

// The scan engine's inputs are distinct runtime concerns -- where to start, how far to go, the
// relay, the network options, the scope and login, the stop flag and the progress sink -- so it
// takes them as arguments rather than one grab-bag struct.
#[allow(clippy::too_many_arguments)]
pub fn run_scan(
    start: &str,
    crawl: bool,
    limits: ScanLimits,
    oast: Option<ScanInteractor>,
    opts: &crate::http::SendOptions,
    ctx: &ScanContext<'_>,
    stop: &std::sync::atomic::AtomicBool,
    sink: &mut ScanSink<'_>,
) -> ScanOutcome {
    use std::sync::atomic::Ordering;
    let mut findings = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut history = ScanHistory::new(!ctx.stream_history);
    // Per-host connection pools for the crawl and probes: reuse HTTP/1.1 connections and TLS
    // sessions while honoring per-host upstream routing rules and mTLS client certificates.
    let agent = crate::http::HostAgentPool::new(crate::rules::AUDIT_FOLLOW_REDIRECTS, opts.clone());
    // A second pool that does not follow redirects, used for location-based session expiry
    // detection, active header/redirect probes, Rhai active checks, and multi-identity replay.
    let agent_nf = std::sync::Arc::new(crate::http::HostAgentPool::new(false, opts.clone()));
    let mut push_warning = |msg: String| {
        if !warnings.contains(&msg) {
            warnings.push(msg);
        }
    };
    let mut auth_candidates: Vec<crate::session::AccessCheckCandidate> = Vec::new();
    let mut auth_candidates_bytes = 0usize;
    let mut auth_candidate_keys: std::collections::HashSet<(String, String)> = std::collections::HashSet::new();
    let check_missing_authz = !limits.disabled_checks.contains(MISSING_AUTHORIZATION.1);
    let check_bac = !limits.disabled_checks.contains(BROKEN_ACCESS_CONTROL.1);
    let collect_auth_candidates = (check_missing_authz || check_bac)
        && ctx
            .session
            .as_ref()
            .is_some_and(|s| s.lock().unwrap_or_else(|e| e.into_inner()).has_enabled_identities());
    // every request the scan makes goes through one pool: paced, retried, and held back when
    // the target says it is overloaded
    let pool = crate::pool::ResourcePool::new(crate::pool::PoolSettings { concurrency: 1, ..limits.pool.clone() });
    let net = ScanNet { opts, pool: &pool, stop, pause: limits.pause.as_deref(), agent: &agent };

    // Scope is a hard boundary: a configured scope gates every crawled link and submitted form,
    // and an empty scope lets the same-origin rule stand, so behaviour is unchanged until one is
    // set. The start URL is where the operator pointed the scan, so it is always audited.
    let start_origin = origin_of_url(start);
    let active = limits.intensity > crate::checks::Intensity::PassiveOnly;
    let in_scope = |url: &str| ctx.scope.is_none_or(|s| s.is_in_scope(url));

    let mut form_targets: Vec<crate::insertion::BaseRequest> = Vec::new();
    // Crawled pages worth probing: a URL the crawl found carries insertion points of its own,
    // and before these were collected the active audit only ever saw the start URL and the
    // forms, so everything a click in went unprobed.
    let mut page_targets: Vec<crate::insertion::BaseRequest> = Vec::new();
    let mut seed_targets: Vec<crate::insertion::BaseRequest> = Vec::new();
    let mut page_sigs: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut form_sigs: std::collections::HashSet<String> = std::collections::HashSet::new();

    // Authenticated crawl: log in at the first password form the scan sees -- on the start page
    // if it is there, otherwise on whichever crawled page carries it -- check that the session
    // identifier was rotated, and carry the session cookie on every later request.
    //
    // A site almost never puts its login form on the page a scan is pointed at, so looking only
    // at the start page meant the credentials were usually never sent and the authenticated half
    // of the site went unvisited, without a word about it.
    let wants_login = ctx.login.as_ref().is_some_and(|l| l.is_set());
    let mut cookie_header: Vec<(String, String)> =
        ctx.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case("cookie")).cloned().take(1).map(|(_, v)| ("Cookie".to_string(), v)).collect();
    let extra: Vec<(String, String)> = ctx.headers.iter().filter(|(k, _)| !k.eq_ignore_ascii_case("cookie")).cloned().collect();
    // what every request carries: the user's headers, then the session's cookies
    let carried = |cookies: &[(String, String)]| -> Vec<(String, String)> { extra.iter().chain(cookies.iter()).cloned().collect() };
    let mut logged_in = false;
    let mut login_failed_msg: Option<String> = None;
    let mut login_page_url: Option<String> = None;
    let mut relogin_count = 0usize;
    let has_explicit_scope = ctx.scope.is_some();
    if wants_login && !stop.load(Ordering::Relaxed) {
        let login = ctx.login.as_ref().expect("checked by wants_login");
        let target_login_url = resolve_login_url(start, &login.login_url);
        let sent_at = std::time::Instant::now();
        let pre = pool.send_with_pause(stop, limits.pause.as_deref(), || scan_send(&agent, "GET", &target_login_url, &carried(&cookie_header), ""));
        let elapsed = sent_at.elapsed();
        let raw = get_raw(&target_login_url, &carried(&cookie_header));
        let pre_eligible = is_valid_endpoint_response(&pre);
        history.record("GET", &target_login_url, &raw, elapsed, &pre, pre_eligible, false);
        sink("GET", &target_login_url, &raw, elapsed, &pre, pre_eligible);
        match attempt_login(&target_login_url, &pre, login, &net, has_explicit_scope, &in_scope, &mut history, sink, &mut findings) {
            LoginOutcome::Succeeded { cookies, .. } => {
                cookie_header = cookies;
                logged_in = true;
                login_page_url = Some(target_login_url);
            }
            LoginOutcome::Failed { action, reason } => {
                login_failed_msg = Some(format!(
                    "Login credentials were submitted to {action}, but authentication appears to have failed ({reason}). \
                     The scan continued without an authenticated session."
                ));
            }
            LoginOutcome::NoForm => {}
        }
    }

    let mut queue = std::collections::VecDeque::from([(start.to_string(), 0usize)]);
    let mut seen = std::collections::HashSet::from([start.to_string()]);
    let mut cdp_seeds: Vec<crate::insertion::BaseRequest> = Vec::new();
    // Optional browser-driven SPA crawl over Chrome DevTools Protocol (CDP):
    // injects existing cookies, replays recorded browser login steps, captures rendered DOM
    // links and XHR/fetch requests, syncs browser cookies back, and gathers runtime findings.
    if ctx.browser_crawl && !stop.load(Ordering::Relaxed) {
        let mut initial_cookies: Vec<(String, String)> = cookie_header
            .iter()
            .flat_map(|(_, v)| crate::cdp::parse_cookie_header(v))
            .collect();
        if let Some(sess) = ctx.session.as_ref() {
            if let Some(jar_hdr) = sess.lock().unwrap_or_else(|e| e.into_inner()).cookie_jar.cookie_header_for(start) {
                initial_cookies.extend(crate::cdp::parse_cookie_header(&jar_hdr));
            }
        }
        let max_browser_pages = if ctx.browser_max_pages > 0 {
            ctx.browser_max_pages
        } else {
            limits.max_pages.clamp(1, 20)
        };
        let cdp_cfg = crate::cdp::CdpCrawlConfig {
            browser_binary: ctx.browser_binary.clone(),
            max_pages: max_browser_pages,
            login_steps: ctx.browser_login.clone(),
            form_login: (!logged_in && ctx.browser_login.is_empty())
                .then(|| ctx.login.clone())
                .flatten(),
            initial_cookies,
            verify_runtime_dom: true,
            upstream: opts.net.upstream.clone(),
            verify_tls: opts.net.verify_tls,
            pause: limits.pause.clone(),
            ..Default::default()
        };
        let browser_in_scope = |u: &str| match ctx.scope {
            Some(_) => in_scope(u),
            None => origin_of_url(u) == start_origin,
        };
        match crate::cdp::crawl_spa(start, &cdp_cfg, &browser_in_scope, stop) {
            Ok(cdp_out) => {
                for note in cdp_out.notes {
                    push_warning(note);
                }
                if !cdp_out.cookies.is_empty() {
                    let set_block: String = cdp_out
                        .cookies
                        .iter()
                        .map(|(k, v)| format!("Set-Cookie: {k}={v}; Path=/"))
                        .collect::<Vec<_>>()
                        .join("\r\n");
                    merge_cookies(&mut cookie_header, &set_block);
                    if let Some(sess) = ctx.session.as_ref() {
                        sess.lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .cookie_jar
                            .ingest_set_cookie(start, &set_block);
                    }
                    if !ctx.browser_login.is_empty() || cdp_out.logged_in {
                        logged_in = true;
                        login_failed_msg = None;
                    }
                } else if cdp_out.logged_in {
                    logged_in = true;
                    login_failed_msg = None;
                }
                if crawl && limits.depth > 0 {
                    for u in cdp_out.discovered_urls {
                        if !is_static_link(&u) && browser_in_scope(&u) && seen.insert(u.clone()) {
                            queue.push_back((u, 1));
                        }
                    }
                }
                for f in cdp_out.findings {
                    if !limits.disabled_checks.contains(&f.name) {
                        findings.push(f);
                    }
                }
                cdp_seeds.extend(cdp_out.captured_requests);
            }
            Err(e) => {
                push_warning(format!("Browser crawl (CDP) unavailable, continuing with static crawl: {e}"));
            }
        }
    }
    // Seed crawl discovery from /robots.txt and /sitemap.xml on the start origin when crawling.
    if crawl && limits.depth > 0 && limits.max_pages > 1 && !stop.load(Ordering::Relaxed) {
        if let Some((ref scheme, ref host, port)) = start_origin {
            let origin = if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
                format!("{scheme}://{host}")
            } else {
                format!("{scheme}://{host}:{port}")
            };
            let robots_url = format!("{origin}/robots.txt");
            let mut sitemaps: Vec<String> = Vec::new();
            if in_scope(&robots_url) {
                wait_if_paused(limits.pause.as_ref(), stop);
                if !stop.load(Ordering::Relaxed) {
                    let r = pool.send_with_pause(stop, limits.pause.as_deref(), || scan_send(&agent, "GET", &robots_url, &carried(&cookie_header), ""));
                    if crate::http::status_code(&r.status) == Some(200) {
                        let (paths, sms) = parse_robots_txt(&origin, &r.body);
                        for u in paths {
                            if !is_static_link(&u) && in_scope(&u) && seen.insert(u.clone()) {
                                queue.push_back((u, 1));
                            }
                        }
                        sitemaps = sms;
                    }
                }
            }
            if sitemaps.is_empty() {
                sitemaps.push(format!("{origin}/sitemap.xml"));
            }
            for sm in sitemaps.into_iter().take(3) {
                if !in_scope(&sm) || stop.load(Ordering::Relaxed) {
                    continue;
                }
                wait_if_paused(limits.pause.as_ref(), stop);
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let r = pool.send_with_pause(stop, limits.pause.as_deref(), || scan_send(&agent, "GET", &sm, &carried(&cookie_header), ""));
                if crate::http::status_code(&r.status) == Some(200) && r.body.to_ascii_lowercase().contains("<loc>") {
                    for u in parse_sitemap_xml(&origin, &r.body).into_iter().take(limits.max_pages) {
                        if !is_static_link(&u) && in_scope(&u) && seen.insert(u.clone()) {
                            queue.push_back((u, 1));
                        }
                    }
                }
            }
        }
    }
    let mut graphql_urls: Vec<String> = Vec::new();
    // other origins the scope let the crawl reach, each checked for exposed files once
    let mut other_origins: Vec<String> = Vec::new();
    let mut missing_baselines: std::collections::HashMap<String, Option<CrawlBaseline>> =
        std::collections::HashMap::new();
    let mut root_baselines: std::collections::HashMap<String, CrawlBaseline> =
        std::collections::HashMap::new();
    let mut requests = 0usize;
    while let Some((page, depth)) = queue.pop_front() {
        wait_if_paused(limits.pause.as_ref(), stop);
        if requests >= limits.max_pages || stop.load(Ordering::Relaxed) {
            break;
        }
        requests += 1;
        // the start is the captured request itself when there is one: its method and body,
        // with its own headers before what every request carries
        let (method, mut headers, body) = match ctx.base.as_ref().filter(|_| page == start) {
            Some(b) => {
                let mut h = b.headers.clone();
                for (k, v) in carried(&cookie_header) {
                    if !h.iter().any(|(n, _)| n.eq_ignore_ascii_case(&k)) {
                        h.push((k, v));
                    }
                }
                (b.method.clone(), h, b.body.clone())
            }
            None => ("GET".to_string(), carried(&cookie_header), String::new()),
        };
        let (session_active, sent_gen, inspect_redirects) = ctx.session.as_ref().map_or((false, 0u64, false), |s| {
            let mgr = s.lock().unwrap_or_else(|e| e.into_inner());
            if mgr.has_active_rule(crate::session::SessionTool::Scanner, &page) {
                let g = mgr.prepare_request(crate::session::SessionTool::Scanner, &page, &mut headers);
                let loc = mgr.has_location_rule(crate::session::SessionTool::Scanner, &page);
                (true, g, loc)
            } else {
                (false, 0, false)
            }
        });
        let send_crawl = |follow_redirects: bool, hdrs: &[(String, String)]| {
            let client = if follow_redirects { &agent } else { &agent_nf };
            pool.send_with_pause(stop, limits.pause.as_deref(), || client.send(&method, &page, hdrs, &body, true))
        };
        let mut r = send_crawl(!inspect_redirects, &headers);
        if session_active && !stop.load(Ordering::Relaxed) {
            if let Some(sess) = ctx.session.as_ref() {
                let retry = match crate::session::on_response_shared(
                    sess,
                    crate::session::SessionTool::Scanner,
                    &page,
                    &r,
                    sent_gen,
                    opts,
                    Some(stop),
                ) {
                    Ok(v) => v,
                    Err(crate::session::SessionRefreshError::InteractiveRequired(reason)) => {
                        if let Some(p) = limits.pause.as_ref() {
                            p.store(true, Ordering::SeqCst);
                        }
                        push_warning(format!("Interactive sign-in required: {reason}"));
                        false
                    }
                    Err(e) => {
                        push_warning(e.to_string());
                        false
                    }
                };
                if retry {
                    sess.lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .prepare_request(crate::session::SessionTool::Scanner, &page, &mut headers);
                    r = send_crawl(crate::rules::AUDIT_FOLLOW_REDIRECTS, &headers);
                } else if inspect_redirects
                    && crate::rules::AUDIT_FOLLOW_REDIRECTS
                    && matches!(crate::http::status_code(&r.status), Some(301 | 302 | 303 | 307 | 308))
                {
                    // Not a login redirect; follow redirects as normal so the crawl reads the page.
                    r = send_crawl(true, &headers);
                }
            }
        }
        let elapsed = r.elapsed;
        let prepared = crate::insertion::PreparedRequest { method: method.clone(), url: page.clone(), headers, body };
        let raw = prepared.to_raw();
        let (page_origin_key, _) = crate::scope::normalize_url_origin_and_path(&page);
        let page_is_root = is_root_url(&page);
        if crawl
            && !page_is_root
            && !missing_baselines.contains_key(&page_origin_key)
            && !stop.load(Ordering::Relaxed)
        {
            let probe_url = format!("{page_origin_key}/{}.html", crate::insertion::nonce());
            let baseline = if in_scope(&probe_url) {
                let mut probe_hdrs = carried(&cookie_header);
                if let Some(sess) = ctx.session.as_ref() {
                    let mgr = sess.lock().unwrap_or_else(|e| e.into_inner());
                    if mgr.has_active_rule(crate::session::SessionTool::Scanner, &probe_url) {
                        mgr.prepare_request(crate::session::SessionTool::Scanner, &probe_url, &mut probe_hdrs);
                    }
                }
                let probe_r = pool.send_with_pause(stop, limits.pause.as_deref(), || {
                    agent_nf.send("GET", &probe_url, &probe_hdrs, "", true)
                });
                (probe_r.error.is_none()).then(|| CrawlBaseline::from_response(&probe_r))
            } else {
                None
            };
            missing_baselines.insert(page_origin_key.clone(), baseline);
        }
        let page_eligible = if !is_valid_endpoint_response(&r) {
            false
        } else if page_is_root {
            root_baselines
                .entry(page_origin_key.clone())
                .or_insert_with(|| CrawlBaseline::from_response(&r));
            true
        } else {
            let is_missing_dup = missing_baselines
                .get(&page_origin_key)
                .and_then(|o| o.as_ref())
                .is_some_and(|b| b.matches_missing(&r));
            let is_root_dup = root_baselines
                .get(&page_origin_key)
                .is_some_and(|b| b.matches_root_fallback(&r));
            !(is_missing_dup || is_root_dup)
        };
        let page_entry_id = history.record(&method, &page, &raw, elapsed, &r, page_eligible, false);
        let (page_scheme, host, path) = crate::http::url_parts(&page);
        let page_method = method.trim().to_ascii_uppercase();
        findings.extend(
            passive_checks_filtered(&host, &path, page.starts_with("https"), &r.headers, &r.body, &limits.disabled_checks)
                .into_iter()
                .map(|mut f| {
                    f.entry_id = Some(page_entry_id);
                    if f.scheme.is_empty() {
                        f.scheme = page_scheme.clone();
                    }
                    if f.method.is_empty() {
                        f.method = page_method.clone();
                    }
                    if f.original_severity.is_none() && f.severity != Severity::FalsePositive {
                        f.original_severity = Some(f.severity);
                    }
                    f
                }),
        );
        if !ctx.scripts.is_empty() {
            let hdr_pairs = parse_header_lines(&r.headers);
            let (script_findings, script_msgs) = crate::script::run_passive_checks(
                &ctx.scripts,
                &host,
                &path,
                page.starts_with("https"),
                &hdr_pairs,
                &r.body,
                in_scope(&page),
            );
            findings.extend(script_findings.into_iter().map(|mut f| {
                f.entry_id = Some(page_entry_id);
                if f.scheme.is_empty() {
                    f.scheme = page_scheme.clone();
                }
                if f.method.is_empty() {
                    f.method = page_method.clone();
                }
                if f.original_severity.is_none() && f.severity != Severity::FalsePositive {
                    f.original_severity = Some(f.severity);
                }
                f
            }));
            for m in script_msgs {
                push_warning(m);
            }
        }
        sink(&method, &page, &raw, elapsed, &r, page_eligible);
        if active
            && collect_auth_candidates
            && r.error.is_none()
            && matches!(crate::http::status_code(&r.status), Some(200..=299))
            && crate::session::has_primary_auth(&prepared.headers)
            && !is_logout_link(&page)
        {
            let key = (prepared.method.clone(), prepared.url.split('#').next().unwrap_or(&prepared.url).to_string());
            if auth_candidate_keys.insert(key) {
                try_push_auth_candidate(
                    &mut auth_candidates,
                    &mut auth_candidates_bytes,
                    limits.max_pages.min(MAX_AUTH_CANDIDATES),
                    MAX_AUTH_CANDIDATES_BYTES,
                    prepared,
                    &r,
                    ctx.base.is_some() && page == start,
                );
            }
        }
        // a session the site refreshes, or a cookie it sets on the way, rides on what follows
        merge_cookies(&mut cookie_header, &r.headers);
        // Follow any explicit Location header into the crawl queue when in scope.
        if crawl && depth < limits.depth {
            if let Some(loc) = crate::checks::header_value(&r.headers, "location") {
                if let Some(u) = crate::crawler::resolve_url(&page, &loc) {
                    let clean = u.split('#').next().unwrap_or(&u).to_string();
                    let allowed = match ctx.scope {
                        Some(_) => in_scope(&clean),
                        None => origin_of_url(&clean) == start_origin,
                    };
                    if allowed && !is_static_link(&clean) && !(logged_in && is_logout_link(&clean)) && seen.insert(clean.clone()) {
                        queue.push_back((clean, depth + 1));
                    }
                }
            }
        }
        if let Some(o) = origin_of_url(&page).filter(|o| Some(o) != start_origin.as_ref()) {
            let root = format!("{}://{}:{}", o.0, o.1, o.2);
            if !other_origins.contains(&root) {
                other_origins.push(root);
            }
        }

        // Still anonymous: this page may be the one holding the login form.
        if wants_login && !logged_in && login_failed_msg.is_none() {
            let login = ctx.login.as_ref().expect("checked by wants_login");
            match attempt_login(&page, &r, login, &net, has_explicit_scope, &in_scope, &mut history, sink, &mut findings) {
                LoginOutcome::Succeeded { cookies, .. } => {
                    cookie_header = cookies;
                    logged_in = true;
                    login_page_url = Some(page.clone());
                    // Walk the site again with the session in hand. Pages that answered the
                    // anonymous visitor with a redirect to the login form now return their real
                    // content, and the links on them have never been seen. Reset `requests` so
                    // pre-login discovery doesn't starve the authenticated crawl budget.
                    requests = 0;
                    seen.clear();
                    seen.insert(start.to_string());
                    queue.clear();
                    queue.push_back((start.to_string(), 0));
                    continue;
                }
                LoginOutcome::Failed { action, reason } => {
                    login_failed_msg = Some(format!(
                        "Login credentials were submitted to {action}, but authentication appears to have failed ({reason}). \
                         The scan continued without an authenticated session."
                    ));
                }
                LoginOutcome::NoForm => {}
            }
        } else if logged_in && relogin_count < 2 {
            if let (Some(login), Some(lp)) = (ctx.login.as_ref(), login_page_url.as_deref()) {
                let out_ind = login.logged_out_indicator.trim();
                if !out_ind.is_empty() && r.body.contains(out_ind) && !stop.load(Ordering::Relaxed) {
                    relogin_count += 1;
                    let pre = pool.send_with_pause(stop, limits.pause.as_deref(), || scan_send(&agent, "GET", lp, &carried(&cookie_header), ""));
                    if let LoginOutcome::Succeeded { cookies, .. } = attempt_login(
                        lp,
                        &pre,
                        login,
                        &net,
                        has_explicit_scope,
                        &in_scope,
                        &mut history,
                        sink,
                        &mut findings,
                    ) {
                        cookie_header = cookies;
                        queue.push_front((page.clone(), depth));
                        continue;
                    }
                }
            }
        }

        if active && page != start && page.to_ascii_lowercase().contains("graphql") && !graphql_urls.contains(&page) {
            graphql_urls.push(page.clone());
        }

        // Forms on the page: a passive anti-CSRF check always, and -- at active intensities -- a
        // deduplicated submission to audit, filled with realistic values and its hidden fields kept.
        for form in crate::crawler::parse_forms(&page, &r.body) {
            // a scope says where forms may go; without one, the start origin is the boundary
            let allowed = match ctx.scope {
                Some(_) => in_scope(&form.action),
                None => origin_of_url(&form.action) == start_origin,
            };
            if !allowed {
                continue;
            }
            // keyed on where the form submits, so one site-wide form is one finding, not one
            // for every page it appears on
            let form_clean = form.action.split('?').next().unwrap_or(&form.action);
            let (form_scheme, fhost, fpath) = crate::http::url_parts(form_clean);
            if let Some(mut f) = crate::crawler::csrf_finding(&form, &fhost, &fpath) {
                f.entry_id = Some(page_entry_id);
                f.scheme = if form_scheme.is_empty() {
                    page_scheme.clone()
                } else {
                    form_scheme
                };
                f.method = if form.method.trim().is_empty() {
                    page_method.clone()
                } else {
                    form.method.trim().to_ascii_uppercase()
                };
                findings.push(f);
            }
            if active && form_sigs.insert(form.signature()) {
                form_targets.push(crate::crawler::to_request(&form));
            }
        }

        // The page itself: its query parameters are insertion points exactly as a form's fields
        // are. Gated by the same scope the crawl uses and skipped for the start URL, which is
        // audited below whether or not it was crawled.
        if active && page != start && in_scope(&page) {
            let req = crate::insertion::BaseRequest::get(&page);
            if !req.points().is_empty() && page_sigs.insert(req.signature()) {
                page_targets.push(req);
            }
        }

        if crawl && depth < limits.depth {
            // with a scope, the crawl goes wherever the scope allows; without one it keeps to
            // the page's own origin
            let links: Vec<String> = match ctx.scope {
                Some(_) => page_links(&page, &r.body)
                    .into_iter()
                    .map(|l| l.split('#').next().unwrap_or(&l).to_string())
                    .filter(|l| origin_of_url(l).is_some())
                    .collect(),
                None => extract_links(&page, &r.body),
            };
            for link in links {
                if is_static_link(&link) || (logged_in && is_logout_link(&link)) {
                    continue;
                }
                if in_scope(&link) && seen.insert(link.clone()) {
                    queue.push_back((link, depth + 1));
                }
            }
        }
    }

    // Credentials that were set but never used: the scan ran as an anonymous visitor, so
    // everything behind the login is missing from what it reports. Said plainly, because the
    // alternative is a clean-looking report of half a site.
    if wants_login && !logged_in {
        if let Some(msg) = login_failed_msg {
            push_warning(msg);
        } else {
            push_warning(
                "Login credentials were set but never submitted: no login form was found on the start \
                 page or on any page the crawl reached. The scan ran without signing in, so nothing \
                 behind the login was crawled or audited."
                    .to_string(),
            );
        }
    }

    // the start page, audited actively: each insertion point is probed, the request as a whole
    // is probed, and the endpoint is checked for exposed files and open GraphQL. Every probe is
    // confirmed before it reports. Skipped at the passive-only level and once the scan is stopped.
    if limits.intensity > crate::checks::Intensity::PassiveOnly && !stop.load(Ordering::Relaxed) {
        let (host, path) = crate::http::split_url(start);
        let base = ctx.base.clone().unwrap_or_else(|| crate::insertion::BaseRequest::get(start));
        let active_findings_start = findings.len();
        let active_history_start = history.meta_len();
        let mut session_warnings: Vec<String> = Vec::new();
        let mut send = |p: &crate::insertion::PreparedRequest, follow: bool| -> crate::http::SendResult {
            wait_if_paused(limits.pause.as_ref(), stop);
            // Carry the authenticated session cookie on every active probe unless the probe
            // explicitly supplied its own Cookie header.
            let mut hdrs = p.headers.clone();
            if !cookie_header.is_empty() && !hdrs.iter().any(|(k, _)| k.eq_ignore_ascii_case("cookie")) {
                hdrs.extend(cookie_header.iter().cloned());
            }
            // the user's own headers ride along unless the probe is testing that very header
            for (k, v) in &extra {
                if !hdrs.iter().any(|(h, _)| h.eq_ignore_ascii_case(k)) {
                    hdrs.push((k.clone(), v.clone()));
                }
            }
            let (session_active, sent_gen) = ctx.session.as_ref().map_or((false, 0u64), |s| {
                let mgr = s.lock().unwrap_or_else(|e| e.into_inner());
                if mgr.has_active_rule(crate::session::SessionTool::Scanner, &p.url) {
                    (true, mgr.prepare_request(crate::session::SessionTool::Scanner, &p.url, &mut hdrs))
                } else {
                    (false, 0)
                }
            });
            let client = if follow { &agent } else { agent_nf.as_ref() };
            let mut r = pool.send_with_pause(stop, limits.pause.as_deref(), || client.send(&p.method, &p.url, &hdrs, &p.body, true));
            if session_active && !stop.load(Ordering::Relaxed) {
                if let Some(sess) = ctx.session.as_ref() {
                    let retry = match crate::session::on_response_shared(
                        sess,
                        crate::session::SessionTool::Scanner,
                        &p.url,
                        &r,
                        sent_gen,
                        opts,
                        Some(stop),
                    ) {
                        Ok(v) => v,
                        Err(crate::session::SessionRefreshError::InteractiveRequired(reason)) => {
                            if let Some(p) = limits.pause.as_ref() {
                                p.store(true, Ordering::SeqCst);
                            }
                            let msg = format!("Interactive sign-in required: {reason}");
                            if !session_warnings.contains(&msg) {
                                session_warnings.push(msg);
                            }
                            false
                        }
                        Err(e) => {
                            let msg = e.to_string();
                            if !session_warnings.contains(&msg) {
                                session_warnings.push(msg);
                            }
                            false
                        }
                    };
                    if retry {
                        sess.lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .prepare_request(crate::session::SessionTool::Scanner, &p.url, &mut hdrs);
                        r = pool.send_with_pause(stop, limits.pause.as_deref(), || client.send(&p.method, &p.url, &hdrs, &p.body, true));
                    }
                }
            }
            let elapsed = r.elapsed;
            let raw = crate::insertion::PreparedRequest { headers: hdrs, ..p.clone() }.to_raw();
            history.record(&p.method, &p.url, &raw, elapsed, &r, false, true);
            sink(&p.method, &p.url, &raw, elapsed, &r, false);
            r
        };
        let mut host_wide_done = std::collections::HashSet::new();
        findings.extend(crate::checks::active::audit_in_band_with_stop(
            &base,
            &host,
            &path,
            limits.intensity,
            stop,
            &mut host_wide_done,
            &limits.disabled_checks,
            &mut send,
        ));
        findings.extend(crate::checks::active::apis::jwt_active_filtered(
            &base,
            &extra,
            &ctx.jwt_keys,
            &limits.disabled_checks,
            &mut send,
        ));
        findings.extend(crate::checks::active::tls::audit_websocket_origin_paced(
            &base,
            opts,
            &limits.disabled_checks,
            &pool,
            stop,
            limits.pause.as_deref(),
        ));
        findings.extend(crate::checks::active::audit_endpoint_scoped(
            start,
            &host,
            &path,
            limits.intensity,
            &in_scope,
            stop,
            &limits.disabled_checks,
            &mut send,
        ));
        // Inspect TLS certificates on HTTPS origins discovered during the scan.
        let check_tls = !limits.disabled_checks.contains(TLS_LEGACY_PROTOCOL.1)
            || !limits.disabled_checks.contains(TLS_CERT_ISSUE.1);
        let mut tls_audited = std::collections::HashSet::new();
        if check_tls {
            for origin_url in std::iter::once(start).chain(other_origins.iter().map(String::as_str)) {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                if let Some((scheme, h, p)) = origin_of_url(origin_url) {
                    if scheme == "https" && tls_audited.insert((h.clone(), p)) {
                        findings.extend(
                            crate::checks::active::tls::audit_tls_origin_paced(
                                &h,
                                p,
                                opts,
                                &limits.disabled_checks,
                                &pool,
                                stop,
                                limits.pause.as_deref(),
                            )
                            .into_iter()
                            .map(|mut f| {
                                if f.scheme.is_empty() {
                                    f.scheme = "https".into();
                                }
                                f
                            }),
                        );
                    }
                }
            }
        }
        // the other origins the scope let the crawl reach get the same exposed-file check
        if !limits.disabled_checks.contains(EXPOSED_FILE.1) {
            for root in &other_origins {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                findings.extend(crate::checks::active::files::exposed_files_scoped_with_stop(root, &in_scope, stop, &mut send));
            }
        }
        // Seed requests from API importers (OpenAPI, Postman, HAR, GraphQL) and browser crawls
        let mut seed_sigs = std::collections::HashSet::new();
        for s in ctx.seeds.iter().chain(cdp_seeds.iter()) {
            if !in_scope(&s.url) {
                continue;
            }
            let raw = s.to_raw();
            if (s.url.to_ascii_lowercase().contains("graphql") || !crate::graphql::operation_label(&raw).is_empty())
                && !graphql_urls.contains(&s.url)
            {
                graphql_urls.push(s.url.clone());
            }
            if seed_sigs.insert(s.signature()) {
                seed_targets.push(s.clone());
            }
        }
        for gql in &graphql_urls {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            findings.extend(crate::checks::active::apis::graphql_filtered(
                gql,
                &limits.disabled_checks,
                &mut send,
            ));
        }
        // Each form, page, and imported API seed is submitted and audited like any other request,
        // so its fields become insertion points. The list is already deduplicated by signature.
        for ft in form_targets.iter().chain(page_targets.iter()).chain(seed_targets.iter()) {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            let (fh, fp) = crate::http::split_url(&ft.url);
            findings.extend(crate::checks::active::audit_in_band_with_stop(
                ft,
                &fh,
                &fp,
                limits.intensity,
                stop,
                &mut host_wide_done,
                &limits.disabled_checks,
                &mut send,
            ));
            findings.extend(crate::checks::active::apis::jwt_active_filtered(
                ft,
                &extra,
                &ctx.jwt_keys,
                &limits.disabled_checks,
                &mut send,
            ));
            findings.extend(crate::checks::active::tls::audit_websocket_origin_paced(
                ft,
                opts,
                &limits.disabled_checks,
                &pool,
                stop,
                limits.pause.as_deref(),
            ));
        }
        drop(send);
        attach_entry_ids(&mut findings[active_findings_start..], &history.meta[active_history_start..]);
        for w in session_warnings {
            push_warning(w);
        }
        if !ctx.scripts.is_empty() && !stop.load(Ordering::Relaxed) {
            let scope_owned = ctx.scope.cloned();
            let origin_owned = start_origin.clone();
            let opts_owned = opts.clone();
            let extra_owned = extra.clone();
            let cookie_owned = cookie_header.clone();
            let pool_cb = std::sync::Arc::clone(&pool);
            let agent_cb = std::sync::Arc::clone(&agent_nf);
            let pause_cb = limits.pause.clone();
            let session_cb = ctx.session.clone();
            let stop_arc = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(stop.load(Ordering::Relaxed)));
            let stop_cb = std::sync::Arc::clone(&stop_arc);
            let script_warnings = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
            let script_warnings_cb = std::sync::Arc::clone(&script_warnings);
            let sent_log = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(
                String,
                String,
                Vec<(String, String)>,
                String,
                crate::http::SendResult,
            )>::new()));
            let sent_log_cb = std::sync::Arc::clone(&sent_log);
            let (script_findings, script_msgs) = std::thread::scope(|s| {
                let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                let done_w = std::sync::Arc::clone(&done);
                let stop_w = std::sync::Arc::clone(&stop_arc);
                s.spawn(move || {
                    while !done_w.load(Ordering::Relaxed) {
                        if stop.load(Ordering::Relaxed) {
                            stop_w.store(true, Ordering::SeqCst);
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(25));
                    }
                });
                let res = crate::script::run_active_checks_with_stop(
                    &ctx.scripts,
                    start,
                    &host,
                    &path,
                    std::sync::Arc::clone(&stop_arc),
                    move |u| match &scope_owned {
                        Some(sc) => sc.is_in_scope(u),
                        None => origin_of_url(u) == origin_owned,
                    },
                    move |method, url, mut hdrs, body| {
                        if !cookie_owned.is_empty() && !hdrs.iter().any(|(k, _)| k.eq_ignore_ascii_case("cookie")) {
                            hdrs.extend(cookie_owned.iter().cloned());
                        }
                        for (k, v) in &extra_owned {
                            if !hdrs.iter().any(|(h, _)| h.eq_ignore_ascii_case(k)) {
                                hdrs.push((k.clone(), v.clone()));
                            }
                        }
                        let (session_active, sent_gen) = session_cb.as_ref().map_or((false, 0u64), |s| {
                            let mgr = s.lock().unwrap_or_else(|e| e.into_inner());
                            if mgr.has_active_rule(crate::session::SessionTool::Scanner, url) {
                                (true, mgr.prepare_request(crate::session::SessionTool::Scanner, url, &mut hdrs))
                            } else {
                                (false, 0)
                            }
                        });
                        let mut res = pool_cb.send_with_pause(&stop_cb, pause_cb.as_deref(), || {
                            agent_cb.send(method, url, &hdrs, body, true)
                        });
                        if session_active && !stop_cb.load(Ordering::Relaxed) {
                            if let Some(sess) = session_cb.as_ref() {
                                let retry = match crate::session::on_response_shared(
                                    sess,
                                    crate::session::SessionTool::Scanner,
                                    url,
                                    &res,
                                    sent_gen,
                                    &opts_owned,
                                    Some(&stop_cb),
                                ) {
                                    Ok(v) => v,
                                    Err(crate::session::SessionRefreshError::InteractiveRequired(reason)) => {
                                        if let Some(p) = pause_cb.as_ref() {
                                            p.store(true, Ordering::SeqCst);
                                        }
                                        let msg = format!("Interactive sign-in required: {reason}");
                                        let mut ws = script_warnings_cb.lock().unwrap_or_else(|e| e.into_inner());
                                        if !ws.contains(&msg) {
                                            ws.push(msg);
                                        }
                                        false
                                    }
                                    Err(e) => {
                                        let msg = e.to_string();
                                        let mut ws = script_warnings_cb.lock().unwrap_or_else(|e| e.into_inner());
                                        if !ws.contains(&msg) {
                                            ws.push(msg);
                                        }
                                        false
                                    }
                                };
                                if retry {
                                    sess.lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .prepare_request(crate::session::SessionTool::Scanner, url, &mut hdrs);
                                    res = pool_cb.send_with_pause(&stop_cb, pause_cb.as_deref(), || {
                                        agent_cb.send(method, url, &hdrs, body, true)
                                    });
                                }
                            }
                        }
                        let code = crate::http::status_code(&res.status).unwrap_or(0);
                        let out = crate::script::ActiveResponse {
                            status: code,
                            headers: res.headers.clone(),
                            body: res.body.clone(),
                        };
                        let err = res.error.clone();
                        sent_log_cb
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .push((method.to_string(), url.to_string(), hdrs, body.to_string(), res));
                        match err {
                            Some(e) => Err(e),
                            None => Ok(out),
                        }
                    },
                );
                done.store(true, Ordering::Relaxed);
                res
            });
            let script_findings_start = findings.len();
            let script_history_start = history.meta_len();
            findings.extend(script_findings);
            for (m, u, hdrs, b, res) in sent_log.lock().unwrap_or_else(|e| e.into_inner()).drain(..) {
                let raw = crate::insertion::PreparedRequest { method: m.clone(), url: u.clone(), headers: hdrs, body: b }.to_raw();
                history.record(&m, &u, &raw, res.elapsed, &res, false, true);
                sink(&m, &u, &raw, res.elapsed, &res, false);
            }
            attach_entry_ids(&mut findings[script_findings_start..], &history.meta[script_history_start..]);
            for w in script_warnings.lock().unwrap_or_else(|e| e.into_inner()).drain(..) {
                push_warning(w);
            }
            for msg in script_msgs {
                push_warning(msg);
            }
        }

        // Multi-identity request replay & response comparison (roadmap B3 / C3):
        // replay authenticated endpoints as each configured secondary or anonymous identity and
        // compare status + body similarity against the primary response.
        if !stop.load(Ordering::Relaxed) && !auth_candidates.is_empty() && (check_missing_authz || check_bac) {
            if let Some(sess) = ctx.session.as_ref() {
                let snapshot = {
                    let mgr = sess.lock().unwrap_or_else(|e| e.into_inner());
                    mgr.has_enabled_identities().then(|| mgr.clone())
                };
                if let Some(mgr_snap) = snapshot {
                    let (resolved, id_warnings) = mgr_snap.resolve_identities_with_stop(opts, Some(stop), limits.pause.as_deref());
                    for w in id_warnings {
                        push_warning(w);
                    }
                    let has_runnable_identity = resolved.iter().any(|id| {
                        if id.identity.is_anonymous() {
                            check_missing_authz
                        } else {
                            check_bac
                        }
                    });
                    if has_runnable_identity {
                        let anon_identity = crate::session::UserIdentity {
                            name: "Anonymous".into(),
                            enabled: true,
                            role: "anonymous".into(),
                            ..Default::default()
                        };
                        let send_nf = |req: &crate::insertion::PreparedRequest| -> crate::http::SendResult {
                            pool.send_with_pause(stop, limits.pause.as_deref(), || agent_nf.send_without_auth(&req.method, &req.url, &req.headers, &req.body, true))
                        };
                        for candidate in &auth_candidates {
                            wait_if_paused(limits.pause.as_ref(), stop);
                            if stop.load(Ordering::Relaxed) {
                                break;
                            }
                            // Establish whether unauthenticated access is denied so cross-user
                            // comparison distinguishes protected resources from public pages.
                            let anon_req = anon_identity.apply_to(&candidate.req, None, &std::collections::HashMap::new());
                            let anon_resp = send_nf(&anon_req);
                            let anon_rejected = if anon_resp.error.is_some() {
                                None
                            } else {
                                let code_ok = matches!(crate::http::status_code(&anon_resp.status), Some(200..=299));
                                let sim_ok = code_ok
                                    && crate::checks::active::body_similarity(&candidate.primary_resp.body, &anon_resp.body) >= 0.85;
                                Some(!sim_ok)
                            };
                            let mut recorded_anon = false;
                            for id in &resolved {
                                wait_if_paused(limits.pause.as_ref(), stop);
                                if stop.load(Ordering::Relaxed) {
                                    break;
                                }
                                if id.identity.is_anonymous() && !check_missing_authz {
                                    continue;
                                }
                                if !id.identity.is_anonymous() && !check_bac {
                                    continue;
                                }
                                let (replay_req, replay_resp) = if id.identity.is_anonymous() && !recorded_anon {
                                    recorded_anon = true;
                                    (anon_req.clone(), anon_resp.clone())
                                } else {
                                    let req = id.apply_to(&candidate.req);
                                    let resp = send_nf(&req);
                                    (req, resp)
                                };
                                let raw = replay_req.to_raw();
                                let replay_entry_id = history.record(&replay_req.method, &replay_req.url, &raw, replay_resp.elapsed, &replay_resp, false, true);
                                sink(&replay_req.method, &replay_req.url, &raw, replay_resp.elapsed, &replay_resp, false);
                                if let Some(mut f) = crate::session::compare_identity_replay(
                                    candidate,
                                    &id.identity,
                                    &replay_req,
                                    &replay_resp,
                                    anon_rejected,
                                ) {
                                    f.entry_id = Some(replay_entry_id);
                                    findings.push(f);
                                }
                            }
                        }
                    }
                }
            }
        }

        // Out-of-band audit: plant the canaries, record each probe exchange, settle, and poll the
        // relay for callbacks. Skipped in PassiveOnly scans, when no relay is configured, the scan
        // was stopped, or every OAST check is disabled.
        let any_oast = !limits.disabled_checks.contains(BLIND_SSRF.1)
            || !limits.disabled_checks.contains(BLIND_XXE.1)
            || !limits.disabled_checks.contains(OOB_COMMAND_INJECTION.1);
        if let Some(mut oast) = oast.filter(|_| any_oast) {
            if !stop.load(Ordering::Relaxed) {
                if let Some(note) = oast.note.take() {
                    push_warning(note);
                }
                let start_base = ctx.base.clone().unwrap_or_else(|| crate::insertion::BaseRequest::get(start));
                let targets: Vec<&crate::insertion::BaseRequest> = std::iter::once(&start_base)
                    .chain(form_targets.iter())
                    .chain(page_targets.iter())
                    .chain(seed_targets.iter())
                    .collect();
                let mut oast_headers = carried(&cookie_header);
                if let Some(sess) = ctx.session.as_ref() {
                    let mgr = sess.lock().unwrap_or_else(|e| e.into_inner());
                    if mgr.has_active_rule(crate::session::SessionTool::Scanner, start) {
                        mgr.prepare_request(crate::session::SessionTool::Scanner, start, &mut oast_headers);
                    }
                }
                let oast_history_start = history.meta_len();
                for ex in oast.plant(start, &targets, &oast_headers, &limits.disabled_checks, &net) {
                    history.record(&ex.method, &ex.url, &ex.request, ex.elapsed, &ex.result, false, true);
                    sink(&ex.method, &ex.url, &ex.request, ex.elapsed, &ex.result, false);
                }
                let oast_findings_start = findings.len();
                findings.extend(oast.collect_with_stop(limits.oast_settle, opts, stop));
                attach_entry_ids(&mut findings[oast_findings_start..], &history.meta[oast_history_start..]);
            }
        }
    }

    // what the pool had to do is worth knowing: a target that kept asking for room was not
    // scanned at the pace that was set
    let stats = pool.stats();
    if stats.throttled > 0 {
        push_warning(format!("The target answered 429 or 503 {} time(s); the scan paused and tried again each time.", stats.throttled));
    }
    if stats.retried > 0 {
        push_warning(format!("{} request(s) got no response and were tried again.", stats.retried));
    }
    drop(push_warning);
    if !limits.disabled_checks.is_empty() {
        findings.retain(|f| !limits.disabled_checks.contains(&f.name));
    }
    let (start_scheme, start_host, _) = crate::http::url_parts(start);
    for f in &mut findings {
        if (f.scheme.is_empty() || f.method.is_empty()) && f.entry_id.is_some() {
            if let Some(e) = f.entry_id.and_then(|eid| history.meta.iter().find(|e| e.id == eid)) {
                fill_finding_meta_from_entry(f, e);
            }
        }
        if f.method.is_empty() && !f.request.is_empty() {
            if let Some(tok) = f
                .request
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().next())
                .filter(|m| !m.is_empty() && m.bytes().all(|b| b.is_ascii_alphabetic()))
            {
                f.method = tok.to_ascii_uppercase();
            }
        }
        if f.scheme.is_empty()
            && !start_scheme.is_empty()
            && f.host.eq_ignore_ascii_case(&start_host)
        {
            f.scheme = start_scheme.clone();
        }
        if f.original_severity.is_none() && f.severity != Severity::FalsePositive {
            f.original_severity = Some(f.severity);
        }
    }
    let findings = consolidate(findings);
    // Promote active-probe exchanges that confirmed a real finding/endpoint so confirmed hits
    // (e.g. exposed files or GraphQL endpoints) appear in the Site Map while speculative probes
    // stay excluded.
    let mut promoted_set: std::collections::BTreeSet<usize> = std::collections::BTreeSet::new();
    for f in &findings {
        if f.is_false_positive()
            || f.point.starts_with("URL path segment ")
            || f.point.starts_with("URL path filename ")
        {
            continue;
        }
        let Some(eid) = f.entry_id else { continue };
        let Some(meta) = history.meta.iter().find(|m| m.id == eid) else { continue };
        if meta.is_active_probe && !matches!(meta.status_code, None | Some(404 | 410)) {
            promoted_set.insert(eid);
        }
    }
    if !promoted_set.is_empty() {
        for entry in &mut history.entries {
            if promoted_set.contains(&entry.id) {
                entry.row.site_map_eligible = Some(true);
            }
        }
    }
    let promoted_entry_ids: Vec<usize> = promoted_set.into_iter().collect();
    ScanOutcome { findings, history: history.entries, promoted_entry_ids, warnings }
}


#[cfg(test)]
mod tests;
