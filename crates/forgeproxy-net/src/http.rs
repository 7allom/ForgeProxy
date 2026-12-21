//! Shared HTTP history and a small blocking sender used by Repeater/Intruder.

use std::sync::Arc;
use std::time::Duration;

/// A recorded request or response exactly as its bytes stood: uploads, images, protobuf and any
/// other body that is not UTF-8 come back unchanged. Text is worked out only where something
/// reads it -- a viewer, the search, a passive check -- and a message that already is UTF-8
/// (nearly all heads, and most bodies) is lent out as it is rather than copied.
///
/// Cheap to clone: the bytes are shared.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct Message(Arc<[u8]>);

impl Message {
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    /// The message as text, with any byte that is not UTF-8 shown as U+FFFD. Borrowed when the
    /// message is UTF-8 already.
    pub fn text(&self) -> std::borrow::Cow<'_, str> {
        String::from_utf8_lossy(&self.0)
    }
}

impl std::fmt::Debug for Message {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(&self.text(), f)
    }
}

impl From<Vec<u8>> for Message {
    fn from(v: Vec<u8>) -> Self {
        Message(v.into())
    }
}

impl From<&[u8]> for Message {
    fn from(v: &[u8]) -> Self {
        Message(v.into())
    }
}

impl From<String> for Message {
    fn from(s: String) -> Self {
        Message(s.into_bytes().into())
    }
}

impl From<&str> for Message {
    fn from(s: &str) -> Self {
        Message(s.as_bytes().into())
    }
}

impl From<&String> for Message {
    fn from(s: &String) -> Self {
        Message(s.as_bytes().into())
    }
}

/// Saved as a plain string when the message is UTF-8 -- which is how every project written
/// before messages were bytes already holds it, so those still read -- and as `{"b64": "..."}`
/// when it is not.
impl serde::Serialize for Message {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match std::str::from_utf8(&self.0) {
            Ok(text) => s.serialize_str(text),
            Err(_) => {
                use serde::ser::SerializeMap;
                let mut m = s.serialize_map(Some(1))?;
                m.serialize_entry("b64", &crate::codec::base64_encode(&self.0, false, true))?;
                m.end()
            }
        }
    }
}

impl<'de> serde::Deserialize<'de> for Message {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(serde::Deserialize)]
        #[serde(untagged)]
        enum Saved {
            Text(String),
            Bytes { b64: String },
        }
        Ok(match Saved::deserialize(d)? {
            Saved::Text(t) => t.into(),
            Saved::Bytes { b64 } => crate::codec::base64_decode(&b64).into(),
        })
    }
}

/// What the traffic tables, the site map and the filters read of a recorded exchange: every
/// column, and none of the bodies. The store keeps these in memory and leaves the request and
/// response on disk until something opens them (see [`crate::store::Store::load`]).
#[derive(Clone, Default, Debug)]
pub struct EntryRow {
    pub id: usize,
    pub tool: String,
    pub method: String,
    pub host: String,
    pub path: String,
    pub status: String,
    pub length: usize,
    pub mime: String,
    /// Full address of the request (scheme, host, path).
    pub url: String,
    /// The response was too large to keep (over the proxy's 32 MiB buffer): it was streamed
    /// to the client, and `response` holds only its head and a note.
    pub truncated: bool,
    /// When it was recorded: Unix time in milliseconds (0 in projects saved before this).
    pub time: u64,
    /// How long the request took, from the moment it was sent to the last byte of the
    /// response, in milliseconds. 0 when it was not timed: entries recorded by a tunnel,
    /// and those read from a project saved before this was kept.
    pub elapsed_ms: u64,
    /// The GraphQL operation the request carries ("mutation SignIn"), or empty when it carries
    /// none. Worked out once, when the entry is recorded, because the history table filters and
    /// sorts on it and re-reading every request body each frame would not keep up. Projects
    /// saved before this have none, and `project::apply_all` fills them in on load.
    pub graphql: String,
    /// Row highlight colour index into `theme::HIGHLIGHTS`, or `None` when unhighlighted.
    pub highlight: Option<usize>,
    /// User comment attached to this entry, saved with the project.
    pub comment: String,
    /// User tags attached to this entry (e.g. `["auth", "idor"]`), saved with the project.
    pub tags: Vec<String>,
    /// Negotiated HTTP protocol version (`"HTTP/2"`, `"HTTP/1.1"`, etc.). Empty in older
    /// projects, treated as `"HTTP/1.1"`.
    pub protocol: String,
    /// Explicit Site Map eligibility tag persisted in `.forge` stores.
    ///
    /// - `Some(true)`: explicitly eligible (Proxy/Repeater, non-soft-404 crawler pages,
    ///   confirmed Route Discovery hits, or active-scanner entries linked to a confirmed finding).
    /// - `Some(false)`: explicitly excluded from the Site Map (speculative active probes,
    ///   Intruder fuzzing, or soft-404/fallback crawler pages).
    /// - `None`: unspecified (legacy `.forge` entries saved before explicit tagging), evaluated
    ///   with consistent tool/response heuristics when rebuilding the Site Map.
    pub site_map_eligible: Option<bool>,
}

impl serde::Serialize for EntryRow {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(serde::Serialize)]
        struct EntryRowWire<'a> {
            id: usize,
            tool: &'a str,
            method: &'a str,
            host: &'a str,
            path: &'a str,
            status: &'a str,
            status_code: Option<u16>,
            length: usize,
            mime: &'a str,
            url: &'a str,
            truncated: bool,
            time: u64,
            elapsed_ms: u64,
            graphql: &'a str,
            highlight: Option<usize>,
            comment: &'a str,
            tags: &'a [String],
            protocol: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            site_map_eligible: Option<bool>,
        }
        EntryRowWire {
            id: self.id,
            tool: &self.tool,
            method: &self.method,
            host: &self.host,
            path: &self.path,
            status: &self.status,
            status_code: self.status_code(),
            length: self.length,
            mime: &self.mime,
            url: &self.url,
            truncated: self.truncated,
            time: self.time,
            elapsed_ms: self.elapsed_ms,
            graphql: &self.graphql,
            highlight: self.highlight,
            comment: &self.comment,
            tags: &self.tags,
            protocol: &self.protocol,
            site_map_eligible: self.site_map_eligible,
        }
        .serialize(serializer)
    }
}

impl<'de> serde::Deserialize<'de> for EntryRow {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(serde::Deserialize)]
        struct EntryRowDe {
            id: usize,
            tool: String,
            method: String,
            host: String,
            path: String,
            #[serde(default)]
            status: String,
            #[serde(default)]
            status_code: Option<u16>,
            length: usize,
            mime: String,
            #[serde(default)]
            url: String,
            #[serde(default)]
            truncated: bool,
            #[serde(default)]
            time: u64,
            #[serde(default)]
            elapsed_ms: u64,
            #[serde(default)]
            graphql: String,
            #[serde(default)]
            highlight: Option<usize>,
            #[serde(default)]
            comment: String,
            #[serde(default)]
            tags: Vec<String>,
            #[serde(default)]
            protocol: String,
            #[serde(default)]
            site_map_eligible: Option<bool>,
        }
        let mut de = EntryRowDe::deserialize(deserializer)?;
        if de.status.trim().is_empty() {
            if let Some(code) = de.status_code {
                de.status = code.to_string();
            }
        }
        Ok(EntryRow {
            id: de.id,
            tool: de.tool,
            method: de.method,
            host: de.host,
            path: de.path,
            status: de.status,
            length: de.length,
            mime: de.mime,
            url: de.url,
            truncated: de.truncated,
            time: de.time,
            elapsed_ms: de.elapsed_ms,
            graphql: de.graphql,
            highlight: de.highlight,
            comment: de.comment,
            tags: de.tags,
            protocol: de.protocol,
            site_map_eligible: de.site_map_eligible,
        })
    }
}

/// A recorded exchange whole: its row, and the request and response themselves. It reads as
/// its row (`entry.host`, `entry.status_code()`), so whatever takes an [`EntryRow`] takes one
/// of these too.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct HttpEntry {
    /// Saved flattened, so a project file holds the same fields side by side it always has.
    #[serde(flatten)]
    pub row: EntryRow,
    /// The request as it was sent, byte for byte.
    pub request: Message,
    /// The response as it was recorded (de-chunked and decompressed), byte for byte.
    pub response: Message,
}

impl std::ops::Deref for HttpEntry {
    type Target = EntryRow;
    fn deref(&self) -> &EntryRow {
        &self.row
    }
}

impl std::ops::DerefMut for HttpEntry {
    fn deref_mut(&mut self) -> &mut EntryRow {
        &mut self.row
    }
}

/// Now, as Unix time in milliseconds (an `HttpEntry::time`).
pub fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// User-Agent of requests the app builds itself (Repeater's default, "Send to Repeater"
/// from a site map path): "ForgeProxy/<crate version>".
pub const USER_AGENT: &str = concat!("ForgeProxy/", env!("CARGO_PKG_VERSION"));

/// Recorded status of a request whose connection failed (no HTTP response at all).
pub const CONNECTION_FAILED: &str = "— (connection failed)";

impl EntryRow {
    /// Full protocol label (`"HTTP/2"`, `"HTTP/1.1"`, etc.), defaulting to `"HTTP/1.1"`.
    pub fn protocol_label(&self) -> &str {
        if self.protocol.trim().is_empty() {
            "HTTP/1.1"
        } else {
            self.protocol.trim()
        }
    }

    /// Compact protocol badge for traffic tables (`"H2"` vs `"H1.1"`).
    pub fn protocol_short(&self) -> &str {
        let p = self.protocol_label();
        if p.eq_ignore_ascii_case("http/2") || p.eq_ignore_ascii_case("h2") || p.eq_ignore_ascii_case("http/2.0") {
            "H2"
        } else if p.eq_ignore_ascii_case("http/1.0") {
            "H1.0"
        } else {
            "H1.1"
        }
    }

    /// The HTTP status code, or None when no response came back (connection or transport
    /// failure, or still pending). HTTPS tunnels count as 200: the proxy answered the
    /// CONNECT with "200 Connection established".
    pub fn status_code(&self) -> Option<u16> {
        let s = self.status.trim();
        // tunnels recorded by older versions (project files)
        if s == "Tunnel (encrypted)" {
            return Some(200);
        }
        status_code(s)
    }

    /// One-line summary of the entry's comment and tags for the Note column and CSV export.
    pub fn note_summary(&self) -> String {
        let comment = self.comment.trim();
        let tags = self.tags.join(", ");
        match (comment.is_empty(), tags.is_empty()) {
            (true, true) => String::new(),
            (false, true) => comment.to_string(),
            (true, false) => format!("[{tags}]"),
            (false, false) => format!("{comment} [{tags}]"),
        }
    }

    /// Whether the entry carries a comment or at least one tag.
    pub fn has_annotation(&self) -> bool {
        !self.comment.trim().is_empty() || !self.tags.is_empty()
    }

    /// Name of the row's highlight colour (or `"None"` when unhighlighted).
    pub fn highlight_name(&self) -> &'static str {
        self.highlight
            .and_then(crate::highlights::highlight_name)
            .unwrap_or("None")
    }

    /// Split a comma-separated tag string into trimmed, deduplicated tags (preserving order).
    pub fn parse_tags(raw: &str) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for part in raw.split(',') {
            let t = part.trim();
            if !t.is_empty() && !out.iter().any(|existing| existing.eq_ignore_ascii_case(t)) {
                out.push(t.to_string());
            }
        }
        out
    }
}

/// The code a recorded status line starts with ("404 Not Found" -> 404), or `None` when the
/// line holds no response at all (an error note, or nothing yet). Shared with Intruder, whose
/// results carry the same status strings without being history entries.
pub fn status_code(status: &str) -> Option<u16> {
    let digits: String = status.trim().chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.len() == 3 { digits.parse().ok() } else { None }
}

/// What a raw request says about itself. A request held by Intercept is recorded from this
/// after the user has had their hands on it, so the history table, the site map and the entry's
/// URL show what was really sent rather than what first arrived.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestFacts {
    pub method: String,
    /// The request target, reduced to its path and query: an absolute target
    /// (`GET http://host/p?q`, the form a browser sends a proxy) keeps only `/p?q`.
    pub path: String,
    /// The authority the request names: an absolute target's, else the Host header's. Empty
    /// when it names neither, which leaves the caller on the host it connected to.
    pub host: String,
}

/// Read a raw request's own account of itself, or `None` when its first line is not a request
/// line (no method and target). Header parsing stops at the blank line, so a Host written in
/// the body is not mistaken for the real one.
pub fn request_facts(raw: &str) -> Option<RequestFacts> {
    let head = raw.split("\r\n\r\n").next().and_then(|h| h.split("\n\n").next()).unwrap_or(raw);
    let mut lines = head.split('\n').map(|l| l.trim_end_matches('\r'));
    let mut first = lines.next()?.split_whitespace();
    let method = first.next()?.to_string();
    let target = first.next()?;
    let host_header = lines
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case("host").then(|| v.trim().to_string())
        })
        .unwrap_or_default();
    // absolute form: the target's own authority is what the request is addressed to, and it
    // wins over a Host header that disagrees with it (RFC 9112 3.2.2)
    let absolute = target
        .split_once("://")
        .filter(|(s, _)| s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("https"))
        .map(|(_, rest)| rest.split_once('/').map_or((rest, "/".to_string()), |(a, p)| (a, format!("/{p}"))));
    let (host, path) = match absolute {
        Some((authority, path)) => (authority.to_string(), path),
        None => (host_header, target.to_string()),
    };
    Some(RequestFacts { method, path, host })
}

/// An authority split into its host and port: `a.test:8080` is ("a.test", Some(8080)) and
/// `[::1]:443` is ("[::1]", Some(443)). A port is only read after the closing bracket of an
/// IPv6 literal, so `[::1]` and bare `::1` keep all of their colons.
pub fn split_authority(authority: &str) -> (&str, Option<u16>) {
    if !authority.starts_with('[') && authority.matches(':').count() > 1 {
        return (authority, None);
    }
    let after_brackets = authority.rsplit_once(']').map_or(authority, |(_, rest)| rest);
    match after_brackets.rsplit_once(':') {
        Some((_, port)) if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => {
            match port.parse::<u16>() {
                Ok(p) => (&authority[..authority.len() - port.len() - 1], Some(p)),
                Err(_) => (authority, None),
            }
        }
        _ => (authority, None),
    }
}

/// `raw` with its `Content-Length` header set to the byte length of its body. A request
/// without that header, or without a body at all, is returned unchanged: the header is
/// corrected, never added, so a request that deliberately carries none keeps none.
pub fn sync_content_length(raw: String) -> String {
    let (sep, split_idx) = match (raw.find("\r\n\r\n"), raw.find("\n\n")) {
        (Some(a), Some(b)) if a <= b => ("\r\n\r\n", a),
        (Some(_), Some(b)) => ("\n\n", b),
        (Some(a), None) => ("\r\n\r\n", a),
        (None, Some(b)) => ("\n\n", b),
        (None, None) => return raw,
    };
    let head = &raw[..split_idx];
    let body = &raw[split_idx + sep.len()..];
    let has_cl = head.lines().skip(1).any(|l| {
        l.split_once(':').is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
    });
    if !has_cl {
        return raw;
    }
    let line_sep = if sep == "\r\n\r\n" { "\r\n" } else { "\n" };
    let updated_head: Vec<String> = head
        .split('\n')
        .enumerate()
        .map(|(i, raw_line)| {
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            if i > 0 {
                if let Some((k, _)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        return format!("{}: {}", k.trim(), body.len());
                    }
                }
            }
            line.to_string()
        })
        .collect();
    format!("{}{sep}{body}", updated_head.join(line_sep))
}

/// Byte-safe equivalent of [`sync_content_length`]: updates any existing `Content-Length`
/// header to `body.len()` without converting binary body bytes to UTF-8.
pub fn sync_content_length_bytes(raw: Vec<u8>) -> Vec<u8> {
    let Some((split_idx, sep)) = find_head_body_sep(&raw) else {
        return raw;
    };
    let head_str = String::from_utf8_lossy(&raw[..split_idx]);
    let body = &raw[split_idx + sep.len()..];
    let has_cl = head_str.lines().skip(1).any(|l| {
        l.split_once(':').is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
    });
    if !has_cl {
        return raw;
    }
    let line_sep = if sep == b"\r\n\r\n" { "\r\n" } else { "\n" };
    let updated_head: Vec<String> = head_str
        .split('\n')
        .enumerate()
        .map(|(i, raw_line)| {
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            if i > 0 {
                if let Some((k, _)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        return format!("{}: {}", k.trim(), body.len());
                    }
                }
            }
            line.to_string()
        })
        .collect();
    let mut out = Vec::with_capacity(raw.len() + 16);
    out.extend_from_slice(updated_head.join(line_sep).as_bytes());
    out.extend_from_slice(sep);
    out.extend_from_slice(body);
    out
}

#[derive(Clone, Debug)]
pub struct SendResult {
    /// The status line without its version -- "404 Not Found" -- which is the form the
    /// history table, the result rows and [`status_code`] all read.
    pub status: String,
    /// The version the response named itself by, as its status line spells it ("HTTP/1.1",
    /// "HTTP/1.0"). Empty when no response came back at all.
    pub version: String,
    /// The body as text: what the checks, the matchers and the tools' text views read. A body
    /// that is not UTF-8 shows its other bytes as U+FFFD here, and keeps them in `raw_body`.
    pub body: String,
    /// The body's bytes, when they are not UTF-8 (so `body` could not hold them). `None` when
    /// `body` is the body exactly.
    pub raw_body: Option<Vec<u8>>,
    /// How long the exchange itself took, from sending to the last byte read: what a timing
    /// check measures, without any wait a resource pool put before it.
    pub elapsed: std::time::Duration,
    /// The response's header block, one `name: value` line each, as the response is recorded
    /// rather than as it arrived: see [`SendResult::raw_response`] for what that means.
    pub headers: String,
    pub length: usize,
    pub mime: String,
    /// Set when no response came back (connection, TLS or timeout failure).
    pub error: Option<String>,
}

impl SendResult {
    /// The response as one message, which is how every tool records and shows it: the status
    /// line, the header block, a blank line, then the body.
    ///
    /// It is the response as it was read rather than byte for byte as it arrived. The body
    /// has been de-chunked, and unpacked if it was compressed, so the header block is made
    /// to agree with the body that follows it: a `transfer-encoding` that framed the body in
    /// chunks is gone, since there are no chunks left to frame, and a `content-length` that
    /// counts the body as it stands is there in its place. A message that says one thing and
    /// carries another cannot be read, replayed or compared with any confidence.
    ///
    /// A failed connection has no version and no headers, and its "body" is the note
    /// [`send`] leaves in place of a response.
    pub fn raw_response(&self) -> String {
        let mut head = if self.version.is_empty() {
            self.status.clone()
        } else {
            format!("{} {}", self.version, self.status)
        };
        // the header block keeps a newline after its last line; the blank line that ends the
        // head is added here, so the body starts on the line straight after it
        let headers = self.headers.trim_end_matches('\n');
        if !headers.is_empty() {
            head.push('\n');
            head.push_str(headers);
        }
        format!("{head}\n\n{}", self.body)
    }

    /// The response as history records it: [`SendResult::raw_response`], but with the body's
    /// own bytes, so an image or a protobuf answer is kept as it came.
    pub fn recorded_response(&self) -> Message {
        match &self.raw_body {
            None => self.raw_response().into(),
            Some(bytes) => {
                let text = self.raw_response();
                let head = &text.as_bytes()[..text.len() - self.body.len()];
                [head, bytes].concat().into()
            }
        }
    }
}

/// A body read off the wire, as [`SendResult`] carries it: text, plus the bytes themselves when
/// they are not UTF-8.
fn body_text(data: Vec<u8>) -> (String, Option<Vec<u8>>) {
    match String::from_utf8(data) {
        Ok(text) => (text, None),
        Err(e) => {
            let bytes = e.into_bytes();
            (String::from_utf8_lossy(&bytes).into_owned(), Some(bytes))
        }
    }
}

/// Why a response body could not be read whole.
pub enum BodyError {
    /// The read stopped part-way (the connection closed or timed out): what had arrived.
    Partial(Vec<u8>),
    /// Nothing could be read: ureq gave up while setting the body up (see [`read_body`]).
    Lost(String),
}

/// Run a `ureq` request (`req.call()`, `req.send_string(...)`, etc.) without letting a macOS
/// teardown panic kill the calling worker thread.
///
/// ureq 2 (2.12.1, the last of its line) builds the response body reader inside `call`/`send_*`:
/// for zero-length or already-buffered short bodies it immediately resets socket timeouts before
/// returning the stream to the pool, which fails with `EINVAL` on macOS if the server has already
/// closed the socket, triggering `.expect(...)` inside ureq. Turning that panic into a transport
/// error lets callers (including [`crate::pool::ResourcePool`]) retry or report it cleanly.
pub fn call_ureq(
    call: impl FnOnce() -> Result<ureq::Response, ureq::Error>,
) -> Result<Result<ureq::Response, ureq::Error>, String> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(call))
        .map_err(|_| "the connection closed while the response was being read".to_string())
}

/// Read a ureq response's body, at most `cap` bytes. `open` is `|| response.into_reader()`.
///
/// Paired with [`call_ureq`] so that any ureq 2 panic while setting up or reading a body comes
/// back as an error instead of taking the thread down.
pub fn read_body<R: std::io::Read>(open: impl FnOnce() -> R, cap: u64) -> Result<Vec<u8>, BodyError> {
    let read = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let mut raw = Vec::new();
        let done = std::io::Read::read_to_end(&mut std::io::Read::take(open(), cap), &mut raw);
        (raw, done)
    }));
    match read {
        Ok((raw, Ok(_))) => Ok(raw),
        Ok((raw, Err(_))) => Err(BodyError::Partial(raw)),
        Err(_) => Err(BodyError::Lost("the connection closed while the response was being read".into())),
    }
}

/// Largest response body read (10 MiB, the same cap ureq's into_string uses).
pub const MAX_BODY: u64 = 10 * 1024 * 1024;

/// Most bytes any decompression may produce (32 MiB): a tiny compressed "bomb" can't make
/// the app allocate gigabytes.
pub const MAX_DECODED: u64 = 32 * 1024 * 1024;

/// Decompress `reader` into memory, refusing (None) output larger than `cap` bytes.
pub fn read_capped(reader: impl std::io::Read, cap: u64) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut out = Vec::new();
    reader.take(cap + 1).read_to_end(&mut out).ok()?;
    (out.len() as u64 <= cap).then_some(out)
}

/// Decompress a gzip, deflate, Brotli or Zstandard body; None for other encodings, a body
/// that won't decode, or one that would decompress to more than `MAX_DECODED` (the caller keeps
/// it compressed). A list of codings (`gzip, br`) is undone last-applied first.
pub fn unpack_body(encoding: &str, data: &[u8]) -> Option<Vec<u8>> {
    let codings: Vec<String> = encoding.split(',').map(|c| c.trim().to_ascii_lowercase()).filter(|c| !c.is_empty() && c != "identity").collect();
    if codings.is_empty() {
        return None;
    }
    let mut cur = data.to_vec();
    for coding in codings.iter().rev() {
        cur = unpack_body_capped(coding, &cur, MAX_DECODED)?;
    }
    Some(cur)
}

fn unpack_body_capped(encoding: &str, data: &[u8], cap: u64) -> Option<Vec<u8>> {
    match encoding {
        "gzip" | "x-gzip" => read_capped(flate2::read::GzDecoder::new(data), cap),
        // "deflate" is meant to be zlib-wrapped, but some servers send raw deflate
        "deflate" => read_capped(flate2::read::ZlibDecoder::new(data), cap)
            .or_else(|| read_capped(flate2::read::DeflateDecoder::new(data), cap)),
        "br" => read_capped(brotli_decompressor::Decompressor::new(data, 16 * 1024), cap),
        "zstd" => read_capped(ruzstd::decoding::StreamingDecoder::new(data).ok()?, cap),
        _ => None,
    }
}

/// How a tool's request is sent: its timeout, the upstream proxy and certificate checking.
#[derive(Clone, Debug, PartialEq)]
pub struct SendOptions {
    pub timeout: Duration,
    pub net: crate::upstream::NetConfig,
    /// How much of one response body is read, in bytes. Settings > Proxy > Storage and limits.
    pub max_body: u64,
}

impl Default for SendOptions {
    fn default() -> Self {
        SendOptions { timeout: Duration::from_secs(15), net: Default::default(), max_body: MAX_BODY }
    }
}

/// Extract the normalized destination hostname from a URL (`https://api.example.com:8443/v1` -> `api.example.com`).
pub fn host_from_url(url: &str) -> String {
    let (authority, _) = split_url(url.trim());
    let (host, _) = split_authority(&authority);
    host.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase()
}

/// The HTTP client for one request: HTTP/1.1 (the only version this client speaks),
/// redirects followed or not, the upstream proxy when one is on, and certificates checked
/// against Mozilla's roots or not checked at all. Err when the upstream proxy is on but
/// unusable (no address), so nothing goes out directly by mistake.
pub fn agent(follow_redirects: bool, opts: &SendOptions) -> Result<ureq::Agent, String> {
    agent_for_host(follow_redirects, opts, "")
}

/// Extract `host:port` (with default scheme port 80/443 and bracketed IPv6) from a URL
/// for port-aware host pattern matching.
fn match_target_from_url(url: &str) -> String {
    let trimmed = url.trim();
    let https = trimmed.to_ascii_lowercase().starts_with("https://");
    let (authority, _) = split_url(trimmed);
    match split_host_port_for_scheme(&authority, https) {
        Some((host, port)) => crate::upstream::authority(&host, port),
        None => authority,
    }
}

/// Like [`agent_for_host`], resolving the host and port from `url`.
pub fn agent_for_url(follow_redirects: bool, opts: &SendOptions, url: &str) -> Result<ureq::Agent, String> {
    let target = match_target_from_url(url);
    agent_for_host(follow_redirects, opts, &target)
}

/// Like [`agent`], resolving per-host upstream routing rules and mTLS client certificates for `host`.
pub fn agent_for_host(follow_redirects: bool, opts: &SendOptions, host: &str) -> Result<ureq::Agent, String> {
    let mut b = ureq::AgentBuilder::new()
        .timeout(opts.timeout)
        .redirects(if follow_redirects { 5 } else { 0 })
        .tls_config(crate::upstream::client_tls_config(opts.net.verify_tls, &opts.net.client_certs, host)?);
    let route = if host.is_empty() {
        opts.net.upstream.route()?
    } else {
        opts.net.upstream.route_for(host)?
    };
    if let Some(route) = route {
        b = b.proxy(crate::upstream::ureq_proxy(&route)?);
    }
    Ok(b.build())
}

/// Per-host pooled `ureq::Agent` cache so multi-host tools (Scanner, Discovery, Intruder) reuse
/// HTTP/1.1 connection pools and TLS sessions while still honoring per-host upstream routing
/// rules (`upstream.route_for(host)`) and per-host mTLS client certificates (`client_certs`).
pub struct HostAgentPool {
    follow_redirects: bool,
    opts: SendOptions,
    agents: std::sync::Mutex<std::collections::HashMap<String, ureq::Agent>>,
}

impl HostAgentPool {
    const MAX_HOSTS: usize = 64;

    pub fn new(follow_redirects: bool, opts: SendOptions) -> Self {
        Self {
            follow_redirects,
            opts,
            agents: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    pub fn agent_for_host(&self, host: &str) -> Result<ureq::Agent, String> {
        let key = match split_host_port(host) {
            (h, Some(p)) => {
                let bare = h.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
                if bare.contains(':') { format!("[{bare}]:{p}") } else { format!("{bare}:{p}") }
            }
            _ => host.trim().trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase(),
        };
        {
            let guard = self.agents.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(a) = guard.get(&key) {
                return Ok(a.clone());
            }
        }
        let built = agent_for_host(self.follow_redirects, &self.opts, &key)?;
        let mut guard = self.agents.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= Self::MAX_HOSTS {
            guard.clear();
        }
        guard.insert(key, built.clone());
        Ok(built)
    }

    pub fn agent_for_url(&self, url: &str) -> Result<ureq::Agent, String> {
        let target = match_target_from_url(url);
        self.agent_for_host(&target)
    }

    /// Send a request using the pooled per-host agent, applying matching platform auth.
    pub fn send(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: &str,
        unpack: bool,
    ) -> SendResult {
        match self.agent_for_url(url) {
            Ok(a) => send_with(&a, method, url, headers, body, unpack, &self.opts),
            Err(e) => SendResult::transport_error(&format!("Request not sent: {e}")),
        }
    }

    /// Send a request using the pooled per-host agent without applying platform auth
    /// (used for unauthenticated / alternate-identity access-control replays).
    pub fn send_without_auth(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: &str,
        unpack: bool,
    ) -> SendResult {
        if url.trim().contains(' ') {
            let mut opts = self.opts.clone();
            opts.net.platform_auth.clear();
            return send_raw_bytes(
                method,
                url,
                headers,
                body.as_bytes(),
                RawSendConfig {
                    follow_redirects: false,
                    unpack,
                    preserve_content_length: false,
                    cancel: None,
                },
                &opts,
            );
        }
        match self.agent_for_url(url) {
            Ok(a) => send_with_limit(&a, method, url, headers, body, unpack, self.opts.max_body),
            Err(e) => SendResult::transport_error(&format!("Request not sent: {e}")),
        }
    }
}

/// Perform a blocking HTTP request. Returns a human-readable result even on error.
/// `follow_redirects = false` matches Repeater's `follow_redirections = never`.
/// `unpack`: decompress gzip/deflate response bodies (Content-Encoding) before returning them.
pub fn send(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &str,
    follow_redirects: bool,
    unpack: bool,
    opts: &SendOptions,
) -> SendResult {
    let target = match_target_from_url(url);
    let agent = match agent_for_host(follow_redirects, opts, &target) {
        Ok(a) => a,
        Err(e) => return SendResult {
            status: "— (transport error)".into(),
            version: String::new(),
            body: format!("Request not sent: {e}"),
            raw_body: None,
            elapsed: Default::default(),
            headers: String::new(),
            length: 0,
            mime: String::new(),
            error: Some(e),
        },
    };
    send_with(&agent, method, url, headers, body, unpack, opts)
}

/// Apply a preemptive platform-auth header (`Basic`, `Bearer`, `ApiKey`) when matching.
pub(crate) fn apply_preemptive_headers<'a>(
    headers: &'a [(String, String)],
    rule: Option<&crate::auth::PlatformAuthRule>,
    owned: &'a mut Vec<(String, String)>,
) -> &'a [(String, String)] {
    let Some(rule) = rule else { return headers };
    let Some((hdr_name, hdr_val)) = crate::auth::preemptive_header_entry(rule) else { return headers };
    let has_hdr = headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(&hdr_name));
    if has_hdr && !rule.overwrite_existing {
        return headers;
    }
    owned.clear();
    if has_hdr {
        owned.extend(headers.iter().filter(|(k, _)| !k.eq_ignore_ascii_case(&hdr_name)).cloned());
    } else {
        owned.extend_from_slice(headers);
    }
    owned.push((hdr_name, hdr_val));
    owned.as_slice()
}

pub(crate) fn find_digest_challenge(headers: &str) -> Option<&str> {
    headers.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        (k.trim().eq_ignore_ascii_case("www-authenticate") && v.to_ascii_lowercase().contains("digest "))
            .then(|| v.trim())
    })
}

pub(crate) fn has_ntlm_challenge(headers: &str) -> bool {
    headers.lines().any(|l| {
        l.split_once(':')
            .is_some_and(|(k, v)| k.trim().eq_ignore_ascii_case("www-authenticate") && v.trim().to_ascii_lowercase().starts_with("ntlm"))
    })
}

/// Run an NTLMv2 Type 1 -> Type 2 -> Type 3 handshake against `url` on a fresh persistent stream.
pub(crate) fn run_ntlm_for_url_bytes(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &[u8],
    rule: &crate::auth::PlatformAuthRule,
    cfg: RawSendConfig<'_>,
    opts: &SendOptions,
) -> Option<SendResult> {
    if is_cancelled(cfg.cancel) {
        return Some(cancelled_result());
    }
    let low = url.trim().to_ascii_lowercase();
    let https = if low.starts_with("https://") {
        true
    } else if low.starts_with("http://") {
        false
    } else {
        return None;
    };
    let (authority, path) = split_url(url.trim());
    let (host, port) = split_host_port_for_scheme(&authority, https)?;
    let target = crate::upstream::authority(&host, port);
    let route = opts.net.upstream.route_for(&target).ok()?;
    let wire = request_bytes_raw(method, &path, &authority, headers, body, cfg.preserve_content_length).ok()?;
    let tcp = crate::upstream::connect_cancellable(route.as_ref(), &host, port, opts.timeout, cfg.cancel).ok()?;
    configure_stream_timeouts(&tcp, opts.timeout, cfg.cancel);
    let deadline = std::time::Instant::now() + opts.timeout;
    let is_head = method.eq_ignore_ascii_case("HEAD");
    if https {
        let config = crate::upstream::client_tls_config(opts.net.verify_tls, &opts.net.client_certs, &target).ok()?;
        let name = rustls::pki_types::ServerName::try_from(host).ok()?;
        let conn = rustls::ClientConnection::new(config, name).ok()?;
        let stream = CancellableStream::new(tcp, cfg.cancel, deadline);
        let mut tls = rustls::StreamOwned::new(conn, stream);
        exchange_ntlm(&mut tls, &wire, is_head, rule, cfg.unpack, opts)
    } else {
        let mut plain = CancellableStream::new(tcp, cfg.cancel, deadline);
        exchange_ntlm(&mut plain, &wire, is_head, rule, cfg.unpack, opts)
    }
}

/// Perform a request on an already-built [`agent`], so a caller making many requests (a scan
/// crawl) reuses one client and its connection pool rather than building a fresh client -- and
/// paying a fresh TLS handshake -- for every request. Applies matching per-host platform
/// authentication (Basic, Bearer, API Key, Digest, NTLM). Whether redirects are followed is fixed
/// when the agent is built; `unpack` decompresses gzip/deflate response bodies as [`send`] does.
pub fn send_with(
    agent: &ureq::Agent,
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &str,
    unpack: bool,
    opts: &SendOptions,
) -> SendResult {
    send_with_bytes(agent, method, url, headers, body.as_bytes(), unpack, false, opts, None)
}

/// Byte-safe counterpart to [`send_with`] that preserves binary request bodies, honors custom
/// `Content-Length` headers when `preserve_content_length` is set, and supports cooperative
/// cancellation.
#[allow(clippy::too_many_arguments)]
pub fn send_with_bytes(
    agent: &ureq::Agent,
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &[u8],
    unpack: bool,
    preserve_content_length: bool,
    opts: &SendOptions,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> SendResult {
    if is_cancelled(cancel) {
        return cancelled_result();
    }
    let has_custom_cl = preserve_content_length
        && headers.iter().any(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"));
    // When a raw-mode request target carries literal spaces, or an explicit Content-Length must
    // be preserved verbatim on the wire, bypass ureq so framing goes out untouched.
    if url.trim().contains(' ') || has_custom_cl {
        return send_raw_bytes(
            method,
            url,
            headers,
            body,
            RawSendConfig {
                follow_redirects: false,
                unpack,
                preserve_content_length,
                cancel,
            },
            opts,
        );
    }
    if opts.net.platform_auth.is_empty() {
        return send_with_limit_bytes(agent, method, url, headers, body, unpack, opts.max_body);
    }
    let (_, path) = split_url(url.trim());
    let target = match_target_from_url(url);
    let auth_rule = crate::auth::matching_auth_for(&opts.net.platform_auth, &target, &path);
    let mut owned_hdrs = Vec::new();
    let use_headers = apply_preemptive_headers(headers, auth_rule, &mut owned_hdrs);
    let res = send_with_limit_bytes(agent, method, url, use_headers, body, unpack, opts.max_body);
    if status_code(&res.status) != Some(401) || is_cancelled(cancel) {
        return res;
    }
    let Some(rule) = auth_rule else { return res };
    match rule.scheme {
        crate::auth::AuthScheme::Digest => {
            let mut cur = res;
            for attempt in 1..=2u32 {
                if is_cancelled(cancel) {
                    return cancelled_result();
                }
                let Some(ch) = find_digest_challenge(&cur.headers) else { return cur };
                if attempt == 2 && !crate::auth::digest_is_stale(ch) {
                    return cur;
                }
                let cnonce = crate::auth::random_cnonce();
                let Some(val) = crate::auth::digest_authorization(ch, method, &path, &rule.username, &rule.password, &cnonce, attempt) else {
                    return cur;
                };
                let mut retry_hdrs: Vec<(String, String)> = headers
                    .iter()
                    .filter(|(k, _)| !k.eq_ignore_ascii_case("authorization"))
                    .cloned()
                    .collect();
                retry_hdrs.push(("Authorization".into(), val));
                cur = send_with_limit_bytes(agent, method, url, &retry_hdrs, body, unpack, opts.max_body);
                if status_code(&cur.status) != Some(401) {
                    return cur;
                }
            }
            cur
        }
        crate::auth::AuthScheme::Ntlm => {
            if !has_ntlm_challenge(&res.headers) {
                return res;
            }
            let raw_cfg = RawSendConfig {
                follow_redirects: false,
                unpack,
                preserve_content_length,
                cancel,
            };
            run_ntlm_for_url_bytes(method, url, headers, body, rule, raw_cfg, opts).unwrap_or(res)
        }
        _ => res,
    }
}

pub fn send_with_limit(
    agent: &ureq::Agent,
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &str,
    unpack: bool,
    max_body: u64,
) -> SendResult {
    send_with_limit_bytes(agent, method, url, headers, body.as_bytes(), unpack, max_body)
}

pub fn send_with_limit_bytes(
    agent: &ureq::Agent,
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &[u8],
    unpack: bool,
    max_body: u64,
) -> SendResult {
    let started = std::time::Instant::now();
    let mut r = send_with_limit_untimed_bytes(agent, method, url, headers, body, unpack, max_body);
    r.elapsed = started.elapsed();
    r
}

fn send_with_limit_untimed_bytes(
    agent: &ureq::Agent,
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &[u8],
    unpack: bool,
    max_body: u64,
) -> SendResult {
    let url = url.trim();
    let has_ctrl = |s: &str| s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0);
    if has_ctrl(method) || has_ctrl(url) || method.chars().any(char::is_whitespace) {
        return SendResult::transport_error("Request line contains invalid whitespace or control characters");
    }
    if url.contains(' ') {
        return SendResult::transport_error(
            "Request URL contains literal spaces; use send_with_bytes or HostAgentPool::send_without_auth to preserve upstream and TLS options",
        );
    }
    let mut req = agent.request(method, url);
    for (k, v) in headers {
        if !k.trim().is_empty() {
            req = req.set(k.trim(), v.trim());
        }
    }
    let resp = match call_ureq(|| if body.is_empty() { req.call() } else { req.send_bytes(body) }) {
        Ok(r) => r,
        Err(note) => return SendResult::transport_error(&format!("Request failed: {note}")),
    };
    match resp {
        Ok(r) | Err(ureq::Error::Status(_, r)) => {
            let status = format!("{} {}", r.status(), r.status_text());
            let version = r.http_version().to_string();
            let mime = r.content_type().to_string();
            let encoding = r.header("content-encoding").unwrap_or("").trim().to_ascii_lowercase();
            let mut raw_headers: Vec<(String, String)> = Vec::new();
            for name in r.headers_names() {
                for v in r.all(&name) {
                    if name == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
                        continue;
                    }
                    raw_headers.push((name.clone(), v.to_string()));
                }
            }
            let mut raw = match read_body(move || r.into_reader(), max_body) {
                Ok(raw) => raw,
                Err(BodyError::Lost(note)) => return SendResult::transport_error(&format!("Request failed: {note}")),
                // a body cut short keeps what arrived, as it always has
                Err(BodyError::Partial(raw)) => raw,
            };
            let mut unpacked = false;
            if unpack {
                if let Some(plain) = unpack_body(&encoding, &raw) {
                    raw = plain;
                    unpacked = true;
                }
            }
            let length = raw.len();
            let (text, raw_body) = body_text(raw);
            let mut hdr = String::new();
            let mut has_length = false;
            for (name, v) in raw_headers {
                if unpacked && name == "content-encoding" {
                    continue;
                }
                if name == "content-length" {
                    has_length = true;
                    if unpacked {
                        hdr.push_str(&format!("content-length: {length}\n"));
                        continue;
                    }
                }
                hdr.push_str(&format!("{name}: {v}\n"));
            }
            if !has_length {
                hdr.push_str(&format!("content-length: {length}\n"));
            }
            SendResult { status, version, body: text, raw_body, elapsed: Default::default(), headers: hdr, length, mime, error: None }
        }
        Err(e) => SendResult {
            status: "— (transport error)".into(),
            version: String::new(),
            body: format!("Request failed: {e}"),
            raw_body: None,
            elapsed: Default::default(),
            headers: String::new(),
            length: 0,
            mime: String::new(),
            error: Some(e.to_string()),
        },
    }
}

impl SendResult {
    /// A result standing in for a request that never got an answer: the note goes where the
    /// body would, which is how the rest of the app already shows a failed send.
    pub(crate) fn transport_error(note: &str) -> SendResult {
        SendResult {
            status: "— (transport error)".into(),
            version: String::new(),
            body: note.to_string(),
            raw_body: None,
            elapsed: Default::default(),
            headers: String::new(),
            length: 0,
            mime: String::new(),
            error: Some(note.to_string()),
        }
    }
}

// ---- verbatim sending -----------------------------------------------------------------
//
// Everything above goes through a client that normalises as it reads: header names come back
// lowercased, because that is what makes them compare cheaply. For the scanner and the
// intruder that is the right trade -- they match on headers, they do not read them. For the
// tools a person reads with, it is not: a pane labelled Raw that quietly re-spells what the
// server sent is a pane that cannot be used as evidence, and the Proxy, which reads its bytes
// off the socket, disagreed with Repeater about the very same response.
//
// So those two read the socket themselves. The body is still joined up and unpacked -- a
// recorded message has to describe the body it carries -- but the names and their order are
// the server's own.

/// Most bytes of response head read before giving up, so a server that never ends its head
/// cannot make the client grow without bound.
const MAX_HEAD: usize = 256 * 1024;

/// How many redirects are followed before the chain is called a loop.
pub(crate) const MAX_HOPS: usize = 10;

/// Socket timeout slice used when a cooperative cancellation flag is attached, so blocked reads
/// and TLS handshakes notice cancellation promptly without busy-spinning.
const CANCEL_POLL: std::time::Duration = std::time::Duration::from_millis(100);

/// Controls for raw HTTP/1.1 and HTTP/2 sends: redirects, decompression, custom `Content-Length`
/// preservation, and cooperative cancellation.
#[derive(Clone, Copy, Debug, Default)]
pub struct RawSendConfig<'a> {
    pub follow_redirects: bool,
    pub unpack: bool,
    /// Keep an explicit `Content-Length` header verbatim instead of recomputing it from `body.len()`.
    pub preserve_content_length: bool,
    /// When set to `true`, aborts in-flight socket I/O, redirects, and auth retries promptly.
    pub cancel: Option<&'a std::sync::atomic::AtomicBool>,
}

pub(crate) fn is_cancelled(cancel: Option<&std::sync::atomic::AtomicBool>) -> bool {
    cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::SeqCst))
}

pub(crate) fn cancelled_result() -> SendResult {
    SendResult::transport_error("Cancelled")
}

pub(crate) fn configure_stream_timeouts(
    tcp: &std::net::TcpStream,
    timeout: std::time::Duration,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) {
    let slice = if cancel.is_some() { timeout.min(CANCEL_POLL) } else { timeout };
    let _ = tcp.set_read_timeout(Some(slice));
    let _ = tcp.set_write_timeout(Some(slice));
}

/// Stream adapter that enforces an overall deadline and cooperative cancellation across blocking
/// `Read` / `Write` calls (including `rustls::StreamOwned`, `BufReader`, and HTTP/2 framing).
pub(crate) struct CancellableStream<'a, S> {
    inner: S,
    cancel: Option<&'a std::sync::atomic::AtomicBool>,
    deadline: std::time::Instant,
}

impl<'a, S> CancellableStream<'a, S> {
    pub(crate) fn new(
        inner: S,
        cancel: Option<&'a std::sync::atomic::AtomicBool>,
        deadline: std::time::Instant,
    ) -> Self {
        Self { inner, cancel, deadline }
    }

    pub(crate) fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: std::io::Read> std::io::Read for CancellableStream<'_, S> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            if is_cancelled(self.cancel) {
                return Err(std::io::Error::new(std::io::ErrorKind::ConnectionAborted, "Cancelled"));
            }
            match self.inner.read(buf) {
                Ok(n) => return Ok(n),
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                    if is_cancelled(self.cancel) {
                        return Err(std::io::Error::new(std::io::ErrorKind::ConnectionAborted, "Cancelled"));
                    }
                    if std::time::Instant::now() >= self.deadline {
                        return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "Request timed out"));
                    }
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
    }
}

impl<S: std::io::Write> std::io::Write for CancellableStream<'_, S> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        loop {
            if is_cancelled(self.cancel) {
                return Err(std::io::Error::new(std::io::ErrorKind::ConnectionAborted, "Cancelled"));
            }
            match self.inner.write(buf) {
                Ok(n) => return Ok(n),
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                    if is_cancelled(self.cancel) {
                        return Err(std::io::Error::new(std::io::ErrorKind::ConnectionAborted, "Cancelled"));
                    }
                    if std::time::Instant::now() >= self.deadline {
                        return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "Request timed out"));
                    }
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if is_cancelled(self.cancel) {
            return Err(std::io::Error::new(std::io::ErrorKind::ConnectionAborted, "Cancelled"));
        }
        self.inner.flush()
    }
}

/// Outcome of evaluating one HTTP response for redirect following.
pub(crate) enum RedirectStep {
    Done(SendResult),
    Follow {
        method: String,
        url: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
}

/// Shared RFC 9110 redirect evaluation used by both raw HTTP/1.1 and HTTP/2 sends.
pub(crate) fn next_redirect_step(
    cur_method: &str,
    target: &str,
    cur_headers: &[(String, String)],
    cur_body: &[u8],
    r: SendResult,
) -> RedirectStep {
    let code = status_code(&r.status);
    let location = header_value(&r.headers, "location");
    match (code, location) {
        (Some(c @ (301 | 302 | 303 | 307 | 308)), Some(loc)) => {
            let next = absolute(target, &loc);
            let prev_origin = origin_of_url(target);
            let next_origin = origin_of_url(&next);
            if next_origin.is_none() {
                return RedirectStep::Done(SendResult::transport_error(&format!(
                    "Refused redirect to unsupported URL {next}"
                )));
            }
            let mut next_method = cur_method.to_string();
            let mut next_headers = cur_headers.to_vec();
            let mut next_body = cur_body.to_vec();
            if prev_origin != next_origin {
                next_headers.retain(|(k, _)| {
                    !k.eq_ignore_ascii_case("authorization")
                        && !k.eq_ignore_ascii_case("proxy-authorization")
                        && !k.eq_ignore_ascii_case("cookie")
                        && !k.eq_ignore_ascii_case("host")
                });
            }
            if c == 303 || ((c == 301 || c == 302) && next_method.eq_ignore_ascii_case("POST")) {
                if !next_method.eq_ignore_ascii_case("HEAD") {
                    next_method = "GET".to_string();
                }
                next_body.clear();
                next_headers.retain(|(k, _)| {
                    !k.eq_ignore_ascii_case("content-type") && !k.eq_ignore_ascii_case("content-length")
                });
            }
            RedirectStep::Follow {
                method: next_method,
                url: next,
                headers: next_headers,
                body: next_body,
            }
        }
        _ => RedirectStep::Done(r),
    }
}

/// Send one request and read the response with its header block exactly as it arrived.
///
/// Routing (direct, HTTP CONNECT or SOCKS5) and TLS are the ones the rest of the app uses;
/// only the reading is ours. `follow_redirects` walks `Location` the way a browser would, up
/// to [`MAX_HOPS`]; `unpack` decompresses a `content-encoding` the way [`send`] does.
pub fn send_raw(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &str,
    follow_redirects: bool,
    unpack: bool,
    opts: &SendOptions,
) -> SendResult {
    send_raw_bytes(
        method,
        url,
        headers,
        body.as_bytes(),
        RawSendConfig {
            follow_redirects,
            unpack,
            preserve_content_length: false,
            cancel: None,
        },
        opts,
    )
}

/// Byte-safe raw HTTP/1.1 send supporting binary request bodies, optional custom
/// `Content-Length` preservation, redirect following, platform auth, and cancellation.
pub fn send_raw_bytes(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &[u8],
    cfg: RawSendConfig<'_>,
    opts: &SendOptions,
) -> SendResult {
    let started = std::time::Instant::now();
    let mut r = send_raw_untimed_bytes(method, url, headers, body, cfg, opts);
    r.elapsed = started.elapsed();
    r
}

fn send_raw_untimed_bytes(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &[u8],
    cfg: RawSendConfig<'_>,
    opts: &SendOptions,
) -> SendResult {
    let mut target = url.to_string();
    let mut cur_method = method.to_string();
    let mut cur_headers: Vec<(String, String)> = headers.to_vec();
    let mut cur_body = body.to_vec();
    for _ in 0..=MAX_HOPS {
        if is_cancelled(cfg.cancel) {
            return cancelled_result();
        }
        let r = send_raw_once_bytes(&cur_method, &target, &cur_headers, &cur_body, cfg, opts);
        if !cfg.follow_redirects || r.error.is_some() {
            return r;
        }
        match next_redirect_step(&cur_method, &target, &cur_headers, &cur_body, r) {
            RedirectStep::Done(res) => return res,
            RedirectStep::Follow { method, url, headers, body } => {
                cur_method = method;
                target = url;
                cur_headers = headers;
                cur_body = body;
            }
        }
    }
    SendResult::transport_error(&format!("More than {MAX_HOPS} redirects from {url}"))
}

/// One hop: connect, write the request, read the whole response.
pub(crate) fn send_raw_once_bytes(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &[u8],
    cfg: RawSendConfig<'_>,
    opts: &SendOptions,
) -> SendResult {
    if is_cancelled(cfg.cancel) {
        return cancelled_result();
    }
    let low = url.trim().to_ascii_lowercase();
    let https = if low.starts_with("https://") {
        true
    } else if low.starts_with("http://") {
        false
    } else {
        return SendResult::transport_error(&format!("{url} must start with http:// or https://"));
    };
    let (authority, path) = split_url(url.trim());
    let (host, port) = match split_host_port_for_scheme(&authority, https) {
        Some(hp) => hp,
        None => return SendResult::transport_error(&format!("{url} names no host")),
    };
    let target = crate::upstream::authority(&host, port);
    let route = match opts.net.upstream.route_for(&target) {
        Ok(r) => r,
        Err(e) => return SendResult::transport_error(&e.to_string()),
    };
    let auth_rule = crate::auth::matching_auth_for(&opts.net.platform_auth, &target, &path);
    let mut hdrs_owned = Vec::new();
    let use_headers = apply_preemptive_headers(headers, auth_rule, &mut hdrs_owned);
    let wire = match request_bytes_raw(method, &path, &authority, use_headers, body, cfg.preserve_content_length) {
        Ok(w) => w,
        Err(e) => return SendResult::transport_error(&e),
    };

    let is_head = method.eq_ignore_ascii_case("HEAD");
    let run_wire = |wire_bytes: &[u8]| -> SendResult {
        if is_cancelled(cfg.cancel) {
            return cancelled_result();
        }
        let tcp = match crate::upstream::connect_cancellable(route.as_ref(), &host, port, opts.timeout, cfg.cancel) {
            Ok(t) => t,
            Err(e) if is_cancelled(cfg.cancel) || e.kind() == std::io::ErrorKind::ConnectionAborted => {
                return cancelled_result();
            }
            Err(e) => return SendResult::transport_error(&format!("Could not connect to {host}:{port}: {e}")),
        };
        configure_stream_timeouts(&tcp, opts.timeout, cfg.cancel);
        let deadline = std::time::Instant::now() + opts.timeout;
        let stream = CancellableStream::new(tcp, cfg.cancel, deadline);
        if https {
            let config = match crate::upstream::client_tls_config(opts.net.verify_tls, &opts.net.client_certs, &target) {
                Ok(c) => c,
                Err(e) => return SendResult::transport_error(&e),
            };
            let name = match rustls::pki_types::ServerName::try_from(host.clone()) {
                Ok(n) => n,
                Err(_) => return SendResult::transport_error(&format!("{host} is not a valid server name")),
            };
            let conn = match rustls::ClientConnection::new(config, name) {
                Ok(c) => c,
                Err(e) => return SendResult::transport_error(&format!("TLS to {host}:{port} failed: {e}")),
            };
            let mut tls = rustls::StreamOwned::new(conn, stream);
            exchange(&mut tls, wire_bytes, is_head, cfg.unpack, cfg.cancel, opts)
        } else {
            let mut plain = stream;
            exchange(&mut plain, wire_bytes, is_head, cfg.unpack, cfg.cancel, opts)
        }
    };

    let first_res = run_wire(&wire);
    handle_raw_401_retry(first_res, &wire, method, &path, &host, port, https, route.as_ref(), auth_rule, is_head, cfg, opts, &run_wire)
}

/// Complete an HTTP/1.1 request/response exchange on an already-handshaked TLS connection
/// (used when `HttpVersion::Auto` negotiated `http/1.1` over ALPN, avoiding a second handshake).
#[allow(clippy::too_many_arguments)]
pub(crate) fn finish_h1_on_tls_stream(
    conn: rustls::ClientConnection,
    tcp: std::net::TcpStream,
    deadline: std::time::Instant,
    method: &str,
    authority: &str,
    host: &str,
    port: u16,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
    route: Option<&crate::upstream::Route>,
    cfg: RawSendConfig<'_>,
    opts: &SendOptions,
) -> SendResult {
    if is_cancelled(cfg.cancel) {
        return cancelled_result();
    }
    let target = crate::upstream::authority(host, port);
    let auth_rule = crate::auth::matching_auth_for(&opts.net.platform_auth, &target, path);
    let mut hdrs_owned = Vec::new();
    let use_headers = apply_preemptive_headers(headers, auth_rule, &mut hdrs_owned);
    let wire = match request_bytes_raw(method, path, authority, use_headers, body, cfg.preserve_content_length) {
        Ok(w) => w,
        Err(e) => return SendResult::transport_error(&e),
    };
    let is_head = method.eq_ignore_ascii_case("HEAD");
    configure_stream_timeouts(&tcp, opts.timeout, cfg.cancel);
    let stream = CancellableStream::new(tcp, cfg.cancel, deadline);
    let mut tls = rustls::StreamOwned::new(conn, stream);
    let first_res = exchange(&mut tls, &wire, is_head, cfg.unpack, cfg.cancel, opts);

    let run_retry = |wire_bytes: &[u8]| -> SendResult {
        if is_cancelled(cfg.cancel) {
            return cancelled_result();
        }
        let tcp = match crate::upstream::connect_cancellable(route, host, port, opts.timeout, cfg.cancel) {
            Ok(t) => t,
            Err(e) if is_cancelled(cfg.cancel) || e.kind() == std::io::ErrorKind::ConnectionAborted => {
                return cancelled_result();
            }
            Err(e) => return SendResult::transport_error(&format!("Could not connect to {host}:{port}: {e}")),
        };
        configure_stream_timeouts(&tcp, opts.timeout, cfg.cancel);
        let retry_deadline = std::time::Instant::now() + opts.timeout;
        let stream = CancellableStream::new(tcp, cfg.cancel, retry_deadline);
        let config = match crate::upstream::client_tls_config(opts.net.verify_tls, &opts.net.client_certs, &target) {
            Ok(c) => c,
            Err(e) => return SendResult::transport_error(&e),
        };
        let name = match rustls::pki_types::ServerName::try_from(host.to_string()) {
            Ok(n) => n,
            Err(_) => return SendResult::transport_error(&format!("{host} is not a valid server name")),
        };
        let conn = match rustls::ClientConnection::new(config, name) {
            Ok(c) => c,
            Err(e) => return SendResult::transport_error(&format!("TLS to {host}:{port} failed: {e}")),
        };
        let mut tls = rustls::StreamOwned::new(conn, stream);
        exchange(&mut tls, wire_bytes, is_head, cfg.unpack, cfg.cancel, opts)
    };
    handle_raw_401_retry(first_res, &wire, method, path, host, port, true, route, auth_rule, is_head, cfg, opts, &run_retry)
}

#[allow(clippy::too_many_arguments)]
fn handle_raw_401_retry(
    first_res: SendResult,
    wire: &[u8],
    method: &str,
    path: &str,
    host: &str,
    port: u16,
    https: bool,
    route: Option<&crate::upstream::Route>,
    auth_rule: Option<&crate::auth::PlatformAuthRule>,
    is_head: bool,
    cfg: RawSendConfig<'_>,
    opts: &SendOptions,
    run_wire: &dyn Fn(&[u8]) -> SendResult,
) -> SendResult {
    if status_code(&first_res.status) != Some(401) || is_cancelled(cfg.cancel) {
        return first_res;
    }
    let Some(rule) = auth_rule else { return first_res };
    match rule.scheme {
        crate::auth::AuthScheme::Digest => {
            let mut cur = first_res;
            for attempt in 1..=2u32 {
                if is_cancelled(cfg.cancel) {
                    return cancelled_result();
                }
                let Some(ch) = find_digest_challenge(&cur.headers) else { return cur };
                if attempt == 2 && !crate::auth::digest_is_stale(ch) {
                    return cur;
                }
                let cnonce = crate::auth::random_cnonce();
                let Some(val) = crate::auth::digest_authorization(ch, method, path, &rule.username, &rule.password, &cnonce, attempt) else {
                    return cur;
                };
                let Some(retry_wire) = crate::auth::set_wire_header(wire, "Authorization", &val, false) else {
                    return cur;
                };
                cur = run_wire(&retry_wire);
                if status_code(&cur.status) != Some(401) {
                    return cur;
                }
            }
            cur
        }
        crate::auth::AuthScheme::Ntlm => {
            if !has_ntlm_challenge(&first_res.headers) {
                return first_res;
            }
            let tcp = match crate::upstream::connect_cancellable(route, host, port, opts.timeout, cfg.cancel) {
                Ok(t) => t,
                Err(_) if is_cancelled(cfg.cancel) => return cancelled_result(),
                Err(_) => return first_res,
            };
            configure_stream_timeouts(&tcp, opts.timeout, cfg.cancel);
            let deadline = std::time::Instant::now() + opts.timeout;
            let stream = CancellableStream::new(tcp, cfg.cancel, deadline);
            if https {
                let target = crate::upstream::authority(host, port);
                let Ok(config) = crate::upstream::client_tls_config(opts.net.verify_tls, &opts.net.client_certs, &target) else { return first_res };
                let Ok(name) = rustls::pki_types::ServerName::try_from(host.to_string()) else { return first_res };
                let Ok(conn) = rustls::ClientConnection::new(config, name) else { return first_res };
                let mut tls = rustls::StreamOwned::new(conn, stream);
                exchange_ntlm(&mut tls, wire, is_head, rule, cfg.unpack, opts).unwrap_or(first_res)
            } else {
                let mut plain = stream;
                exchange_ntlm(&mut plain, wire, is_head, rule, cfg.unpack, opts).unwrap_or(first_res)
            }
        }
        _ => first_res,
    }
}

/// Complete an NTLMv2 Type 1 -> 401 Type 2 -> Type 3 handshake on one persistent stream.
fn exchange_ntlm(
    s: &mut (impl std::io::Read + std::io::Write),
    wire: &[u8],
    is_head: bool,
    rule: &crate::auth::PlatformAuthRule,
    unpack: bool,
    opts: &SendOptions,
) -> Option<SendResult> {
    let t1 = crate::auth::set_wire_header(wire, "Connection", "keep-alive", false)?;
    let t1 = crate::auth::set_wire_header(&t1, "Authorization", &crate::auth::ntlm_type1(), false)?;
    std::io::Write::write_all(s, &t1).and_then(|()| std::io::Write::flush(s)).ok()?;
    let mut reader = std::io::BufReader::new(&mut *s);
    let head = read_head_bytes(&mut reader).ok()?;
    // Drain the 401 Type 2 challenge body (Content-Length OR chunked) so the stream stays aligned.
    let _ = read_framed_body(&mut reader, &head, is_head, opts.max_body);
    drop(reader);
    let ch = head.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        (k.trim().eq_ignore_ascii_case("www-authenticate") && v.trim().to_ascii_lowercase().starts_with("ntlm"))
            .then(|| v.trim())
    })?;
    let (cc, ft) = crate::auth::ntlm_now();
    let t3_hdr = crate::auth::ntlm_type3(ch, &rule.username, &rule.password, &rule.domain, crate::auth::ntlm_workstation(rule), cc, ft)?;
    let t3 = crate::auth::set_wire_header(wire, "Authorization", &t3_hdr, false)?;
    Some(exchange(s, &t3, is_head, unpack, None, opts))
}

/// Write the request and read the answer off one stream, honoring RFC 9112 §6.3 response framing
/// (`HEAD`/1xx/204/304 bodyless responses, `Transfer-Encoding: chunked`, and `Content-Length`) so
/// keep-alive servers that ignore `Connection: close` do not stall until the read timeout.
fn exchange(
    s: &mut (impl std::io::Read + std::io::Write),
    wire: &[u8],
    is_head: bool,
    unpack: bool,
    cancel: Option<&std::sync::atomic::AtomicBool>,
    opts: &SendOptions,
) -> SendResult {
    if is_cancelled(cancel) {
        return cancelled_result();
    }
    if let Err(e) = std::io::Write::write_all(s, wire).and_then(|()| std::io::Write::flush(s)) {
        if is_cancelled(cancel) || e.kind() == std::io::ErrorKind::ConnectionAborted {
            return cancelled_result();
        }
        return SendResult::transport_error(&format!("Could not send the request: {e}"));
    }
    let mut reader = std::io::BufReader::new(s);
    // interim heads (100 Continue, 103 Early Hints) come before the real response: skip them
    let head = loop {
        if is_cancelled(cancel) {
            return cancelled_result();
        }
        let head = match read_head_bytes(&mut reader) {
            Ok(h) => h,
            Err(_) if is_cancelled(cancel) => return cancelled_result(),
            Err(e) => return SendResult::transport_error(&e),
        };
        let code = head.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("");
        if !(code.len() == 3 && code.starts_with('1') && code != "101") {
            break head;
        }
    };
    let (raw, already_dechunked) = read_framed_body(&mut reader, &head, is_head, opts.max_body);
    if is_cancelled(cancel) {
        return cancelled_result();
    }
    parse_raw_response(&head, raw, already_dechunked, is_head, unpack)
}

/// Read an HTTP/1.1 response body according to `head`'s framing, returning `(body, dechunked)`.
fn read_framed_body(
    reader: &mut impl std::io::BufRead,
    head: &str,
    is_head_req: bool,
    max_body: u64,
) -> (Vec<u8>, bool) {
    use std::io::Read;
    let code: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    if is_head_req || (100..200).contains(&code) || code == 204 || code == 304 {
        return (Vec::new(), false);
    }
    let is_chunked = head.lines().skip(1).any(|l| {
        l.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.split(',').any(|t| t.trim().eq_ignore_ascii_case("chunked"))
        })
    });
    if is_chunked {
        return (read_chunked_stream(reader, max_body), true);
    }
    let content_length = head.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<u64>().ok()).flatten()
    });
    if let Some(cl) = content_length {
        let target = cl.min(max_body) as usize;
        let mut out = Vec::with_capacity(target.min(64 * 1024));
        let mut buf = [0u8; 16 * 1024];
        while out.len() < target {
            let want = (target - out.len()).min(buf.len());
            match reader.read(&mut buf[..want]) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        return (out, false);
    }
    let mut raw = Vec::new();
    let _ = reader.by_ref().take(max_body).read_to_end(&mut raw);
    (raw, false)
}

/// Read an HTTP/1.1 `Transfer-Encoding: chunked` body directly from a buffered stream, stopping
/// immediately at the terminating zero-length chunk and trailer blank line (never waiting for EOF).
fn read_chunked_stream(reader: &mut impl std::io::BufRead, max_body: u64) -> Vec<u8> {
    use std::io::{BufRead, Read};
    const MAX_LINE: u64 = 64 * 1024;
    const MAX_TRAILERS: usize = 128;
    let mut out = Vec::new();
    let mut scratch = [0u8; 16 * 1024];
    loop {
        let mut line = Vec::new();
        let Ok(n) = reader.by_ref().take(MAX_LINE + 1).read_until(b'\n', &mut line) else { break };
        if n == 0 || line.len() as u64 > MAX_LINE {
            break;
        }
        let text = String::from_utf8_lossy(&line);
        let size_str = text.split(';').next().unwrap_or("").trim();
        let Ok(size) = u64::from_str_radix(size_str, 16) else { break };
        if size == 0 {
            for _ in 0..MAX_TRAILERS {
                let mut t = Vec::new();
                let Ok(tn) = reader.by_ref().take(MAX_LINE + 1).read_until(b'\n', &mut t) else { break };
                if tn == 0 || t == b"\r\n" || t == b"\n" {
                    break;
                }
            }
            break;
        }
        let mut rem = size;
        while rem > 0 {
            let want = (rem as usize).min(scratch.len());
            match reader.read(&mut scratch[..want]) {
                Ok(0) => return out,
                Ok(got) => {
                    let room = (max_body as usize).saturating_sub(out.len());
                    if room > 0 {
                        out.extend_from_slice(&scratch[..got.min(room)]);
                    }
                    rem -= got as u64;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return out,
            }
        }
        // Consume the trailing CRLF (or LF) terminating the chunk data.
        let mut crlf = Vec::new();
        let _ = reader.by_ref().take(2).read_until(b'\n', &mut crlf);
    }
    out
}

/// Read up to and including the blank line that ends the head.
fn read_head_bytes(r: &mut impl std::io::BufRead) -> Result<String, String> {
    use std::io::Read;
    let mut head = Vec::new();
    loop {
        let remaining = (MAX_HEAD + 1).saturating_sub(head.len());
        if remaining == 0 {
            return Err("The response head is longer than this client will read".into());
        }
        let mut line = Vec::new();
        let n = std::io::BufRead::read_until(&mut r.by_ref().take(remaining as u64), b'\n', &mut line)
            .map_err(|e| format!("No response: {e}"))?;
        if n == 0 {
            return if head.is_empty() { Err("No response: the connection closed".into()) } else { Ok(String::from_utf8_lossy(&head).into_owned()) };
        }
        let blank = line == b"\r\n" || line == b"\n";
        head.extend_from_slice(&line);
        if head.len() > MAX_HEAD {
            return Err("The response head is longer than this client will read".into());
        }
        if blank {
            return Ok(String::from_utf8_lossy(&head).into_owned());
        }
    }
}

/// Turn a verbatim head and the bytes after it into a [`SendResult`], keeping the header names
/// as they were written.
fn parse_raw_response(head: &str, raw: Vec<u8>, already_dechunked: bool, is_head_req: bool, unpack: bool) -> SendResult {
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("").trim_end();
    let (version, status) = match status_line.split_once(' ') {
        Some((v, rest)) if v.starts_with("HTTP/") => (v.to_string(), rest.trim().to_string()),
        _ => (String::new(), status_line.to_string()),
    };
    let code = status_code(&status).unwrap_or(0);
    let bodyless = is_head_req || (100..200).contains(&code) || code == 204 || code == 304;

    let mut kept: Vec<(String, String)> = Vec::new();
    let mut chunked = false;
    let mut encoding = String::new();
    for line in lines {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else { continue };
        let (name, value) = (name.trim_end(), value.trim());
        let lower = name.to_ascii_lowercase();
        if lower == "transfer-encoding" && value.to_ascii_lowercase().contains("chunked") {
            chunked = true;
            // the chunks are joined below, so the framing no longer describes the body
            continue;
        }
        if lower == "content-encoding" {
            encoding = value.to_ascii_lowercase();
        }
        kept.push((name.to_string(), value.to_string()));
    }

    let mut data = if chunked && !already_dechunked { dechunk(&raw) } else { raw };
    let mut unpacked = false;
    if unpack && !bodyless {
        if let Some(plain) = unpack_body(&encoding, &data) {
            data = plain;
            unpacked = true;
        }
    }
    let body_len = data.len();
    let (text, raw_body) = body_text(data);
    let mime = kept
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.split(';').next().unwrap_or("").trim().to_string())
        .unwrap_or_default();

    // the length has to describe the body that is actually carried, so it is rewritten when the
    // body was joined up or unpacked, and added when the response never gave one (unless bodyless)
    let mut headers = String::new();
    let mut wrote_length = false;
    for (name, value) in &kept {
        if unpacked && name.eq_ignore_ascii_case("content-encoding") {
            continue;
        }
        if name.eq_ignore_ascii_case("content-length") {
            if bodyless && !unpacked && !chunked {
                headers.push_str(&format!("{name}: {value}\n"));
            } else {
                headers.push_str(&format!("{name}: {body_len}\n"));
            }
            wrote_length = true;
        } else {
            headers.push_str(&format!("{name}: {value}\n"));
        }
    }
    if !wrote_length && !bodyless {
        headers.push_str(&format!("Content-Length: {body_len}\n"));
    }
    SendResult { status, version, body: text, raw_body, elapsed: Default::default(), headers, length: body_len, mime, error: None }
}

/// Join a chunked body. A malformed chunk ends the body where it stops, which is what a
/// reader gets to see anyway.
pub fn dechunk(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < raw.len() {
        let Some(nl) = raw[i..].iter().position(|&b| b == b'\n') else { break };
        let line = String::from_utf8_lossy(&raw[i..i + nl]);
        let size_text = line.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_text, 16) else { break };
        i += nl + 1;
        if size == 0 {
            break;
        }
        let end = i.saturating_add(size).min(raw.len());
        out.extend_from_slice(&raw[i..end]);
        i = end;
        // step over the CRLF that closes the chunk
        while i < raw.len() && (raw[i] == b'\r' || raw[i] == b'\n') {
            i += 1;
        }
    }
    out
}

/// The request as bytes, with the headers the caller gave and the ones a one-shot exchange
/// needs: a Host when none was given, and a close so the read ends at the response.
/// When `preserve_content_length` is true and `headers` includes an explicit `Content-Length`,
/// that header is sent verbatim (supporting mismatched-length framing tests).
pub fn request_bytes_raw(
    method: &str,
    path: &str,
    authority: &str,
    headers: &[(String, String)],
    body: &[u8],
    preserve_content_length: bool,
) -> Result<Vec<u8>, String> {
    let has_crlf = |s: &str| s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0);
    if has_crlf(method) || has_crlf(path) || has_crlf(authority) || method.chars().any(char::is_whitespace) || authority.chars().any(char::is_whitespace) {
        return Err("Request line contains invalid whitespace or control characters".into());
    }
    let mut out = format!("{method} {path} HTTP/1.1\r\n");
    let named = |n: &str| headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(n));
    if !named("host") {
        out.push_str(&format!("Host: {authority}\r\n"));
    }
    let mut emitted_cl = false;
    let has_te = named("transfer-encoding");
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("connection") {
            continue;
        }
        if k.eq_ignore_ascii_case("content-length") {
            if !preserve_content_length {
                continue;
            }
            emitted_cl = true;
        }
        if has_crlf(k) || has_crlf(v) {
            return Err(format!("Header {k:?} contains invalid line-break characters"));
        }
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() && !emitted_cl && !has_te {
        out.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    out.push_str("Connection: close\r\n\r\n");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(body);
    Ok(bytes)
}

/// "example.test:8080" split into its host and port, filling in the scheme's default.
fn split_host_port_for_scheme(authority: &str, https: bool) -> Option<(String, u16)> {
    let default = if https { 443 } else { 80 };
    if let Some(rest) = authority.strip_prefix('[') {
        let (h, tail) = rest.split_once(']')?;
        let port = tail.strip_prefix(':').map_or(Some(default), |p| p.parse().ok())?;
        return Some((h.to_string(), port));
    }
    match authority.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() => Some((h.to_string(), p.parse().ok()?)),
        _ if !authority.is_empty() => Some((authority.to_string(), default)),
        _ => None,
    }
}

/// One header's value out of a recorded block, matched without regard to case.
fn header_value(headers: &str, name: &str) -> Option<String> {
    headers.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim().trim_end_matches('\r').to_string())
    })
}

/// A `Location` resolved against the URL it came from.
fn absolute(base: &str, location: &str) -> String {
    let location = location.trim();
    if let Some(i) = location.find("://") {
        let scheme = &location[..i];
        if !scheme.is_empty() && scheme.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')) {
            return location.to_string();
        }
    }
    let scheme_end = base.find("://").map(|i| i + 3).unwrap_or(0);
    let base_no_q = base.split(['?', '#']).next().unwrap_or(base);
    let origin_end = base_no_q[scheme_end..].find('/').map_or(base_no_q.len(), |i| i + scheme_end);
    let origin = &base_no_q[..origin_end];
    if let Some(rest) = location.strip_prefix("//") {
        return format!("{}{}", &base[..scheme_end], rest);
    }
    if location.starts_with('/') {
        return format!("{origin}{location}");
    }
    match base_no_q.rfind('/') {
        Some(i) if i >= origin_end => format!("{}{location}", &base_no_q[..=i]),
        _ => format!("{origin}/{location}"),
    }
}

/// Split a URL into (host, path) for the history table.
pub fn split_url(url: &str) -> (String, String) {
    let rest = url.split("://").nth(1).unwrap_or(url);
    match rest.find('/') {
        Some(i) => (rest[..i].to_string(), rest[i..].to_string()),
        None => (rest.to_string(), "/".to_string()),
    }
}

pub const DEFAULT_REP_URL: &str = "https://example.com/";
pub const DEFAULT_REP_REQUEST: &str = concat!(
    "GET / HTTP/1.1\nHost: example.com\nUser-Agent: ForgeProxy/",
    env!("CARGO_PKG_VERSION"),
    "\nAccept: */*\nConnection: close\n\n"
);

/// A URL's origin for comparison: (scheme, host, port). The host is lower-cased with any
/// `user:pass@` removed and the port filled in from the scheme; None for anything that isn't
/// an absolute http(s) URL with a host.
pub fn origin_of_url(url: &str) -> Option<(String, String, u16)> {
    let (scheme, rest) = url.trim().split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let default = match scheme.as_str() {
        "http" => 80,
        "https" => 443,
        _ => return None,
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let hostport = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let (host, port) = if let Some(v6) = hostport.strip_prefix('[') {
        let (h, tail) = v6.split_once(']')?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None if tail.is_empty() => default,
            None => return None,
        };
        (h.to_ascii_lowercase(), port)
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) => (
                h.to_ascii_lowercase(),
                if p.is_empty() {
                    default
                } else {
                    p.parse().ok()?
                },
            ),
            None => (hostport.to_ascii_lowercase(), default),
        }
    };
    let host = host.trim_end_matches('.').to_string();
    (!host.is_empty()).then_some((scheme, host, port))
}

pub fn origin_of(url: &str) -> String {
    let scheme_end = url.find("://").map(|i| i + 3).unwrap_or(0);
    match url[scheme_end..].find('/') {
        Some(i) => url[..scheme_end + i].to_string(),
        None => url.trim_end_matches('/').to_string(),
    }
}

/// An absolute URL split into (scheme, authority, path-and-query). The path defaults to "/",
/// a missing scheme comes back empty and any #fragment is dropped.
pub fn url_parts(url: &str) -> (String, String, String) {
    let url = url.trim();
    let url = url.split('#').next().unwrap_or(url);
    let (scheme, rest) = match url.find("://") {
        Some(i) => (url[..i].to_ascii_lowercase(), &url[i + 3..]),
        None => (String::new(), url),
    };
    let cut = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(cut);
    let path = if path.is_empty() {
        "/".to_string()
    } else if path.starts_with('?') {
        format!("/{path}")
    } else {
        path.to_string()
    };
    (scheme, authority.to_string(), path)
}

/// Index of each header line of a raw request (between the request line and the blank line).
fn header_lines(lines: &[&str]) -> std::ops::Range<usize> {
    let end = lines
        .iter()
        .skip(1)
        .position(|l| l.trim().is_empty())
        .map(|i| i + 1)
        .unwrap_or(lines.len());
    1.min(end)..end
}

/// Value of the request's Host header, if it has a non-empty one.
pub fn host_header(raw: &str) -> Option<String> {
    let lines: Vec<&str> = raw.split('\n').collect();
    lines[header_lines(&lines)].iter().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        (k.trim().eq_ignore_ascii_case("host") && !v.trim().is_empty())
            .then(|| v.trim().to_string())
    })
}

/// What the Host header should say for an origin: the authority, less the port when it is the
/// default for the scheme (RFC 9110 7.2).
pub fn host_header_value(scheme: &str, authority: &str) -> String {
    let (host, port) = split_host_port(authority);
    match port {
        Some("80") if scheme.eq_ignore_ascii_case("http") => host.to_string(),
        Some("443") if scheme.eq_ignore_ascii_case("https") => host.to_string(),
        _ => authority.trim().to_string(),
    }
}

/// Set the Host header (replacing the first one, or adding it after the request line).
pub fn set_host_header(raw: &str, authority: &str) -> String {
    let mut lines: Vec<String> = raw.split('\n').map(String::from).collect();
    let refs: Vec<&str> = lines.iter().map(|l| l.as_str()).collect();
    let range = header_lines(&refs);
    let found = range.clone().find(|&i| {
        lines[i]
            .split_once(':')
            .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("host"))
    });
    match found {
        Some(i) => {
            let cr = if lines[i].ends_with('\r') { "\r" } else { "" };
            lines[i] = format!("Host: {authority}{cr}");
        }
        None if !lines.is_empty() => {
            let cr = if lines[0].ends_with('\r') { "\r" } else { "" };
            lines.insert(1, format!("Host: {authority}{cr}"));
        }
        None => {}
    }
    lines.join("\n")
}

/// Parse an HTTP request line (`METHOD TARGET [HTTP/x.y]`) without truncating `TARGET`
/// when it contains unencoded whitespace (for example, a raw-mode payload in a query string).
fn parse_request_line(first: &str) -> (&str, Option<&str>, Option<&str>) {
    let line = first.trim_end_matches('\r').trim_start();
    if line.is_empty() {
        return ("", None, None);
    }
    let Some((method, rest)) = line.split_once(char::is_whitespace) else {
        return (line, None, None);
    };
    let rest = rest.trim_start();
    if rest.is_empty() {
        return (method, None, None);
    }
    if let Some((target, version)) = rest.rsplit_once(char::is_whitespace) {
        if version.starts_with("HTTP/") {
            let target = target.trim_end();
            return (method, (!target.is_empty()).then_some(target), Some(version));
        }
    }
    (method, Some(rest.trim_end()), None)
}

/// The request-line target ("/path?query", or an absolute URL), if the line has one.
pub fn request_target(raw: &str) -> Option<String> {
    parse_request_line(raw.lines().next()?).1.map(String::from)
}

/// The request line's method ("GET"), if it has one.
pub fn request_method(raw: &str) -> Option<String> {
    raw.lines().next()?.split_whitespace().next().map(String::from)
}

/// Replace the request-line method, keeping the target, version and everything else.
pub fn set_request_method(raw: &str, method: &str) -> String {
    let (first, rest) = match raw.split_once('\n') {
        Some((f, r)) => (f, Some(r)),
        None => (raw, None),
    };
    let cr = if first.ends_with('\r') { "\r" } else { "" };
    let line = first.trim_end_matches('\r');
    let after = line
        .trim_start()
        .split_once(char::is_whitespace)
        .map(|(_, a)| a)
        .unwrap_or("");
    let line = if after.is_empty() {
        method.to_string()
    } else {
        format!("{method} {after}")
    };
    match rest {
        Some(r) => format!("{line}{cr}\n{r}"),
        None => format!("{line}{cr}"),
    }
}

/// Replace the request-line target, keeping the method and HTTP version.
pub fn set_request_target(raw: &str, target: &str) -> String {
    let (first, rest) = match raw.split_once('\n') {
        Some((f, r)) => (f, Some(r)),
        None => (raw, None),
    };
    let cr = if first.ends_with('\r') { "\r" } else { "" };
    let (method, existing_target, version) = parse_request_line(first);
    if method.is_empty() || existing_target.is_none() {
        return raw.to_string();
    }
    let line = match version {
        Some(ver) => format!("{method} {target} {ver}"),
        None => format!("{method} {target}"),
    };
    match rest {
        Some(r) => format!("{line}{cr}\n{r}"),
        None => format!("{line}{cr}"),
    }
}

/// Where a Repeater request goes: the address bar's scheme and authority, and the path from
/// the request line (an absolute-form request line wins outright).
pub fn repeater_target(raw: &str, url: &str) -> String {
    let (bar_scheme, bar_authority, bar_path) = url_parts(url);
    let target = request_target(raw).unwrap_or_default();
    if target.starts_with("http://") || target.starts_with("https://") {
        let (s, a, p) = url_parts(&target);
        return format!("{s}://{a}{p}");
    }
    let path = if target.starts_with('/') {
        target
    } else {
        bar_path
    };
    let bar_names_a_host = !bar_authority.is_empty() && url.trim() != DEFAULT_REP_URL;
    if bar_names_a_host && !bar_scheme.is_empty() {
        return format!("{bar_scheme}://{bar_authority}{path}");
    }
    let authority = host_header(raw).unwrap_or(bar_authority);
    let scheme = match authority.rsplit_once(':').map(|(_, port)| port) {
        Some("443") => "https".to_string(),
        Some("80") => "http".to_string(),
        _ if !bar_scheme.is_empty() => bar_scheme,
        _ => "http".to_string(),
    };
    format!("{scheme}://{authority}{path}")
}

/// Find the earliest blank-line separator (`\r\n\r\n`, `\n\n`, `\r\n\n`, or `\n\r\n`) in raw
/// HTTP bytes, returning `(offset, separator_slice)`.
pub fn find_head_body_sep(raw: &[u8]) -> Option<(usize, &'static [u8])> {
    let find_pat = |pat: &'static [u8]| -> Option<(usize, &'static [u8])> {
        raw.windows(pat.len()).position(|w| w == pat).map(|i| (i, pat))
    };
    [
        find_pat(b"\r\n\r\n"),
        find_pat(b"\n\n"),
        find_pat(b"\r\n\n"),
        find_pat(b"\n\r\n"),
    ]
    .into_iter()
    .flatten()
    .min_by_key(|(i, _)| *i)
}

/// Byte-safe equivalent of [`split_head_body`] that preserves arbitrary binary body bytes.
pub fn split_head_body_bytes(raw: &[u8]) -> (&[u8], &[u8]) {
    match find_head_body_sep(raw) {
        Some((i, sep)) => (&raw[..i], &raw[i + sep.len()..]),
        None => (raw, &[]),
    }
}

/// Split a raw HTTP request into `(head, body)` at the earliest blank line (`\r\n\r\n`, `\n\n`,
/// `\r\n\n`, or `\n\r\n`), so both LF-edited and CRLF-framed requests keep their bodies intact.
pub fn split_head_body(raw: &str) -> (&str, &str) {
    let candidates = [
        raw.find("\r\n\r\n").map(|i| (i, 4)),
        raw.find("\n\n").map(|i| (i, 2)),
        raw.find("\r\n\n").map(|i| (i, 3)),
        raw.find("\n\r\n").map(|i| (i, 3)),
    ];
    match candidates.into_iter().flatten().min_by_key(|(i, _)| *i) {
        Some((i, sep_len)) => (&raw[..i], &raw[i + sep_len..]),
        None => (raw, ""),
    }
}

/// Parsed raw HTTP request that preserves binary body bytes and records explicit framing headers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawRequestParts {
    pub method: String,
    pub path: String,
    /// Headers in order, excluding `Host` and `Content-Length` (which are exposed separately so
    /// callers can opt in to preserving them explicitly).
    pub headers: Vec<(String, String)>,
    /// All headers in original wire order, including `Host` and `Content-Length`.
    pub all_headers: Vec<(String, String)>,
    pub host: Option<String>,
    pub content_length: Option<String>,
    pub body: Vec<u8>,
}

/// Parse raw HTTP request bytes without corrupting binary bodies or stripping explicit framing.
pub fn parse_raw_request_bytes(raw: &[u8]) -> RawRequestParts {
    let (head_bytes, body_bytes) = split_head_body_bytes(raw);
    let head = String::from_utf8_lossy(head_bytes);
    let mut lines = head.lines().map(|l| l.trim_end_matches('\r'));
    let first = lines.next().unwrap_or("GET / HTTP/1.1");
    let (m, p, _) = parse_request_line(first);
    let method = if m.is_empty() { "GET" } else { m }.to_string();
    let path = p.unwrap_or("/").to_string();
    let mut headers = Vec::new();
    let mut all_headers = Vec::new();
    let mut host = None;
    let mut content_length = None;
    for line in lines {
        let Some((k, v)) = line.split_once(':') else { continue };
        let k = k.trim().to_string();
        let v = v.trim().to_string();
        if k.eq_ignore_ascii_case("host") {
            if host.is_none() && !v.is_empty() {
                host = Some(v.clone());
            }
            all_headers.push((k, v));
            continue;
        }
        if k.eq_ignore_ascii_case("content-length") {
            if content_length.is_none() && !v.is_empty() {
                content_length = Some(v.clone());
            }
            all_headers.push((k, v));
            continue;
        }
        all_headers.push((k.clone(), v.clone()));
        headers.push((k, v));
    }
    RawRequestParts {
        method,
        path,
        headers,
        all_headers,
        host,
        content_length,
        body: body_bytes.to_vec(),
    }
}

pub fn parse_raw_request(raw: &str) -> (String, String, Vec<(String, String)>, String) {
    let (head, body) = split_head_body(raw);
    let mut lines = head.lines().map(|l| l.trim_end_matches('\r'));
    let first = lines.next().unwrap_or("GET / HTTP/1.1");
    let (m, p, _) = parse_request_line(first);
    let method = if m.is_empty() { "GET" } else { m }.to_string();
    let path = p.unwrap_or("/").to_string();
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .filter(|(k, _)| {
            !k.trim().eq_ignore_ascii_case("host")
                && !k.trim().eq_ignore_ascii_case("content-length")
        })
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    (method, path, headers, body.to_string())
}

pub fn parse_headers(s: &str) -> Vec<(String, String)> {
    s.lines()
        .filter_map(|l| {
            l.split_once(':')
                .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        })
        .collect()
}

/// Split an authority (`host:port`, `[::1]:8888`, or `host`) into `(hostname, Option<port>)`.
pub fn split_host_port(auth: &str) -> (&str, Option<&str>) {
    let auth = auth.trim();
    if let Some(rest) = auth.strip_prefix('[') {
        if let Some(idx) = rest.find(']') {
            let host = &auth[..=idx + 1];
            let port = rest[idx + 1..]
                .strip_prefix(':')
                .filter(|p| !p.is_empty());
            return (host, port);
        }
    }
    match auth.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') && !p.is_empty() => (h, Some(p)),
        _ => (auth, None),
    }
}

/// Unified HTTP/HTTPS target endpoint (`scheme://host[:port]`) resolved across all tools.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpTarget {
    pub is_tls: bool,
    pub host: String,
    pub port: u16,
}

impl HttpTarget {
    /// Format this target as an origin URL (`http://host[:port]` or `https://host[:port]`),
    /// omitting the port only when it matches the scheme's default (80 for HTTP, 443 for HTTPS).
    pub fn to_url(&self) -> String {
        let scheme = if self.is_tls { "https" } else { "http" };
        let default_port = if self.is_tls { 443 } else { 80 };
        let bare = self.host.trim_start_matches('[').trim_end_matches(']');
        let host_fmt = if bare.contains(':') {
            format!("[{bare}]")
        } else {
            bare.to_string()
        };
        if self.port == default_port {
            format!("{scheme}://{host_fmt}")
        } else {
            format!("{scheme}://{host_fmt}:{}", self.port)
        }
    }

    /// Resolve an [`HttpTarget`] from a source URL, raw HTTP request bytes, and an optional
    /// fallback target context.
    pub fn parse_or_infer(url: &str, raw_http: &[u8], fallback: Option<&HttpTarget>) -> Self {
        let raw_str = String::from_utf8_lossy(raw_http);
        let clean_req = raw_str.replace('§', "");

        if let Some(req_target) = request_target(&clean_req) {
            if req_target.starts_with("http://") || req_target.starts_with("https://") {
                let (s, a, _) = url_parts(&req_target);
                let (h, p_opt) = split_host_port(&a);
                let bare_h = h.trim_start_matches('[').trim_end_matches(']').to_string();
                if !bare_h.is_empty() {
                    let is_tls = s == "https";
                    let default_port = if is_tls { 443 } else { 80 };
                    let port = p_opt
                        .and_then(|p| p.parse::<u16>().ok())
                        .unwrap_or(default_port);
                    return HttpTarget {
                        is_tls,
                        host: bare_h,
                        port,
                    };
                }
            }
        }

        let req_host_raw = host_header(&clean_req)
            .map(|h| h.trim().to_string())
            .filter(|h| !h.is_empty());
        let req_parsed: Option<(String, Option<u16>)> = req_host_raw.as_deref().and_then(|rh| {
            let (h, p_opt) = split_host_port(rh);
            let bare = h.trim_start_matches('[').trim_end_matches(']').to_string();
            (!bare.is_empty()).then(|| (bare, p_opt.and_then(|p| p.parse::<u16>().ok())))
        });

        let (bar_scheme, bar_authority, _) = url_parts(url);
        let (bar_h_raw, bar_p_str) = split_host_port(&bar_authority);
        let bar_host = bar_h_raw
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let bar_port: Option<u16> = bar_p_str.and_then(|p| p.parse::<u16>().ok());

        let is_stale_default_rep = url.trim() == DEFAULT_REP_URL
            && req_parsed
                .as_ref()
                .is_some_and(|(rh, _)| !rh.eq_ignore_ascii_case("example.com"));

        let bar_matches_req_host = match (&req_parsed, bar_host.is_empty()) {
            (Some((rh, _)), false) => rh.eq_ignore_ascii_case(&bar_host),
            (None, false) => true,
            _ => false,
        };

        let (host, explicit_port) = if let Some((rh, rp)) = req_parsed {
            let port = if rp.is_some() {
                rp
            } else if !is_stale_default_rep && bar_matches_req_host && bar_port.is_some() {
                bar_port
            } else if let Some(fb) = fallback.filter(|fb| fb.host.eq_ignore_ascii_case(&rh)) {
                Some(fb.port)
            } else {
                None
            };
            (rh, port)
        } else if !bar_host.is_empty() && !is_stale_default_rep {
            let port = bar_port.or_else(|| {
                fallback
                    .filter(|fb| fb.host.eq_ignore_ascii_case(&bar_host))
                    .map(|fb| fb.port)
            });
            (bar_host, port)
        } else if let Some(fb) = fallback {
            return fb.clone();
        } else {
            return HttpTarget {
                is_tls: false,
                host: "localhost".to_string(),
                port: 80,
            };
        };

        let has_known_bar_scheme =
            !is_stale_default_rep && (bar_scheme == "http" || bar_scheme == "https");

        if has_known_bar_scheme && (bar_matches_req_host || req_host_raw.is_none()) {
            let is_tls = bar_scheme == "https";
            let default_port = if is_tls { 443 } else { 80 };
            let port = explicit_port.unwrap_or(default_port);
            return HttpTarget { is_tls, host, port };
        }

        let fb_match = fallback.filter(|fb| {
            fb.host.eq_ignore_ascii_case(&host)
                && (explicit_port.is_none() || explicit_port == Some(fb.port))
        });

        let (is_tls, port) = match explicit_port {
            Some(443) => (fb_match.map_or(true, |fb| fb.is_tls), 443),
            Some(80) => (fb_match.map_or(false, |fb| fb.is_tls), 80),
            Some(p) => (fb_match.map_or(false, |fb| fb.is_tls), p),
            None => match fb_match {
                Some(fb) => (fb.is_tls, fb.port),
                None => (false, 80),
            },
        };

        HttpTarget { is_tls, host, port }
    }
}

pub fn entry_url(e: &EntryRow) -> String {
    if !e.url.is_empty() {
        return e.url.clone();
    }
    format!(
        "http://{}{}",
        e.host,
        if e.path.is_empty() { "/" } else { &e.path }
    )
}

/// Resolve a link or form action found in a page against the page's URL.
pub fn resolve_url(base: &str, href: &str) -> Option<String> {
    let href = crate::codec::html_decode(href.trim());
    let href = href.trim();
    let base = base.split('#').next().unwrap_or(base);
    let scheme_end = base.find("://").map(|i| i + 3)?;
    let origin_end = base[scheme_end..]
        .find(['/', '?'])
        .map_or(base.len(), |i| i + scheme_end);
    let origin = &base[..origin_end];
    let base_path = base[origin_end..].split('?').next().unwrap_or("");
    let base_path = if base_path.is_empty() { "/" } else { base_path };
    let lower = href.to_ascii_lowercase();
    if let Some(colon) = lower.find(':') {
        let scheme = &lower[..colon];
        if !scheme.is_empty()
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
            && !lower[colon..].starts_with(":/")
            && !scheme.contains('/')
        {
            return None;
        }
    }
    let (joined_path, query) = if lower.starts_with("http://") || lower.starts_with("https://") {
        return Some(normalize_dots(href));
    } else if let Some(rest) = href.strip_prefix("//") {
        return Some(normalize_dots(&format!("{}{rest}", &base[..scheme_end])));
    } else if href.is_empty() || href.starts_with('#') {
        return Some(base.to_string());
    } else if let Some(q) = href.strip_prefix('?') {
        (
            base_path.to_string(),
            Some(q.split('#').next().unwrap_or(q).to_string()),
        )
    } else {
        let h = href.split('#').next().unwrap_or(href);
        let (p, q) = match h.split_once('?') {
            Some((p, q)) => (p, Some(q.to_string())),
            None => (h, None),
        };
        let path = if p.starts_with('/') {
            p.to_string()
        } else {
            let dir = &base_path[..base_path.rfind('/').map_or(0, |i| i + 1)];
            format!("{}{p}", if dir.is_empty() { "/" } else { dir })
        };
        (path, q)
    };
    let path = normalize_dots(&joined_path);
    Some(match query {
        Some(q) => format!("{origin}{path}?{q}"),
        None => format!("{origin}{path}"),
    })
}

fn normalize_dots(s: &str) -> String {
    let (prefix, rest) = match s.find("://") {
        Some(i) => {
            let after = i + 3;
            let cut = s[after..].find('/').map_or(s.len(), |j| after + j);
            (&s[..cut], &s[cut..])
        }
        None => ("", s),
    };
    let (path, query) = match rest.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (rest, None),
    };
    if !path.contains("/.") {
        return s.to_string();
    }
    let mut segs: Vec<&str> = Vec::new();
    let trailing = path.ends_with('/') || path.ends_with("/.") || path.ends_with("/..");
    for seg in path.split('/').skip(1) {
        match seg {
            "." => {}
            ".." => {
                segs.pop();
            }
            other => segs.push(other),
        }
    }
    let mut out = format!("{prefix}/{}", segs.join("/"));
    if trailing && !out.ends_with('/') {
        out.push('/');
    }
    if let Some(q) = query {
        out.push('?');
        out.push_str(q);
    }
    out.replace("//?", "/?")
}

/// Extract statically referenced URLs and API route paths from `<script>` calls and rooted API literals.
pub fn extract_js_endpoints(base: &str, body: &str) -> Vec<String> {
    let mut out = Vec::new();
    let Some(re) = crate::regex_cache::get(
        r#"(?:fetch|axios\.(?:get|post|put|patch|delete|request)|\.open\s*\(\s*["'][A-Za-z]+["']\s*,)\s*\(\s*["']([^"'`\s<>]{2,200})["']|["'](/(?:api|v[0-9]+|graphql|auth|admin|rest|internal)[/A-Za-z0-9._?=&%-]{0,160})["']"#,
    ) else {
        return out;
    };
    for caps in re.captures_iter(body) {
        let raw = caps
            .get(1)
            .or_else(|| caps.get(2))
            .map(|m| m.as_str())
            .unwrap_or("");
        if raw.is_empty() || raw.contains("${") || raw.contains(' ') {
            continue;
        }
        if let Some(url) = resolve_url(base, raw) {
            if !out.contains(&url) {
                out.push(url);
            }
        }
    }
    out
}


#[cfg(test)]
mod tests;
