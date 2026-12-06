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
#[derive(Clone, Default, Debug, serde::Serialize, serde::Deserialize)]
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
    #[serde(default)]
    pub url: String,
    /// The response was too large to keep (over the proxy's 32 MiB buffer): it was streamed
    /// to the client, and `response` holds only its head and a note.
    #[serde(default)]
    pub truncated: bool,
    /// When it was recorded: Unix time in milliseconds (0 in projects saved before this).
    #[serde(default)]
    pub time: u64,
    /// How long the request took, from the moment it was sent to the last byte of the
    /// response, in milliseconds. 0 when it was not timed: entries recorded by a tunnel,
    /// and those read from a project saved before this was kept.
    #[serde(default)]
    pub elapsed_ms: u64,
    /// The GraphQL operation the request carries ("mutation SignIn"), or empty when it carries
    /// none. Worked out once, when the entry is recorded, because the history table filters and
    /// sorts on it and re-reading every request body each frame would not keep up. Projects
    /// saved before this have none, and `project::apply_all` fills them in on load.
    #[serde(default)]
    pub graphql: String,
    /// Row highlight colour index into `theme::HIGHLIGHTS`, or `None` when unhighlighted.
    #[serde(default)]
    pub highlight: Option<usize>,
    /// User comment attached to this entry, saved with the project.
    #[serde(default)]
    pub comment: String,
    /// User tags attached to this entry (e.g. `["auth", "idor"]`), saved with the project.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Negotiated HTTP protocol version (`"HTTP/2"`, `"HTTP/1.1"`, etc.). Empty in older
    /// projects, treated as `"HTTP/1.1"`.
    #[serde(default)]
    pub protocol: String,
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

/// The HTTP client for one request: HTTP/1.1 (the only version this client speaks),
/// redirects followed or not, the upstream proxy when one is on, and certificates checked
/// against Mozilla's roots or not checked at all. Err when the upstream proxy is on but
/// unusable (no address), so nothing goes out directly by mistake.
pub fn agent(follow_redirects: bool, opts: &SendOptions) -> Result<ureq::Agent, String> {
    agent_for_host(follow_redirects, opts, "")
}

/// Like [`agent`], resolving per-host upstream routing rules for `host`.
pub fn agent_for_host(follow_redirects: bool, opts: &SendOptions, host: &str) -> Result<ureq::Agent, String> {
    let mut b = ureq::AgentBuilder::new()
        .timeout(opts.timeout)
        .redirects(if follow_redirects { 5 } else { 0 });
    if !opts.net.verify_tls || (!host.is_empty() && crate::auth::matching_cert(&opts.net.client_certs, host).is_some()) {
        b = b.tls_config(crate::upstream::client_tls_config(opts.net.verify_tls, &opts.net.client_certs, host)?);
    }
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
    let (authority, path) = split_url(url.trim());
    let (host, _) = split_authority(&authority);
    let agent = match agent_for_host(follow_redirects, opts, &host) {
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
    let auth_rule = crate::auth::matching_auth(&opts.net.platform_auth, &host);
    let has_auth = headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("authorization"));
    let mut hdrs;
    let use_headers = if !has_auth {
        if let Some(val) = auth_rule.and_then(crate::auth::preemptive_header) {
            hdrs = headers.to_vec();
            hdrs.push(("Authorization".into(), val));
            hdrs.as_slice()
        } else {
            headers
        }
    } else {
        headers
    };
    let res = send_with_limit(&agent, method, url, use_headers, body, unpack, opts.max_body);
    if status_code(&res.status) == Some(401) {
        if let Some(rule) = auth_rule.filter(|r| r.scheme == crate::auth::AuthScheme::Digest) {
            let www_auth = res.headers.lines().find_map(|l| {
                let (k, v) = l.split_once(':')?;
                (k.trim().eq_ignore_ascii_case("www-authenticate") && v.to_ascii_lowercase().contains("digest "))
                    .then(|| v.trim())
            });
            if let Some(ch) = www_auth {
                let cnonce = crate::auth::random_cnonce();
                if let Some(val) = crate::auth::digest_authorization(ch, method, &path, &rule.username, &rule.password, &cnonce, 1) {
                    let mut retry_hdrs: Vec<(String, String)> = headers
                        .iter()
                        .filter(|(k, _)| !k.eq_ignore_ascii_case("authorization"))
                        .cloned()
                        .collect();
                    retry_hdrs.push(("Authorization".into(), val));
                    return send_with_limit(&agent, method, url, &retry_hdrs, body, unpack, opts.max_body);
                }
            }
        }
    }
    res
}

/// Perform a request on an already-built [`agent`], so a caller making many requests (a scan
/// crawl) reuses one client and its connection pool rather than building a fresh client -- and
/// paying a fresh TLS handshake -- for every request. Whether redirects are followed is fixed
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
    send_with_limit(agent, method, url, headers, body, unpack, opts.max_body)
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
    let started = std::time::Instant::now();
    let mut r = send_with_limit_untimed(agent, method, url, headers, body, unpack, max_body);
    r.elapsed = started.elapsed();
    r
}

fn send_with_limit_untimed(
    agent: &ureq::Agent,
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &str,
    unpack: bool,
    max_body: u64,
) -> SendResult {
    let mut req = agent.request(method, url);
    for (k, v) in headers {
        if !k.trim().is_empty() {
            req = req.set(k.trim(), v.trim());
        }
    }
    let resp = match call_ureq(|| if body.is_empty() { req.call() } else { req.send_string(body) }) {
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
const MAX_HOPS: usize = 10;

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
    let started = std::time::Instant::now();
    let mut r = send_raw_untimed(method, url, headers, body, follow_redirects, unpack, opts);
    r.elapsed = started.elapsed();
    r
}

fn send_raw_untimed(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &str,
    follow_redirects: bool,
    unpack: bool,
    opts: &SendOptions,
) -> SendResult {
    let mut target = url.to_string();
    let mut cur_method = method.to_string();
    let mut cur_headers: Vec<(String, String)> = headers.to_vec();
    let mut cur_body = body.to_string();
    for _ in 0..=MAX_HOPS {
        let r = send_raw_once(&cur_method, &target, &cur_headers, &cur_body, unpack, opts);
        if !follow_redirects || r.error.is_some() {
            return r;
        }
        let code = status_code(&r.status);
        let location = header_value(&r.headers, "location");
        match (code, location) {
            (Some(c @ (301 | 302 | 303 | 307 | 308)), Some(loc)) => {
                let next = absolute(&target, &loc);
                let prev_origin = origin_of_url(&target);
                let next_origin = origin_of_url(&next);
                if next_origin.is_none() {
                    return SendResult::transport_error(&format!("Refused redirect to unsupported URL {next}"));
                }
                let cross_origin = prev_origin != next_origin;
                if cross_origin {
                    cur_headers.retain(|(k, _)| {
                        !k.eq_ignore_ascii_case("authorization")
                            && !k.eq_ignore_ascii_case("proxy-authorization")
                            && !k.eq_ignore_ascii_case("cookie")
                            && !k.eq_ignore_ascii_case("host")
                    });
                }
                if c == 303 || ((c == 301 || c == 302) && cur_method.eq_ignore_ascii_case("POST")) {
                    if !cur_method.eq_ignore_ascii_case("HEAD") {
                        cur_method = "GET".to_string();
                    }
                    cur_body.clear();
                    cur_headers.retain(|(k, _)| {
                        !k.eq_ignore_ascii_case("content-type") && !k.eq_ignore_ascii_case("content-length")
                    });
                }
                target = next;
            }
            _ => return r,
        }
    }
    SendResult::transport_error(&format!("More than {MAX_HOPS} redirects from {url}"))
}

/// One hop: connect, write the request, read the whole response.
fn send_raw_once(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &str,
    unpack: bool,
    opts: &SendOptions,
) -> SendResult {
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
    let route = match opts.net.upstream.route_for(&host) {
        Ok(r) => r,
        Err(e) => return SendResult::transport_error(&e.to_string()),
    };
    let auth_rule = crate::auth::matching_auth(&opts.net.platform_auth, &host);
    let has_auth = headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("authorization"));
    let mut hdrs_owned;
    let use_headers = if !has_auth {
        if let Some(val) = auth_rule.and_then(crate::auth::preemptive_header) {
            hdrs_owned = headers.to_vec();
            hdrs_owned.push(("Authorization".into(), val));
            hdrs_owned.as_slice()
        } else {
            headers
        }
    } else {
        headers
    };
    let wire = match request_bytes(method, &path, &authority, use_headers, body) {
        Ok(w) => w,
        Err(e) => return SendResult::transport_error(&e),
    };

    let run_wire = |wire_bytes: &[u8]| -> SendResult {
        let tcp = match crate::upstream::connect(route.as_ref(), &host, port, opts.timeout) {
            Ok(t) => t,
            Err(e) => return SendResult::transport_error(&format!("Could not connect to {host}:{port}: {e}")),
        };
        let _ = tcp.set_read_timeout(Some(opts.timeout));
        let _ = tcp.set_write_timeout(Some(opts.timeout));
        if https {
            let config = match crate::upstream::client_tls_config(opts.net.verify_tls, &opts.net.client_certs, &host) {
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
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            exchange(&mut tls, wire_bytes, unpack, opts)
        } else {
            let mut plain = tcp;
            exchange(&mut plain, wire_bytes, unpack, opts)
        }
    };

    let first_res = run_wire(&wire);
    if status_code(&first_res.status) != Some(401) {
        return first_res;
    }
    let Some(rule) = auth_rule else { return first_res };
    match rule.scheme {
        crate::auth::AuthScheme::Digest => {
            let www_auth = first_res.headers.lines().find_map(|l| {
                let (k, v) = l.split_once(':')?;
                (k.trim().eq_ignore_ascii_case("www-authenticate") && v.to_ascii_lowercase().contains("digest "))
                    .then(|| v.trim())
            });
            if let Some(ch) = www_auth {
                let cnonce = crate::auth::random_cnonce();
                if let Some(val) = crate::auth::digest_authorization(ch, method, &path, &rule.username, &rule.password, &cnonce, 1) {
                    if let Some(retry_wire) = crate::auth::set_wire_header(&wire, "Authorization", &val, false) {
                        return run_wire(&retry_wire);
                    }
                }
            }
            first_res
        }
        crate::auth::AuthScheme::Ntlm => {
            let wants_ntlm = first_res.headers.lines().any(|l| {
                l.split_once(':')
                    .is_some_and(|(k, v)| k.trim().eq_ignore_ascii_case("www-authenticate") && v.trim().to_ascii_lowercase().starts_with("ntlm"))
            });
            if !wants_ntlm {
                return first_res;
            }
            let tcp = match crate::upstream::connect(route.as_ref(), &host, port, opts.timeout) {
                Ok(t) => t,
                Err(_) => return first_res,
            };
            let _ = tcp.set_read_timeout(Some(opts.timeout));
            let _ = tcp.set_write_timeout(Some(opts.timeout));
            if https {
                let Ok(config) = crate::upstream::client_tls_config(opts.net.verify_tls, &opts.net.client_certs, &host) else { return first_res };
                let Ok(name) = rustls::pki_types::ServerName::try_from(host.clone()) else { return first_res };
                let Ok(conn) = rustls::ClientConnection::new(config, name) else { return first_res };
                let mut tls = rustls::StreamOwned::new(conn, tcp);
                exchange_ntlm(&mut tls, &wire, rule, unpack, opts).unwrap_or(first_res)
            } else {
                let mut plain = tcp;
                exchange_ntlm(&mut plain, &wire, rule, unpack, opts).unwrap_or(first_res)
            }
        }
        _ => first_res,
    }
}

/// Complete an NTLMv2 Type 1 -> 401 Type 2 -> Type 3 handshake on one persistent stream.
fn exchange_ntlm(
    s: &mut (impl std::io::Read + std::io::Write),
    wire: &[u8],
    rule: &crate::auth::PlatformAuthRule,
    unpack: bool,
    opts: &SendOptions,
) -> Option<SendResult> {
    let t1 = crate::auth::set_wire_header(wire, "Connection", "keep-alive", false)?;
    let t1 = crate::auth::set_wire_header(&t1, "Authorization", &crate::auth::ntlm_type1(), false)?;
    std::io::Write::write_all(s, &t1).and_then(|()| std::io::Write::flush(s)).ok()?;
    let mut reader = std::io::BufReader::new(&mut *s);
    let head = read_head_bytes(&mut reader).ok()?;
    let cl = head
        .lines()
        .skip(1)
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<u64>().ok()).flatten()
        })
        .unwrap_or(0);
    if cl > 0 {
        let mut discard = Vec::new();
        let _ = std::io::Read::read_to_end(&mut std::io::Read::take(&mut reader, cl.min(opts.max_body)), &mut discard);
    }
    drop(reader);
    let ch = head.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        (k.trim().eq_ignore_ascii_case("www-authenticate") && v.trim().to_ascii_lowercase().starts_with("ntlm"))
            .then(|| v.trim())
    })?;
    let (cc, ft) = crate::auth::ntlm_now();
    let t3_hdr = crate::auth::ntlm_type3(ch, &rule.username, &rule.password, &rule.domain, "FORGEPROXY", cc, ft)?;
    let t3 = crate::auth::set_wire_header(wire, "Authorization", &t3_hdr, false)?;
    Some(exchange(s, &t3, unpack, opts))
}

/// Write the request and read the answer off one stream.
fn exchange(s: &mut (impl std::io::Read + std::io::Write), wire: &[u8], unpack: bool, opts: &SendOptions) -> SendResult {
    if let Err(e) = std::io::Write::write_all(s, wire).and_then(|()| std::io::Write::flush(s)) {
        return SendResult::transport_error(&format!("Could not send the request: {e}"));
    }
    let mut reader = std::io::BufReader::new(s);
    // interim heads (100 Continue, 103 Early Hints) come before the real response: skip them
    let head = loop {
        let head = match read_head_bytes(&mut reader) {
            Ok(h) => h,
            Err(e) => return SendResult::transport_error(&e),
        };
        let code = head.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("");
        if !(code.len() == 3 && code.starts_with('1') && code != "101") {
            break head;
        }
    };
    let mut raw = Vec::new();
    let _ = std::io::Read::read_to_end(&mut std::io::Read::take(&mut reader, opts.max_body), &mut raw);
    parse_raw_response(&head, raw, unpack)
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
fn parse_raw_response(head: &str, raw: Vec<u8>, unpack: bool) -> SendResult {
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("").trim_end();
    let (version, status) = match status_line.split_once(' ') {
        Some((v, rest)) if v.starts_with("HTTP/") => (v.to_string(), rest.trim().to_string()),
        _ => (String::new(), status_line.to_string()),
    };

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

    let mut data = if chunked { dechunk(&raw) } else { raw };
    let wire_len = data.len();
    if unpack {
        if let Some(plain) = unpack_body(&encoding, &data) {
            data = plain;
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
    // body was joined up or unpacked, and added when the response never gave one
    let mut headers = String::new();
    let mut wrote_length = false;
    for (name, value) in &kept {
        if name.eq_ignore_ascii_case("content-length") {
            headers.push_str(&format!("{name}: {body_len}\n"));
            wrote_length = true;
        } else {
            headers.push_str(&format!("{name}: {value}\n"));
        }
    }
    if !wrote_length {
        headers.push_str(&format!("Content-Length: {body_len}\n"));
    }
    SendResult { status, version, body: text, raw_body, elapsed: Default::default(), headers, length: wire_len, mime, error: None }
}

/// Join a chunked body. A malformed chunk ends the body where it stops, which is what a
/// reader gets to see anyway.
pub(crate) fn dechunk(raw: &[u8]) -> Vec<u8> {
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
fn request_bytes(method: &str, path: &str, authority: &str, headers: &[(String, String)], body: &str) -> Result<Vec<u8>, String> {
    let has_crlf = |s: &str| s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0);
    if has_crlf(method) || has_crlf(path) || has_crlf(authority) || method.chars().any(char::is_whitespace) || path.chars().any(char::is_whitespace) {
        return Err("Request line contains invalid whitespace or control characters".into());
    }
    let mut out = format!("{method} {path} HTTP/1.1\r\n");
    let named = |n: &str| headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(n));
    if !named("host") {
        out.push_str(&format!("Host: {authority}\r\n"));
    }
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("connection") || k.eq_ignore_ascii_case("content-length") {
            continue;
        }
        if has_crlf(k) || has_crlf(v) {
            return Err(format!("Header {k:?} contains invalid line-break characters"));
        }
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() {
        out.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    out.push_str("Connection: close\r\n\r\n");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(body.as_bytes());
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

/// The request-line target ("/path?query", or an absolute URL), if the line has one.
pub fn request_target(raw: &str) -> Option<String> {
    raw.lines().next()?.split_whitespace().nth(1).map(String::from)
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
    let parts: Vec<&str> = first.trim_end_matches('\r').split_whitespace().collect();
    if parts.len() < 2 {
        return raw.to_string();
    }
    let mut line = format!("{} {target}", parts[0]);
    for p in &parts[2..] {
        line.push(' ');
        line.push_str(p);
    }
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

pub fn parse_raw_request(raw: &str) -> (String, String, Vec<(String, String)>, String) {
    let (head, body) = split_head_body(raw);
    let mut lines = head.lines().map(|l| l.trim_end_matches('\r'));
    let first = lines.next().unwrap_or("GET / HTTP/1.1");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let path = parts.next().unwrap_or("/").to_string();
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
mod tests {
    use super::*;

    /// A body is read through `read_body`: ureq's panic while setting a body up (it happens on
    /// macOS when the server has already closed) comes back as an error, a read cut short keeps
    /// what arrived, and a whole one is held to the cap.
    #[test]
    fn a_body_read_never_takes_the_thread_down() {
        struct Broken(Vec<u8>);
        impl std::io::Read for Broken {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.0.is_empty() {
                    return Err(std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset"));
                }
                let n = self.0.len().min(buf.len());
                buf[..n].copy_from_slice(&self.0[..n]);
                self.0.drain(..n);
                Ok(n)
            }
        }
        let panicked = read_body(|| -> std::io::Cursor<Vec<u8>> { panic!("returning stream to pool") }, 10);
        assert!(matches!(panicked, Err(BodyError::Lost(ref note)) if note.contains("closed")));
        let call_panicked = call_ureq(|| panic!("failed to read exact buffer length from stream"));
        assert!(matches!(call_panicked, Err(ref note) if note.contains("closed")));
        assert!(matches!(read_body(|| Broken(b"half".to_vec()), 10), Err(BodyError::Partial(ref got)) if got == b"half"));
        assert!(matches!(read_body(|| std::io::Cursor::new(b"0123456789abc".to_vec()), 10), Ok(ref got) if got == b"0123456789"));
    }
    use crate::test_utils::{assert_table, HttpFixture};
    use std::io::Write;

    /// What a request held by Intercept says about itself once the user has edited it. The
    /// method, path and host recorded in history all come from here, so a tampered request
    /// line or Host header has to come back out intact.
    #[test]
    fn a_request_describes_itself_matrix() {
        let cases: [(&str, &str, Option<(&str, &str, &str)>); 10] = [
            ("origin form with a Host header",
                "GET /cart?id=2 HTTP/1.1\nHost: shop.test\nAccept: */*\n\n", Some(("GET", "/cart?id=2", "shop.test"))),
            ("an edited method and path",
                "DELETE /admin/users/7 HTTP/1.1\nHost: shop.test\n\n", Some(("DELETE", "/admin/users/7", "shop.test"))),
            ("an edited Host header",
                "GET / HTTP/1.1\nHost: internal.test:8080\n\n", Some(("GET", "/", "internal.test:8080"))),
            ("CRLF line endings",
                "POST /pay HTTP/1.1\r\nHost: shop.test\r\n\r\namount=1", Some(("POST", "/pay", "shop.test"))),
            // the form a browser sends a proxy: its own authority is what the request is for
            ("absolute form outranks the Host header",
                "GET http://real.test/a?b=1 HTTP/1.1\nHost: stale.test\n\n", Some(("GET", "/a?b=1", "real.test"))),
            ("absolute form with no path at all",
                "GET https://real.test HTTP/1.1\n\n", Some(("GET", "/", "real.test"))),
            ("no Host header leaves the host to the caller",
                "GET /x HTTP/1.0\n\n", Some(("GET", "/x", ""))),
            // a Host line below the blank line is body text, not a header
            ("a Host written in the body is not a header",
                "POST /echo HTTP/1.1\nHost: shop.test\n\nHost: body.test\n", Some(("POST", "/echo", "shop.test"))),
            ("a first line with no target is not a request line", "GET\nHost: shop.test\n\n", None),
            ("and neither is an empty buffer", "", None),
        ];
        assert_table!(cases, |idx, (what, raw, want)| {
            let got = request_facts(raw);
            let want = want.map(|(method, path, host)| RequestFacts {
                method: method.into(), path: path.into(), host: host.into(),
            });
            assert_eq!(got, want, "case #{idx} ({what})");
        });
    }

    #[test]
    fn an_authority_splits_into_host_and_port_matrix() {
        let cases: [(&str, &str, (&str, Option<u16>)); 6] = [
            ("a bare name", "shop.test", ("shop.test", None)),
            ("a name and a port", "shop.test:8080", ("shop.test", Some(8080))),
            ("an IPv4 address and a port", "127.0.0.1:3000", ("127.0.0.1", Some(3000))),
            ("an IPv6 literal keeps its colons", "[::1]", ("[::1]", None)),
            ("an IPv6 literal with a port", "[::1]:443", ("[::1]", Some(443))),
            ("something that is not a port is part of the host", "shop.test:api", ("shop.test:api", None)),
        ];
        assert_table!(cases, |idx, (what, authority, want)| {
            assert_eq!(split_authority(authority), want, "case #{idx} ({what})");
        });
    }

    /// An edited body leaves the recorded request's own Content-Length stale, which is what
    /// this corrects. The header is only ever corrected, never added or removed.
    #[test]
    fn content_length_follows_an_edited_body_matrix() {
        let cases: [(&str, &str, &str); 5] = [
            ("a body edited longer", "POST /p HTTP/1.1\nContent-Length: 2\n\nhello", "POST /p HTTP/1.1\nContent-Length: 5\n\nhello"),
            ("a body edited away", "POST /p HTTP/1.1\nContent-Length: 9\n\n", "POST /p HTTP/1.1\nContent-Length: 0\n\n"),
            ("CRLF endings are kept", "POST /p HTTP/1.1\r\nContent-Length: 1\r\n\r\nabc", "POST /p HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc"),
            ("a request with no such header gains none", "GET /p HTTP/1.1\nHost: a\n\n", "GET /p HTTP/1.1\nHost: a\n\n"),
            ("a request with no body at all is left alone", "GET /p HTTP/1.1\nContent-Length: 4", "GET /p HTTP/1.1\nContent-Length: 4"),
        ];
        assert_table!(cases, |idx, (what, raw, want)| {
            assert_eq!(sync_content_length(raw.to_string()), want, "case #{idx} ({what})");
        });
    }

    #[test]
    fn request_response_parsing_matrix() {
        // 1. Raw HTTP request parsing across HTTP/1.0 and HTTP/1.1
        let req_cases: [(&str, &str, &str, &str, Vec<(&str, &str)>, &str); 4] = [
            (
                "HTTP/1.1 GET with headers and empty body",
                "GET /v1/items?limit=10 HTTP/1.1\nHost: api.example.com\nAccept: application/json\n\n",
                "GET",
                "/v1/items?limit=10",
                vec![("Accept", "application/json")],
                "",
            ),
            (
                "HTTP/1.0 POST with form body and Content-Length stripped from extra headers",
                "POST /submit HTTP/1.0\nHost: legacy.example.com\nContent-Type: text/plain\nContent-Length: 9\n\nuser=root",
                "POST",
                "/submit",
                vec![("Content-Type", "text/plain")],
                "user=root",
            ),
            (
                "HTTP/1.1 PUT with custom headers and JSON body",
                "PUT /items/42 HTTP/1.1\nHost: internal.corp:8080\nX-Trace: abc\nX-Mode: fast\n\n{\"ok\":true}",
                "PUT",
                "/items/42",
                vec![("X-Trace", "abc"), ("X-Mode", "fast")],
                "{\"ok\":true}",
            ),
            (
                "request without blank line separator treats entire input as head",
                "DELETE /session HTTP/1.1\nX-Token: t1",
                "DELETE",
                "/session",
                vec![("X-Token", "t1")],
                "",
            ),
        ];

        assert_table!(req_cases, |idx, (name, raw, exp_method, exp_path, exp_headers, exp_body)| {
            let (method, path, headers, body) = crate::actions::parse_raw_request(raw);
            assert_eq!(method, exp_method, "req case #{idx} ({name}) method");
            assert_eq!(path, exp_path, "req case #{idx} ({name}) path");
            let exp_h: Vec<(String, String)> = exp_headers.into_iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
            assert_eq!(headers, exp_h, "req case #{idx} ({name}) headers");
            assert_eq!(body, exp_body, "req case #{idx} ({name}) body");
        });

        // 2. Raw HTTP response parsing across HTTP/1.0 and HTTP/1.1 (CRLF and LF)
        let resp_cases: [(&str, &[u8], &str, Option<u16>, Vec<(&str, &str)>, &[u8]); 4] = [
            (
                "HTTP/1.1 200 OK with CRLF line endings",
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Id: 7\r\n\r\nhello world",
                "HTTP/1.1 200 OK",
                Some(200),
                vec![("Content-Type", "text/plain"), ("X-Id", "7")],
                b"hello world",
            ),
            (
                "HTTP/1.0 302 Found with LF line endings",
                b"HTTP/1.0 302 Found\nLocation: /login\n\nredirecting",
                "HTTP/1.0 302 Found",
                Some(302),
                vec![("Location", "/login")],
                b"redirecting",
            ),
            (
                "HTTP/1.1 204 No Content with empty body",
                b"HTTP/1.1 204 No Content\r\nServer: edge\r\n\r\n",
                "HTTP/1.1 204 No Content",
                Some(204),
                vec![("Server", "edge")],
                b"",
            ),
            (
                "Legacy tunnel status string maps to status_code 200",
                b"Tunnel (encrypted)\r\n\r\n",
                "Tunnel (encrypted)",
                Some(200),
                vec![],
                b"",
            ),
        ];

        assert_table!(resp_cases, |idx, (name, raw, exp_status_line, exp_code, exp_headers, exp_body)| {
            let parsed = crate::codec::HttpResponse::parse(raw);
            assert_eq!(parsed.status_line, exp_status_line, "resp case #{idx} ({name}) status_line");
            let exp_h: Vec<(String, String)> = exp_headers.into_iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
            assert_eq!(parsed.headers, exp_h, "resp case #{idx} ({name}) headers");
            assert_eq!(parsed.body, exp_body, "resp case #{idx} ({name}) body");

            let mut entry = HttpFixture::get("example.com", "/").into_history_entry(idx + 1, "Proxy");
            entry.status = exp_status_line.strip_prefix("HTTP/1.1 ").or_else(|| exp_status_line.strip_prefix("HTTP/1.0 ")).unwrap_or(exp_status_line).to_string();
            assert_eq!(entry.status_code(), exp_code, "resp case #{idx} ({name}) status_code");
        });

        // 3. URL splitting & Content-Encoding decompression table
        let url_cases = [
            ("https://example.com/a/b?c=1", ("example.com", "/a/b?c=1")),
            ("http://127.0.0.1:8080", ("127.0.0.1:8080", "/")),
            ("bare.host/path", ("bare.host", "/path")),
        ];
        assert_table!(url_cases, |idx, (url, (exp_host, exp_path))| {
            assert_eq!(split_url(url), (exp_host.to_string(), exp_path.to_string()), "url case #{idx}");
        });

        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(b"hello gzip").unwrap();
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(b"hello zlib").unwrap();
        let mut d = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        d.write_all(b"raw deflate").unwrap();

        let unpack_cases: Vec<(&str, &str, Vec<u8>, Option<&[u8]>)> = vec![
            ("gzip stream", "gzip", gz.finish().unwrap(), Some(b"hello gzip")),
            ("x-gzip stream", "x-gzip", {
                let mut g = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
                g.write_all(b"x-gzip").unwrap();
                g.finish().unwrap()
            }, Some(b"x-gzip")),
            ("zlib-wrapped deflate", "deflate", z.finish().unwrap(), Some(b"hello zlib")),
            ("raw deflate stream", "deflate", d.finish().unwrap(), Some(b"raw deflate")),
            ("unsupported br encoding", "br", b"x".to_vec(), None),
            ("corrupt gzip bytes", "gzip", b"not gzip".to_vec(), None),
        ];
        assert_table!(unpack_cases, |idx, (name, enc, data, expected)| {
            assert_eq!(unpack_body(enc, &data).as_deref(), expected, "unpack case #{idx} ({name})");
        });

        assert_eq!(super::USER_AGENT, format!("ForgeProxy/{}", env!("CARGO_PKG_VERSION")));
        assert!(DEFAULT_REP_REQUEST.contains(&format!("\nUser-Agent: {}\n", super::USER_AGENT)));
    }

    fn gzip_of_zeros(n: usize) -> Vec<u8> {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let chunk = vec![0u8; 1 << 20];
        let mut left = n;
        while left > 0 {
            let k = left.min(chunk.len());
            gz.write_all(&chunk[..k]).unwrap();
            left -= k;
        }
        gz.finish().unwrap()
    }

    #[test]
    fn edge_cases_and_malformed_inputs_matrix() {
        // 1. Malformed start lines, missing headers, CRLF vs LF, and status_code edge cases
        let malformed_cases: [(&str, &[u8], &str, usize, &[u8], Option<u16>); 6] = [
            ("empty byte slice", b"", "", 0, b"", None),
            ("start line only without CRLF", b"GET /only", "GET /only", 0, b"", None),
            ("header line without colon is ignored", b"HTTP/1.1 200 OK\r\nMalformedHeaderLine\r\nX-Ok: 1\r\n\r\nhi", "HTTP/1.1 200 OK", 1, b"hi", Some(200)),
            ("mixed LF blank line with colons in JSON body", b"HTTP/1.1 400 Bad Request\nContent-Type: application/json\n\n{\"err\":\"bad:colon\"}", "HTTP/1.1 400 Bad Request", 1, b"{\"err\":\"bad:colon\"}", Some(400)),
            ("connection failed status has no numeric status code", b"\xE2\x80\x94 (connection failed)\r\n\r\n", "— (connection failed)", 0, b"", None),
            ("2-digit number is not a valid 3-digit HTTP status code", b"99 Invalid\r\n\r\n", "99 Invalid", 0, b"", None),
        ];

        assert_table!(malformed_cases, |idx, (name, raw, exp_status_line, exp_hdr_count, exp_body, exp_code)| {
            let parsed = crate::codec::HttpResponse::parse(raw);
            assert_eq!(parsed.status_line, exp_status_line, "case #{idx} ({name}) status_line");
            assert_eq!(parsed.headers.len(), exp_hdr_count, "case #{idx} ({name}) header count");
            assert_eq!(parsed.body, exp_body, "case #{idx} ({name}) body");
            let mut e = HttpFixture::get("h.test", "/").into_history_entry(1, "Proxy");
            e.status = exp_status_line.strip_prefix("HTTP/1.1 ").unwrap_or(exp_status_line).to_string();
            assert_eq!(e.status_code(), exp_code, "case #{idx} ({name}) status_code");
        });

        // 2. Decompression ceiling boundary matrix
        let small = gzip_of_zeros(1000);
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
        z.write_all(&[7u8; 5000]).unwrap();
        let z_bytes = z.finish().unwrap();
        let bomb = gzip_of_zeros(MAX_DECODED as usize + 1024 * 1024);
        assert!(bomb.len() < 200 * 1024);
        let legit_4mb = gzip_of_zeros(4 * 1024 * 1024);

        let cap_cases: [(&str, &str, &[u8], u64, Option<usize>); 5] = [
            ("gzip exact cap (1000 == 1000) succeeds", "gzip", &small, 1000, Some(1000)),
            ("gzip 1 byte over cap (1000 > 999) refused", "gzip", &small, 999, None),
            ("deflate 1 byte over cap (5000 > 4999) refused on both zlib and raw paths", "deflate", &z_bytes, 4999, None),
            ("33 MiB gzip bomb over MAX_DECODED refused", "gzip", &bomb, MAX_DECODED, None),
            ("4 MiB gzip payload under MAX_DECODED unpacks", "gzip", &legit_4mb, MAX_DECODED, Some(4 * 1024 * 1024)),
        ];
        assert_table!(cap_cases, |idx, (name, enc, data, cap, expected_len)| {
            assert_eq!(unpack_body_capped(enc, data, cap).map(|v| v.len()), expected_len, "cap case #{idx} ({name})");
        });
    }

    #[test]
    fn header_manipulation_matrix() {
        // Case-insensitive lookup, insertion, update, and removal preserving raw header order
        let raw_resp = b"HTTP/1.1 200 OK\r\nX-First: 1\r\nContent-Type: text/html; charset=utf-8\r\nX-Last: 9\r\n\r\nbody";
        let res = crate::codec::HttpResponse::parse(raw_resp);

        let lookup_cases = [
            ("exact case match", "Content-Type", Some("text/html; charset=utf-8")),
            ("lowercase match", "content-type", Some("text/html; charset=utf-8")),
            ("uppercase match", "X-FIRST", Some("1")),
            ("missing header", "X-Missing", None),
        ];
        assert_table!(lookup_cases, |idx, (name, key, expected)| {
            assert_eq!(res.header(key), expected, "lookup case #{idx} ({name})");
        });

        // Host header insertion, update, and order preservation
        let host_cases: [(&str, &str, &str, &str); 3] = [
            (
                "updates existing Host header in-place preserving order and body",
                "GET / HTTP/1.1\nAccept: */*\nHost: old.test:8080\nX-After: 1\n\nhost: body",
                "new.test:9000",
                "GET / HTTP/1.1\nAccept: */*\nHost: new.test:9000\nX-After: 1\n\nhost: body",
            ),
            (
                "inserts Host header immediately after request line when absent (CRLF kept)",
                "GET / HTTP/1.1\r\nAccept: */*\r\nX-After: 1\r\n\r\n",
                "added.test",
                "GET / HTTP/1.1\r\nHost: added.test\r\nAccept: */*\r\nX-After: 1\r\n\r\n",
            ),
            (
                "replaces only the first Host header when multiple exist",
                "GET / HTTP/1.1\nHost: first.test\nX-Mid: 1\n\n",
                "updated.test",
                "GET / HTTP/1.1\nHost: updated.test\nX-Mid: 1\n\n",
            ),
        ];
        assert_table!(host_cases, |idx, (name, raw, new_host, expected)| {
            let updated = crate::actions::set_host_header(raw, new_host);
            assert_eq!(updated, expected, "host case #{idx} ({name})");
            assert_eq!(crate::actions::host_header(&updated).as_deref(), Some(new_host), "host case #{idx} ({name}) readback");
        });
    }
}

#[cfg(test)]
mod client_tests {
    use super::*;
    use crate::store::Recorder;
    use crate::test_utils::assert_table;
    use crate::upstream::{mock, NetConfig, UpstreamProxyConfig, UpstreamProxyType};
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    /// Plain HTTP server: records each request line, answers "ok".
    fn http_server() -> (u16, Arc<Mutex<Vec<String>>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let lines = Arc::new(Mutex::new(Vec::new()));
        let seen = lines.clone();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut first = String::new();
                let _ = r.read_line(&mut first);
                let mut line = String::new();
                while r.read_line(&mut line).is_ok_and(|n| n > 2) { line.clear(); }
                seen.lock().unwrap().push(first.trim_end().to_string());
                let mut s = s;
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            }
        });
        (port, lines)
    }

    /// HTTPS server with a certificate from a CA nobody trusts; answers "secure".
    fn untrusted_https_server() -> u16 {
        let ca = Arc::new(crate::ca::CertificateAuthority::generate().unwrap());
        let cfg = crate::ca::TlsConfigCache::new(ca).get_server_config("127.0.0.1").unwrap();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let Ok(conn) = rustls::ServerConnection::new(cfg.clone()) else { continue };
                let mut tls = rustls::StreamOwned::new(conn, s);
                let mut r = BufReader::new(&mut tls);
                let mut line = String::new();
                while r.read_line(&mut line).is_ok_and(|n| n > 2) { line.clear(); }
                let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nsecure");
                tls.conn.send_close_notify();
                let _ = tls.flush();
            }
        });
        port
    }

    fn opts(verify_tls: bool, upstream: UpstreamProxyConfig) -> SendOptions {
        SendOptions { timeout: Duration::from_secs(5), net: NetConfig { upstream, verify_tls, ..Default::default() }, ..Default::default() }
    }

    fn proxy(kind: UpstreamProxyType, port: u16) -> UpstreamProxyConfig {
        UpstreamProxyConfig { enabled: true, proxy_type: kind, host: "127.0.0.1".into(), port, ..Default::default() }
    }

    #[test]
    fn requests_are_http_1_1() {
        let (port, lines) = http_server();
        let r = send("GET", &format!("http://127.0.0.1:{port}/v"), &[], "", false, false, &opts(true, Default::default()));
        assert_eq!((r.status.as_str(), r.body.as_str()), ("200 OK", "ok"));
        assert_eq!(*lines.lock().unwrap(), ["GET /v HTTP/1.1"]);
    }

    #[test]
    fn certificate_checking_switch() {
        let port = untrusted_https_server();
        let url = format!("https://127.0.0.1:{port}/");
        let off = send("GET", &url, &[], "", false, false, &opts(false, Default::default()));
        assert_eq!((off.error, off.body.as_str()), (None, "secure"), "off: any certificate is accepted");
        let on = send("GET", &url, &[], "", false, false, &opts(true, Default::default()));
        let err = on.error.expect("on: an untrusted certificate is refused");
        assert!(err.to_lowercase().contains("certificate") || err.to_lowercase().contains("issuer"), "{err}");
    }

    #[test]
    fn requests_go_through_an_http_connect_proxy() {
        let (port, lines) = http_server();
        let (pp, targets) = mock::http_proxy();
        let r = send("GET", &format!("http://127.0.0.1:{port}/via"), &[], "", false, false, &opts(true, proxy(UpstreamProxyType::HttpConnect, pp)));
        assert_eq!(r.body, "ok", "{:?} {} {:?}", r.error, r.status, targets.lock().unwrap());
        // plain HTTP is forwarded to the proxy with an absolute URL (no CONNECT)
        assert_eq!(*targets.lock().unwrap(), [format!("http://127.0.0.1:{port}/via")]);
        assert_eq!(*lines.lock().unwrap(), ["GET /via HTTP/1.1"]);
        // and HTTPS (with checking off: the test server's certificate isn't trusted)
        let tls = untrusted_https_server();
        let r = send("GET", &format!("https://127.0.0.1:{tls}/"), &[], "", false, false, &opts(false, proxy(UpstreamProxyType::HttpConnect, pp)));
        assert_eq!(r.body, "secure", "{:?}", r.error);
        assert_eq!(targets.lock().unwrap().last().unwrap(), &format!("127.0.0.1:{tls}"));
    }

    #[test]
    fn requests_go_through_a_socks5_proxy() {
        let (port, lines) = http_server();
        let (pp, targets) = mock::socks5_proxy();
        let r = send("GET", &format!("http://127.0.0.1:{port}/socks"), &[], "", false, false, &opts(true, proxy(UpstreamProxyType::Socks5, pp)));
        assert_eq!(r.body, "ok", "{:?}", r.error);
        assert_eq!(*targets.lock().unwrap(), [format!("127.0.0.1:{port}")]);
        assert_eq!(*lines.lock().unwrap(), ["GET /socks HTTP/1.1"]);
    }

    #[test]
    fn an_unusable_upstream_proxy_sends_nothing() {
        let (port, lines) = http_server();
        let broken = UpstreamProxyConfig { enabled: true, host: String::new(), ..Default::default() };
        assert!(agent(false, &opts(true, broken.clone())).is_err());
        let r = send("GET", &format!("http://127.0.0.1:{port}/"), &[], "", false, false, &opts(true, broken));
        assert!(r.error.unwrap().contains("no host"));
        std::thread::sleep(Duration::from_millis(100));
        assert!(lines.lock().unwrap().is_empty(), "not sent directly instead");
        // proxy off, or "Direct": a plain agent
        assert!(agent(false, &opts(true, UpstreamProxyConfig { enabled: true, proxy_type: UpstreamProxyType::Direct, ..Default::default() })).is_ok());
    }

    /// Answers every request with exactly these bytes, whatever they are. It is the only way
    /// to put a response of a chosen shape in front of the client: a version of its own, a
    /// body framed in chunks, a header block with or without a length.
    fn raw_response_server(response: &'static str) -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut line = String::new();
                while r.read_line(&mut line).is_ok_and(|n| n > 2) {
                    line.clear();
                }
                let mut s = s;
                let _ = s.write_all(response.as_bytes());
            }
        });
        port
    }

    /// The value of one header of a reconstructed message's head, and how many lines name it.
    fn header_of(head: &str, name: &str) -> (Option<String>, usize) {
        let named: Vec<String> = head
            .lines()
            .skip(1) // the status line
            .filter_map(|l| l.split_once(':'))
            .filter(|(k, _)| k.trim().eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim().to_string())
            .collect();
        (named.first().cloned(), named.len())
    }

    /// A reconstructed response has to read as an HTTP message. Its first line is a status
    /// line naming the version the response gave itself, and its header block describes the
    /// body printed under it -- which is the body as it was read, not as it was framed. The
    /// client reads a chunked body whole and de-chunks it on the way in, so a
    /// `transfer-encoding: chunked` left in the block would frame chunks that are no longer
    /// there and leave the message with no length at all; an accurate `content-length` takes
    /// its place.
    #[test]
    fn a_reconstructed_response_reads_as_an_http_message_matrix() {
        struct Case {
            name: &'static str,
            /// The response the server puts on the wire, byte for byte.
            response: &'static str,
            first_line: &'static str,
            body: &'static str,
        }
        let cases = [
            Case {
                name: "a chunked body is de-chunked and given a length of its own",
                response: "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n\
                           5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
                first_line: "HTTP/1.1 200 OK",
                body: "hello world",
            },
            Case {
                name: "an error response says so on its status line",
                response: "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot there",
                first_line: "HTTP/1.1 404 Not Found",
                body: "not there",
            },
            Case {
                name: "the version is the response's own, not one assumed for it",
                response: "HTTP/1.0 203 Non-Authoritative Information\r\nContent-Length: 4\r\nConnection: close\r\n\r\nmeh!",
                first_line: "HTTP/1.0 203 Non-Authoritative Information",
                body: "meh!",
            },
            Case {
                name: "a chunked response with nothing in it still gets a length",
                response: "HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
                first_line: "HTTP/1.1 204 No Content",
                body: "",
            },
        ];
        assert_table!(cases, |idx, case| {
            let port = raw_response_server(case.response);
            let r = send("GET", &format!("http://127.0.0.1:{port}/p"), &[], "", false, true, &opts(true, Default::default()));
            let message = r.raw_response();
            let what = format!("case #{idx} ({})", case.name);
            assert_eq!(r.error, None, "{what}: {message:?}");

            assert_eq!(message.lines().next(), Some(case.first_line), "{what}: the status line ({message:?})");
            let (head, body) = message.split_once("\n\n").unwrap_or_else(|| panic!("{what}: head and body are separated by a blank line ({message:?})"));
            assert_eq!(body, case.body, "{what}: the body ({message:?})");

            assert_eq!(header_of(head, "transfer-encoding").0, None, "{what}: the chunked framing is gone ({head:?})");
            assert_eq!(
                header_of(head, "content-length"),
                (Some(case.body.len().to_string()), 1),
                "{what}: one accurate length, counting the body that is there ({head:?})"
            );

            // and what the rest of the app reads of the same response is unchanged: the
            // status without its version, for the tables and for `status_code`
            assert_eq!(r.status, case.first_line.split_once(' ').map(|(_, rest)| rest).unwrap_or_default(), "{what}: the status field");
            assert_eq!(r.version, case.first_line.split_once(' ').map(|(v, _)| v).unwrap_or_default(), "{what}: the version field");
            assert_eq!(r.length, case.body.len(), "{what}: the recorded byte count");
            assert_eq!(status_code(&r.status), Some(case.first_line.split_whitespace().nth(1).unwrap().parse().unwrap()), "{what}: and the code read back out of it");
        });
    }

    /// A request that never got a response has no status line to print and no headers to
    /// print either: what stands in its place is the note saying what went wrong, on its own
    /// first line, with the detail under it.
    #[test]
    fn a_failed_connection_reconstructs_as_the_note_in_its_place() {
        // a port nothing is listening on: bound, read for its number, then dropped
        let dead = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let r = send("GET", &format!("http://127.0.0.1:{dead}/p"), &[], "", false, true, &opts(true, Default::default()));
        assert!(r.error.is_some(), "the connection failed");
        let message = r.raw_response();
        assert!(!message.starts_with("HTTP/"), "no version is invented for a response that never came: {message:?}");
        let (head, body) = message.split_once("\n\n").expect("head and body are still separated");
        assert_eq!(head, "— (transport error)", "the head is the note alone, with no empty header line under it");
        assert!(body.starts_with("Request failed:"), "and the detail is the body: {body:?}");
    }

    /// One recorded exchange, distinguishable by its path.
    fn entry_with(id: usize, path: &str) -> HttpEntry {
        HttpEntry {
            row: EntryRow {
                id, tool: "Proxy".into(), method: "GET".into(), host: "shop.test".into(), path: path.into(),
                status: "200 OK".into(), length: 0, mime: String::new(),
                url: format!("http://shop.test{path}"), truncated: false, time: 0, elapsed_ms: 0, graphql: String::new(), ..Default::default()
            }, request: Default::default(), response: Default::default(),
        }
    }

    /// The store keeps what it is told to and no more, dropping the oldest as new ones arrive.
    #[test]
    fn the_store_evicts_the_oldest_once_it_is_full() {
        let rec = Recorder::new(3);
        for i in 1..=5 {
            assert!(rec.record(|id| entry_with(id, &format!("/p{i}"))).is_some(), "entry {i} was recorded");
        }
        let kept = rec.history.entries();
        assert_eq!(kept.len(), 3, "only the limit is held");
        let paths: Vec<String> = kept.iter().map(|e| e.path.clone()).collect();
        assert_eq!(paths, ["/p3", "/p4", "/p5"], "and it is the newest that are held");
        assert!(!rec.paused(), "evicting does not stop the capture");
    }

    /// Told to hold instead, it stops recording and says so, so the start of an engagement is
    /// what survives rather than the end of it.
    #[test]
    fn the_store_can_hold_the_capture_instead_of_evicting() {
        let rec = Recorder::new_pausing(3);
        for i in 1..=3 {
            assert!(rec.record(|id| entry_with(id, &format!("/p{i}"))).is_some(), "entry {i}");
        }
        assert!(rec.record(|id| entry_with(id, "/over")).is_none(), "the one past the limit is not recorded");
        assert!(rec.paused(), "and the capture switch is set, which is what the Logger shows");
        let kept = rec.history.entries();
        assert_eq!(kept.len(), 3);
        let paths: Vec<String> = kept.iter().map(|e| e.path.clone()).collect();
        assert_eq!(paths, ["/p1", "/p2", "/p3"], "the oldest are the ones kept");
    }

    /// The limit is shared, so raising it in Settings reaches a sender that is already running.
    #[test]
    fn raising_the_limit_reaches_a_recorder_already_in_use() {
        let rec = Recorder::new(2);
        for i in 1..=4 {
            let _ = rec.record(|id| entry_with(id, &format!("/p{i}")));
        }
        assert_eq!(rec.history.entries().len(), 2);
        rec.limit.store(5, std::sync::atomic::Ordering::Relaxed);
        for i in 5..=7 {
            let _ = rec.record(|id| entry_with(id, &format!("/p{i}")));
        }
        assert_eq!(rec.history.entries().len(), 5, "the new limit took effect on the same recorder");
    }

    /// A raw server that answers with exactly the bytes it is given, so a test can say what
    /// goes on the wire down to the capitalisation.
    fn raw_server(reply: &'static [u8]) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let _ = crate::test_utils::read_http_request(&stream);
                let mut stream = stream;
                let _ = std::io::Write::write_all(&mut stream, reply);
            }
        });
        origin
    }

    /// The response is recorded with its header names spelled as the server spelled them.
    ///
    /// Read back through a client that normalises, `Content-Length` came out `content-length`
    /// and `X-Frame-Options` came out `x-frame-options`, so the same response read one way in
    /// Proxy history and another in Repeater. Casing is evidence in its own right -- which
    /// header a server echoes, and how, is often the whole finding -- so a pane labelled Raw
    /// has to show what arrived.
    #[test]
    fn a_raw_send_keeps_the_header_names_the_server_wrote() {
        let origin = raw_server(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Frame-Options: DENY\r\n\
              Set-Cookie: a=b\r\nSeRvEr: odd/1.0\r\n\r\nok",
        );
        let opts = SendOptions::default();
        let r = send_raw("GET", &format!("{origin}/x"), &[], "", false, true, &opts);
        assert_eq!(r.error, None, "the request went out: {:?}", r.error);
        assert_eq!(r.status, "200 OK");
        assert!(r.headers.contains("Content-Length: 2"), "casing kept: {:?}", r.headers);
        assert!(r.headers.contains("X-Frame-Options: DENY"), "casing kept: {:?}", r.headers);
        assert!(r.headers.contains("SeRvEr: odd/1.0"), "even odd casing is kept: {:?}", r.headers);
        assert_eq!(r.body, "ok");
    }

    /// A chunked body is joined up and given a length that matches it, as the recorded message
    /// has to describe the body it actually carries.
    #[test]
    fn a_raw_send_joins_a_chunked_body_and_relabels_it() {
        let origin = raw_server(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n\
              4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n",
        );
        let opts = SendOptions::default();
        let r = send_raw("GET", &format!("{origin}/c"), &[], "", false, true, &opts);
        assert_eq!(r.body, "Wikipedia", "the chunks are joined: {:?}", r.body);
        assert!(!r.headers.to_lowercase().contains("transfer-encoding"),
            "the framing that no longer applies is gone: {:?}", r.headers);
        assert!(r.headers.contains("Content-Length: 9"), "and a length that matches: {:?}", r.headers);
    }

    /// Redirects are followed only when asked, so a 302 can be read as a 302.
    #[test]
    fn a_raw_send_follows_a_redirect_only_when_told_to() {
        let origin = raw_server(b"HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\n\r\n");
        let opts = SendOptions::default();
        let r = send_raw("GET", &format!("{origin}/go"), &[], "", false, true, &opts);
        assert_eq!(r.status, "302 Found", "left alone, the redirect is the response");
        assert!(r.headers.contains("Location: /next"), "and its Location is readable: {:?}", r.headers);
    }

    #[test]
    fn platform_auth_digest_and_ntlm_handshake() {
        use std::io::{BufRead, Write};
        // 1. Digest server: 401 with challenge, then 200 if Authorization: Digest carries username="u"
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in l.incoming().take(2).flatten() {
                let mut s = s;
                let mut br = std::io::BufReader::new(s.try_clone().unwrap());
                let mut req = String::new();
                loop {
                    let mut line = String::new();
                    if br.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" || line == "\n" {
                        break;
                    }
                    req.push_str(&line);
                }
                if req.contains("Authorization: Digest ") && req.contains("username=\"alice\"") {
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\ndigest-ok!");
                } else {
                    let _ = s.write_all(
                        b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"corp\", qop=\"auth\", nonce=\"abc123\"\r\nContent-Length: 0\r\n\r\n",
                    );
                }
            }
        });
        let mut opts = SendOptions::default();
        opts.net.platform_auth.push(crate::auth::PlatformAuthRule {
            enabled: true,
            host: "127.0.0.1".into(),
            scheme: crate::auth::AuthScheme::Digest,
            username: "alice".into(),
            password: "pw".into(),
            ..Default::default()
        });
        let r = send_raw("GET", &format!("http://127.0.0.1:{port}/api"), &[], "", false, true, &opts);
        assert_eq!(r.status, "200 OK", "{:?}", r.error);
        assert_eq!(r.body, "digest-ok!");

        // 2. NTLM server: initial 401 NTLM, then on persistent connection Type 1 -> Type 2 -> Type 3 -> 200 OK
        let l2 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port2 = l2.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in l2.incoming().take(2).flatten() {
                let mut s = s;
                let mut br = std::io::BufReader::new(s.try_clone().unwrap());
                loop {
                    let mut req = String::new();
                    loop {
                        let mut line = String::new();
                        if br.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" || line == "\n" {
                            break;
                        }
                        req.push_str(&line);
                    }
                    if req.is_empty() {
                        break;
                    }
                    let auth_tok = req.lines().find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim().eq_ignore_ascii_case("authorization").then(|| v.trim().to_string())
                    });
                    match auth_tok.as_deref().and_then(|v| v.strip_prefix("NTLM ")) {
                        None => {
                            let _ = s.write_all(b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                            break;
                        }
                        Some(b64) => {
                            let raw = crate::codec::base64_decode(b64);
                            let kind = if raw.len() >= 12 { u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) } else { 0 };
                            if kind == 1 {
                                let mut t2 = vec![0u8; 48];
                                t2[0..8].copy_from_slice(b"NTLMSSP\0");
                                t2[8..12].copy_from_slice(&2u32.to_le_bytes());
                                t2[24..32].copy_from_slice(&[7; 8]);
                                let ch = crate::codec::base64_encode(&t2, false, true);
                                let _ = s.write_all(format!("HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM {ch}\r\nContent-Length: 0\r\n\r\n").as_bytes());
                            } else if kind == 3 {
                                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nntlm-ok!");
                                break;
                            } else {
                                break;
                            }
                        }
                    }
                }
            }
        });
        let mut opts2 = SendOptions::default();
        opts2.net.platform_auth.push(crate::auth::PlatformAuthRule {
            enabled: true,
            host: "127.0.0.1".into(),
            scheme: crate::auth::AuthScheme::Ntlm,
            username: "bob".into(),
            password: "pw".into(),
            domain: "CORP".into(),
            ..Default::default()
        });
        let r2 = send_raw("GET", &format!("http://127.0.0.1:{port2}/sec"), &[], "", false, true, &opts2);
        assert_eq!(r2.status, "200 OK", "{:?}", r2.error);
        assert_eq!(r2.body, "ntlm-ok!");
    }

    #[test]
    fn mtls_client_certificate_handshake() {
        use std::io::{Read, Write};
        let ca = crate::ca::CertificateAuthority::generate().unwrap();
        let (srv_cert, srv_key) = ca.mint_leaf_cert("127.0.0.1").unwrap();
        let mut client_roots = rustls::RootCertStore::empty();
        client_roots.add(rustls_pki_types::CertificateDer::from(ca.ca_cert_der.clone())).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(client_roots), provider.clone())
            .build()
            .unwrap();
        let srv_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_client_cert_verifier(verifier)
                .with_single_cert(vec![srv_cert], srv_key)
                .unwrap(),
        );

        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in l.incoming().take(1).flatten() {
                let conn = rustls::ServerConnection::new(srv_cfg.clone()).unwrap();
                let mut tls = rustls::StreamOwned::new(conn, s);
                let mut buf = [0u8; 1024];
                if tls.read(&mut buf).is_ok() {
                    let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nmtls-ok");
                }
            }
        });

        let dir = std::env::temp_dir().join(format!("forgeproxy-mtls-http-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_file = dir.join("client.pem");
        // Issue a proper client leaf certificate signed by `ca` with ClientAuth EKU.
        let ca_key = rcgen::KeyPair::from_pem(&ca.ca_key_pem).unwrap();
        let issuer = rcgen::Issuer::from_ca_cert_pem(&ca.ca_cert_pem, ca_key).unwrap();
        let client_key = rcgen::KeyPair::generate().unwrap();
        let mut client_params = rcgen::CertificateParams::new(vec!["client.test".into()]).unwrap();
        client_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let client_cert = client_params.signed_by(&client_key, &issuer).unwrap();
        std::fs::write(&cert_file, format!("{}\n{}", client_cert.pem(), client_key.serialize_pem())).unwrap();

        let mut opts = SendOptions::default();
        opts.net.verify_tls = false;
        opts.net.client_certs.push(crate::auth::ClientCertRule {
            enabled: true,
            host: "127.0.0.1".into(),
            cert_path: cert_file.to_string_lossy().into_owned(),
            key_path: String::new(),
        });
        let r = send_raw("GET", &format!("https://127.0.0.1:{port}/mtls"), &[], "", false, true, &opts);
        assert_eq!(r.status, "200 OK", "mTLS succeeded: {:?}", r.error);
        assert_eq!(r.body, "mtls-ok");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
