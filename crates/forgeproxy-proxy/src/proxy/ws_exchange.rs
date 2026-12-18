use super::*;

/// How often the relay looks at each side of a connection while nothing is arriving. Short,
/// because one thread watches both: a long wait on one side would hold up the other.
const WS_POLL: Duration = Duration::from_millis(50);

/// How long to wait on a quiet side while the connection is busy. One thread serves both
/// directions, so whatever it spends waiting on the silent one is taken from the other; while
/// anything is moving that wait is kept short, and it goes back to `WS_POLL` once both have
/// been quiet for a turn.
const WS_POLL_BUSY: Duration = Duration::from_millis(1);

/// How many buffers one direction may take in a turn before the other gets a look in. At the
/// 16 KiB buffer below that is a megabyte, which is plenty for a burst and still bounded.
const MAX_DRAIN: usize = 64;

/// A stream whose socket's read timeout the relay can set, so one thread can watch both ends
/// of a connection without splitting either of them in two.
///
/// A connection cannot simply be cloned and handed to two threads the way an opaque tunnel is:
/// a decrypted one is a TLS session, and its two directions share the keys and the sequence
/// numbers, so only one thread may hold it. Short timeouts on both ends let one thread take
/// turns instead.
pub(super) trait PollTimeout {
    fn set_poll_timeout(&mut self, d: Duration);
    fn set_read_timeout_only(&mut self, d: Duration);
}

impl PollTimeout for TcpStream {
    fn set_poll_timeout(&mut self, d: Duration) {
        let _ = self.set_read_timeout(Some(d));
        let _ = self.set_write_timeout(Some(Duration::from_secs(10)));
    }

    fn set_read_timeout_only(&mut self, d: Duration) {
        let _ = self.set_read_timeout(Some(d));
    }
}

impl<C, T> PollTimeout for rustls::StreamOwned<C, T>
where
    C: std::ops::DerefMut + std::ops::Deref,
    T: Read + Write + PollTimeout,
{
    fn set_poll_timeout(&mut self, d: Duration) {
        self.sock.set_poll_timeout(d);
    }

    fn set_read_timeout_only(&mut self, d: Duration) {
        self.sock.set_read_timeout_only(d);
    }
}

/// Is this request asking to leave HTTP behind for the WebSocket protocol? RFC 6455 §4.1: a
/// GET whose `Upgrade` names the protocol and whose `Connection` carries the `upgrade` token.
pub(super) fn wants_websocket(head: &str) -> bool {
    let first = head.lines().next().unwrap_or("");
    if !first.split_whitespace().next().is_some_and(|m| m.eq_ignore_ascii_case("GET")) {
        return false;
    }
    header_has_token(head, "upgrade", "websocket") && header_has_token(head, "connection", "upgrade")
}

/// An error that only means "nothing arrived in the time allowed". A quiet connection is
/// ordinary, so these are not a reason to end one.
pub(super) fn is_timeout(e: &std::io::Error) -> bool {
    matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut | std::io::ErrorKind::Interrupted)
}

/// The handshake, and the frames that follow when the server agrees to it.
///
/// This is deliberately beside `exchange` rather than inside it. `exchange` rewrites the head
/// it forwards -- dropping `Connection` and forcing `Connection: close` -- and then reads the
/// answer to end of file, neither of which an upgrade survives. Nothing here changes what
/// `exchange` does for every ordinary request.
///
/// Two things that apply to an ordinary request therefore do not apply here, and both are on
/// purpose. Match and replace is not run, because rewriting `Sec-WebSocket-Key` would make
/// the server's answer fail its own check. Intercept does not hold a handshake either: it
/// holds requests, and a handshake is the start of a connection rather than one request to
/// forward or drop. Somebody watching a queue that never fills is told so in the event log.
pub(super) fn websocket_exchange<S: Read + Write + PollTimeout>(sh: &Shared, io: &mut BufReader<S>, head: &str, path: &str, at: &Target, stop: &AtomicBool) {
    let url = at.url(path);
    let started = crate::http::now_ms();
    let ws_intercept_any = sh.intercept.load(Ordering::SeqCst)
        && (sh.intercept_ws_c2s.load(Ordering::SeqCst) || sh.intercept_ws_s2c.load(Ordering::SeqCst));
    if sh.intercept.load(Ordering::SeqCst) && !ws_intercept_any {
        log(&sh.events, format!("Upgrade to {url} was forwarded without being held: enable WebSocket interception to hold messages."));
    }
    // the handshake goes up as it came down, less the headers that are between browser and
    // proxy alone. Match and replace is not applied: an edited key fails the answer check.
    // When WebSocket message interception is on, drop `sec-websocket-extensions` so dropping or
    // editing a frame never desynchronises a permessage-deflate window.
    let mut wire = Vec::new();
    let clean_path = strip_controls(path);
    for (i, line) in head.lines().enumerate() {
        if i == 0 {
            wire.extend_from_slice(format!("GET {clean_path} HTTP/1.1\r\n").as_bytes());
            continue;
        }
        let k = line.split(':').next().unwrap_or("").trim().to_ascii_lowercase();
        if k.starts_with("proxy-") || (ws_intercept_any && k == "sec-websocket-extensions") {
            continue;
        }
        if let Some(clean) = sanitize_header_line(line.trim()) {
            wire.extend_from_slice(clean.as_bytes());
            wire.extend_from_slice(b"\r\n");
        }
    }
    wire.extend_from_slice(b"\r\n");

    let upstream = match sh.connect_target(&at.host, at.port) {
        Ok(s) => s,
        Err(e) => {
            let msg = format!("Could not reach {}: {e}", at.host);
            let _ = io.get_mut().write_all(
                format!("HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}", msg.len()).as_bytes(),
            );
            log_error(&sh.events, format!("WebSocket upgrade to {url} failed: {e}"));
            return;
        }
    };
    let _ = upstream.set_read_timeout(Some(sh.read_timeout()));
    let _ = upstream.set_write_timeout(Some(sh.read_timeout()));
    if at.https {
        let Ok(tls_cfg) = sh.target_tls_for(&at.host) else { return };
        let Ok(name) = rustls_pki_types::ServerName::try_from(at.host.clone()) else { return };
        let Ok(conn) = rustls::ClientConnection::new(tls_cfg, name) else { return };
        relay_handshake(sh, io, &mut BufReader::new(rustls::StreamOwned::new(conn, upstream)), &wire, head, path, at, &url, started, stop);
    } else {
        relay_handshake(sh, io, &mut BufReader::new(upstream), &wire, head, path, at, &url, started, stop);
    }
}

/// Send the handshake, read the answer's head alone, and -- when it is a 101 -- relay.
#[allow(clippy::too_many_arguments)]
fn relay_handshake<S, U>(
    sh: &Shared,
    io: &mut BufReader<S>,
    up: &mut BufReader<U>,
    wire: &[u8],
    head: &str,
    path: &str,
    at: &Target,
    url: &str,
    started: u64,
    stop: &AtomicBool,
) where
    S: Read + Write + PollTimeout,
    U: Read + Write + PollTimeout,
{
    if up.get_mut().write_all(wire).is_err() {
        return;
    }
    // only the head: a server that agrees never closes, so reading to end of file would wait
    // for the read timeout and then throw the whole connection away
    let answer = match read_head_bytes_stoppable(up, sh.read_timeout(), stop) {
        Ok(b) => b,
        Err(_) => return,
    };
    // `read_head_bytes` stops at the blank line and does not keep it, so the head has to be
    // closed again before it goes on: without it the browser reads the first frames as more
    // headers and the handshake never finishes.
    let mut answer = answer;
    answer.extend_from_slice(b"\r\n");
    let (answer_head, _) = crate::codec::decode_header_bytes(&answer);
    let status_line = answer_head.lines().next().unwrap_or("").trim().to_string();
    // recorded the way every other status is: the code and its reason, without the version
    let status_text = status_line.split_once(' ').map_or(status_line.clone(), |(_, rest)| rest.to_string());
    let code = crate::http::status_code(&status_text).unwrap_or(0);
    if io.get_mut().write_all(&answer).is_err() {
        return;
    }

    if code != 101 {
        // The server would not switch protocols, so this is an ordinary response and the
        // browser needs all of it: a head promising a body followed by nothing is a network
        // error, and the reason it refused is the one thing worth reading. Only the head was
        // read above, so the body is still coming.
        let body = read_refusal_body(up, &answer_head);
        let written = io.get_mut().write_all(&body).is_ok();
        let shown = if written { String::from_utf8_lossy(&body).into_owned() } else { String::new() };
        let full = if shown.is_empty() { answer_head.clone() } else { format!("{}\n\n{shown}", answer_head.replace("\r\n", "\n").trim_end()) };
        record_handshake(sh, head, &full, path, at, url, &status_text, started, body.len());
        return;
    }
    if let Some(key) = header(head, "sec-websocket-key") {
        let expected = crate::websocket::accept_key(key);
        let given = header(&answer_head, "sec-websocket-accept").unwrap_or("");
        if given != expected {
            log_warning(&sh.events, format!("{url} answered the WebSocket handshake with an accept key that does not match the one offered."));
        }
    }
    let entry_id = record_handshake(sh, head, &answer_head, path, at, url, &status_text, started, 0);
    log(&sh.events, format!("WebSocket open: {url}"));
    let negotiated = crate::websocket::negotiated(&answer_head);
    // the app may want to put a frame on this connection; only this thread may write to it,
    // so it is reached through a channel and listed while it lasts
    let (tx, outbox) = channel();
    let link_id = crate::websocket::next_link_id();
    sh.ws_live.lock().unwrap_or_else(|e| e.into_inner()).push(crate::websocket::LiveLink {
        link_id,
        entry_id,
        host: at.authority(),
        path: path.to_string(),
        opened: started,
        send: tx,
    });
    let listed = Listed { links: sh.ws_live.clone(), link_id };
    relay(sh, io, up, entry_id, at, path, &negotiated, &outbox, stop);
    drop(listed);
    log(&sh.events, format!("WebSocket closed: {url}"));
}

/// The body of a response that refused an upgrade. Framed by `Content-Length` when it says
/// one, and otherwise read until the connection closes, which is what a refusal does.
/// Bounded by the same ceiling as any other response the proxy holds.
fn read_refusal_body<U: Read + Write>(up: &mut BufReader<U>, answer_head: &str) -> Vec<u8> {
    let mut body = Vec::new();
    match header(answer_head, "content-length").and_then(|v| v.trim().parse::<u64>().ok()) {
        Some(n) => {
            let _ = up.take(n.min(MAX_BUFFERED)).read_to_end(&mut body);
        }
        None => {
            let _ = up.take(MAX_BUFFERED).read_to_end(&mut body);
        }
    }
    body
}

/// Record the handshake as a history entry, so the connection can be found among the traffic
/// and the messages have something to point back at.
#[allow(clippy::too_many_arguments)]
fn record_handshake(sh: &Shared, head: &str, answer_head: &str, path: &str, at: &Target, url: &str, status: &str, started: u64, length: usize) -> usize {
    let request = format!("{}\n\n", head.replace("\r\n", "\n").trim_end());
    let response = if answer_head.contains("\n\n") {
        answer_head.replace("\r\n", "\n")
    } else {
        format!("{}\n\n", answer_head.replace("\r\n", "\n").trim_end())
    };
    sh.recorder()
        .record(|id| HttpEntry {
            row: EntryRow {
                id,
                tool: "Proxy".into(),
                method: "GET".into(),
                host: at.host.clone(),
                path: path.to_string(),
                status: status.to_string(),
                length,
                mime: String::new(),
                url: url.to_string(),
                truncated: false,
                time: started,
                elapsed_ms: crate::http::now_ms().saturating_sub(started),
                graphql: String::new(),
                ..Default::default()
            },
            request: request.into(),
            response: response.into(),
        })
        .unwrap_or(0)
}

/// Carry frames both ways until one side goes away, reading a copy of each as it passes.
///
/// What goes on the wire is always the bytes that arrived, mask and all. The copy that is
/// taken apart for reading is exactly that -- a copy -- so nothing here can change what the
/// two ends of the connection say to each other.
/// Takes a connection off the live list however the relay ends, including on a panic.
struct Listed {
    links: crate::websocket::LiveLinks,
    link_id: u64,
}

impl Drop for Listed {
    fn drop(&mut self) {
        self.links.lock().unwrap_or_else(|e| e.into_inner()).retain(|l| l.link_id != self.link_id);
    }
}

#[allow(clippy::too_many_arguments)]
fn relay<S, U>(sh: &Shared, io: &mut BufReader<S>, up: &mut BufReader<U>, entry_id: usize, at: &Target, path: &str, negotiated: &crate::websocket::Negotiated, outbox: &std::sync::mpsc::Receiver<Vec<u8>>, stop: &AtomicBool)
where
    S: Read + Write + PollTimeout,
    U: Read + Write + PollTimeout,
{
    io.get_mut().set_poll_timeout(WS_POLL);
    up.get_mut().set_poll_timeout(WS_POLL);
    let url = at.url(path);

    // each direction compresses against a window of its own, kept for the connection unless
    // the handshake said to start afresh each message
    let mut client_side = Decoding {
        bytes: Vec::new(),
        pending_wire: Vec::new(),
        frag_wire: Vec::new(),
        joiner: crate::websocket::Reassembler::new(negotiated.deflate, negotiated.client_no_context_takeover),
        lost: false,
    };
    let mut server_side = Decoding {
        bytes: Vec::new(),
        pending_wire: Vec::new(),
        frag_wire: Vec::new(),
        joiner: crate::websocket::Reassembler::new(negotiated.deflate, negotiated.server_no_context_takeover),
        lost: false,
    };

    // Whatever the buffered readers took along with the handshake heads is already off the
    // sockets and is really the first frames. It has to be forwarded here: no later read will
    // return it, and dropping it is the bug an opaque tunnel has.
    let from_client = io.buffer().to_vec();
    io.consume(from_client.len());
    if !from_client.is_empty()
        && !relay_chunk(sh, &from_client, up.get_mut(), &mut client_side, crate::websocket::Direction::ClientToServer, entry_id, at, path, &url, stop)
    {
        return;
    }
    let from_server = up.buffer().to_vec();
    up.consume(from_server.len());
    if !from_server.is_empty()
        && !relay_chunk(sh, &from_server, io.get_mut(), &mut server_side, crate::websocket::Direction::ServerToClient, entry_id, at, path, &url, stop)
    {
        return;
    }
    let mut buf = vec![0u8; 16 * 1024];
    let mut busy = false;

    loop {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        let moved_before = busy;
        busy = false;
        // If WebSocket interception was just switched off while a partial frame waited, flush it.
        if !should_hold_ws(sh, crate::websocket::Direction::ClientToServer, &url) && (!client_side.frag_wire.is_empty() || !client_side.pending_wire.is_empty()) {
            if !flush_ws_pending(&mut client_side, up.get_mut()) {
                return;
            }
        }
        if !should_hold_ws(sh, crate::websocket::Direction::ServerToClient, &url) && (!server_side.frag_wire.is_empty() || !server_side.pending_wire.is_empty()) {
            if !flush_ws_pending(&mut server_side, io.get_mut()) {
                return;
            }
        }
        // Each side is emptied while it still has something ready, rather than a buffer per
        // turn: one thread watches both, so a side read only once per poll would hold a
        // stream to a few hundred KB a second. The cap is what stops a busy direction
        // starving the other one.
        for _ in 0..MAX_DRAIN {
            match io.get_mut().read(&mut buf) {
                // the browser closed: nothing more will come, and the target is told by the
                // connection going down with this thread
                Ok(0) => return,
                Ok(n) => {
                    if !relay_chunk(sh, &buf[..n], up.get_mut(), &mut client_side, crate::websocket::Direction::ClientToServer, entry_id, at, path, &url, stop) {
                        return;
                    }
                    busy = true;
                    // a read that did not fill the buffer has emptied the socket; asking
                    // again would only wait out the poll
                    if n < buf.len() {
                        break;
                    }
                }
                Err(e) if is_timeout(&e) => break,
                Err(_) => return,
            }
        }
        for _ in 0..MAX_DRAIN {
            match up.get_mut().read(&mut buf) {
                Ok(0) => return,
                Ok(n) => {
                    if !relay_chunk(sh, &buf[..n], io.get_mut(), &mut server_side, crate::websocket::Direction::ServerToClient, entry_id, at, path, &url, stop) {
                        return;
                    }
                    busy = true;
                    if n < buf.len() {
                        break;
                    }
                }
                Err(e) if is_timeout(&e) => break,
                Err(_) => return,
            }
        }
        // Anything the app has composed goes out as if the browser had sent it, and is read
        // back the same way so the stream shows it -- but only between frames. Whatever is
        // left in `from_client` has already been forwarded, so it is a frame the browser is
        // still part-way through: putting another frame out now would splice it into that
        // payload and desync the connection for good. The channel holds it until the turn
        // after the frame finishes.
        while !client_side.lost && client_side.bytes.is_empty() && client_side.pending_wire.is_empty() && !client_side.joiner.in_fragment() {
            let Ok(composed) = outbox.try_recv() else { break };
            if up.get_mut().write_all(&composed).is_err() {
                return;
            }
            client_side.bytes.extend_from_slice(&composed);
            drain(sh, &mut client_side, crate::websocket::Direction::ClientToServer, entry_id, at, path);
            busy = true;
        }
        // only when it changes, so a quiet connection costs nothing to keep open
        if busy != moved_before {
            let wait = if busy { WS_POLL_BUSY } else { WS_POLL };
            io.get_mut().set_poll_timeout(wait);
            up.get_mut().set_poll_timeout(wait);
        }
    }
}

/// Flush any bytes held back for WebSocket interception straight onto the peer socket.
fn flush_ws_pending<W: Write>(d: &mut Decoding, peer: &mut W) -> bool {
    for f in d.frag_wire.drain(..) {
        if peer.write_all(&f).is_err() {
            return false;
        }
    }
    if !d.pending_wire.is_empty() {
        let rest = std::mem::take(&mut d.pending_wire);
        if peer.write_all(&rest).is_err() {
            return false;
        }
    }
    true
}

/// Forward or intercept a newly read slice of WebSocket bytes in `direction`. Returns `false`
/// when writing to `peer` fails and the connection should close.
#[allow(clippy::too_many_arguments)]
fn relay_chunk<W: Write>(
    sh: &Shared,
    chunk: &[u8],
    peer: &mut W,
    d: &mut Decoding,
    direction: crate::websocket::Direction,
    entry_id: usize,
    at: &Target,
    path: &str,
    url: &str,
    stop: &AtomicBool,
) -> bool {
    if d.lost || !should_hold_ws(sh, direction, url) {
        if !flush_ws_pending(d, peer) {
            return false;
        }
        if peer.write_all(chunk).is_err() {
            return false;
        }
        d.bytes.extend_from_slice(chunk);
        drain(sh, d, direction, entry_id, at, path);
        return true;
    }
    d.pending_wire.extend_from_slice(chunk);
    loop {
        match crate::websocket::next_frame(&d.pending_wire) {
            Ok(Some((frame, used))) => {
                let raw_frame: Vec<u8> = d.pending_wire.drain(..used).collect();
                if frame.opcode.is_control() {
                    // Ping, Pong and Close frames always pass through immediately.
                    if peer.write_all(&raw_frame).is_err() {
                        return false;
                    }
                    if let Some(message) = d.joiner.push(frame) {
                        record_message(sh, message, direction, entry_id, at, path);
                    }
                    continue;
                }
                d.frag_wire.push(raw_frame);
                if let Some(message) = d.joiner.push(frame) {
                    let frag_wire = std::mem::take(&mut d.frag_wire);
                    let orig_text = crate::websocket::payload_for(message.opcode, &message.payload);
                    let note = format!("{} ({})", message.opcode.label(), direction.label());
                    match hold_item(sh, HeldKind::WebSocket(direction), orig_text.clone(), url.to_string(), note, stop) {
                        Some(Decision::Forward(edited)) | Some(Decision::ForwardAndInterceptResponse(edited)) => {
                            if edited == orig_text {
                                for f in frag_wire {
                                    if peer.write_all(&f).is_err() {
                                        return false;
                                    }
                                }
                                record_message(sh, message, direction, entry_id, at, path);
                            } else {
                                let new_payload = if message.opcode == crate::websocket::Opcode::Binary {
                                    let digits: Vec<char> = edited.chars().filter(|c| !c.is_whitespace()).collect();
                                    if !digits.is_empty() && digits.len() % 2 == 0 && digits.iter().all(char::is_ascii_hexdigit) {
                                        crate::codec::hex_decode(&edited)
                                    } else {
                                        edited.as_bytes().to_vec()
                                    }
                                } else {
                                    edited.as_bytes().to_vec()
                                };
                                let mask = (direction == crate::websocket::Direction::ClientToServer).then(crate::websocket::masking_key);
                                let wire = crate::websocket::encode(message.opcode, &new_payload, mask);
                                if peer.write_all(&wire).is_err() {
                                    return false;
                                }
                                let edited_msg = crate::websocket::Message {
                                    opcode: message.opcode,
                                    payload: new_payload,
                                    frames: 1,
                                    compressed: false,
                                    truncated: false,
                                };
                                record_message(sh, edited_msg, direction, entry_id, at, path);
                            }
                        }
                        _ => {
                            log(&sh.events, format!("Dropped WebSocket {} message on {url}", direction.label().to_ascii_lowercase()));
                        }
                    }
                }
            }
            Ok(None) => {
                if d.pending_wire.len() > MAX_PENDING {
                    if !flush_ws_pending(d, peer) {
                        return false;
                    }
                    d.lost = true;
                }
                return true;
            }
            Err(_) => {
                if !flush_ws_pending(d, peer) {
                    return false;
                }
                d.lost = true;
                return true;
            }
        }
    }
}

/// One direction of a connection, as it is being read.
struct Decoding {
    /// Bytes seen but not yet made into a whole frame. Everything here has already been
    /// forwarded; this is only the copy being taken apart.
    bytes: Vec<u8>,
    /// Bytes held back while WebSocket interception is active for this direction.
    pending_wire: Vec<u8>,
    /// Wire frames of an in-progress fragmented message being held for WebSocket interception.
    frag_wire: Vec<Vec<u8>>,
    joiner: crate::websocket::Reassembler,
    /// Set once the thread of this direction has been lost. The relay carries on either way;
    /// what stops is reading a copy of it.
    lost: bool,
}

/// The most a direction may be sitting on before it is given up as unreadable: one frame of
/// the largest size followed, and room for the start of the next.
const MAX_PENDING: usize = crate::websocket::MAX_FRAME as usize + 64 * 1024;

/// Past this, a buffer that grew for one big frame gives the room back rather than holding it
/// for the life of the connection.
const KEEP_CAPACITY: usize = 256 * 1024;

/// Take every whole frame out of `d.bytes`, keeping the tail of a frame still arriving.
fn drain(
    sh: &Shared,
    d: &mut Decoding,
    direction: crate::websocket::Direction,
    entry_id: usize,
    at: &Target,
    path: &str,
) {
    if d.lost {
        d.bytes.clear();
        return;
    }
    // what a direction that cannot be followed any further does: say so once, and stop
    let give_up = |d: &mut Decoding, why: String| {
        log_warning(
            &sh.events,
            format!("WebSocket messages on {}{path} can no longer be followed ({why}); the connection carries on, but what it says is no longer recorded.", at.host),
        );
        d.lost = true;
        d.bytes = Vec::new();
    };
    loop {
        match crate::websocket::next_frame(&d.bytes) {
            Ok(Some((frame, used))) => {
                d.bytes.drain(..used);
                if let Some(message) = d.joiner.push(frame) {
                    record_message(sh, message, direction, entry_id, at, path);
                }
            }
            Ok(None) => {
                // a frame still arriving -- unless there is more waiting than any frame this
                // build follows could be, in which case the reading is out of step
                if d.bytes.len() > MAX_PENDING {
                    give_up(d, format!("{} bytes with no whole frame in them", d.bytes.len()));
                } else if d.bytes.is_empty() && d.bytes.capacity() > KEEP_CAPACITY {
                    d.bytes.shrink_to(KEEP_CAPACITY);
                }
                return;
            }
            Err(e) => {
                // The rest of this frame's payload is still coming and there is no way to
                // tell it from the frames after it: carrying on would read that payload as
                // headers and invent a message out of every few bytes of it.
                give_up(d, format!("{e:?}"));
                return;
            }
        }
    }
}

fn record_message(sh: &Shared, m: crate::websocket::Message, direction: crate::websocket::Direction, entry_id: usize, at: &Target, path: &str) {
    if sh.capture_paused.load(Ordering::SeqCst) {
        return;
    }
    // Everything expensive happens before the lock: rendering a megabyte of binary as hex is
    // an allocation per byte, and the window reads this store on every frame it draws.
    let length = m.payload.len();
    // text when the frame carries text, hex when it carries bytes
    let payload = crate::websocket::payload_for(m.opcode, &m.payload);
    let message = crate::websocket::WsMessage {
        id: 0,
        entry_id,
        host: at.authority(),
        path: path.to_string(),
        tls: Some(at.https),
        direction,
        opcode: m.opcode,
        frames: m.frames,
        compressed: m.compressed,
        truncated: m.truncated,
        length,
        payload,
        time: crate::http::now_ms(),
    };

    let limit = sh.entry_limit.load(Ordering::Relaxed).max(1);
    let mut kept = sh.ws_messages.lock().unwrap_or_else(|e| e.into_inner());
    if kept.len() >= limit {
        if sh.pause_when_full.load(Ordering::Relaxed) {
            return;
        }
        let over = kept.len() + 1 - limit;
        kept.drain(..over);
    }
    let id = {
        let mut next = sh.ws_next_id.lock().unwrap_or_else(|e| e.into_inner());
        *next += 1;
        *next
    };
    kept.push(Arc::new(crate::websocket::WsMessage { id, ..message }));
}

/// One request (its head already read from `io`): read the body, rebuild it without proxy
/// headers, apply request rules, hold it for Intercept, send it upstream, apply response
/// rules, answer the client and record it in history. With `keep_alive` the response is
/// framed (Content-Length) so the client connection can carry more requests. Returns false
/// when the connection should end.
#[allow(clippy::too_many_arguments)]
pub(super) fn exchange<S: Read + Write>(sh: &Shared, io: &mut BufReader<S>, head: &str, latin1: bool, mut method: String, mut path: String, at: &Target, keep_alive: bool, stop: &AtomicBool) -> bool {
    // what history records: the request as it is finally sent, which Intercept may have had
    // the user rewrite. The connection itself stays with `at`, which it was opened to.
    let mut host = at.host.clone();
    // a port an edited Host header carries, for the recorded URL
    let mut edited_port: Option<u16> = None;
    // body: strict Content-Length framing; read as it arrives (no allocation up front)
    let framing = match request_body_length(head) {
        Ok(f) => f,
        Err((code, reason, msg)) => {
            reject(sh, io.get_mut(), code, reason, &msg);
            return false;
        }
    };
    // a client that asked to be told before it sends its body is told: the proxy wants it
    if header_has_token(head, "expect", "100-continue") && framing != BodyLen::Fixed(0) {
        if io.get_mut().write_all(b"HTTP/1.1 100 Continue\r\n\r\n").is_err() || io.get_mut().flush().is_err() {
            return false;
        }
    }
    let mut body = Vec::new();
    let dechunked = framing == BodyLen::Chunked;
    let len = match framing {
        BodyLen::Fixed(len) => {
            if io.by_ref().take(len).read_to_end(&mut body).is_err() || (body.len() as u64) < len {
                return false;
            }
            len
        }
        BodyLen::Chunked => match read_chunked_body(io) {
            Some(b) => {
                body = b;
                body.len() as u64
            }
            None => {
                reject(sh, io.get_mut(), 400, "Bad Request", "The chunked request body could not be read, or is larger than the proxy accepts.");
                return false;
            }
        },
    };
    // a body that isn't UTF-8 (an upload, protobuf...) is forwarded byte for byte: the rules
    // don't touch it, and Intercept shows a placeholder in its place
    let text_body = std::str::from_utf8(&body).ok().map(String::from);
    let placeholder = format!("[binary body: {} bytes, forwarded unchanged; edits here are ignored]", body.len());
    // rebuild the request in origin form, without proxy or Connection-nominated hop-by-hop headers
    let nominated: Vec<String> = head
        .lines()
        .skip(1)
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case("connection").then_some(v)
        })
        .flat_map(|v| v.split(',').map(|t| t.trim().to_ascii_lowercase()))
        .filter(|t| !t.is_empty())
        .collect();
    let mut lines: Vec<String> = Vec::new();
    for l in head.lines().skip(1) {
        let k = l.split(':').next().unwrap_or("").trim().to_ascii_lowercase();
        if k.starts_with("proxy-")
            || k == "connection"
            || k == "keep-alive"
            || k == "te"
            || k == "upgrade"
            || k == "expect"
            || (dechunked && k == "transfer-encoding")
            || nominated.iter().any(|n| n == &k)
        {
            continue;
        }
        lines.push(l.trim_end().to_string());
    }
    lines.push("Connection: close".into());
    let headers_text = lines.join("\n");
    let req_url_for_scope = at.url(&path);
    let in_scope = sh.scope.lock().unwrap_or_else(|e| e.into_inner()).is_in_scope(&req_url_for_scope);
    let rules_all = sh.rules.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let rules_now = rewrite::filter_for_target(&rules_all, &at.host, in_scope);
    let (headers_text, body_text, req_warnings) = match &text_body {
        Some(t) => rewrite::apply_collecting(&rules_now, true, &headers_text, t),
        None => {
            let (h, _, w) = rewrite::apply_collecting(&rules_now, true, &headers_text, "");
            (h, placeholder.clone(), w)
        }
    };
    for w in &req_warnings {
        log_warning(&sh.events, format!("Match & Replace: {w} on {method} {}", at.url(&path)));
    }
    let scripts_now = sh.scripts.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let (headers_text, body_text) = if scripts_now.is_empty() {
        (headers_text, body_text)
    } else {
        let (h, b, script_msgs) = match &text_body {
            Some(_) => crate::script::run_request_hooks(
                &scripts_now,
                &req_url_for_scope,
                in_scope,
                &method,
                &path,
                &headers_text,
                &body_text,
            ),
            None => {
                let (h, _, m) = crate::script::run_request_hooks(
                    &scripts_now,
                    &req_url_for_scope,
                    in_scope,
                    &method,
                    &path,
                    &headers_text,
                    "",
                );
                (h, body_text, m)
            }
        };
        for msg in script_msgs {
            log(&sh.events, msg);
        }
        (h, b)
    };
    // the request line gets its own rules, so a path or a method can be rewritten without a
    // rule reaching the same text in a header; history then follows what the rule produced
    let first_line = rewrite::apply_first_line(&rules_now, &format!("{method} {path} HTTP/1.1"));
    let mut raw = format!("{first_line}\n{headers_text}\n\n{body_text}");
    if let Some(f) = crate::http::request_facts(&raw) {
        (method, path) = (f.method, f.path);
    }

    let mut intercept_this_response = false;
    if should_hold(sh, &path, &at.url(&path)) {
        let decision = hold_item(sh, HeldKind::Request, raw.clone(), at.url(&path), String::new(), stop);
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
                // a hand-edited request line or Host header is what goes on the wire, so the
                // history row, the site map and the entry's URL follow it rather than the
                // method, path and host the request first arrived with
                if let Some(f) = crate::http::request_facts(&raw) {
                    (method, path) = (f.method, f.path);
                    if !f.host.is_empty() {
                        let (h, p) = crate::http::split_authority(&f.host);
                        host = h.trim_start_matches('[').trim_end_matches(']').to_string();
                        edited_port = p;
                    }
                }
                // the body may have been edited too. The wire gets a corrected Content-Length
                // below; this keeps the recorded request saying the same thing. A body that
                // isn't text is forwarded byte for byte, and `raw` holds only a note about it.
                if sh.fix_length.load(Ordering::SeqCst) && text_body.is_some() {
                    raw = crate::http::sync_content_length(raw);
                }
            }
            _ => {
                let msg = "Request dropped by the proxy.";
                let _ = io.get_mut().write_all(format!("HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}", msg.len()).as_bytes());
                let _ = io.get_mut().flush();
                log(&sh.events, format!("Dropped {method} {}", at.url(&path)));
                return false;
            }
        }
    }

    // send upstream: CRLF line endings, header lines checked (no invalid names, no control
    // characters that could start a new line), Content-Length fixed (unless that's switched
    // off, in which case the request's own goes out as written)
    let (rhead, rbody) = match (raw.find("\r\n\r\n"), raw.find("\n\n")) {
        (Some(a), Some(b)) if a <= b => (&raw[..a], &raw[a + 4..]),
        (Some(_), Some(b)) => (&raw[..b], &raw[b + 2..]),
        (Some(a), None) => (&raw[..a], &raw[a + 4..]),
        (None, Some(b)) => (&raw[..b], &raw[b + 2..]),
        (None, None) => (raw.as_str(), ""),
    };
    let body_bytes: Vec<u8> = if text_body.is_some() { rbody.as_bytes().to_vec() } else { body.clone() };
    let fix_length = sh.fix_length.load(Ordering::SeqCst);
    let mut head_lines = rhead.lines().map(|l| l.trim_end_matches('\r'));
    let request_line = strip_controls(head_lines.next().unwrap_or(""));
    let mut out_head = vec![request_line];
    for l in head_lines {
        if fix_length && l.to_ascii_lowercase().starts_with("content-length:") {
            continue;
        }
        match sanitize_header_line(l) {
            Some(clean) => {
                if clean != l {
                    log_warning(&sh.events, format!("Removed control characters from a header of {method} {}", at.url(&path)));
                }
                out_head.push(clean);
            }
            None => log_warning(&sh.events, format!("Dropped a malformed header line from {method} {}: {:?}", at.url(&path), l.chars().take(80).collect::<String>())),
        }
    }
    // a body that arrived chunked goes on with a length whatever the setting: its own framing
    // header was taken off above
    if (fix_length || dechunked) && (!body_bytes.is_empty() || len > 0) {
        out_head.push(format!("Content-Length: {}", body_bytes.len()));
    }
    let mut wire = crate::codec::encode_header_text(&out_head.join("\r\n"), latin1);
    wire.extend_from_slice(b"\r\n\r\n");
    wire.extend_from_slice(&body_bytes);
    let fail = |msg: String| {
        log_error(&sh.events, msg.clone());
        let h = format!("HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n", msg.len());
        // the browser gets our 502; history records that the target never answered
        (crate::http::CONNECTION_FAILED.to_string(), h, msg.into_bytes(), "text/plain".to_string(), None, false)
    };
    let describe = |head_s: &str| {
        let status = head_s.lines().next().unwrap_or("").splitn(2, ' ').nth(1).unwrap_or("").to_string();
        let mime = header(head_s, "content-type").unwrap_or("").split(';').next().unwrap_or("").to_string();
        (status, mime)
    };
    // `remainder`: the unread rest of a response too large to buffer
    // `resp_latin1`: the response head wasn't UTF-8 and is held as Latin-1 (sent back as the same bytes)
    #[allow(clippy::type_complexity)]
    let sent_at = std::time::Instant::now();
    let (mut status, resp_head, resp_body, mut mime, remainder, resp_latin1): (String, String, Vec<u8>, String, Option<Box<dyn Read + Send>>, bool) =
        match send_upstream_authed(sh, at, &wire, &method, &path, method.eq_ignore_ascii_case("HEAD")) {
            Ok(Upstream::Complete(text)) => {
                // de-chunk first: history, the rules and the client all get the plain body,
                // framed by Content-Length
                let mut res = crate::codec::normalize_response(crate::codec::HttpResponse::parse(&text));
                let head_s0 = res.head_text();
                let (_, mime0) = describe(&head_s0);
                // a compressed body that a response body rule or response interception is to
                // display/rewrite has to be unpacked first so the user sees readable text
                let body_rules = rules_now.iter().any(|r| r.enabled && !r.kind.is_request() && !r.kind.is_header() && !r.kind.is_first_line());
                let will_intercept_resp = intercept_this_response || should_hold_response(sh, &mime0, &at.url(&path));
                if body_rules || will_intercept_resp {
                    if let Some(plain) = res.header("content-encoding").and_then(|ce| crate::http::unpack_body(ce, &res.body)) {
                        res.headers.retain(|(k, _)| !k.eq_ignore_ascii_case("content-encoding") && !k.eq_ignore_ascii_case("content-length"));
                        res.headers.push(("Content-Length".into(), plain.len().to_string()));
                        res.body = plain;
                    }
                }
                let head_s = res.head_text();
                let (status, mime) = describe(&head_s);
                (status, head_s, res.body, mime, None, res.latin1)
            }
            Ok(Upstream::Large(prefix, unread)) => {
                let prefix = crate::codec::skip_interim(&prefix).to_vec();
                match prefix.windows(4).position(|w| w == b"\r\n\r\n") {
                // forwarded as it comes (chunked or not): it can't be de-chunked or framed whole
                Some(i) => {
                    let (head_s, latin1) = crate::codec::decode_header_bytes(&prefix[..i + 4]);
                    let (status, mime) = describe(&head_s);
                    (status, head_s, prefix[i + 4..].to_vec(), mime, Some(unread), latin1)
                }
                None => fail(format!("The response head from {}:{} is larger than {} MiB", at.host, at.port, MAX_BUFFERED >> 20)),
                }
            }
            Err(msg) => fail(msg),
        };
    let truncated = remainder.is_some();
    // response rules apply to the headers, and to a body that was buffered whole and is text;
    // a streamed (truncated) or binary body passes through unchanged, since it cannot be
    // transformed as one piece. apply_collecting keeps Content-Length honest when a body rule
    // changes the body's length.
    let resp_head_lf = resp_head.replace("\r\n", "\n");
    let (first, rest) = resp_head_lf.trim_end().split_once('\n').unwrap_or((resp_head_lf.trim_end(), ""));
    let text_or_bytes = if !truncated {
        String::from_utf8(resp_body).map_err(|e| e.into_bytes())
    } else {
        Err(resp_body)
    };
    let (rest2, resp_body) = match text_or_bytes {
        Ok(text) => {
            let (h, b, warns) = rewrite::apply_collecting(&rules_now, false, rest, &text);
            for w in &warns {
                log_warning(&sh.events, format!("Match & Replace: {w} on the response to {method} {}", at.url(&path)));
            }
            let (h, b) = if scripts_now.is_empty() {
                (h, b)
            } else {
                let (sh_h, sh_b, script_msgs) = crate::script::run_response_hooks(
                    &scripts_now,
                    &req_url_for_scope,
                    in_scope,
                    first,
                    &h,
                    &b,
                );
                for msg in script_msgs {
                    log(&sh.events, msg);
                }
                (sh_h, sh_b)
            };
            (h, b.into_bytes())
        }
        Err(resp_body) => {
            let (h, _, warns) = rewrite::apply_collecting(&rules_now, false, rest, "");
            for w in &warns {
                log_warning(&sh.events, format!("Match & Replace: {w} on the response to {method} {}", at.url(&path)));
            }
            let h = if scripts_now.is_empty() {
                h
            } else {
                let (sh_h, _, script_msgs) = crate::script::run_response_hooks(
                    &scripts_now,
                    &req_url_for_scope,
                    in_scope,
                    first,
                    &h,
                    "",
                );
                for msg in script_msgs {
                    log(&sh.events, msg);
                }
                sh_h
            };
            (h, resp_body)
        }
    };
    // Sanitize response headers after Match & Replace so rules cannot inject malformed/CRLF headers.
    let mut kept_resp: Vec<String> = rest2
        .lines()
        .filter_map(|l| sanitize_header_line(l.trim_end_matches('\r')))
        .collect();
    if truncated {
        // the total length isn't known yet: the response ends when the connection does
        kept_resp.retain(|l| !l.to_ascii_lowercase().starts_with("connection:"));
        kept_resp.push("Connection: close".into());
    } else if keep_alive {
        // frame the body ourselves so the connection can be reused
        let has_cl = kept_resp.iter().any(|l| l.split(':').next().is_some_and(|k| k.trim().eq_ignore_ascii_case("content-length")));
        let chunked = kept_resp.iter().any(|l| l.to_ascii_lowercase().starts_with("transfer-encoding:") && l.to_ascii_lowercase().contains("chunked"));
        let code: u16 = status.split_whitespace().next().and_then(|c| c.parse().ok()).unwrap_or(0);
        let bodyless = method.eq_ignore_ascii_case("HEAD") || code / 100 == 1 || code == 204 || code == 304;
        kept_resp.retain(|l| !l.to_ascii_lowercase().starts_with("connection:"));
        if !has_cl && !chunked && !bodyless {
            kept_resp.push(format!("Content-Length: {}", resp_body.len()));
        }
        kept_resp.push("Connection: keep-alive".into());
    }
    let mut first = first.to_string();
    let mut resp_body = resp_body;
    if !truncated && (intercept_this_response || should_hold_response(sh, &mime, &at.url(&path))) {
        let resp_text = std::str::from_utf8(&resp_body).ok().map(String::from);
        let resp_placeholder = format!("[binary response body: {} bytes, forwarded unchanged; edits here are ignored]", resp_body.len());
        let body_shown = resp_text.as_deref().unwrap_or(&resp_placeholder);
        let resp_raw = if kept_resp.is_empty() {
            format!("{}\n\n{body_shown}", strip_controls(&first))
        } else {
            format!("{}\n{}\n\n{body_shown}", strip_controls(&first), kept_resp.join("\n"))
        };
        let note = format!("{method} {path}");
        match hold_item(sh, HeldKind::Response, resp_raw, at.url(&path), note, stop) {
            Some(Decision::Forward(edited)) | Some(Decision::ForwardAndInterceptResponse(edited)) => {
                let (ehead, ebody) = match (edited.find("\r\n\r\n"), edited.find("\n\n")) {
                    (Some(a), Some(b)) if a <= b => (&edited[..a], &edited[a + 4..]),
                    (Some(_), Some(b)) => (&edited[..b], &edited[b + 2..]),
                    (Some(a), None) => (&edited[..a], &edited[a + 4..]),
                    (None, Some(b)) => (&edited[..b], &edited[b + 2..]),
                    (None, None) => (edited.as_str(), ""),
                };
                let mut elines = ehead.lines().map(|l| l.trim_end_matches('\r'));
                if let Some(new_first) = elines.next() {
                    if !new_first.trim().is_empty() {
                        first = strip_controls(new_first);
                    }
                }
                if resp_text.is_some() {
                    resp_body = ebody.as_bytes().to_vec();
                }
                let fix_len = sh.fix_length.load(Ordering::SeqCst);
                kept_resp = elines
                    .filter(|l| !(fix_len && resp_text.is_some() && l.to_ascii_lowercase().starts_with("content-length:")))
                    .filter_map(sanitize_header_line)
                    .collect();
                if fix_len && resp_text.is_some() {
                    kept_resp.push(format!("Content-Length: {}", resp_body.len()));
                }
                let rebuilt = format!("{first}\n{}", kept_resp.join("\n"));
                let (new_status, new_mime) = describe(&rebuilt);
                status = new_status;
                mime = new_mime;
            }
            _ => {
                log(&sh.events, format!("Dropped response to {method} {}", at.url(&path)));
                return false;
            }
        }
    } else if truncated && intercept_this_response {
        log_warning(&sh.events, format!("Response to {method} {} was streamed (too large to buffer for Intercept).", at.url(&path)));
    }
    let upstream_h2 = first.starts_with("HTTP/2 ");
    let client_first = if let Some(rest) = first.strip_prefix("HTTP/2 ") {
        format!("HTTP/1.1 {rest}")
    } else {
        first.clone()
    };
    let final_head = if kept_resp.is_empty() {
        format!("{}\r\n\r\n", strip_controls(&client_first))
    } else {
        format!("{}\r\n{}\r\n\r\n", strip_controls(&client_first), kept_resp.join("\r\n"))
    };
    let client = io.get_mut();
    let written = client.write_all(&crate::codec::encode_header_text(&final_head, resp_latin1)).is_ok()
        && client.write_all(&resp_body).is_ok() && client.flush().is_ok();
    let streamed = match remainder {
        Some(r) if written => stream_rest(r, client, sh.read_timeout()),
        _ => 0,
    };
    let length = resp_body.len() + streamed as usize;

    // what history keeps: the body decoded the way the tools' own responses are, so it can be
    // read, searched and audited; at most the Settings body limit of it
    let limit = sh.body_limit.load(Ordering::Relaxed).max(1);
    let (shown_head, shown_body) = recorded_response(&final_head, &resp_body, truncated, length, limit);
    // `at.url` spells the authority the socket went to; an edited Host header replaces it
    let url = if host == at.host && edited_port.is_none() {
        at.url(&path)
    } else {
        Target { https: at.https, host: host.clone(), port: edited_port.unwrap_or(at.port) }.url(&path)
    };
    // the whole exchange with the target, up to the last byte of the response the proxy read
    let elapsed_ms = sent_at.elapsed().as_millis() as u64;
    // worked out here, with the request as it was finally sent, so the table can filter and
    // sort on it without re-reading every body each frame
    let graphql = crate::graphql::operation_label(&raw);
    // history keeps the body that went out: a binary one is in `raw` only as a note (Intercept
    // edits text), so the note gives way to the bytes themselves
    let recorded_request: crate::http::Message = match &text_body {
        Some(_) => raw.into(),
        None => match raw.strip_suffix(placeholder.as_str()) {
            Some(head) => [head.as_bytes(), &body].concat().into(),
            None => raw.into(),
        },
    };
    sh.recorder().record(|id| HttpEntry {
        row: EntryRow {
            id,
            tool: "Proxy".into(),
            method,
            host: host.clone(),
            path: path.clone(),
            status,
            length,
            mime,
            url,
            truncated,
            time: crate::http::now_ms(),
            elapsed_ms,
            graphql,
            protocol: if upstream_h2 { "HTTP/2".into() } else { "HTTP/1.1".into() },
            ..Default::default()
        },
        request: recorded_request,
        // head and body separated by a blank line, as every other tool records them: the
        // Pretty view, the Inspector and the Sequencer all find a response's body by it
        response: [format!("{shown_head}\n\n").into_bytes(), shown_body].concat().into(),
    });
    // a streamed response ended the connection (it had no length to frame it by)
    written && !truncated
}


