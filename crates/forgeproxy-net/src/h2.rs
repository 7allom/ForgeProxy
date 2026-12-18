//! Pure-Rust HTTP/2 (RFC 9113) framing and HPACK (RFC 7541) header compression over blocking
//! `Read + Write` streams. Zero extra dependencies and zero async runtime overhead.
//!
//! Used by both sides of ForgeProxy:
//! - **Client** (`send_h2_over_stream` / `send_h2`): connects to HTTP/2 origins via ALPN `h2`
//!   for Repeater, CLI `repeat --http2`, and the proxy's upstream leg.
//! - **Server** (`H2ServerConn`): accepts HTTP/2 connections negotiated with browsers over ALPN
//!   `h2` inside the MITM proxy (`proxy.rs`).

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::sync::OnceLock;

/// The 24-byte HTTP/2 client connection preface (RFC 9113 §3.4).
pub const CLIENT_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// HTTP/2 frame type codes (RFC 9113 §6).
pub const FRAME_DATA: u8 = 0x0;
pub const FRAME_HEADERS: u8 = 0x1;
#[allow(dead_code)]
pub const FRAME_PRIORITY: u8 = 0x2;
pub const FRAME_RST_STREAM: u8 = 0x3;
pub const FRAME_SETTINGS: u8 = 0x4;
pub const FRAME_PUSH_PROMISE: u8 = 0x5;
pub const FRAME_PING: u8 = 0x6;
pub const FRAME_GOAWAY: u8 = 0x7;
pub const FRAME_WINDOW_UPDATE: u8 = 0x8;
pub const FRAME_CONTINUATION: u8 = 0x9;

/// HTTP/2 frame flag bits.
pub const FLAG_END_STREAM: u8 = 0x1;
pub const FLAG_ACK: u8 = 0x1;
pub const FLAG_END_HEADERS: u8 = 0x4;
pub const FLAG_PADDED: u8 = 0x8;
pub const FLAG_PRIORITY: u8 = 0x20;

/// HTTP/2 SETTINGS parameter identifiers (RFC 9113 §6.5.2).
pub const SETTINGS_HEADER_TABLE_SIZE: u16 = 0x1;
pub const SETTINGS_ENABLE_PUSH: u16 = 0x2;
pub const SETTINGS_MAX_CONCURRENT_STREAMS: u16 = 0x3;
pub const SETTINGS_INITIAL_WINDOW_SIZE: u16 = 0x4;
pub const SETTINGS_MAX_FRAME_SIZE: u16 = 0x5;

/// Default RFC 9113 limits.
pub const DEFAULT_MAX_FRAME_SIZE: usize = 16_384;
pub const DEFAULT_INITIAL_WINDOW: i64 = 65_535;
/// Generous receive window advertised to peers (1 MiB) so responses and uploads stream smoothly.
pub const LOCAL_WINDOW_SIZE: u32 = 1024 * 1024;
/// Maximum single frame payload accepted from a peer (256 KiB cap prevents OOM).
const MAX_ACCEPTED_FRAME_LEN: usize = 256 * 1024;
/// Maximum assembled header block length (256 KiB).
const MAX_HEADER_BLOCK_LEN: usize = 256 * 1024;

/// Hop-by-hop headers forbidden in HTTP/2 messages (RFC 9113 §8.2.2).
const H2_FORBIDDEN_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
    "host",
];

// =========================================================================
// RFC 7541 HPACK Static Table, Huffman Decoder, Stateful Decoder & Encoder
// =========================================================================

/// RFC 7541 Appendix A static table (1-indexed; entry 0 is unused placeholder).
const STATIC_TABLE: &[(&str, &str)] = &[
    ("", ""), // 0 (unused)
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

/// RFC 7541 Appendix B Huffman code table: `(code, bit_len)` for symbols `0..=255`.
/// Symbol 256 (EOS) is `(0x3fff_ffff, 30)`.
const HUFFMAN_TABLE: &[(u32, u8)] = &[
    (0x1ff8, 13),     (0x7fffd8, 23),   (0xfffffe2, 28),  (0xfffffe3, 28),
    (0xfffffe4, 28),  (0xfffffe5, 28),  (0xfffffe6, 28),  (0xfffffe7, 28),
    (0xfffffe8, 28),  (0xffffea, 24),   (0x3ffffffc, 30), (0xfffffe9, 28),
    (0xfffffea, 28),  (0x3ffffffd, 30), (0xfffffeb, 28),  (0xfffffec, 28),
    (0xfffffed, 28),  (0xfffffee, 28),  (0xfffffef, 28),  (0xffffff0, 28),
    (0xffffff1, 28),  (0xffffff2, 28),  (0x3ffffffe, 30), (0xffffff3, 28),
    (0xffffff4, 28),  (0xffffff5, 28),  (0xffffff6, 28),  (0xffffff7, 28),
    (0xffffff8, 28),  (0xffffff9, 28),  (0xffffffa, 28),  (0xffffffb, 28),
    (0x14, 6),        (0x3f8, 10),      (0x3f9, 10),      (0xffa, 12),
    (0x1ff9, 13),     (0x15, 6),        (0xf8, 8),        (0x7fa, 11),
    (0x3fa, 10),      (0x3fb, 10),      (0xf9, 8),        (0x7fb, 11),
    (0xfa, 8),        (0x16, 6),        (0x17, 6),        (0x18, 6),
    (0x0, 5),         (0x1, 5),         (0x2, 5),         (0x19, 6),
    (0x1a, 6),        (0x1b, 6),        (0x1c, 6),        (0x1d, 6),
    (0x1e, 6),        (0x1f, 6),        (0x5c, 7),        (0xfb, 8),
    (0x7ffc, 15),     (0x20, 6),        (0xffb, 12),      (0x3fc, 10),
    (0x1ffa, 13),     (0x21, 6),        (0x5d, 7),        (0x5e, 7),
    (0x5f, 7),        (0x60, 7),        (0x61, 7),        (0x62, 7),
    (0x63, 7),        (0x64, 7),        (0x65, 7),        (0x66, 7),
    (0x67, 7),        (0x68, 7),        (0x69, 7),        (0x6a, 7),
    (0x6b, 7),        (0x6c, 7),        (0x6d, 7),        (0x6e, 7),
    (0x6f, 7),        (0x70, 7),        (0x71, 7),        (0x72, 7),
    (0xfc, 8),        (0x73, 7),        (0xfd, 8),        (0x1ffb, 13),
    (0x7fff0, 19),    (0x1ffc, 13),     (0x3ffc, 14),     (0x22, 6),
    (0x7ffd, 15),     (0x3, 5),         (0x23, 6),        (0x4, 5),
    (0x24, 6),        (0x5, 5),         (0x25, 6),        (0x26, 6),
    (0x27, 6),        (0x6, 5),         (0x74, 7),        (0x75, 7),
    (0x28, 6),        (0x29, 6),        (0x2a, 6),        (0x7, 5),
    (0x2b, 6),        (0x76, 7),        (0x2c, 6),        (0x8, 5),
    (0x9, 5),         (0x2d, 6),        (0x77, 7),        (0x78, 7),
    (0x79, 7),        (0x7a, 7),        (0x7b, 7),        (0x7ffe, 15),
    (0x7fc, 11),      (0x3ffd, 14),     (0x1ffd, 13),     (0xffffffc, 28),
    (0xfffe6, 20),    (0x3fffd2, 22),   (0xfffe7, 20),    (0xfffe8, 20),
    (0x3fffd3, 22),   (0x3fffd4, 22),   (0x3fffd5, 22),   (0x7fffd9, 23),
    (0x3fffd6, 22),   (0x7fffda, 23),   (0x7fffdb, 23),   (0x7fffdc, 23),
    (0x7fffdd, 23),   (0x7fffde, 23),   (0xffffeb, 24),   (0x7fffdf, 23),
    (0xffffec, 24),   (0xffffed, 24),   (0x3fffd7, 22),   (0x7fffe0, 23),
    (0xffffee, 24),   (0x7fffe1, 23),   (0x7fffe2, 23),   (0x7fffe3, 23),
    (0x7fffe4, 23),   (0x1fffdc, 21),   (0x3fffd8, 22),   (0x7fffe5, 23),
    (0x3fffd9, 22),   (0x7fffe6, 23),   (0x7fffe7, 23),   (0xffffef, 24),
    (0x3fffda, 22),   (0x1fffdd, 21),   (0xfffe9, 20),    (0x3fffdb, 22),
    (0x3fffdc, 22),   (0x7fffe8, 23),   (0x7fffe9, 23),   (0x1fffde, 21),
    (0x7fffea, 23),   (0x3fffdd, 22),   (0x3fffde, 22),   (0xfffff0, 24),
    (0x1fffdf, 21),   (0x3fffdf, 22),   (0x7fffeb, 23),   (0x7fffec, 23),
    (0x1fffe0, 21),   (0x1fffe1, 21),   (0x3fffe0, 22),   (0x1fffe2, 21),
    (0x7fffed, 23),   (0x3fffe1, 22),   (0x7fffee, 23),   (0x7fffef, 23),
    (0xfffea, 20),    (0x3fffe2, 22),   (0x3fffe3, 22),   (0x3fffe4, 22),
    (0x7ffff0, 23),   (0x3fffe5, 22),   (0x3fffe6, 22),   (0x7ffff1, 23),
    (0x3ffffe0, 26),  (0x3ffffe1, 26),  (0xfffeb, 20),    (0x7fff1, 19),
    (0x3fffe7, 22),   (0x7ffff2, 23),   (0x3fffe8, 22),   (0x1ffffec, 25),
    (0x3ffffe2, 26),  (0x3ffffe3, 26),  (0x3ffffe4, 26),  (0x7ffffde, 27),
    (0x7ffffdf, 27),  (0x3ffffe5, 26),  (0xfffff1, 24),   (0x1ffffed, 25),
    (0x7fff2, 19),    (0x1fffe3, 21),   (0x3ffffe6, 26),  (0x7ffffe0, 27),
    (0x7ffffe1, 27),  (0x3ffffe7, 26),  (0x7ffffe2, 27),  (0xfffff2, 24),
    (0x1fffe4, 21),   (0x1fffe5, 21),   (0x3ffffe8, 26),  (0x3ffffe9, 26),
    (0xffffffd, 28),  (0x7ffffe3, 27),  (0x7ffffe4, 27),  (0x7ffffe5, 27),
    (0xfffec, 20),    (0xfffff3, 24),   (0xfffed, 20),    (0x1fffe6, 21),
    (0x3fffe9, 22),   (0x1fffe7, 21),   (0x1fffe8, 21),   (0x7ffff3, 23),
    (0x3fffea, 22),   (0x3fffeb, 22),   (0x1ffffee, 25),  (0x1ffffef, 25),
    (0xfffff4, 24),   (0xfffff5, 24),   (0x3ffffea, 26),  (0x7ffff4, 23),
    (0x3ffffeb, 26),  (0x7ffffe6, 27),  (0x3ffffec, 26),  (0x3ffffed, 26),
    (0x7ffffe7, 27),  (0x7ffffe8, 27),  (0x7ffffe9, 27),  (0x7ffffea, 27),
    (0x7ffffeb, 27),  (0xffffffe, 28),  (0x7ffffec, 27),  (0x7ffffed, 27),
    (0x7ffffee, 27),  (0x7ffffef, 27),  (0x7fffff0, 27),  (0x3ffffee, 26),
];

#[derive(Clone, Copy, Default)]
struct HuffNode {
    children: [u16; 2],
    symbol: Option<u8>,
}

fn huffman_trie() -> &'static [HuffNode] {
    static TRIE: OnceLock<Vec<HuffNode>> = OnceLock::new();
    TRIE.get_or_init(|| {
        let mut nodes = vec![HuffNode::default()];
        for (sym, &(code, len)) in HUFFMAN_TABLE.iter().enumerate() {
            let mut cur = 0usize;
            for shift in (0..len).rev() {
                let bit = ((code >> shift) & 1) as usize;
                if nodes[cur].children[bit] == 0 {
                    let next = nodes.len() as u16;
                    nodes.push(HuffNode::default());
                    nodes[cur].children[bit] = next;
                }
                cur = nodes[cur].children[bit] as usize;
            }
            nodes[cur].symbol = Some(sym as u8);
        }
        nodes
    })
}

/// Decode an RFC 7541 Huffman-encoded byte slice.
pub fn huffman_decode(input: &[u8]) -> Result<Vec<u8>, String> {
    let trie = huffman_trie();
    let mut out = Vec::with_capacity(input.len() * 2);
    let mut node = 0usize;
    let mut rem_bits = 0u8;
    let mut rem_all_ones = true;

    for &byte in input {
        for shift in (0..8).rev() {
            let bit = ((byte >> shift) & 1) as usize;
            let next = trie[node].children[bit] as usize;
            if next == 0 {
                return Err("Invalid HPACK Huffman code (EOS or unknown prefix)".into());
            }
            node = next;
            if let Some(sym) = trie[node].symbol {
                out.push(sym);
                node = 0;
                rem_bits = 0;
                rem_all_ones = true;
            } else {
                rem_bits += 1;
                if bit == 0 {
                    rem_all_ones = false;
                }
            }
        }
    }
    if node != 0 && (rem_bits > 7 || !rem_all_ones) {
        return Err("Invalid HPACK Huffman padding".into());
    }
    Ok(out)
}

/// Encode an integer with an N-bit prefix (RFC 7541 §5.1).
fn encode_int(out: &mut Vec<u8>, prefix_bits: u8, prefix_mask: u8, mut value: usize) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if value < max_prefix {
        out.push(prefix_mask | (value as u8));
        return;
    }
    out.push(prefix_mask | (max_prefix as u8));
    value -= max_prefix;
    while value >= 128 {
        out.push(((value & 0x7f) as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// Decode an integer with an N-bit prefix (RFC 7541 §5.1).
fn decode_int(buf: &[u8], pos: &mut usize, prefix_bits: u8) -> Result<usize, String> {
    if *pos >= buf.len() {
        return Err("Truncated HPACK integer".into());
    }
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let mut value = (buf[*pos] & mask) as usize;
    *pos += 1;
    if value < mask as usize {
        return Ok(value);
    }
    let mut shift = 0u32;
    loop {
        if *pos >= buf.len() {
            return Err("Truncated HPACK integer continuation".into());
        }
        let b = buf[*pos];
        *pos += 1;
        let add = ((b & 0x7f) as usize)
            .checked_shl(shift)
            .ok_or_else(|| "HPACK integer overflow".to_string())?;
        value = value.checked_add(add).ok_or_else(|| "HPACK integer overflow".to_string())?;
        if (b & 0x80) == 0 {
            return Ok(value);
        }
        shift += 7;
        if shift > 28 {
            return Err("HPACK integer too large".into());
        }
    }
}

fn decode_str(buf: &[u8], pos: &mut usize) -> Result<String, String> {
    if *pos >= buf.len() {
        return Err("Truncated HPACK string".into());
    }
    let huffman = (buf[*pos] & 0x80) != 0;
    let len = decode_int(buf, pos, 7)?;
    if *pos + len > buf.len() {
        return Err("HPACK string exceeds header block".into());
    }
    let raw = &buf[*pos..*pos + len];
    *pos += len;
    let bytes = if huffman { huffman_decode(raw)? } else { raw.to_vec() };
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn encode_str(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    encode_int(out, 7, 0x00, bytes.len());
    out.extend_from_slice(bytes);
}

/// Stateful RFC 7541 HPACK decoder maintaining the per-connection dynamic table.
#[derive(Clone, Debug)]
pub struct HpackDecoder {
    dynamic: VecDeque<(String, String)>,
    dynamic_size: usize,
    max_table_size: usize,
    protocol_max_table_size: usize,
}

impl Default for HpackDecoder {
    fn default() -> Self {
        Self::new(4096)
    }
}

impl HpackDecoder {
    pub fn new(max_table_size: usize) -> Self {
        Self {
            dynamic: VecDeque::new(),
            dynamic_size: 0,
            max_table_size,
            protocol_max_table_size: max_table_size,
        }
    }

    pub fn set_protocol_max_table_size(&mut self, max_size: usize) {
        self.protocol_max_table_size = max_size;
        if self.max_table_size > max_size {
            self.set_max_size(max_size);
        }
    }

    fn set_max_size(&mut self, max_size: usize) {
        self.max_table_size = max_size;
        while self.dynamic_size > self.max_table_size {
            if let Some((n, v)) = self.dynamic.pop_back() {
                self.dynamic_size = self.dynamic_size.saturating_sub(n.len() + v.len() + 32);
            } else {
                self.dynamic_size = 0;
                break;
            }
        }
    }

    fn insert(&mut self, name: String, value: String) {
        let entry_size = name.len() + value.len() + 32;
        if entry_size > self.max_table_size {
            self.dynamic.clear();
            self.dynamic_size = 0;
            return;
        }
        while self.dynamic_size + entry_size > self.max_table_size {
            if let Some((n, v)) = self.dynamic.pop_back() {
                self.dynamic_size = self.dynamic_size.saturating_sub(n.len() + v.len() + 32);
            } else {
                self.dynamic_size = 0;
                break;
            }
        }
        self.dynamic.push_front((name, value));
        self.dynamic_size += entry_size;
    }

    fn get(&self, index: usize) -> Result<(String, String), String> {
        if index == 0 {
            return Err("HPACK index 0 is invalid".into());
        }
        if index < STATIC_TABLE.len() {
            let (n, v) = STATIC_TABLE[index];
            return Ok((n.to_string(), v.to_string()));
        }
        let dyn_idx = index - STATIC_TABLE.len();
        self.dynamic
            .get(dyn_idx)
            .cloned()
            .ok_or_else(|| format!("HPACK index {index} out of range"))
    }

    pub fn decode(&mut self, block: &[u8]) -> Result<Vec<(String, String)>, String> {
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos < block.len() {
            let b = block[pos];
            if (b & 0x80) != 0 {
                // Indexed Header Field (RFC 7541 §6.1)
                let idx = decode_int(block, &mut pos, 7)?;
                out.push(self.get(idx)?);
            } else if (b & 0x40) != 0 {
                // Literal Header Field with Incremental Indexing (RFC 7541 §6.2.1)
                let idx = decode_int(block, &mut pos, 6)?;
                let name = if idx == 0 { decode_str(block, &mut pos)? } else { self.get(idx)?.0 };
                let value = decode_str(block, &mut pos)?;
                self.insert(name.clone(), value.clone());
                out.push((name, value));
            } else if (b & 0x20) != 0 {
                // Dynamic Table Size Update (RFC 7541 §6.3)
                let new_size = decode_int(block, &mut pos, 5)?;
                if new_size > self.protocol_max_table_size {
                    return Err(format!("HPACK table size update {new_size} exceeds limit {}", self.protocol_max_table_size));
                }
                self.set_max_size(new_size);
            } else {
                // Literal without Indexing (0000xxxx) or Never Indexed (0001xxxx)
                let idx = decode_int(block, &mut pos, 4)?;
                let name = if idx == 0 { decode_str(block, &mut pos)? } else { self.get(idx)?.0 };
                let value = decode_str(block, &mut pos)?;
                out.push((name, value));
            }
        }
        Ok(out)
    }
}

/// Stateless RFC 7541 HPACK encoder using static table indexing and literal-without-indexing.
/// Always stays in sync with any peer decoder regardless of dynamic table size.
pub fn hpack_encode(headers: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(headers.len() * 24);
    for (name, value) in headers {
        // Check for an exact (name, value) static table match first.
        if let Some(idx) = STATIC_TABLE
            .iter()
            .enumerate()
            .skip(1)
            .find(|(_, &(n, v))| n == name && v == value && !v.is_empty())
            .map(|(i, _)| i)
        {
            encode_int(&mut out, 7, 0x80, idx);
            continue;
        }
        // Check for a static table name-only match.
        let name_idx = STATIC_TABLE
            .iter()
            .enumerate()
            .skip(1)
            .find(|(_, &(n, _))| n == name)
            .map(|(i, _)| i);
        let prefix = if name == "authorization" || name == "cookie" || name == "set-cookie" {
            0x10 // Never Indexed for sensitive headers
        } else {
            0x00 // Without Indexing
        };
        if let Some(idx) = name_idx {
            encode_int(&mut out, 4, prefix, idx);
        } else {
            out.push(prefix);
            encode_str(&mut out, name);
        }
        encode_str(&mut out, value);
    }
    out
}

// =========================================================================
// RFC 9113 Frame Read / Write Helpers
// =========================================================================

#[derive(Clone, Debug)]
pub struct Frame {
    pub frame_type: u8,
    pub flags: u8,
    pub stream_id: u32,
    pub payload: Vec<u8>,
}

pub fn read_frame<R: Read>(r: &mut R) -> io::Result<Option<Frame>> {
    let mut hdr = [0u8; 9];
    let mut read = 0usize;
    while read < 9 {
        match r.read(&mut hdr[read..]) {
            Ok(0) if read == 0 => return Ok(None),
            Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF in HTTP/2 frame header")),
            Ok(n) => read += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
    if len > MAX_ACCEPTED_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("HTTP/2 frame payload {len} exceeds {MAX_ACCEPTED_FRAME_LEN} bytes"),
        ));
    }
    let frame_type = hdr[3];
    let flags = hdr[4];
    let stream_id = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload)?;
    Ok(Some(Frame { frame_type, flags, stream_id, payload }))
}

pub fn write_frame<W: Write>(w: &mut W, frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) -> io::Result<()> {
    let len = payload.len();
    let sid = stream_id & 0x7fff_ffff;
    let hdr = [
        ((len >> 16) & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
        frame_type,
        flags,
        ((sid >> 24) & 0xff) as u8,
        ((sid >> 16) & 0xff) as u8,
        ((sid >> 8) & 0xff) as u8,
        (sid & 0xff) as u8,
    ];
    w.write_all(&hdr)?;
    if !payload.is_empty() {
        w.write_all(payload)?;
    }
    Ok(())
}

pub fn write_settings<W: Write>(w: &mut W, pairs: &[(u16, u32)]) -> io::Result<()> {
    let mut buf = Vec::with_capacity(pairs.len() * 6);
    for &(id, val) in pairs {
        buf.extend_from_slice(&id.to_be_bytes());
        buf.extend_from_slice(&val.to_be_bytes());
    }
    write_frame(w, FRAME_SETTINGS, 0, 0, &buf)
}

pub fn write_settings_ack<W: Write>(w: &mut W) -> io::Result<()> {
    write_frame(w, FRAME_SETTINGS, FLAG_ACK, 0, &[])
}

pub fn write_window_update<W: Write>(w: &mut W, stream_id: u32, increment: u32) -> io::Result<()> {
    if increment == 0 {
        return Ok(());
    }
    let val = increment & 0x7fff_ffff;
    write_frame(w, FRAME_WINDOW_UPDATE, 0, stream_id, &val.to_be_bytes())
}

pub fn write_ping_ack<W: Write>(w: &mut W, opaque: &[u8]) -> io::Result<()> {
    let mut data = [0u8; 8];
    let n = opaque.len().min(8);
    data[..n].copy_from_slice(&opaque[..n]);
    write_frame(w, FRAME_PING, FLAG_ACK, 0, &data)
}

pub fn write_rst_stream<W: Write>(w: &mut W, stream_id: u32, error_code: u32) -> io::Result<()> {
    write_frame(w, FRAME_RST_STREAM, 0, stream_id, &error_code.to_be_bytes())
}

/// Strip RFC 9113 padding and optional PRIORITY fields from a HEADERS payload.
fn strip_headers_payload(flags: u8, payload: &[u8]) -> Result<&[u8], String> {
    let mut start = 0usize;
    let mut end = payload.len();
    if (flags & FLAG_PADDED) != 0 {
        if payload.is_empty() {
            return Err("Padded HEADERS frame missing pad length".into());
        }
        let pad = payload[0] as usize;
        start += 1;
        if start + pad > end {
            return Err("HEADERS pad length exceeds payload".into());
        }
        end -= pad;
    }
    if (flags & FLAG_PRIORITY) != 0 {
        if start + 5 > end {
            return Err("PRIORITY HEADERS frame too short".into());
        }
        start += 5;
    }
    Ok(&payload[start..end])
}

/// Strip RFC 9113 padding from a DATA payload.
fn strip_data_payload(flags: u8, payload: &[u8]) -> Result<&[u8], String> {
    if (flags & FLAG_PADDED) == 0 {
        return Ok(payload);
    }
    if payload.is_empty() {
        return Err("Padded DATA frame missing pad length".into());
    }
    let pad = payload[0] as usize;
    if 1 + pad > payload.len() {
        return Err("DATA pad length exceeds payload".into());
    }
    Ok(&payload[1..payload.len() - pad])
}

/// Write a HEADERS block (splitting into CONTINUATION frames if larger than `max_frame_size`).
pub fn write_header_block<W: Write>(
    w: &mut W,
    stream_id: u32,
    block: &[u8],
    end_stream: bool,
    max_frame_size: usize,
) -> io::Result<()> {
    let max_chunk = max_frame_size.max(DEFAULT_MAX_FRAME_SIZE);
    if block.len() <= max_chunk {
        let flags = FLAG_END_HEADERS | if end_stream { FLAG_END_STREAM } else { 0 };
        return write_frame(w, FRAME_HEADERS, flags, stream_id, block);
    }
    let first_end = max_chunk.min(block.len());
    let first_flags = if end_stream { FLAG_END_STREAM } else { 0 };
    write_frame(w, FRAME_HEADERS, first_flags, stream_id, &block[..first_end])?;
    let mut offset = first_end;
    while offset < block.len() {
        let next = (offset + max_chunk).min(block.len());
        let flags = if next == block.len() { FLAG_END_HEADERS } else { 0 };
        write_frame(w, FRAME_CONTINUATION, flags, stream_id, &block[offset..next])?;
        offset = next;
    }
    Ok(())
}

/// Write a DATA body in `max_frame_size` chunks, setting `END_STREAM` on the final frame.
pub fn write_data_body<W: Write>(
    w: &mut W,
    stream_id: u32,
    body: &[u8],
    max_frame_size: usize,
) -> io::Result<()> {
    let max_chunk = max_frame_size.max(DEFAULT_MAX_FRAME_SIZE);
    if body.is_empty() {
        return write_frame(w, FRAME_DATA, FLAG_END_STREAM, stream_id, &[]);
    }
    let mut offset = 0usize;
    while offset < body.len() {
        let next = (offset + max_chunk).min(body.len());
        let flags = if next == body.len() { FLAG_END_STREAM } else { 0 };
        write_frame(w, FRAME_DATA, flags, stream_id, &body[offset..next])?;
        offset = next;
    }
    Ok(())
}

/// Sanitize headers for HTTP/2 transmission: lowercase names, strip hop-by-hop / forbidden headers,
/// and reject pseudo-header collisions or CRLF characters.
pub fn sanitize_h2_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(headers.len());
    for (k, v) in headers {
        let lk = k.trim().to_ascii_lowercase();
        if lk.is_empty() || lk.starts_with(':') || H2_FORBIDDEN_HEADERS.contains(&lk.as_str()) {
            continue;
        }
        if lk == "te" && !v.trim().eq_ignore_ascii_case("trailers") {
            continue;
        }
        if lk.bytes().any(|b| b <= 0x20 || b == b':') || v.contains(['\r', '\n', '\0']) {
            continue;
        }
        out.push((lk, v.trim().to_string()));
    }
    out
}

/// Standard HTTP reason phrase for a status code (HTTP/2 only transmits the numeric `:status`).
pub fn reason_phrase(code: u16) -> &'static str {
    match code {
        100 => "Continue",
        101 => "Switching Protocols",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "",
    }
}

/// Decoded HTTP/2 response from a single stream exchange.
#[derive(Clone, Debug)]
pub struct H2Response {
    pub status_code: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub truncated: bool,
}

impl H2Response {
    pub fn status_line(&self) -> String {
        let reason = reason_phrase(self.status_code);
        if reason.is_empty() {
            self.status_code.to_string()
        } else {
            format!("{} {reason}", self.status_code)
        }
    }

    pub fn header_value(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Execute a single HTTP/2 request/response exchange on stream 1 over an already-connected
/// stream (typically a `rustls::StreamOwned` whose ALPN negotiated `h2`).
pub fn exchange_client_stream<S: Read + Write>(
    stream: &mut S,
    method: &str,
    scheme: &str,
    authority: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
    max_body: usize,
) -> Result<H2Response, String> {
    // 1. Send client connection preface, SETTINGS, and generous connection WINDOW_UPDATE.
    stream
        .write_all(CLIENT_PREFACE)
        .map_err(|e| format!("HTTP/2 preface write failed: {e}"))?;
    write_settings(
        stream,
        &[
            (SETTINGS_ENABLE_PUSH, 0),
            (SETTINGS_INITIAL_WINDOW_SIZE, LOCAL_WINDOW_SIZE),
            (SETTINGS_MAX_FRAME_SIZE, DEFAULT_MAX_FRAME_SIZE as u32),
        ],
    )
    .map_err(|e| format!("HTTP/2 SETTINGS write failed: {e}"))?;
    let conn_inc = LOCAL_WINDOW_SIZE.saturating_sub(DEFAULT_INITIAL_WINDOW as u32);
    write_window_update(stream, 0, conn_inc)
        .map_err(|e| format!("HTTP/2 WINDOW_UPDATE write failed: {e}"))?;

    // 2. Build pseudo-headers + sanitized regular headers.
    let norm_path = if path.is_empty() { "/" } else { path };
    let mut h2_headers = Vec::with_capacity(headers.len() + 4);
    h2_headers.push((":method".into(), method.to_string()));
    h2_headers.push((":scheme".into(), scheme.to_string()));
    h2_headers.push((":authority".into(), authority.to_string()));
    h2_headers.push((":path".into(), norm_path.to_string()));
    h2_headers.extend(sanitize_h2_headers(headers));
    if !body.is_empty() && !h2_headers.iter().any(|(k, _)| k == "content-length") {
        h2_headers.push(("content-length".into(), body.len().to_string()));
    }

    let block = hpack_encode(&h2_headers);
    let has_body = !body.is_empty();
    write_header_block(stream, 1, &block, !has_body, DEFAULT_MAX_FRAME_SIZE)
        .map_err(|e| format!("HTTP/2 HEADERS write failed: {e}"))?;

    // Send initial body chunk (up to initial peer flow-control window) right away.
    let mut body_sent = 0usize;
    let mut peer_max_frame = DEFAULT_MAX_FRAME_SIZE;
    let mut peer_conn_window: i64 = DEFAULT_INITIAL_WINDOW;
    let mut peer_stream_window: i64 = DEFAULT_INITIAL_WINDOW;

    if has_body {
        let allow = peer_conn_window.min(peer_stream_window).max(0) as usize;
        let to_send = body.len().min(allow);
        let mut off = 0usize;
        while off < to_send {
            let next = (off + peer_max_frame).min(to_send);
            let fin = next == body.len();
            write_frame(stream, FRAME_DATA, if fin { FLAG_END_STREAM } else { 0 }, 1, &body[off..next])
                .map_err(|e| format!("HTTP/2 DATA write failed: {e}"))?;
            let chunk = (next - off) as i64;
            peer_conn_window -= chunk;
            peer_stream_window -= chunk;
            off = next;
        }
        body_sent = to_send;
    }
    stream.flush().map_err(|e| format!("HTTP/2 flush failed: {e}"))?;

    // 3. Read response frames until stream 1 receives END_STREAM (or RST_STREAM / GOAWAY).
    let mut decoder = HpackDecoder::default();
    let mut status_code: Option<u16> = None;
    let mut resp_headers: Vec<(String, String)> = Vec::new();
    let mut resp_body: Vec<u8> = Vec::new();
    let mut truncated = false;
    let mut pending_header_block: Option<(u32, bool, Vec<u8>)> = None;
    let mut conn_received_since_update = 0u32;
    let mut stream_received_since_update = 0u32;

    loop {
        let Some(frame) = read_frame(stream).map_err(|e| format!("HTTP/2 read failed: {e}"))? else {
            if let Some(code) = status_code {
                return Ok(H2Response { status_code: code, headers: resp_headers, body: resp_body, truncated });
            }
            return Err("Peer closed HTTP/2 connection before sending response headers".into());
        };

        // Handle CONTINUATION reassembly if a header block is open.
        if let Some((sid, end_stream, mut buf)) = pending_header_block.take() {
            if frame.frame_type != FRAME_CONTINUATION || frame.stream_id != sid {
                return Err("Expected HTTP/2 CONTINUATION frame".into());
            }
            if buf.len() + frame.payload.len() > MAX_HEADER_BLOCK_LEN {
                return Err("HTTP/2 header block exceeds maximum size".into());
            }
            buf.extend_from_slice(&frame.payload);
            if (frame.flags & FLAG_END_HEADERS) == 0 {
                pending_header_block = Some((sid, end_stream, buf));
                continue;
            }
            let decoded = decoder.decode(&buf)?;
            if sid == 1 {
                apply_client_headers(&decoded, &mut status_code, &mut resp_headers);
                if end_stream {
                    break;
                }
            }
            continue;
        }

        match frame.frame_type {
            FRAME_SETTINGS => {
                if (frame.flags & FLAG_ACK) == 0 {
                    for chunk in frame.payload.chunks_exact(6) {
                        let id = u16::from_be_bytes([chunk[0], chunk[1]]);
                        let val = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
                        match id {
                            SETTINGS_HEADER_TABLE_SIZE => decoder.set_protocol_max_table_size(val as usize),
                            SETTINGS_MAX_FRAME_SIZE if (16_384..=16_777_215).contains(&val) => {
                                peer_max_frame = val as usize;
                            }
                            SETTINGS_INITIAL_WINDOW_SIZE => {
                                let delta = val as i64 - DEFAULT_INITIAL_WINDOW;
                                peer_stream_window += delta;
                            }
                            _ => {}
                        }
                    }
                    let _ = write_settings_ack(stream);
                    let _ = stream.flush();
                }
            }
            FRAME_PING => {
                if (frame.flags & FLAG_ACK) == 0 {
                    let _ = write_ping_ack(stream, &frame.payload);
                    let _ = stream.flush();
                }
            }
            FRAME_WINDOW_UPDATE => {
                if frame.payload.len() >= 4 {
                    let inc = (u32::from_be_bytes([
                        frame.payload[0],
                        frame.payload[1],
                        frame.payload[2],
                        frame.payload[3],
                    ]) & 0x7fff_ffff) as i64;
                    if frame.stream_id == 0 {
                        peer_conn_window += inc;
                    } else if frame.stream_id == 1 {
                        peer_stream_window += inc;
                    }
                    // Send any remaining request body bytes now permitted by the peer's window.
                    if body_sent < body.len() {
                        let allow = peer_conn_window.min(peer_stream_window).max(0) as usize;
                        let target = (body_sent + allow).min(body.len());
                        while body_sent < target {
                            let next = (body_sent + peer_max_frame).min(target);
                            let fin = next == body.len();
                            write_frame(
                                stream,
                                FRAME_DATA,
                                if fin { FLAG_END_STREAM } else { 0 },
                                1,
                                &body[body_sent..next],
                            )
                            .map_err(|e| format!("HTTP/2 DATA resume failed: {e}"))?;
                            let chunk = (next - body_sent) as i64;
                            peer_conn_window -= chunk;
                            peer_stream_window -= chunk;
                            body_sent = next;
                        }
                        let _ = stream.flush();
                    }
                }
            }
            FRAME_HEADERS => {
                let frag = strip_headers_payload(frame.flags, &frame.payload)?;
                let end_stream = (frame.flags & FLAG_END_STREAM) != 0;
                if (frame.flags & FLAG_END_HEADERS) == 0 {
                    pending_header_block = Some((frame.stream_id, end_stream, frag.to_vec()));
                    continue;
                }
                let decoded = decoder.decode(frag)?;
                if frame.stream_id == 1 {
                    apply_client_headers(&decoded, &mut status_code, &mut resp_headers);
                    if end_stream {
                        break;
                    }
                }
            }
            FRAME_DATA => {
                let wire_len = frame.payload.len() as u32;
                let data = strip_data_payload(frame.flags, &frame.payload)?;
                if frame.stream_id == 1 {
                    if resp_body.len() < max_body {
                        let keep = (max_body - resp_body.len()).min(data.len());
                        resp_body.extend_from_slice(&data[..keep]);
                        if keep < data.len() {
                            truncated = true;
                        }
                    } else if !data.is_empty() {
                        truncated = true;
                    }
                }
                if wire_len > 0 {
                    conn_received_since_update += wire_len;
                    if frame.stream_id == 1 {
                        stream_received_since_update += wire_len;
                    }
                    let mut flushed = false;
                    if conn_received_since_update >= LOCAL_WINDOW_SIZE / 2 {
                        let _ = write_window_update(stream, 0, conn_received_since_update);
                        conn_received_since_update = 0;
                        flushed = true;
                    }
                    if frame.stream_id == 1 && stream_received_since_update >= LOCAL_WINDOW_SIZE / 2 {
                        let _ = write_window_update(stream, 1, stream_received_since_update);
                        stream_received_since_update = 0;
                        flushed = true;
                    }
                    if flushed {
                        let _ = stream.flush();
                    }
                }
                if frame.stream_id == 1 && (frame.flags & FLAG_END_STREAM) != 0 {
                    break;
                }
            }
            FRAME_PUSH_PROMISE => {
                // Keep HPACK dynamic table synced even though ENABLE_PUSH=0, then reject stream.
                let mut start = 0usize;
                let mut end = frame.payload.len();
                if (frame.flags & FLAG_PADDED) != 0 && !frame.payload.is_empty() {
                    let pad = frame.payload[0] as usize;
                    start += 1;
                    end = end.saturating_sub(pad);
                }
                if start + 4 <= end {
                    let promised = u32::from_be_bytes([
                        frame.payload[start] & 0x7f,
                        frame.payload[start + 1],
                        frame.payload[start + 2],
                        frame.payload[start + 3],
                    ]);
                    let _ = decoder.decode(&frame.payload[start + 4..end]);
                    let _ = write_rst_stream(stream, promised, 0x8); // CANCEL
                    let _ = stream.flush();
                }
            }
            FRAME_RST_STREAM if frame.stream_id == 1 => {
                let code = if frame.payload.len() >= 4 {
                    u32::from_be_bytes([frame.payload[0], frame.payload[1], frame.payload[2], frame.payload[3]])
                } else {
                    0
                };
                if let Some(st) = status_code {
                    return Ok(H2Response { status_code: st, headers: resp_headers, body: resp_body, truncated });
                }
                return Err(format!("Peer reset HTTP/2 stream 1 (error code {code:#x})"));
            }
            FRAME_GOAWAY => {
                if let Some(st) = status_code {
                    return Ok(H2Response { status_code: st, headers: resp_headers, body: resp_body, truncated });
                }
                return Err("Peer sent HTTP/2 GOAWAY before completing response".into());
            }
            _ => {}
        }
    }

    let code = status_code.ok_or_else(|| "HTTP/2 response missing :status pseudo-header".to_string())?;
    Ok(H2Response {
        status_code: code,
        headers: resp_headers,
        body: resp_body,
        truncated,
    })
}

fn apply_client_headers(
    decoded: &[(String, String)],
    status_code: &mut Option<u16>,
    resp_headers: &mut Vec<(String, String)>,
) {
    let mut new_status = None;
    for (k, v) in decoded {
        if k == ":status" {
            if let Ok(c) = v.trim().parse::<u16>() {
                new_status = Some(c);
            }
        }
    }
    // Skip interim 1xx informational header blocks (RFC 9113 §8.1).
    if let Some(c) = new_status {
        if (100..200).contains(&c) {
            return;
        }
        *status_code = Some(c);
    }
    for (k, v) in decoded {
        if !k.starts_with(':') {
            resp_headers.push((k.clone(), v.clone()));
        }
    }
}

// =========================================================================
// HTTP/2 Server-Side Connection (Browser -> MITM Proxy)
// =========================================================================

/// A complete HTTP/2 request received from a client stream.
#[derive(Clone, Debug)]
pub struct H2Request {
    pub stream_id: u32,
    pub method: String,
    #[allow(dead_code)]
    pub scheme: String,
    pub authority: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

struct PendingStream {
    method: String,
    scheme: String,
    authority: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    received_bytes: u32,
}

/// Blocking HTTP/2 server connection for the MITM proxy.
/// Handles the client preface, SETTINGS/PING/WINDOW_UPDATE negotiation, HPACK decoding,
/// stream assembly, and response frame serialization.
pub struct H2ServerConn<S: Read + Write> {
    stream: S,
    decoder: HpackDecoder,
    peer_max_frame: usize,
    pending: HashMap<u32, PendingStream>,
    conn_received: u32,
    max_req_body: usize,
    closed: bool,
}

impl<S: Read + Write> H2ServerConn<S> {
    /// Complete the HTTP/2 server handshake: read & verify the 24-byte client preface and send
    /// the server's initial `SETTINGS` + connection `WINDOW_UPDATE`.
    pub fn accept(mut stream: S, max_req_body: usize) -> Result<Self, String> {
        let mut preface = [0u8; 24];
        stream
            .read_exact(&mut preface)
            .map_err(|e| format!("Failed reading HTTP/2 client preface: {e}"))?;
        if &preface != CLIENT_PREFACE {
            return Err("Client did not send valid HTTP/2 connection preface".into());
        }
        write_settings(
            &mut stream,
            &[
                (SETTINGS_MAX_CONCURRENT_STREAMS, 100),
                (SETTINGS_INITIAL_WINDOW_SIZE, LOCAL_WINDOW_SIZE),
                (SETTINGS_MAX_FRAME_SIZE, DEFAULT_MAX_FRAME_SIZE as u32),
            ],
        )
        .map_err(|e| format!("Failed sending HTTP/2 server SETTINGS: {e}"))?;
        let conn_inc = LOCAL_WINDOW_SIZE.saturating_sub(DEFAULT_INITIAL_WINDOW as u32);
        write_window_update(&mut stream, 0, conn_inc)
            .map_err(|e| format!("Failed sending HTTP/2 server WINDOW_UPDATE: {e}"))?;
        stream.flush().map_err(|e| format!("HTTP/2 server flush failed: {e}"))?;
        Ok(Self {
            stream,
            decoder: HpackDecoder::default(),
            peer_max_frame: DEFAULT_MAX_FRAME_SIZE,
            pending: HashMap::new(),
            conn_received: 0,
            max_req_body,
            closed: false,
        })
    }

    /// Read frames until the next complete client HTTP/2 request arrives (END_STREAM), or return
    /// `Ok(None)` when the client closes cleanly or sends `GOAWAY`.
    pub fn next_request(&mut self) -> Result<Option<H2Request>, String> {
        if self.closed {
            return Ok(None);
        }
        let mut pending_header_block: Option<(u32, bool, Vec<u8>)> = None;

        loop {
            let Some(frame) = read_frame(&mut self.stream).map_err(|e| format!("HTTP/2 read error: {e}"))? else {
                self.closed = true;
                return Ok(None);
            };

            if let Some((sid, end_stream, mut buf)) = pending_header_block.take() {
                if frame.frame_type != FRAME_CONTINUATION || frame.stream_id != sid {
                    return Err("Expected CONTINUATION frame from HTTP/2 client".into());
                }
                if buf.len() + frame.payload.len() > MAX_HEADER_BLOCK_LEN {
                    return Err("Client HTTP/2 header block exceeded limit".into());
                }
                buf.extend_from_slice(&frame.payload);
                if (frame.flags & FLAG_END_HEADERS) == 0 {
                    pending_header_block = Some((sid, end_stream, buf));
                    continue;
                }
                if let Some(req) = self.finish_header_block(sid, end_stream, &buf)? {
                    return Ok(Some(req));
                }
                continue;
            }

            match frame.frame_type {
                FRAME_SETTINGS => {
                    if (frame.flags & FLAG_ACK) == 0 {
                        for chunk in frame.payload.chunks_exact(6) {
                            let id = u16::from_be_bytes([chunk[0], chunk[1]]);
                            let val = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
                            match id {
                                SETTINGS_HEADER_TABLE_SIZE => self.decoder.set_protocol_max_table_size(val as usize),
                                SETTINGS_MAX_FRAME_SIZE if (16_384..=16_777_215).contains(&val) => {
                                    self.peer_max_frame = val as usize;
                                }
                                _ => {}
                            }
                        }
                        let _ = write_settings_ack(&mut self.stream);
                        let _ = self.stream.flush();
                    }
                }
                FRAME_PING => {
                    if (frame.flags & FLAG_ACK) == 0 {
                        let _ = write_ping_ack(&mut self.stream, &frame.payload);
                        let _ = self.stream.flush();
                    }
                }
                FRAME_HEADERS => {
                    let frag = strip_headers_payload(frame.flags, &frame.payload)?;
                    let end_stream = (frame.flags & FLAG_END_STREAM) != 0;
                    if (frame.flags & FLAG_END_HEADERS) == 0 {
                        pending_header_block = Some((frame.stream_id, end_stream, frag.to_vec()));
                        continue;
                    }
                    if let Some(req) = self.finish_header_block(frame.stream_id, end_stream, frag)? {
                        return Ok(Some(req));
                    }
                }
                FRAME_DATA => {
                    let wire_len = frame.payload.len() as u32;
                    let data = strip_data_payload(frame.flags, &frame.payload)?;
                    let end_stream = (frame.flags & FLAG_END_STREAM) != 0;
                    if wire_len > 0 {
                        self.conn_received += wire_len;
                        if self.conn_received >= LOCAL_WINDOW_SIZE / 2 {
                            let _ = write_window_update(&mut self.stream, 0, self.conn_received);
                            self.conn_received = 0;
                            let _ = self.stream.flush();
                        }
                    }
                    if let Some(st) = self.pending.get_mut(&frame.stream_id) {
                        if st.body.len() + data.len() <= self.max_req_body {
                            st.body.extend_from_slice(data);
                        } else {
                            let sid = frame.stream_id;
                            self.pending.remove(&sid);
                            let _ = self.send_response(sid, 413, &[("content-type".into(), "text/plain".into())], b"Payload Too Large");
                            continue;
                        }
                        st.received_bytes += wire_len;
                        if !end_stream && st.received_bytes >= LOCAL_WINDOW_SIZE / 2 {
                            let _ = write_window_update(&mut self.stream, frame.stream_id, st.received_bytes);
                            st.received_bytes = 0;
                            let _ = self.stream.flush();
                        }
                        if end_stream {
                            if let Some(done) = self.pending.remove(&frame.stream_id) {
                                return Ok(Some(H2Request {
                                    stream_id: frame.stream_id,
                                    method: done.method,
                                    scheme: done.scheme,
                                    authority: done.authority,
                                    path: done.path,
                                    headers: done.headers,
                                    body: done.body,
                                }));
                            }
                        }
                    }
                }
                FRAME_RST_STREAM => {
                    self.pending.remove(&frame.stream_id);
                }
                FRAME_GOAWAY => {
                    self.closed = true;
                    return Ok(None);
                }
                _ => {}
            }
        }
    }

    fn finish_header_block(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        block: &[u8],
    ) -> Result<Option<H2Request>, String> {
        let decoded = self.decoder.decode(block)?;
        if let Some(existing) = self.pending.get_mut(&stream_id) {
            // Trailing headers on an open stream.
            for (k, v) in decoded {
                if !k.starts_with(':') {
                    existing.headers.push((k, v));
                }
            }
            if end_stream {
                if let Some(done) = self.pending.remove(&stream_id) {
                    return Ok(Some(H2Request {
                        stream_id,
                        method: done.method,
                        scheme: done.scheme,
                        authority: done.authority,
                        path: done.path,
                        headers: done.headers,
                        body: done.body,
                    }));
                }
            }
            return Ok(None);
        }

        let mut method = String::new();
        let mut scheme = String::from("https");
        let mut authority = String::new();
        let mut path = String::from("/");
        let mut headers = Vec::new();
        let mut cookies = Vec::new();
        for (k, v) in decoded {
            match k.as_str() {
                ":method" => method = v,
                ":scheme" => scheme = v,
                ":authority" => authority = v,
                ":path" => path = v,
                "cookie" => cookies.push(v),
                _ if k.starts_with(':') => {}
                _ => headers.push((k, v)),
            }
        }
        // RFC 9113 §8.2.3: join multiple `cookie` header fields with "; ".
        if !cookies.is_empty() {
            headers.push(("cookie".into(), cookies.join("; ")));
        }
        if method.is_empty() {
            method = "GET".into();
        }
        if end_stream {
            return Ok(Some(H2Request {
                stream_id,
                method,
                scheme,
                authority,
                path,
                headers,
                body: Vec::new(),
            }));
        }
        self.pending.insert(
            stream_id,
            PendingStream {
                method,
                scheme,
                authority,
                path,
                headers,
                body: Vec::new(),
                received_bytes: 0,
            },
        );
        Ok(None)
    }

    /// Send an HTTP/2 response (`HEADERS` + `DATA` with `END_STREAM`) on `stream_id`.
    pub fn send_response(
        &mut self,
        stream_id: u32,
        status_code: u16,
        headers: &[(String, String)],
        body: &[u8],
    ) -> io::Result<()> {
        let mut h2_hdrs = Vec::with_capacity(headers.len() + 2);
        h2_hdrs.push((":status".into(), status_code.to_string()));
        h2_hdrs.extend(sanitize_h2_headers(headers));
        let block = hpack_encode(&h2_hdrs);
        let has_body = !body.is_empty();
        write_header_block(&mut self.stream, stream_id, &block, !has_body, self.peer_max_frame)?;
        if has_body {
            write_data_body(&mut self.stream, stream_id, body, self.peer_max_frame)?;
        }
        self.stream.flush()
    }

    /// Reset a stream (e.g. when the user drops an intercepted request/response).
    pub fn reset_stream(&mut self, stream_id: u32, error_code: u32) -> io::Result<()> {
        write_rst_stream(&mut self.stream, stream_id, error_code)?;
        self.stream.flush()
    }

    /// Access the underlying stream (e.g. to send TLS close_notify on shutdown).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn into_inner(self) -> S {
        self.stream
    }
}

/// Send an HTTP/2 request over TLS (ALPN `h2`) to `url`, returning a standard [`crate::http::SendResult`].
/// If `allow_h1_fallback` is true and the server negotiates `http/1.1` (or plain `http://`),
/// seamlessly delegates to [`crate::http::send_raw`]. If `allow_h1_fallback` is false and the
/// server refuses `h2`, returns an explicit error instead of silently downgrading.
pub fn send_http2_request(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &str,
    unpack: bool,
    allow_h1_fallback: bool,
    opts: &crate::http::SendOptions,
) -> crate::http::SendResult {
    let started = std::time::Instant::now();
    let Some((scheme, authority, path)) = split_scheme_authority_path(url) else {
        return crate::http::SendResult::transport_error(&format!("Invalid URL: {url}"));
    };
    if !scheme.eq_ignore_ascii_case("https") {
        if allow_h1_fallback {
            return crate::http::send_raw(method, url, headers, body, false, unpack, opts);
        }
        return crate::http::SendResult::transport_error(
            "HTTP/2 requires an https:// target (ALPN h2); switch to Auto or HTTP/1.1 for plain HTTP.",
        );
    }
    let (host, port_opt) = crate::http::split_authority(&authority);
    let port = port_opt.unwrap_or(443);
    let route = match opts.net.upstream.route_for(host) {
        Ok(r) => r,
        Err(e) => return crate::http::SendResult::transport_error(&e),
    };
    let tcp = match crate::upstream::connect(route.as_ref(), host, port, opts.timeout) {
        Ok(s) => s,
        Err(e) => return crate::http::SendResult::transport_error(&format!("Connection failed: {e}")),
    };
    let _ = tcp.set_read_timeout(Some(opts.timeout));
    let _ = tcp.set_write_timeout(Some(opts.timeout));

    let alpn: &[&[u8]] = if allow_h1_fallback { &[b"h2", b"http/1.1"] } else { &[b"h2"] };
    let cfg = match crate::upstream::client_tls_config_with_alpn(
        opts.net.verify_tls,
        &opts.net.client_certs,
        host,
        alpn,
    ) {
        Ok(c) => c,
        Err(e) => return crate::http::SendResult::transport_error(&e),
    };
    let server_name = match rustls::pki_types::ServerName::try_from(host.to_string()) {
        Ok(n) => n,
        Err(e) => return crate::http::SendResult::transport_error(&format!("Invalid TLS host '{host}': {e}")),
    };
    let mut conn = match rustls::ClientConnection::new(cfg, server_name) {
        Ok(c) => c,
        Err(e) => return crate::http::SendResult::transport_error(&format!("TLS init failed: {e}")),
    };
    let mut sock = tcp;
    while conn.is_handshaking() {
        if let Err(e) = conn.complete_io(&mut sock) {
            return crate::http::SendResult::transport_error(&format!("TLS handshake failed: {e}"));
        }
    }
    if conn.alpn_protocol() != Some(b"h2") {
        if allow_h1_fallback {
            return crate::http::send_raw(method, url, headers, body, false, unpack, opts);
        }
        let got = conn
            .alpn_protocol()
            .map(|p| String::from_utf8_lossy(p).into_owned())
            .unwrap_or_else(|| "none".into());
        return crate::http::SendResult::transport_error(&format!(
            "Target did not negotiate HTTP/2 (ALPN returned {got:?})."
        ));
    }

    // Use the caller's explicit Host header as `:authority` if present (supports virtual-host testing).
    let effective_authority = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| authority.clone());

    let mut tls_stream = rustls::StreamOwned::new(conn, sock);
    let h2_resp = match exchange_client_stream(
        &mut tls_stream,
        method,
        "https",
        &effective_authority,
        &path,
        headers,
        body.as_bytes(),
        opts.max_body as usize,
    ) {
        Ok(r) => r,
        Err(e) => return crate::http::SendResult::transport_error(&e),
    };
    let elapsed = started.elapsed();

    let encoding = h2_resp.header_value("content-encoding").unwrap_or("").to_string();
    let mime = h2_resp
        .header_value("content-type")
        .map(|ct| ct.split(';').next().unwrap_or("").trim().to_string())
        .unwrap_or_default();
    let raw_bytes = if unpack && !encoding.is_empty() && !h2_resp.truncated {
        crate::http::unpack_body(&encoding, &h2_resp.body).unwrap_or_else(|| h2_resp.body.clone())
    } else {
        h2_resp.body.clone()
    };
    let length = raw_bytes.len();
    let (body_str, raw_body) = match String::from_utf8(raw_bytes) {
        Ok(s) => (s, None),
        Err(e) => {
            let bytes = e.into_bytes();
            (String::from_utf8_lossy(&bytes).into_owned(), Some(bytes))
        }
    };
    let headers_str = h2_resp
        .headers
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect::<Vec<_>>()
        .join("\n");

    crate::http::SendResult {
        status: h2_resp.status_line(),
        version: "HTTP/2".into(),
        headers: headers_str,
        body: body_str,
        raw_body,
        length,
        mime,
        error: None,
        elapsed,
    }
}

fn split_scheme_authority_path(url: &str) -> Option<(String, String, String)> {
    let (scheme, rest) = url.trim().split_once("://")?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return None;
    }
    Some((scheme.to_ascii_lowercase(), authority.to_string(), path.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_bytes(s: &str) -> Vec<u8> {
        let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn rfc7541_appendix_c_huffman_and_dynamic_table_vectors() {
        // RFC 7541 Appendix C.4.1..C.4.3 (Huffman-encoded requests with dynamic table)
        let mut dec = HpackDecoder::default();
        let req1 = hex_bytes(
            "8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff",
        );
        assert_eq!(
            dec.decode(&req1).unwrap(),
            vec![
                (":method".into(), "GET".into()),
                (":scheme".into(), "http".into()),
                (":path".into(), "/".into()),
                (":authority".into(), "www.example.com".into()),
            ]
        );

        let req2 = hex_bytes("8286 84be 5886 a8eb 1064 9cbf");
        assert_eq!(
            dec.decode(&req2).unwrap(),
            vec![
                (":method".into(), "GET".into()),
                (":scheme".into(), "http".into()),
                (":path".into(), "/".into()),
                (":authority".into(), "www.example.com".into()),
                ("cache-control".into(), "no-cache".into()),
            ]
        );

        let req3 = hex_bytes(
            "8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf",
        );
        assert_eq!(
            dec.decode(&req3).unwrap(),
            vec![
                (":method".into(), "GET".into()),
                (":scheme".into(), "https".into()),
                (":path".into(), "/index.html".into()),
                (":authority".into(), "www.example.com".into()),
                ("custom-key".into(), "custom-value".into()),
            ]
        );

        // RFC 7541 Appendix C.6.1 (Response headers with Huffman + dynamic table)
        let mut rdec = HpackDecoder::new(256);
        let resp1 = hex_bytes(
            "4882 6402 5885 aec3 771a 4b61 96d0 7abe 9410 54d4 44a8 2005 9504 0b81 66e0 82a6 2d1b ff6e 919d 29ad 1718 63c7 8f0b 97c8 e9ae 82ae 43d3",
        );
        assert_eq!(
            rdec.decode(&resp1).unwrap(),
            vec![
                (":status".into(), "302".into()),
                ("cache-control".into(), "private".into()),
                ("date".into(), "Mon, 21 Oct 2013 20:13:21 GMT".into()),
                ("location".into(), "https://www.example.com".into()),
            ]
        );
    }

    #[test]
    fn hpack_encode_decode_round_trip_and_sanitization() {
        let headers = vec![
            (":method".into(), "POST".into()),
            (":scheme".into(), "https".into()),
            (":authority".into(), "api.example.test".into()),
            (":path".into(), "/v2/orders".into()),
            ("content-type".into(), "application/json".into()),
            ("authorization".into(), "Bearer secret-token".into()),
            ("x-custom-id".into(), "abc-123".into()),
        ];
        let encoded = hpack_encode(&headers);
        let mut dec = HpackDecoder::default();
        assert_eq!(dec.decode(&encoded).unwrap(), headers);

        // Hop-by-hop headers are stripped and names lowercased
        let raw = vec![
            ("Host".into(), "api.example.test".into()),
            ("Connection".into(), "keep-alive".into()),
            ("Transfer-Encoding".into(), "chunked".into()),
            ("X-Api-Key".into(), "k1".into()),
            ("TE".into(), "trailers".into()),
        ];
        let clean = sanitize_h2_headers(&raw);
        assert_eq!(clean, vec![("x-api-key".into(), "k1".into()), ("te".into(), "trailers".into())]);
    }

    #[test]
    fn client_and_server_h2_round_trip_over_tcp_loopback() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let srv_handle = std::thread::spawn(move || {
            let (sock, _) = listener.accept().unwrap();
            let mut srv = H2ServerConn::accept(sock, 1024 * 1024).unwrap();
            let req = srv.next_request().unwrap().expect("request received");
            assert_eq!(req.method, "POST");
            assert_eq!(req.path, "/echo");
            assert_eq!(req.authority, "demo.test");
            assert_eq!(req.body, b"{\"hello\":\"h2\"}");
            let reply = format!("echo:{}", String::from_utf8_lossy(&req.body));
            srv.send_response(
                req.stream_id,
                201,
                &[
                    ("content-type".into(), "application/json".into()),
                    ("x-proto".into(), "h2".into()),
                ],
                reply.as_bytes(),
            )
            .unwrap();
            let mut sock = srv.into_inner();
            let _ = sock.shutdown(std::net::Shutdown::Write);
            let mut drain = [0u8; 256];
            while sock.read(&mut drain).unwrap_or(0) > 0 {}
        });

        let mut client = std::net::TcpStream::connect(addr).unwrap();
        let resp = exchange_client_stream(
            &mut client,
            "POST",
            "https",
            "demo.test",
            "/echo",
            &[("Content-Type".into(), "application/json".into())],
            b"{\"hello\":\"h2\"}",
            1024 * 1024,
        )
        .unwrap();
        assert_eq!(resp.status_code, 201);
        assert_eq!(resp.status_line(), "201 Created");
        assert_eq!(resp.header_value("x-proto"), Some("h2"));
        assert_eq!(resp.body, b"echo:{\"hello\":\"h2\"}");
        drop(client);
        srv_handle.join().unwrap();
    }
}
