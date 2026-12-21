//! Decoder functions: URL, HTML, Base64, Base64URL, Base32, ASCII hex, Hex, Octal, Binary,
//! Unicode/JavaScript/CSS escapes, Quoted-printable, GZIP, Raw deflate, Zlib, Brotli;
//! plus Hash (MD5, SHA-1, SHA-2, SHA-3), HMAC, and Smart decode.

use crate::codec;
use std::io::Write;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Codec {
    Url,
    Html,
    Base64,
    Base64Url,
    Base32,
    AsciiHex,
    Hex,
    Octal,
    Binary,
    Unicode,
    Js,
    Css,
    QuotedPrintable,
    Gzip,
    Deflate,
    Zlib,
    Brotli,
}

impl Codec {
    pub const ALL: [Codec; 17] = [
        Codec::Url,
        Codec::Html,
        Codec::Base64,
        Codec::Base64Url,
        Codec::Base32,
        Codec::AsciiHex,
        Codec::Hex,
        Codec::Octal,
        Codec::Binary,
        Codec::Unicode,
        Codec::Js,
        Codec::Css,
        Codec::QuotedPrintable,
        Codec::Gzip,
        Codec::Deflate,
        Codec::Zlib,
        Codec::Brotli,
    ];
    pub fn label(&self) -> &'static str {
        match self {
            Codec::Url => "URL",
            Codec::Html => "HTML",
            Codec::Base64 => "Base64",
            Codec::Base64Url => "Base64URL",
            Codec::Base32 => "Base32",
            Codec::AsciiHex => "ASCII hex",
            Codec::Hex => "Hex",
            Codec::Octal => "Octal",
            Codec::Binary => "Binary",
            Codec::Unicode => "Unicode",
            Codec::Js => "JavaScript",
            Codec::Css => "CSS",
            Codec::QuotedPrintable => "Quoted-printable",
            Codec::Gzip => "GZIP",
            Codec::Deflate => "Raw deflate",
            Codec::Zlib => "Zlib",
            Codec::Brotli => "Brotli",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Hash {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
    Md5,
    Sha3_224,
    Sha3_256,
    Sha3_384,
    Sha3_512,
}

impl Hash {
    pub const ALL: [Hash; 10] = [
        Hash::Sha1,
        Hash::Sha224,
        Hash::Sha256,
        Hash::Sha384,
        Hash::Sha512,
        Hash::Md5,
        Hash::Sha3_224,
        Hash::Sha3_256,
        Hash::Sha3_384,
        Hash::Sha3_512,
    ];
    pub fn label(&self) -> &'static str {
        match self {
            Hash::Sha1 => "SHA",
            Hash::Sha224 => "SHA-224",
            Hash::Sha256 => "SHA-256",
            Hash::Sha384 => "SHA-384",
            Hash::Sha512 => "SHA-512",
            Hash::Md5 => "MD5",
            Hash::Sha3_224 => "SHA3-224",
            Hash::Sha3_256 => "SHA3-256",
            Hash::Sha3_384 => "SHA3-384",
            Hash::Sha3_512 => "SHA3-512",
        }
    }
    /// Block size (or sponge rate for SHA-3) in bytes, used by RFC 2104 HMAC.
    fn block_size(self) -> usize {
        match self {
            Hash::Md5 | Hash::Sha1 | Hash::Sha224 | Hash::Sha256 => 64,
            Hash::Sha384 | Hash::Sha512 => 128,
            Hash::Sha3_224 => 144,
            Hash::Sha3_256 => 136,
            Hash::Sha3_384 => 104,
            Hash::Sha3_512 => 72,
        }
    }
}

/// Percent-encode raw bytes directly so non-UTF-8 payloads (e.g. GZIP streams) survive lossless.
fn url_encode_bytes(data: &[u8]) -> Vec<u8> {
    let mut out = String::with_capacity(data.len() * 3);
    for &b in data {
        out.push_str(&format!("%{b:02x}"));
    }
    out.into_bytes()
}

/// Percent-decode raw bytes directly without corrupting binary bytes through `from_utf8_lossy`.
fn url_decode_bytes(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        if data[i] == b'%' && i + 2 < data.len() {
            if let Ok(hex) = std::str::from_utf8(&data[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        } else if data[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(data[i]);
        i += 1;
    }
    out
}

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn base32_encode(data: &[u8]) -> Vec<u8> {
    if data.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(data.len().div_ceil(5) * 8);
    for chunk in data.chunks(5) {
        let mut buf = [0u8; 5];
        buf[..chunk.len()].copy_from_slice(chunk);
        let bits = ((buf[0] as u64) << 32)
            | ((buf[1] as u64) << 24)
            | ((buf[2] as u64) << 16)
            | ((buf[3] as u64) << 8)
            | (buf[4] as u64);
        let chars = match chunk.len() {
            1 => 2,
            2 => 4,
            3 => 5,
            4 => 7,
            _ => 8,
        };
        for i in 0..8 {
            if i < chars {
                let idx = ((bits >> (35 - i * 5)) & 0x1f) as usize;
                out.push(BASE32_ALPHABET[idx]);
            } else {
                out.push(b'=');
            }
        }
    }
    out
}

fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let cleaned: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if cleaned.is_empty() {
        return None;
    }
    let pad = cleaned.iter().rev().take_while(|&&b| b == b'=').count();
    let body = &cleaned[..cleaned.len() - pad];
    if body.is_empty() || body.contains(&b'=') {
        return None;
    }
    if pad > 0 && (!cleaned.len().is_multiple_of(8) || !matches!(pad, 1 | 3 | 4 | 6)) {
        return None;
    }
    if matches!(body.len() % 8, 1 | 3 | 6) {
        return None;
    }
    let mut out = Vec::with_capacity(body.len() * 5 / 8);
    for chunk in body.chunks(8) {
        let mut bits = 0u64;
        for (i, &ch) in chunk.iter().enumerate() {
            let val = match ch {
                b'A'..=b'Z' => (ch - b'A') as u64,
                b'a'..=b'z' => (ch - b'a') as u64,
                b'2'..=b'7' => (ch - b'2' + 26) as u64,
                _ => return None,
            };
            bits |= val << (35 - i * 5);
        }
        let bytes = match chunk.len() {
            2 => 1,
            4 => 2,
            5 => 3,
            7 => 4,
            8 => 5,
            _ => return None,
        };
        for i in 0..bytes {
            out.push(((bits >> (32 - i * 8)) & 0xff) as u8);
        }
    }
    (!out.is_empty()).then_some(out)
}

fn push_utf16_escapes(out: &mut String, c: char) {
    let mut units = [0u16; 2];
    for u in c.encode_utf16(&mut units) {
        out.push_str(&format!("\\u{:04x}", *u));
    }
}

fn unicode_encode(data: &[u8]) -> Vec<u8> {
    let s = String::from_utf8_lossy(data);
    let mut out = String::with_capacity(s.len() * 6);
    for c in s.chars() {
        push_utf16_escapes(&mut out, c);
    }
    out.into_bytes()
}

/// Parse `\uXXXX` (including UTF-16 surrogate pairs) or `\u{H..H}` starting immediately after `\u`.
fn parse_u_escape(bytes: &[u8], pos: &mut usize) -> Option<char> {
    if bytes.get(*pos) == Some(&b'{') {
        *pos += 1;
        let start = *pos;
        while *pos < bytes.len() && bytes[*pos] != b'}' {
            if !bytes[*pos].is_ascii_hexdigit() {
                return None;
            }
            *pos += 1;
        }
        if *pos >= bytes.len() || *pos == start || *pos - start > 6 {
            return None;
        }
        let hex = std::str::from_utf8(&bytes[start..*pos]).ok()?;
        *pos += 1; // consume '}'
        let code = u32::from_str_radix(hex, 16).ok()?;
        return char::from_u32(code);
    }
    if *pos + 4 > bytes.len() {
        return None;
    }
    let hex = std::str::from_utf8(&bytes[*pos..*pos + 4]).ok()?;
    let unit = u16::from_str_radix(hex, 16).ok()?;
    *pos += 4;
    if (0xD800..=0xDBFF).contains(&unit) {
        // High surrogate must be followed by `\u` + low surrogate.
        if bytes.get(*pos..*pos + 2) != Some(b"\\u") || *pos + 6 > bytes.len() {
            return None;
        }
        let lo_hex = std::str::from_utf8(&bytes[*pos + 2..*pos + 6]).ok()?;
        let lo = u16::from_str_radix(lo_hex, 16).ok()?;
        if !(0xDC00..=0xDFFF).contains(&lo) {
            return None;
        }
        *pos += 6;
        let code = 0x10000 + (((unit as u32 - 0xD800) << 10) | (lo as u32 - 0xDC00));
        return char::from_u32(code);
    }
    if (0xDC00..=0xDFFF).contains(&unit) {
        return None;
    }
    char::from_u32(unit as u32)
}

fn unicode_decode(data: &[u8]) -> Option<Vec<u8>> {
    let s = std::str::from_utf8(data).ok()?;
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'u' => {
                    i += 2;
                    out.push(parse_u_escape(bytes, &mut i)?);
                    continue;
                }
                b'U' => {
                    if i + 10 > bytes.len() {
                        return None;
                    }
                    let hex = std::str::from_utf8(&bytes[i + 2..i + 10]).ok()?;
                    let code = u32::from_str_radix(hex, 16).ok()?;
                    out.push(char::from_u32(code)?);
                    i += 10;
                    continue;
                }
                _ => {}
            }
        }
        let ch = s[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    Some(out.into_bytes())
}

fn js_encode(data: &[u8]) -> Vec<u8> {
    let s = String::from_utf8_lossy(data);
    let mut out = String::with_capacity(s.len() * 2);
    for c in s.chars() {
        match c {
            '\x08' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\x0b' => out.push_str("\\v"),
            '\x0c' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '"' => out.push_str("\\\""),
            '/' => out.push_str("\\/"),
            '<' => out.push_str("\\x3c"),
            '>' => out.push_str("\\x3e"),
            '&' => out.push_str("\\x26"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => out.push_str(&format!("\\x{:02x}", c as u32)),
            c if c.is_ascii() => out.push(c),
            c => push_utf16_escapes(&mut out, c),
        }
    }
    out.into_bytes()
}

fn js_decode(data: &[u8]) -> Option<Vec<u8>> {
    let s = std::str::from_utf8(data).ok()?;
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 1;
            if i >= bytes.len() {
                return None;
            }
            match bytes[i] {
                b'b' => {
                    out.push('\x08');
                    i += 1;
                }
                b'f' => {
                    out.push('\x0c');
                    i += 1;
                }
                b'n' => {
                    out.push('\n');
                    i += 1;
                }
                b'r' => {
                    out.push('\r');
                    i += 1;
                }
                b't' => {
                    out.push('\t');
                    i += 1;
                }
                b'v' => {
                    out.push('\x0b');
                    i += 1;
                }
                b'\\' | b'\'' | b'"' | b'/' => {
                    out.push(bytes[i] as char);
                    i += 1;
                }
                b'\n' => {
                    i += 1;
                }
                b'\r' => {
                    i += 1;
                    if bytes.get(i) == Some(&b'\n') {
                        i += 1;
                    }
                }
                b'x' => {
                    i += 1;
                    if i + 2 > bytes.len() {
                        return None;
                    }
                    let hex = std::str::from_utf8(&bytes[i..i + 2]).ok()?;
                    let val = u8::from_str_radix(hex, 16).ok()?;
                    out.push(char::from(val));
                    i += 2;
                }
                b'u' => {
                    i += 1;
                    out.push(parse_u_escape(bytes, &mut i)?);
                }
                b'0'..=b'7' => {
                    let first = bytes[i];
                    let max_digits = if first <= b'3' { 3 } else { 2 };
                    let mut val = (first - b'0') as u32;
                    i += 1;
                    let mut count = 1;
                    while count < max_digits && i < bytes.len() && (b'0'..=b'7').contains(&bytes[i]) {
                        val = val * 8 + (bytes[i] - b'0') as u32;
                        i += 1;
                        count += 1;
                    }
                    out.push(char::from(val as u8));
                }
                _ => {
                    let ch = s[i..].chars().next()?;
                    out.push(ch);
                    i += ch.len_utf8();
                }
            }
            continue;
        }
        let ch = s[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    Some(out.into_bytes())
}

fn css_encode(data: &[u8]) -> Vec<u8> {
    let s = String::from_utf8_lossy(data);
    let mut out = String::with_capacity(s.len() * 4);
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else {
            // Trailing space is consumed by CSS Syntax Level 3 §4.3.7 so adjacent hex digits stay separate.
            out.push_str(&format!("\\{:x} ", c as u32));
        }
    }
    out.into_bytes()
}

fn css_decode(data: &[u8]) -> Option<Vec<u8>> {
    let s = std::str::from_utf8(data).ok()?;
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 1;
            if i >= bytes.len() || matches!(bytes[i], b'\n' | b'\r' | 0x0c) {
                return None;
            }
            if bytes[i].is_ascii_hexdigit() {
                let start = i;
                while i < bytes.len() && i - start < 6 && bytes[i].is_ascii_hexdigit() {
                    i += 1;
                }
                let hex = std::str::from_utf8(&bytes[start..i]).ok()?;
                let code = u32::from_str_radix(hex, 16).ok()?;
                out.push(char::from_u32(code)?);
                // CSS Syntax Level 3 §4.3.7: consume a single trailing whitespace (or CRLF).
                if bytes.get(i) == Some(&b'\r') && bytes.get(i + 1) == Some(&b'\n') {
                    i += 2;
                } else if bytes.get(i).is_some_and(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0c)) {
                    i += 1;
                }
            } else {
                let ch = s[i..].chars().next()?;
                out.push(ch);
                i += ch.len_utf8();
            }
            continue;
        }
        let ch = s[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    Some(out.into_bytes())
}

fn qp_encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + data.len() / 4);
    let mut col = 0usize;
    let mut i = 0;
    while i < data.len() {
        let b = data[i];
        // Preserve CRLF hard line breaks; lone CR/LF are hex-encoded so binary data round-trips losslessly.
        if b == b'\r' && data.get(i + 1) == Some(&b'\n') {
            out.extend_from_slice(b"\r\n");
            col = 0;
            i += 2;
            continue;
        }
        let at_eol = i + 1 == data.len() || (data.get(i + 1) == Some(&b'\r') && data.get(i + 2) == Some(&b'\n'));
        let literal = match b {
            0x21..=0x3c | 0x3e..=0x7e => true,
            b' ' | b'\t' => !at_eol,
            _ => false,
        };
        let need = if literal { 1 } else { 3 };
        if col + need > 75 {
            out.extend_from_slice(b"=\r\n");
            col = 0;
        }
        if literal {
            out.push(b);
        } else {
            out.extend_from_slice(format!("={b:02X}").as_bytes());
        }
        col += need;
        i += 1;
    }
    out
}

fn qp_decode(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        if data[i] == b'=' {
            // Soft line break: `=` followed by optional spaces/tabs then `\r\n` or `\n`.
            let mut j = i + 1;
            while j < data.len() && matches!(data[j], b' ' | b'\t') {
                j += 1;
            }
            if data.get(j) == Some(&b'\r') && data.get(j + 1) == Some(&b'\n') {
                i = j + 2;
                continue;
            }
            if data.get(j) == Some(&b'\n') {
                i = j + 1;
                continue;
            }
            if i + 2 >= data.len() || !data[i + 1].is_ascii_hexdigit() || !data[i + 2].is_ascii_hexdigit() {
                return None;
            }
            let hex = std::str::from_utf8(&data[i + 1..i + 3]).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(data[i]);
            i += 1;
        }
    }
    Some(out)
}

/// LSB-first bitstream writer for RFC 7932 Brotli uncompressed meta-blocks.
struct BitWriter {
    out: Vec<u8>,
    acc: u64,
    bits: u8,
}

impl BitWriter {
    fn new(cap: usize) -> Self {
        Self { out: Vec::with_capacity(cap), acc: 0, bits: 0 }
    }
    fn write(&mut self, val: u32, nbits: u8) {
        self.acc |= (val as u64) << self.bits;
        self.bits += nbits;
        while self.bits >= 8 {
            self.out.push((self.acc & 0xff) as u8);
            self.acc >>= 8;
            self.bits -= 8;
        }
    }
    fn align_byte(&mut self) {
        if self.bits > 0 {
            self.out.push((self.acc & 0xff) as u8);
            self.acc = 0;
            self.bits = 0;
        }
    }
}

/// Encode bytes into a valid RFC 7932 Brotli stream (uncompressed meta-blocks, WBITS = 16).
fn brotli_encode(data: &[u8]) -> Vec<u8> {
    let mut w = BitWriter::new(data.len() + 16);
    w.write(0, 1); // WBITS = 16
    for chunk in data.chunks(65_536) {
        w.write(0, 1); // ISLAST = 0 (ISUNCOMPRESSED is only allowed when ISLAST == 0)
        w.write(0, 2); // MNIBBLES = 4 (16-bit MLEN)
        w.write((chunk.len() - 1) as u32, 16); // MLEN = len - 1
        w.write(1, 1); // ISUNCOMPRESSED = 1
        w.align_byte();
        w.out.extend_from_slice(chunk);
    }
    w.write(1, 1); // ISLAST = 1
    w.write(1, 1); // ISLASTEMPTY = 1
    w.align_byte();
    w.out
}

pub fn encode(c: Codec, data: &[u8]) -> Vec<u8> {
    match c {
        Codec::Url => url_encode_bytes(data),
        Codec::Html => codec::html_encode(&String::from_utf8_lossy(data), codec::HtmlMode::AllHex).into_bytes(),
        Codec::Base64 => codec::base64_encode(data, false, true).into_bytes(),
        Codec::Base64Url => codec::base64url_encode(data).into_bytes(),
        Codec::Base32 => base32_encode(data),
        Codec::AsciiHex => codec::hex_encode(data).into_bytes(),
        Codec::Hex => data.iter().map(|b| format!("\\x{b:02x}")).collect::<String>().into_bytes(),
        Codec::Octal => data.iter().map(|b| format!("\\{b:03o}")).collect::<String>().into_bytes(),
        Codec::Binary => data.iter().map(|b| format!("{b:08b}")).collect::<Vec<_>>().join(" ").into_bytes(),
        Codec::Unicode => unicode_encode(data),
        Codec::Js => js_encode(data),
        Codec::Css => css_encode(data),
        Codec::QuotedPrintable => qp_encode(data),
        Codec::Gzip => {
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            let _ = e.write_all(data);
            e.finish().unwrap_or_default()
        }
        Codec::Deflate => {
            let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
            let _ = e.write_all(data);
            e.finish().unwrap_or_default()
        }
        Codec::Zlib => {
            let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
            let _ = e.write_all(data);
            e.finish().unwrap_or_default()
        }
        Codec::Brotli => brotli_encode(data),
    }
}

pub fn decode(c: Codec, data: &[u8]) -> Option<Vec<u8>> {
    match c {
        Codec::Gzip => {
            if data.is_empty() {
                return None;
            }
            return crate::http::read_capped(flate2::read::GzDecoder::new(data), crate::http::MAX_DECODED);
        }
        Codec::Deflate => {
            if data.is_empty() {
                return None;
            }
            return crate::http::read_capped(flate2::read::DeflateDecoder::new(data), crate::http::MAX_DECODED);
        }
        Codec::Zlib => {
            if data.is_empty() {
                return None;
            }
            return crate::http::read_capped(flate2::read::ZlibDecoder::new(data), crate::http::MAX_DECODED);
        }
        Codec::Brotli => {
            if data.is_empty() {
                return None;
            }
            return crate::http::read_capped(brotli_decompressor::Decompressor::new(data, 16 * 1024), crate::http::MAX_DECODED);
        }
        Codec::Url => return Some(url_decode_bytes(data)),
        Codec::Unicode => return unicode_decode(data),
        Codec::Js => return js_decode(data),
        Codec::Css => return css_decode(data),
        Codec::QuotedPrintable => return qp_decode(data),
        _ => {}
    }
    let s = String::from_utf8_lossy(data);
    let t = s.trim();
    match c {
        Codec::Html => Some(codec::html_decode(&s).into_bytes()),
        Codec::Base64 => {
            let out = codec::base64_decode(t);
            (!out.is_empty()).then_some(out)
        }
        Codec::Base64Url => codec::base64url_decode(t).filter(|out| !out.is_empty()),
        Codec::Base32 => base32_decode(t),
        Codec::AsciiHex => {
            let digits: Vec<u8> = t.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
            if !digits.len().is_multiple_of(2) || !digits.iter().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            Some(codec::hex_decode(std::str::from_utf8(&digits).ok()?))
        }
        Codec::Hex => {
            let cleaned = t.replace("\\x", "").replace("0x", "").replace("0X", "");
            let digits: String = cleaned.chars().filter(|c| !c.is_whitespace()).collect();
            if digits.is_empty() || !digits.len().is_multiple_of(2) || !digits.chars().all(|c| c.is_ascii_hexdigit()) {
                return None;
            }
            let out = codec::hex_decode(&digits);
            (!out.is_empty()).then_some(out)
        }
        Codec::Octal => {
            if !t.contains('\\') {
                return None;
            }
            let mut out = Vec::new();
            for part in t.split('\\').filter(|p| !p.is_empty()) {
                out.push(u8::from_str_radix(part.trim(), 8).ok()?);
            }
            (!out.is_empty()).then_some(out)
        }
        Codec::Binary => {
            let digits: String = t.chars().filter(|c| *c == '0' || *c == '1').collect();
            if digits.is_empty() || !digits.len().is_multiple_of(8) {
                return None;
            }
            digits.as_bytes().chunks(8).map(|ch| u8::from_str_radix(std::str::from_utf8(ch).ok()?, 2).ok()).collect()
        }
        Codec::Url
        | Codec::Unicode
        | Codec::Js
        | Codec::Css
        | Codec::QuotedPrintable
        | Codec::Gzip
        | Codec::Deflate
        | Codec::Zlib
        | Codec::Brotli => unreachable!(),
    }
}

const KECCAK_RC: [u64; 24] = [
    0x0000_0000_0000_0001, 0x0000_0000_0000_8082, 0x8000_0000_0000_808a, 0x8000_0000_8000_8000,
    0x0000_0000_0000_808b, 0x0000_0000_8000_0001, 0x8000_0000_8000_8081, 0x8000_0000_0000_8009,
    0x0000_0000_0000_008a, 0x0000_0000_0000_0088, 0x0000_0000_8000_8009, 0x0000_0000_8000_000a,
    0x0000_0000_8000_808b, 0x8000_0000_0000_008b, 0x8000_0000_0000_8089, 0x8000_0000_0000_8003,
    0x8000_0000_0000_8002, 0x8000_0000_0000_0080, 0x0000_0000_0000_800a, 0x8000_0000_8000_000a,
    0x8000_0000_8000_8081, 0x8000_0000_0000_8080, 0x0000_0000_8000_0001, 0x8000_0000_8000_8008,
];

const KECCAK_PILN: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

const KECCAK_ROTC: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

fn keccak_f1600(st: &mut [u64; 25]) {
    for &rc in &KECCAK_RC {
        let mut bc = [0u64; 5];
        for i in 0..5 {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for i in 0..5 {
            let t = bc[(i + 4) % 5] ^ bc[(i + 1) % 5].rotate_left(1);
            for j in (0..25).step_by(5) {
                st[j + i] ^= t;
            }
        }
        let mut t = st[1];
        for i in 0..24 {
            let j = KECCAK_PILN[i];
            bc[0] = st[j];
            st[j] = t.rotate_left(KECCAK_ROTC[i]);
            t = bc[0];
        }
        for j in (0..25).step_by(5) {
            bc.copy_from_slice(&st[j..j + 5]);
            for i in 0..5 {
                st[j + i] ^= (!bc[(i + 1) % 5]) & bc[(i + 2) % 5];
            }
        }
        st[0] ^= rc;
    }
}

/// NIST FIPS 202 SHA-3 sponge with domain suffix `0x06` (`pad10*1`).
fn sha3_digest(data: &[u8], out_len: usize) -> Vec<u8> {
    let rate = 200 - 2 * out_len;
    let mut state = [0u64; 25];
    let absorb = |st: &mut [u64; 25], block: &[u8]| {
        for (i, chunk) in block.as_chunks::<8>().0.iter().enumerate() {
            st[i] ^= u64::from_le_bytes(*chunk);
        }
        keccak_f1600(st);
    };
    let mut chunks = data.chunks_exact(rate);
    for chunk in &mut chunks {
        absorb(&mut state, chunk);
    }
    let rem = chunks.remainder();
    let mut last = [0u8; 144];
    last[..rem.len()].copy_from_slice(rem);
    last[rem.len()] ^= 0x06;
    last[rate - 1] ^= 0x80;
    absorb(&mut state, &last[..rate]);

    let mut out = Vec::with_capacity(out_len);
    for lane in &state {
        for b in lane.to_le_bytes() {
            if out.len() == out_len {
                return out;
            }
            out.push(b);
        }
    }
    out
}

/// Compute raw digest bytes for `h`.
pub fn hash_raw(h: Hash, data: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    match h {
        Hash::Sha1 => sha1::Sha1::digest(data).to_vec(),
        Hash::Sha224 => sha2::Sha224::digest(data).to_vec(),
        Hash::Sha256 => sha2::Sha256::digest(data).to_vec(),
        Hash::Sha384 => sha2::Sha384::digest(data).to_vec(),
        Hash::Sha512 => sha2::Sha512::digest(data).to_vec(),
        Hash::Md5 => md5::Md5::digest(data).to_vec(),
        Hash::Sha3_224 => sha3_digest(data, 28),
        Hash::Sha3_256 => sha3_digest(data, 32),
        Hash::Sha3_384 => sha3_digest(data, 48),
        Hash::Sha3_512 => sha3_digest(data, 64),
    }
}

pub fn hash(h: Hash, data: &[u8]) -> Vec<u8> {
    codec::hex_encode(&hash_raw(h, data)).into_bytes()
}

/// Compute RFC 2104 HMAC raw bytes for `h` with `key` over `data`.
pub fn hmac_raw(h: Hash, key: &[u8], data: &[u8]) -> Vec<u8> {
    let bs = h.block_size();
    let mut k = vec![0u8; bs];
    if key.len() > bs {
        let hk = hash_raw(h, key);
        k[..hk.len()].copy_from_slice(&hk);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(bs + data.len());
    for &b in &k {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(data);
    let inner_digest = hash_raw(h, &inner);

    let mut outer = Vec::with_capacity(bs + inner_digest.len());
    for &b in &k {
        outer.push(b ^ 0x5c);
    }
    outer.extend_from_slice(&inner_digest);
    hash_raw(h, &outer)
}

/// Compute RFC 2104 HMAC as lowercase ASCII hex bytes.
pub fn hmac(h: Hash, key: &[u8], data: &[u8]) -> Vec<u8> {
    codec::hex_encode(&hmac_raw(h, key, data)).into_bytes()
}

fn is_zlib_header(cmf: u8, flg: u8) -> bool {
    (cmf & 0x0f) == 8 && (cmf >> 4) <= 7 && ((cmf as u16) * 256 + (flg as u16)).is_multiple_of(31)
}

fn has_unicode_escape(s: &str) -> bool {
    let b = s.as_bytes();
    for i in 0..b.len().saturating_sub(2) {
        if b[i] != b'\\' {
            continue;
        }
        if b[i + 1] == b'u' {
            if b.get(i + 2) == Some(&b'{') {
                let rest = &b[i + 3..];
                if let Some(end) = rest.iter().position(|&c| c == b'}') {
                    if (1..=6).contains(&end) && rest[..end].iter().all(|c| c.is_ascii_hexdigit()) {
                        return true;
                    }
                }
            } else if b.get(i + 2..i + 6).is_some_and(|w| w.iter().all(|c| c.is_ascii_hexdigit())) {
                return true;
            }
        } else if b[i + 1] == b'U'
            && b.get(i + 2..i + 10).is_some_and(|w| w.iter().all(|c| c.is_ascii_hexdigit()))
        {
            return true;
        }
    }
    false
}

fn has_js_only_escape(s: &str) -> bool {
    let b = s.as_bytes();
    for i in 0..b.len().saturating_sub(1) {
        if b[i] != b'\\' {
            continue;
        }
        match b[i + 1] {
            b'x' if b.get(i + 2..i + 4).is_some_and(|w| w.iter().all(|c| c.is_ascii_hexdigit())) => return true,
            b'n' | b'r' | b't' | b'b' | b'f' | b'v' | b'\'' | b'"' | b'/' | b'\\' => return true,
            _ => {}
        }
    }
    false
}

fn has_css_escape(s: &str) -> bool {
    let b = s.as_bytes();
    for i in 0..b.len().saturating_sub(1) {
        if b[i] == b'\\' && b[i + 1].is_ascii_hexdigit() {
            return true;
        }
    }
    false
}

fn looks_like_qp(s: &str) -> bool {
    let b = s.as_bytes();
    if b.windows(3).any(|w| w == b"=\r\n") || b.windows(2).any(|w| w == b"=\n") {
        return true;
    }
    for i in 0..b.len().saturating_sub(2) {
        if b[i] == b'='
            && (b[i + 1].is_ascii_digit() || (b'A'..=b'F').contains(&b[i + 1]))
            && (b[i + 2].is_ascii_digit() || (b'A'..=b'F').contains(&b[i + 2]))
        {
            if let Ok(hex) = std::str::from_utf8(&b[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    if val >= 0x80 || val == b'=' {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn is_printable_decoded(out: &[u8]) -> bool {
    !out.is_empty()
        && (out.starts_with(&[0x1f, 0x8b])
            || (out.len() >= 6 && is_zlib_header(out[0], out[1]))
            || out.iter().all(|b| b.is_ascii_graphic() || b.is_ascii_whitespace() || *b >= 0x80))
}

/// Guess the outermost encoding of the data (heuristic, like the original's smart decode).
pub fn detect(data: &[u8]) -> Option<Codec> {
    if data.starts_with(&[0x1f, 0x8b]) {
        return Some(Codec::Gzip);
    }
    if data.len() >= 6 && is_zlib_header(data[0], data[1]) && decode(Codec::Zlib, data).is_some() {
        return Some(Codec::Zlib);
    }
    let s = std::str::from_utf8(data).ok()?.trim();
    if s.is_empty() {
        return None;
    }
    if s.contains('%') && s.as_bytes().windows(3).any(|w| w[0] == b'%' && w[1].is_ascii_hexdigit() && w[2].is_ascii_hexdigit()) {
        return Some(Codec::Url);
    }
    if s.contains("&#") || s.contains("&lt;") || s.contains("&gt;") || s.contains("&amp;") || s.contains("&quot;") {
        return Some(Codec::Html);
    }
    if s.contains("\\x") && decode(Codec::Hex, data).is_some() {
        return Some(Codec::Hex);
    }
    if has_unicode_escape(s) && !has_js_only_escape(s) && decode(Codec::Unicode, data).is_some() {
        return Some(Codec::Unicode);
    }
    if has_js_only_escape(s) && decode(Codec::Js, data).is_some() {
        return Some(Codec::Js);
    }
    if has_css_escape(s) && decode(Codec::Css, data).is_some() {
        return Some(Codec::Css);
    }
    if looks_like_qp(s) && decode(Codec::QuotedPrintable, data).is_some() {
        return Some(Codec::QuotedPrintable);
    }
    if s.chars().all(|c| c == '0' || c == '1' || c == ' ') {
        let bits = s.bytes().filter(|&b| b == b'0' || b == b'1').count();
        if bits >= 8 && bits % 8 == 0 {
            return Some(Codec::Binary);
        }
    }
    if s.len() >= 4 && s.len() % 2 == 0 && s.chars().all(|c| c.is_ascii_hexdigit()) && s.chars().any(|c| c.is_ascii_digit()) {
        return Some(Codec::AsciiHex);
    }
    // Base32 with 3, 4, or 6 '=' padding characters cannot be Base64.
    let b32_chars = s.len() >= 8
        && s.len() % 8 == 0
        && s.bytes().all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b) || b == b'=');
    if b32_chars && s.ends_with("===") {
        if let Some(out) = base32_decode(s) {
            if is_printable_decoded(&out) {
                return Some(Codec::Base32);
            }
        }
    }
    // the URL-safe alphabet (`-`, `_`, usually unpadded) is its own codec: decoding it with the
    // standard alphabet gives the wrong bytes
    let url_safe = s.contains(['-', '_']) && !s.contains(['+', '/']);
    if url_safe && s.len() >= 4 && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '=')) {
        if let Some(out) = codec::base64url_decode(s.trim_end_matches('=')) {
            if !out.is_empty() && out.iter().all(|b| b.is_ascii_graphic() || b.is_ascii_whitespace() || *b >= 0x80) {
                return Some(Codec::Base64Url);
            }
        }
    }
    let b64_body = s.trim_end_matches('=');
    let b64_pad = s.len() - b64_body.len();
    let b64 = s.len() >= 4
        && s.len() % 4 == 0
        && b64_pad <= 2
        && b64_body.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/'));
    if b64 {
        let out = codec::base64_decode(s);
        let printable = !out.is_empty()
            && out.iter().all(|b| b.is_ascii_graphic() || b.is_ascii_whitespace() || *b >= 0x80 || *b == 0x1f || *b == 0x8b);
        if printable || out.starts_with(&[0x1f, 0x8b]) {
            return Some(Codec::Base64);
        }
    }
    if b32_chars {
        if let Some(out) = base32_decode(s) {
            if std::str::from_utf8(&out).is_ok() && is_printable_decoded(&out) {
                return Some(Codec::Base32);
            }
        }
    }
    None
}

/// Apply layers of decoding until nothing recognisable is left (at most 10 layers).
pub fn smart_decode(data: &[u8]) -> Vec<(Codec, Vec<u8>)> {
    let mut layers = Vec::new();
    let mut cur = data.to_vec();
    for _ in 0..10 {
        let Some(c) = detect(&cur) else { break };
        match decode(c, &cur) {
            Some(next) if next != cur => {
                layers.push((c, next.clone()));
                cur = next;
            }
            _ => break,
        }
    }
    layers
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::assert_table;

    #[test]
    fn hash_algorithms_matrix() {
        let multi_block = vec![b'A'; 200];
        let cases: Vec<(&str, &[u8], Hash, &str)> = vec![
            // "abc" standard test vectors
            ("MD5('abc')", b"abc", Hash::Md5, "900150983cd24fb0d6963f7d28e17f72"),
            ("SHA-1('abc')", b"abc", Hash::Sha1, "a9993e364706816aba3e25717850c26c9cd0d89d"),
            (
                "SHA-224('abc')",
                b"abc",
                Hash::Sha224,
                "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7",
            ),
            (
                "SHA-256('abc')",
                b"abc",
                Hash::Sha256,
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                "SHA-384('abc')",
                b"abc",
                Hash::Sha384,
                "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
            ),
            (
                "SHA-512('abc')",
                b"abc",
                Hash::Sha512,
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            ),
            (
                "SHA3-224('abc')",
                b"abc",
                Hash::Sha3_224,
                "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf",
            ),
            (
                "SHA3-256('abc')",
                b"abc",
                Hash::Sha3_256,
                "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
            ),
            (
                "SHA3-384('abc')",
                b"abc",
                Hash::Sha3_384,
                "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25",
            ),
            (
                "SHA3-512('abc')",
                b"abc",
                Hash::Sha3_512,
                "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
            ),
            // Empty input standard test vectors
            ("MD5('')", b"", Hash::Md5, "d41d8cd98f00b204e9800998ecf8427e"),
            ("SHA-1('')", b"", Hash::Sha1, "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
            (
                "SHA-224('')",
                b"",
                Hash::Sha224,
                "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f",
            ),
            (
                "SHA-256('')",
                b"",
                Hash::Sha256,
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                "SHA-384('')",
                b"",
                Hash::Sha384,
                "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b",
            ),
            (
                "SHA-512('')",
                b"",
                Hash::Sha512,
                "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
            ),
            (
                "SHA3-224('')",
                b"",
                Hash::Sha3_224,
                "6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7",
            ),
            (
                "SHA3-256('')",
                b"",
                Hash::Sha3_256,
                "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
            ),
            (
                "SHA3-384('')",
                b"",
                Hash::Sha3_384,
                "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2ac3713831264adb47fb6bd1e058d5f004",
            ),
            (
                "SHA3-512('')",
                b"",
                Hash::Sha3_512,
                "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26",
            ),
            // Multi-block SHA-3 (>144 bytes) exercises sponge absorption across multiple rates
            (
                "SHA3-224('A'*200)",
                &multi_block,
                Hash::Sha3_224,
                "fbe98d04c3224cf6974fb988eb9d746c0fd003f8486dbe1e3393d40a",
            ),
            (
                "SHA3-256('A'*200)",
                &multi_block,
                Hash::Sha3_256,
                "bc580b4295f7e83e85f5ec16fd04e69adae484a7e0ae9108e7b6b2bef6a25998",
            ),
            (
                "SHA3-384('A'*200)",
                &multi_block,
                Hash::Sha3_384,
                "e36e6668222a2852d27014f6f36d082437aad6bbba04f504592ef386a594fee81a6e463ad8c798234629df6c10646144",
            ),
            (
                "SHA3-512('A'*200)",
                &multi_block,
                Hash::Sha3_512,
                "2f1a4e749b55d1e233e69bdb494d00f5a261158aad4b559d65e994dbb1d40fb0a7ac374a1f06e04bc2bd69e0eb1033ac8b6534415ee73b207006f75e492d7bcd",
            ),
        ];

        assert_table!(cases, |idx, (name, input, algo, expected_hex_digest)| {
            let got = String::from_utf8(hash(algo, input)).unwrap();
            assert_eq!(got, expected_hex_digest, "case #{idx} ({name})");
            assert!(!algo.label().is_empty(), "case #{idx} ({name}) label");
        });
    }

    #[test]
    fn hmac_algorithms_matrix() {
        let short_msg = b"The quick brown fox jumps over the lazy dog";
        let long_key = [0xaa_u8; 150];
        let long_msg = b"Test Using Larger Than Block-Size Key";
        type HmacCase<'a> = (&'a str, Hash, &'a [u8], &'a [u8], &'a str);
        let cases: [HmacCase<'_>; 20] = [
            ("HMAC-MD5 short", Hash::Md5, b"key", short_msg, "80070713463e7749b90c2dc24911e275"),
            ("HMAC-MD5 long key", Hash::Md5, &long_key, long_msg, "d74b109e52850c871d6d38f90a5e310e"),
            ("HMAC-SHA1 short", Hash::Sha1, b"key", short_msg, "de7c9b85b8b78aa6bc8a7a36f70a90701c9db4d9"),
            ("HMAC-SHA1 long key", Hash::Sha1, &long_key, long_msg, "8def4af726e34137698d1e05d019a43549076b5f"),
            (
                "HMAC-SHA224 short",
                Hash::Sha224,
                b"key",
                short_msg,
                "88ff8b54675d39b8f72322e65ff945c52d96379988ada25639747e69",
            ),
            (
                "HMAC-SHA224 long key",
                Hash::Sha224,
                &long_key,
                long_msg,
                "657a1fbc32caf98e91025d0ac591a89e63e798ab6814a008e753846f",
            ),
            (
                "HMAC-SHA256 short",
                Hash::Sha256,
                b"key",
                short_msg,
                "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8",
            ),
            (
                "HMAC-SHA256 long key",
                Hash::Sha256,
                &long_key,
                long_msg,
                "18d903808384c23d2c991a404a96bfd09041dde783f9fe602d8a432b4496835e",
            ),
            (
                "HMAC-SHA384 short",
                Hash::Sha384,
                b"key",
                short_msg,
                "d7f4727e2c0b39ae0f1e40cc96f60242d5b7801841cea6fc592c5d3e1ae50700582a96cf35e1e554995fe4e03381c237",
            ),
            (
                "HMAC-SHA384 long key",
                Hash::Sha384,
                &long_key,
                long_msg,
                "da24907bce40b7c1b8c91e103cf3e77c969aa49c7a70434eb50550074d65640911f24b5238f04607eafefe4ecc30d749",
            ),
            (
                "HMAC-SHA512 short",
                Hash::Sha512,
                b"key",
                short_msg,
                "b42af09057bac1e2d41708e48a902e09b5ff7f12ab428a4fe86653c73dd248fb82f948a549f7b791a5b41915ee4d1ec3935357e4e2317250d0372afa2ebeeb3a",
            ),
            (
                "HMAC-SHA512 long key",
                Hash::Sha512,
                &long_key,
                long_msg,
                "699c0e9e94bc2b7961f45a36c0be0992eefa6dc6d3366704eb068e3dd9b864b6b568f77e1cdb1bba80f616c4c5f41b850be6586ed9f9c815a84c6f25de9e2da3",
            ),
            (
                "HMAC-SHA3-224 short",
                Hash::Sha3_224,
                b"key",
                short_msg,
                "ff6fa8447ce10fb1efdccfe62caf8b640fe46c4fb1007912bf85100f",
            ),
            (
                "HMAC-SHA3-224 long key",
                Hash::Sha3_224,
                &long_key,
                long_msg,
                "6b8740d30300d4c084324f374f93e0908940c8b50bcea44be0d42a8d",
            ),
            (
                "HMAC-SHA3-256 short",
                Hash::Sha3_256,
                b"key",
                short_msg,
                "8c6e0683409427f8931711b10ca92a506eb1fafa48fadd66d76126f47ac2c333",
            ),
            (
                "HMAC-SHA3-256 long key",
                Hash::Sha3_256,
                &long_key,
                long_msg,
                "4aa66809302c19446183cf607e2f4252acdcc5e9b1c166640aef623fea68935e",
            ),
            (
                "HMAC-SHA3-384 short",
                Hash::Sha3_384,
                b"key",
                short_msg,
                "aa739ad9fcdf9be4a04f06680ade7a1bd1e01a0af64accb04366234cf9f6934a0f8589772f857681fcde8acc256091a2",
            ),
            (
                "HMAC-SHA3-384 long key",
                Hash::Sha3_384,
                &long_key,
                long_msg,
                "9c2b119c03370877176336c58388e65ae5e738e8124a4b1e86392cf0c2bb79d97a6cd61489916563308f788c06bae8ea",
            ),
            (
                "HMAC-SHA3-512 short",
                Hash::Sha3_512,
                b"key",
                short_msg,
                "237a35049c40b3ef5ddd960b3dc893d8284953b9a4756611b1b61bffcf53edd979f93547db714b06ef0a692062c609b70208ab8d4a280ceee40ed8100f293063",
            ),
            (
                "HMAC-SHA3-512 long key",
                Hash::Sha3_512,
                &long_key,
                long_msg,
                "fb98717184beee0f5fef535930578442f0f58037673a3cb22aae0ff1393b280a8e33bcf983fcc8bfd00224c2a5d434c7b151f84f9df7100e38617e49f78c34c4",
            ),
        ];

        assert_table!(cases, |idx, (name, algo, key, msg, expected)| {
            let got = String::from_utf8(hmac(algo, key, msg)).unwrap();
            assert_eq!(got, expected, "case #{idx} ({name})");
        });
    }

    #[test]
    fn decoder_ops_round_trips_and_text_byte_operations_matrix() {
        let payloads: [(&str, &[u8]); 4] = [
            ("ASCII with HTML/URL specials", b"Hi there <&>"),
            ("credentials with punctuation", b"admin:p@ssw0rd!#?"),
            ("UTF-8 multibyte text", "üñí ✓".as_bytes()),
            ("astral Unicode and control chars", "line1\n\t'\"\\/🚀".as_bytes()),
        ];

        assert_table!(payloads, |idx, (name, payload)| {
            for c in Codec::ALL {
                let encoded = encode(c, payload);
                let decoded = decode(c, &encoded).unwrap_or_else(|| panic!("case #{idx} ({name}) decode {c:?}"));
                assert_eq!(decoded, payload, "case #{idx} ({name}) round-trip {c:?}");
                assert!(!c.label().is_empty());
            }
        });

        // Text & byte operation matrix: case switching, whitespace manipulation, prefix/offset handling, and malformed rejection
        type OpCase<'a> = (&'a str, Codec, &'a [u8], Option<&'a [u8]>);
        let op_cases: Vec<OpCase<'_>> = vec![
            ("AsciiHex uppercase hex", Codec::AsciiHex, b"48454C4C4F", Some(b"HELLO")),
            ("AsciiHex mixed-case with spaces and newlines", Codec::AsciiHex, b"  48 65\n6c 6C 6f\t", Some(b"Hello")),
            ("AsciiHex odd nibble count rejected", Codec::AsciiHex, b"486", None),
            ("AsciiHex non-hex character rejected", Codec::AsciiHex, b"48zz", None),
            ("Hex with \\x prefix and mixed case", Codec::Hex, b"\\x48\\x69\\x2A", Some(b"Hi*")),
            ("Hex with 0x prefix and spaces", Codec::Hex, b"0x48 0x69", Some(b"Hi")),
            ("Octal escape sequence with whitespace", Codec::Octal, b" \\110\\151\\041 ", Some(b"Hi!")),
            ("Octal out-of-u8-range rejected", Codec::Octal, b"\\777", None),
            ("Binary space-separated 8-bit groups", Codec::Binary, b"01001000 01101001", Some(b"Hi")),
            ("Binary contiguous bit stream", Codec::Binary, b"0100100001101001", Some(b"Hi")),
            ("Binary non-byte-aligned length rejected", Codec::Binary, b"0100100", None),
            ("Binary empty input rejected", Codec::Binary, b"   ", None),
            ("Base64 with surrounding whitespace", Codec::Base64, b"  SGk= \n", Some(b"Hi")),
            ("Base64Url unpadded", Codec::Base64Url, b"SGk", Some(b"Hi")),
            ("Base64Url rejects standard '+' char", Codec::Base64Url, b"SGk+", None),
            // Base32 RFC 4648 Section 10 + edge cases
            ("Base32 'foobar' padded", Codec::Base32, b"MZXW6YTBOI======", Some(b"foobar")),
            ("Base32 lowercase unpadded", Codec::Base32, b"mzxw6ytboi", Some(b"foobar")),
            ("Base32 rejects invalid digit '8'", Codec::Base32, b"MZXW68==", None),
            ("Base32 rejects impossible length 1", Codec::Base32, b"A", None),
            ("Base32 rejects invalid pad count", Codec::Base32, b"MY===", None),
            // Unicode escapes
            ("Unicode BMP and ES6 braces", Codec::Unicode, b"\\u0048\\u{69}\\u{1f680}", Some("Hi🚀".as_bytes())),
            ("Unicode UTF-16 surrogate pair", Codec::Unicode, b"\\ud83d\\ude80", Some("🚀".as_bytes())),
            ("Unicode Python \\U 8-digit escape", Codec::Unicode, b"\\U0001f680", Some("🚀".as_bytes())),
            ("Unicode rejects truncated \\u", Codec::Unicode, b"\\u12", None),
            ("Unicode rejects lone high surrogate", Codec::Unicode, b"\\ud800", None),
            ("Unicode rejects lone low surrogate", Codec::Unicode, b"\\udc00", None),
            // JavaScript escapes
            ("JS mixed escapes + hex + octal + line continuation", Codec::Js, b"a\\n\\x3c\\102\\\nc\\u{2713}", Some("a\n<Bc✓".as_bytes())),
            ("JS rejects trailing backslash", Codec::Js, b"abc\\", None),
            ("JS rejects malformed \\x", Codec::Js, b"\\x4", None),
            // CSS escapes
            ("CSS hex escapes consume trailing space", Codec::Css, b"\\3c a\\20 \\00003e\\1f680 ", Some("<a >🚀".as_bytes())),
            ("CSS non-hex escaped punctuation", Codec::Css, b"\\.cls\\\"", Some(b".cls\"")),
            ("CSS rejects trailing backslash", Codec::Css, b"abc\\", None),
            ("CSS rejects out-of-range codepoint", Codec::Css, b"\\110000", None),
            // Quoted-printable
            ("QP UTF-8 and soft line break", Codec::QuotedPrintable, b"caf=C3=A9=\r\n=20ok=3D1", Some("café ok=1".as_bytes())),
            ("QP rejects invalid hex escape", Codec::QuotedPrintable, b"bad=ZZ", None),
            ("QP rejects dangling '='", Codec::QuotedPrintable, b"bad=", None),
            // Compression error rejection
            ("Deflate rejects empty", Codec::Deflate, b"", None),
            ("Deflate rejects plain text", Codec::Deflate, b"not deflate", None),
            ("Zlib rejects empty", Codec::Zlib, b"", None),
            ("Zlib rejects plain text", Codec::Zlib, b"not zlib", None),
            ("Brotli rejects empty", Codec::Brotli, b"", None),
            ("Brotli rejects plain text", Codec::Brotli, b"not brotli", None),
        ];

        assert_table!(op_cases, |idx, (name, codec, input, expected)| {
            assert_eq!(decode(codec, input).as_deref(), expected, "case #{idx} ({name})");
        });
    }

    #[test]
    fn base32_rfc4648_and_qp_binary_and_compression_vectors() {
        // RFC 4648 Section 10 test vectors
        for (plain, expected) in [
            (&b""[..], &b""[..]),
            (b"f", b"MY======"),
            (b"fo", b"MZXQ===="),
            (b"foo", b"MZXW6==="),
            (b"foob", b"MZXW6YQ="),
            (b"fooba", b"MZXW6YTB"),
            (b"foobar", b"MZXW6YTBOI======"),
        ] {
            assert_eq!(encode(Codec::Base32, plain), expected);
            if !plain.is_empty() {
                assert_eq!(decode(Codec::Base32, expected).as_deref(), Some(plain));
            }
        }

        // Quoted-printable wraps long lines at <=76 bytes and round-trips arbitrary binary 0x00..=0xFF
        let all_bytes: Vec<u8> = (0u8..=255).collect();
        let qp_bin = encode(Codec::QuotedPrintable, &all_bytes);
        let qp_str = std::str::from_utf8(&qp_bin).unwrap();
        assert!(qp_str.split("\r\n").all(|line| line.len() <= 76), "QP lines must be <=76 chars");
        assert_eq!(decode(Codec::QuotedPrintable, &qp_bin).as_deref(), Some(all_bytes.as_slice()));

        // Raw deflate, Zlib, and Brotli round-trip empty, binary, and multi-chunk (>64 KiB) payloads
        let big: Vec<u8> = (0..70_000usize).map(|i| ((i * 31 + 7) & 0xff) as u8).collect();
        for c in [Codec::Deflate, Codec::Zlib, Codec::Brotli] {
            for payload in [&b""[..], &all_bytes[..], &big[..]] {
                let enc = encode(c, payload);
                let dec = decode(c, &enc).unwrap_or_else(|| panic!("decode {c:?} failed for len {}", payload.len()));
                assert_eq!(dec, payload, "round-trip {c:?} len {}", payload.len());
            }
        }

        // Real LZ77/Huffman compressed Brotli stream generated by reference `brotli` encoder
        let compressed_br = codec::hex_decode("1f0301f81da9539fbb702d5686262741d8e8922ded2d068c068e65c62f");
        let expected_br = "hello brotli ".repeat(20);
        assert_eq!(decode(Codec::Brotli, &compressed_br).as_deref(), Some(expected_br.as_bytes()));
    }

    #[test]
    fn smart_decode_multilayer_matrix() {
        // Build nested multi-layer fixtures
        // 1. URL -> AsciiHex -> Base64 ("secret: 1")
        let b64_secret = encode(Codec::Base64, b"secret: 1");
        let hex_b64_secret = encode(Codec::AsciiHex, &b64_secret);
        let url_hex_b64_secret = encode(Codec::Url, &hex_b64_secret);

        // 2. Gzip -> Base64 -> Url ("a b")
        let url_ab = encode(Codec::Url, b"a b");
        let b64_url_ab = encode(Codec::Base64, &url_ab);
        let gzip_b64_url_ab = encode(Codec::Gzip, &b64_url_ab);

        // 3. Zlib -> Base64 -> Url ("a b")
        let zlib_b64_url_ab = encode(Codec::Zlib, &b64_url_ab);

        type ChainCase<'a> = (&'a str, Vec<u8>, Vec<Codec>, &'a [u8]);
        let cases: Vec<ChainCase<'_>> = vec![
            (
                "2-layer Base64 -> URL ('a b')",
                b"YSUyMGI=".to_vec(),
                vec![Codec::Base64, Codec::Url],
                b"a b",
            ),
            (
                "3-layer URL -> AsciiHex -> Base64 ('secret: 1')",
                url_hex_b64_secret,
                vec![Codec::Url, Codec::AsciiHex, Codec::Base64],
                b"secret: 1",
            ),
            (
                "3-layer Gzip -> Base64 -> URL ('a b')",
                gzip_b64_url_ab,
                vec![Codec::Gzip, Codec::Base64, Codec::Url],
                b"a b",
            ),
            (
                "3-layer Zlib -> Base64 -> URL ('a b')",
                zlib_b64_url_ab,
                vec![Codec::Zlib, Codec::Base64, Codec::Url],
                b"a b",
            ),
            (
                "single-layer HTML entities",
                b"&lt;script&gt;".to_vec(),
                vec![Codec::Html],
                b"<script>",
            ),
            (
                "single-layer \\x Hex escapes",
                b"\\x6f\\x6b".to_vec(),
                vec![Codec::Hex],
                b"ok",
            ),
            (
                "single-layer Unicode escapes",
                b"\\u006f\\u006b".to_vec(),
                vec![Codec::Unicode],
                b"ok",
            ),
            (
                "single-layer JS escapes",
                b"Hi \\x3cscript\\x3e".to_vec(),
                vec![Codec::Js],
                b"Hi <script>",
            ),
            (
                "single-layer CSS escapes",
                b"\\3c b\\3e".to_vec(),
                vec![Codec::Css],
                b"<b>",
            ),
            (
                "single-layer Base32",
                b"MZXW6YTBOI======".to_vec(),
                vec![Codec::Base32],
                b"foobar",
            ),
            (
                "single-layer Quoted-printable",
                b"caf=C3=A9".to_vec(),
                vec![Codec::QuotedPrintable],
                "café".as_bytes(),
            ),
            (
                "single-layer Binary bits",
                b"0100111101001011".to_vec(),
                vec![Codec::Binary],
                b"OK",
            ),
            (
                "un-encoded plain text produces 0 layers",
                b"hello plain world".to_vec(),
                vec![],
                b"hello plain world",
            ),
            (
                "plain query string does not false-positive as quoted-printable",
                b"page=10&limit=20".to_vec(),
                vec![],
                b"page=10&limit=20",
            ),
            (
                "empty input produces 0 layers",
                b"".to_vec(),
                vec![],
                b"",
            ),
        ];

        assert_table!(cases, |idx, (name, encoded_input, expected_detected_layers, expected_final_plaintext)| {
            let layers = smart_decode(&encoded_input);
            let detected_codecs: Vec<Codec> = layers.iter().map(|(c, _)| *c).collect();
            let final_bytes = layers.last().map(|(_, b)| b.as_slice()).unwrap_or(encoded_input.as_slice());
            assert_eq!(
                detected_codecs, expected_detected_layers,
                "case #{idx} ({name}) detected layers mismatch"
            );
            assert_eq!(
                final_bytes, expected_final_plaintext,
                "case #{idx} ({name}) final plaintext mismatch"
            );
        });
    }

    #[test]
    fn url_safe_base64_is_decoded_with_its_own_alphabet() {
        let encoded = codec::base64url_encode(b"subject?id=1&role=admin>");
        assert_eq!(detect(encoded.as_bytes()), Some(Codec::Base64Url));
        let layers = smart_decode(encoded.as_bytes());
        assert_eq!(layers[0].1, b"subject?id=1&role=admin>");
    }

    #[test]
    fn ascii_hex_roundtrip_and_strict_malformed_matrix() {
        let enc = encode(Codec::AsciiHex, b"Hi!");
        assert_eq!(enc, b"486921");
        assert_eq!(decode(Codec::AsciiHex, &enc).as_deref(), Some(b"Hi!".as_slice()));

        let strict_cases: [(&str, &str, Option<&[u8]>); 5] = [
            ("odd-length hex rejected", "4869a", None),
            ("non-hex chars rejected", "48-69-zz", None),
            ("spaced hex decodes", "48 69", Some(b"Hi")),
            ("empty hex decodes", "", Some(b"")),
            ("single nibble rejected", "f", None),
        ];
        assert_table!(strict_cases, |idx, (name, input, expected)| {
            assert_eq!(
                decode(Codec::AsciiHex, input.as_bytes()).as_deref(),
                expected,
                "case #{idx} ({name})"
            );
        });
    }
}
