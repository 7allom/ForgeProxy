//! Read-only message views: Pretty (JSON re-indented, XML/HTML tags indented, each with
//! syntax colours) and Hex (a 16-bytes-per-row dump). They only ever produce new display
//! text; the message itself is never changed.

use crate::theme::Palette;
use egui::text::{LayoutJob, TextFormat};
use egui::{Color32, FontId};

pub use crate::view_mode::MessageViewMode;

/// What a message's body was recognised as by `pretty_message`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BodyKind {
    Json,
    Markup,
    GraphQl,
    Form,
    Multipart,
    Other,
}

/// The Pretty view of a message: its head as is (line endings made `\n`) and its body
/// re-indented when it's JSON or XML/HTML. Also says which, for colouring. A message
/// without a head (just a JSON document, say) is treated as all body.
pub fn pretty_message(raw: &str) -> (String, BodyKind) {
    let text = raw.replace("\r\n", "\n");
    let (head, body) = match text.split_once("\n\n") {
        Some((h, b)) if looks_like_head(h) => (Some(h), b),
        _ if looks_like_head(&text) => (Some(text.as_str()), ""),
        _ => (None, text.as_str()),
    };
    let (body, kind) = pretty_body(body);
    let out = match head {
        Some(h) if body.is_empty() => h.to_string(),
        Some(h) => format!("{h}\n\n{body}"),
        None => body,
    };
    (out, kind)
}

/// A request or status line first ("GET / HTTP/1.1", "HTTP/1.1 200 OK"). The version-less
/// form ("200 OK") is taken too: that is how the tools recorded a response before they began
/// writing the version, so it is what projects saved back then hold.
fn looks_like_head(s: &str) -> bool {
    let first = s.lines().next().unwrap_or("");
    let mut t = first.split_whitespace();
    match (t.next(), t.next()) {
        (Some(a), Some(_)) => a.starts_with("HTTP/") || (a.len() == 3 && a.bytes().all(|b| b.is_ascii_digit()))
            || (a.bytes().all(|b| b.is_ascii_uppercase()) && a.len() <= 10),
        _ => false,
    }
}

fn pretty_body(body: &str) -> (String, BodyKind) {
    let t = body.trim();
    if t.starts_with('{') || t.starts_with('[') {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(t) {
            // preserve_order is on: keys stay in the order the server sent them
            return (serde_json::to_string_pretty(&v).unwrap_or_else(|_| body.to_string()), BodyKind::Json);
        }
    }
    if t.starts_with('<') && t.ends_with('>') {
        return (indent_markup(t), BodyKind::Markup);
    }
    if looks_like_multipart(t) {
        return (body.to_string(), BodyKind::Multipart);
    }
    if looks_like_form(t) {
        let formatted: Vec<String> = t
            .split('&')
            .filter(|pair| !pair.is_empty())
            .map(|pair| match pair.split_once('=') {
                Some((k, v)) => format!("{k} = {v}"),
                None => pair.to_string(),
            })
            .collect();
        return (formatted.join("\n"), BodyKind::Form);
    }
    (body.to_string(), BodyKind::Other)
}

fn looks_like_multipart(t: &str) -> bool {
    let Some(first) = t.lines().next() else { return false };
    first.starts_with("--")
        && first.len() >= 4
        && t.lines().skip(1).take(6).any(|l| l.to_ascii_lowercase().starts_with("content-disposition:"))
}

fn looks_like_form(t: &str) -> bool {
    if t.is_empty() || t.contains('\n') || t.contains('\r') || !t.contains('=') {
        return false;
    }
    let pairs: Vec<&str> = t.split('&').collect();
    // Require at least two pairs or one valid key=value without whitespace so plain prose isn't misread.
    if pairs.is_empty() || t.chars().any(char::is_whitespace) {
        return false;
    }
    pairs.iter().all(|pair| {
        match pair.split_once('=') {
            Some((k, _)) => !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'[' | b']' | b'%')),
            None => false,
        }
    })
}

/// Elements that never have a closing tag in HTML.
const VOID: [&str; 14] = ["area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"];

/// XML or HTML with one tag or text run per line, indented two spaces per level. Text is
/// trimmed; `<script>` and `<style>` contents are kept as they are; comments, `<!DOCTYPE>`,
/// `<?xml?>`, self-closing and void tags don't open a level. Malformed input never fails:
/// a stray closing tag just doesn't go below level 0.
pub fn indent_markup(s: &str) -> String {
    const MAX_INDENT_DEPTH: usize = 64;
    let max_out = s.len().saturating_mul(8).max(64 * 1024);
    let mut out = String::new();
    let mut depth = 0usize;
    let line = |out: &mut String, depth: usize, text: &str| {
        if out.len() >= max_out {
            return;
        }
        let d = depth.min(MAX_INDENT_DEPTH);
        for _ in 0..d {
            out.push_str("  ");
        }
        out.push_str(text);
        out.push('\n');
    };
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'<' {
            // comments end at "-->", anything else at the first '>' outside quotes
            let end = if s[i..].starts_with("<!--") {
                s[i..].find("-->").map(|e| i + e + 3)
            } else {
                let mut q: Option<u8> = None;
                let mut j = i + 1;
                let mut found = None;
                while j < b.len() {
                    match (q, b[j]) {
                        (None, b'"' | b'\'') => q = Some(b[j]),
                        (Some(c), x) if x == c => q = None,
                        (None, b'>') => { found = Some(j + 1); break; }
                        _ => {}
                    }
                    j += 1;
                }
                found
            };
            let end = end.unwrap_or(b.len());
            let tag = &s[i..end];
            let name: String = tag.trim_start_matches(['<', '/']).chars().take_while(|c| c.is_alphanumeric() || matches!(c, '-' | ':' | '_')).collect::<String>().to_ascii_lowercase();
            if tag.starts_with("</") {
                depth = depth.saturating_sub(1);
                line(&mut out, depth, tag);
            } else if tag.starts_with("<!") || tag.starts_with("<?") || tag.ends_with("/>") || VOID.contains(&name.as_str()) {
                line(&mut out, depth, tag);
            } else {
                line(&mut out, depth, tag);
                depth += 1;
                // raw text elements: everything up to the closing tag, untouched
                if name == "script" || name == "style" {
                    let close = format!("</{name}");
                    let rest = &s[end..];
                    let stop = rest.to_ascii_lowercase().find(&close).map_or(s.len(), |k| end + k);
                    let inner = s[end..stop].trim();
                    if !inner.is_empty() {
                        for l in inner.lines() {
                            line(&mut out, depth, l.trim_end());
                        }
                    }
                    i = stop;
                    continue;
                }
            }
            i = end;
        } else {
            let next = s[i..].find('<').map_or(s.len(), |k| i + k);
            let text = s[i..next].trim();
            if !text.is_empty() {
                line(&mut out, depth, text);
            }
            i = next;
        }
    }
    out.truncate(out.trim_end().len());
    out
}

/// Bytes shown by the Hex view before "Show full message" (each row is ~78 characters, so
/// 64 KiB is already 4096 rows).
pub const HEX_LIMIT: usize = 64 * 1024;

/// A classic hex dump: `00000010  48 54 54 50 2f 31 2e 31  20 32 30 30 20 4f 4b 0d  |HTTP/1.1 200 OK.|`
/// (offset, 16 bytes in two groups of 8, then the bytes as ASCII with '.' for anything
/// unprintable). Empty input gives an empty string.
pub fn hex_dump(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() / 16 * 79 + 79);
    for (row, chunk) in data.chunks(16).enumerate() {
        out.push_str(&format!("{:08x}  ", row * 16));
        for k in 0..16 {
            match chunk.get(k) {
                Some(b) => out.push_str(&format!("{b:02x} ")),
                None => out.push_str("   "),
            }
            if k == 7 {
                out.push(' ');
            }
        }
        out.push_str(" |");
        out.extend(chunk.iter().map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '.' }));
        out.push_str("|\n");
    }
    out.truncate(out.trim_end_matches('\n').len());
    out
}

fn fmt(color: Color32, size: f32) -> TextFormat {
    TextFormat { font_id: FontId::monospace(size), color, ..Default::default() }
}

/// Colours for the Pretty view: the head as the Raw view colours it, the body by `kind`.
pub fn pretty_job(p: &Palette, text: &str, kind: BodyKind, size: f32) -> LayoutJob {
    let (head, body) = match text.split_once("\n\n") {
        Some((h, b)) if looks_like_head(h) => (Some(h), b),
        _ if looks_like_head(text) => (Some(text), ""),
        _ => (None, text),
    };
    let mut job = match head {
        Some(h) => {
            let mut j = crate::editor::highlight(p, h, false);
            if head.is_some_and(|h| h.len() < text.len()) {
                j.append("\n\n", 0.0, fmt(p.ed_text, size));
            }
            j
        }
        None => LayoutJob::default(),
    };
    match kind {
        BodyKind::Json => json_spans(&mut job, p, body, size),
        BodyKind::Markup => markup_spans(&mut job, p, body, size),
        BodyKind::GraphQl => graphql_spans(&mut job, p, body, size),
        BodyKind::Form => form_spans(&mut job, p, body, size),
        BodyKind::Multipart => multipart_spans(&mut job, p, body, size),
        BodyKind::Other => job.append(body, 0.0, fmt(p.ed_text, size)),
    }
    for s in &mut job.sections {
        s.format.font_id.size = size;
    }
    if job.text.is_empty() {
        job.append("", 0.0, fmt(p.ed_text, size));
    }
    job
}

/// Syntax-highlight a raw HTTP body in place when it looks like JSON or XML/HTML.
/// Returns `true` if highlighted, `false` if the caller should fall back to default body colouring.
pub(crate) fn highlight_raw_body(job: &mut LayoutJob, p: &Palette, body: &str, size: f32) -> bool {
    let trimmed = body.trim();
    if (trimmed.starts_with('{') && trimmed.ends_with('}')) || (trimmed.starts_with('[') && trimmed.ends_with(']')) {
        json_spans(job, p, body, size);
        return true;
    }
    if trimmed.starts_with('<') && trimmed.ends_with('>') {
        markup_spans(job, p, body, size);
        return true;
    }
    false
}

fn form_spans(job: &mut LayoutJob, p: &Palette, s: &str, size: f32) {
    for line in s.split_inclusive('\n') {
        let bare = line.trim_end_matches(['\n', '\r']);
        let nl = &line[bare.len()..];
        if let Some((k, v)) = bare.split_once(" = ") {
            job.append(k, 0.0, fmt(p.ed_param_name, size));
            job.append(" = ", 0.0, fmt(p.ed_line_numbers, size));
            job.append(v, 0.0, fmt(p.ed_param_value, size));
        } else {
            job.append(bare, 0.0, fmt(p.ed_text, size));
        }
        if !nl.is_empty() {
            job.append(nl, 0.0, fmt(p.ed_text, size));
        }
    }
}

fn multipart_spans(job: &mut LayoutJob, p: &Palette, s: &str, size: f32) {
    let boundary = s.trim_start().lines().next().unwrap_or("");
    let mut in_part_headers = false;
    for line in s.split_inclusive('\n') {
        let bare = line.trim_end_matches(['\n', '\r']);
        let nl = &line[bare.len()..];
        if !boundary.is_empty() && bare.starts_with(boundary) {
            job.append(bare, 0.0, fmt(p.ed_line_numbers, size));
            in_part_headers = !bare.ends_with("--");
        } else if in_part_headers && bare.is_empty() {
            in_part_headers = false;
        } else if in_part_headers {
            if let Some((k, v)) = bare.split_once(':') {
                job.append(k, 0.0, fmt(p.ed_header_name, size));
                job.append(":", 0.0, fmt(p.ed_header_name, size));
                job.append(v, 0.0, fmt(p.ed_header_value, size));
            } else {
                job.append(bare, 0.0, fmt(p.ed_text, size));
            }
        } else {
            job.append(bare, 0.0, fmt(p.ed_text, size));
        }
        if !nl.is_empty() {
            job.append(nl, 0.0, fmt(p.ed_text, size));
        }
    }
}

/// GraphQL colours: operation/schema keywords, `$variables`, strings, numbers, comments,
/// and JSON variables sections.
fn graphql_spans(job: &mut LayoutJob, p: &Palette, s: &str, size: f32) {
    // formatted GraphQL puts `# Variables\n{...}` at the bottom; colour that JSON properly
    if let Some(var_at) = s.find("\n# Variables\n") {
        graphql_doc_spans(job, p, &s[..var_at + 1], size);
        job.append("# Variables\n", 0.0, fmt(p.ed_line_numbers, size));
        json_spans(job, p, &s[var_at + "\n# Variables\n".len()..], size);
    } else {
        graphql_doc_spans(job, p, s, size);
    }
}

fn graphql_doc_spans(job: &mut LayoutJob, p: &Palette, s: &str, size: f32) {
    const KEYWORDS: &[&str] = &["query", "mutation", "subscription", "fragment", "on", "true", "false", "null"];
    let mut i = 0;
    let mut plain = 0;
    let flush = |job: &mut LayoutJob, from: usize, to: usize| {
        if to > from {
            job.append(&s[from..to], 0.0, fmt(p.ed_text, size));
        }
    };
    while i < s.len() {
        let rest = &s[i..];
        let ch = rest.chars().next().unwrap();
        let (end, col) = if ch == '#' {
            let e = rest.find('\n').map_or(s.len(), |k| i + k);
            (e, p.ed_line_numbers)
        } else if ch == '"' {
            let mut j = i + 1;
            let mut esc = false;
            while j < s.len() {
                let c = s[j..].chars().next().unwrap();
                j += c.len_utf8();
                if esc {
                    esc = false;
                } else if c == '\\' {
                    esc = true;
                } else if c == '"' {
                    break;
                }
            }
            (j, p.syn_string)
        } else if ch == '$' || ch == '@' {
            let mut j = i + ch.len_utf8();
            while j < s.len() {
                let c = s[j..].chars().next().unwrap();
                if c.is_ascii_alphanumeric() || c == '_' { j += c.len_utf8(); } else { break; }
            }
            (j, if ch == '$' { p.ed_param_name } else { p.syn_literal })
        } else if ch == '-' || ch.is_ascii_digit() {
            let mut j = i + ch.len_utf8();
            while j < s.len() {
                let c = s[j..].chars().next().unwrap();
                if c.is_ascii_digit() || matches!(c, '.' | 'e' | 'E' | '+' | '-') { j += 1; } else { break; }
            }
            (j, p.syn_number)
        } else if ch.is_ascii_alphabetic() || ch == '_' {
            let mut j = i + 1;
            while j < s.len() {
                let c = s[j..].chars().next().unwrap();
                if c.is_ascii_alphanumeric() || c == '_' { j += 1; } else { break; }
            }
            let word = &s[i..j];
            if KEYWORDS.contains(&word) {
                (j, p.syn_literal)
            } else if s[j..].trim_start().starts_with(':') {
                (j, p.syn_key)
            } else {
                i = j;
                continue;
            }
        } else {
            i += ch.len_utf8();
            continue;
        };
        flush(job, plain, i);
        job.append(&s[i..end], 0.0, fmt(col, size));
        i = end;
        plain = end;
    }
    flush(job, plain, s.len());
}

/// JSON colours: keys, string values, numbers, true/false/null, punctuation in plain text.
fn json_spans(job: &mut LayoutJob, p: &Palette, s: &str, size: f32) {
    let mut i = 0;
    let mut plain = 0; // start of the uncoloured run
    let flush = |job: &mut LayoutJob, from: usize, to: usize| {
        if to > from {
            job.append(&s[from..to], 0.0, fmt(p.ed_text, size));
        }
    };
    while i < s.len() {
        let rest = &s[i..];
        let ch = rest.chars().next().unwrap();
        let (end, col) = if ch == '"' {
            let mut j = i + 1;
            let mut esc = false;
            while j < s.len() {
                let c = s[j..].chars().next().unwrap();
                j += c.len_utf8();
                if esc {
                    esc = false;
                } else if c == '\\' {
                    esc = true;
                } else if c == '"' {
                    break;
                }
            }
            // a key is a string followed by ':'
            let key = s[j..].trim_start().starts_with(':');
            (j, if key { p.syn_key } else { p.syn_string })
        } else if ch == '-' || ch.is_ascii_digit() {
            let mut j = i + 1;
            while j < s.len() {
                let c = s[j..].chars().next().unwrap();
                if c.is_ascii_digit() || matches!(c, '.' | 'e' | 'E' | '+' | '-') { j += 1; } else { break; }
            }
            (j, p.syn_number)
        } else if let Some(w) = ["true", "false", "null"].iter().find(|w| rest.starts_with(**w)) {
            (i + w.len(), p.syn_literal)
        } else {
            i += ch.len_utf8();
            continue;
        };
        flush(job, plain, i);
        job.append(&s[i..end], 0.0, fmt(col, size));
        i = end;
        plain = end;
    }
    flush(job, plain, s.len());
}

/// Markup colours: tag names, attribute names and values; text and brackets plain.
fn markup_spans(job: &mut LayoutJob, p: &Palette, s: &str, size: f32) {
    let mut rest = s;
    while !rest.is_empty() {
        let Some(open) = rest.find('<') else {
            job.append(rest, 0.0, fmt(p.ed_text, size));
            break;
        };
        job.append(&rest[..open], 0.0, fmt(p.ed_text, size));
        let tag_src = &rest[open..];
        // comments run to "-->"; tags run to the first '>' outside quotes
        let close_rel = if tag_src.starts_with("<!--") {
            tag_src.find("-->").map_or(tag_src.len(), |k| k + 3)
        } else {
            let mut q: Option<char> = None;
            let mut end = tag_src.len();
            for (idx, ch) in tag_src.char_indices().skip(1) {
                match (q, ch) {
                    (None, '"' | '\'') => q = Some(ch),
                    (Some(c), x) if x == c => q = None,
                    (None, '>') => { end = idx + 1; break; }
                    _ => {}
                }
            }
            end
        };
        let close = open + close_rel;
        let tag = &rest[open..close];
        if tag.starts_with("<!--") {
            job.append(tag, 0.0, fmt(p.ed_line_numbers, size));
        } else {
            // "<" "/"? name, then attributes name="value", then ">" or "/>"
            let name_start = if tag.starts_with("</") { 2 } else { 1 };
            let name_end = tag[name_start..].find(|c: char| c.is_whitespace() || c == '>' || c == '/').map_or(tag.len(), |k| name_start + k);
            job.append(&tag[..name_start], 0.0, fmt(p.ed_text, size));
            job.append(&tag[name_start..name_end], 0.0, fmt(p.syn_key, size));
            let attrs = &tag[name_end..];
            let mut in_value: Option<char> = None;
            let mut buf = String::new();
            let mut col = p.syn_number;
            for ch in attrs.chars() {
                let next_col = match (in_value, ch) {
                    (None, '"' | '\'') => { in_value = Some(ch); p.syn_string }
                    (Some(q), c) if c == q => { in_value = None; p.syn_string }
                    (Some(_), _) => p.syn_string,
                    (None, '=' | '>' | '/') => p.ed_text,
                    (None, c) if c.is_whitespace() => p.ed_text,
                    (None, _) => p.syn_number,
                };
                if next_col != col && !buf.is_empty() {
                    job.append(&buf, 0.0, fmt(col, size));
                    buf.clear();
                }
                col = next_col;
                buf.push(ch);
            }
            if !buf.is_empty() {
                job.append(&buf, 0.0, fmt(col, size));
            }
        }
        rest = &rest[close..];
    }
}

/// Colours for the Hex view: offsets and pipe delimiters dim, bytes plain, ASCII like values.
pub fn hex_job(p: &Palette, text: &str, size: f32) -> LayoutJob {
    let mut job = LayoutJob::default();
    for line in text.split_inclusive('\n') {
        let mut cut = line.len().min(10);
        while cut > 0 && !line.is_char_boundary(cut) {
            cut -= 1;
        }
        let (offset, rest) = line.split_at(cut);
        job.append(offset, 0.0, fmt(p.ed_line_numbers, size));
        match rest.find(" |") {
            Some(k) => {
                job.append(&rest[..k + 1], 0.0, fmt(p.ed_text, size));
                let after = &rest[k + 1..]; // starts with '|'
                let (body_part, nl) = match after.strip_suffix('\n') {
                    Some(b) => (b, "\n"),
                    None => (after, ""),
                };
                if body_part.starts_with('|') && body_part.ends_with('|') && body_part.len() >= 2 {
                    job.append("|", 0.0, fmt(p.ed_line_numbers, size));
                    job.append(&body_part[1..body_part.len() - 1], 0.0, fmt(p.ed_param_value, size));
                    job.append("|", 0.0, fmt(p.ed_line_numbers, size));
                } else {
                    job.append(body_part, 0.0, fmt(p.ed_param_value, size));
                }
                if !nl.is_empty() {
                    job.append(nl, 0.0, fmt(p.ed_text, size));
                }
            }
            None => job.append(rest, 0.0, fmt(p.ed_text, size)),
        }
    }
    if job.text.is_empty() {
        job.append("", 0.0, fmt(p.ed_text, size));
    }
    job
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::assert_table;

    /// Pretty lays out the body of a whole message, and a blank line is what tells it where
    /// that body starts. A head glued to its body by a single newline is not a message with a
    /// body: it reads as one long head and comes back untouched, which is exactly how a
    /// response recorded without that blank line used to arrive here.
    #[test]
    fn the_blank_line_is_what_separates_a_head_from_its_body() {
        let json = "{\"id\":8821,\"items\":[{\"sku\":\"A-1\"}]}";
        let html = "<html><body><p>Hi</p></body></html>";
        let cases: [(&str, String, BodyKind, &str); 5] = [
            ("a CRLF response with compact JSON",
                format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{json}"), BodyKind::Json, "\n  \"id\": 8821,"),
            ("an LF response with compact JSON",
                format!("HTTP/1.1 200 OK\nContent-Type: application/json\n\n{json}"), BodyKind::Json, "\n  \"items\": ["),
            ("a request body counts the same",
                format!("POST /v1/orders HTTP/1.1\nHost: api.test\n\n{json}"), BodyKind::Json, "\n  \"id\": 8821,"),
            ("an HTML body is indented tag by tag",
                format!("HTTP/1.1 200 OK\nContent-Type: text/html\n\n{html}"), BodyKind::Markup, "\n  <body>\n"),
            // the shape the proxy used to record: no blank line, so no body to format
            ("a head glued to its body has no body",
                format!("HTTP/1.1 200 OK\nContent-Type: application/json\n{json}"), BodyKind::Other, json),
        ];
        assert_table!(cases, |idx, (what, raw, kind, want)| {
            let (out, got) = pretty_message(&raw);
            assert_eq!(got, kind, "case #{idx} ({what}): {raw:?}");
            assert!(out.contains(want), "case #{idx} ({what}): {want:?} missing from {out:?}");
            if kind == BodyKind::Other {
                assert_eq!(out, raw.replace("\r\n", "\n"), "case #{idx} ({what}): left as it came");
            }
        });
    }

    /// A settings or project file written by a later build may name a view this one has not
    /// got. Opening on the default costs the reader one pane's choice; refusing the file would
    /// cost them everything else in it.
    #[test]
    fn a_view_mode_this_build_does_not_know_opens_on_the_default() {
        #[derive(serde::Deserialize)]
        struct Holder {
            #[serde(default, deserialize_with = "crate::view_mode::de_view_mode")]
            view_mode: MessageViewMode,
        }
        let later: Holder = serde_json::from_str(r#"{"view_mode":"SomethingLater"}"#)
            .expect("a view this build has not got is not a reason to refuse the file");
        assert_eq!(later.view_mode, MessageViewMode::default());

        let known: Holder = serde_json::from_str(r#"{"view_mode":"GraphQl"}"#).expect("and a known one still reads");
        assert_eq!(known.view_mode, MessageViewMode::GraphQl);
    }

    #[test]
    fn json_bodies_are_reindented_keeping_key_order() {
        let raw = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"z\":1,\"a\":{\"b\":[true,null,\"x\"]},\"n\":-2.5e3}";
        let (out, kind) = pretty_message(raw);
        assert_eq!(kind, BodyKind::Json);
        assert_eq!(out, "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\n  \"z\": 1,\n  \"a\": {\n    \"b\": [\n      true,\n      null,\n      \"x\"\n    ]\n  },\n  \"n\": -2500.0\n}");
        // a bare JSON document (no head) is all body
        assert_eq!(pretty_message("[1,2]").0, "[\n  1,\n  2\n]");
    }

    #[test]
    fn other_bodies_and_broken_json_are_left_alone() {
        let raw = "POST /a HTTP/1.1\nHost: x\n\n{\"broken\": ";
        assert_eq!(pretty_message(raw), (raw.to_string(), BodyKind::Other));
        assert_eq!(pretty_message("GET / HTTP/1.1\nHost: x\n\n").0, "GET / HTTP/1.1\nHost: x");
        assert_eq!(pretty_message("").0, "");
        assert_eq!(pretty_message("plain text").0, "plain text");
    }

    #[test]
    fn markup_is_indented() {
        let html = "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Hi</title><script>if (a < b) { go(); }</script></head><body><p class=\"x>y\">Hello <b>you</b></p><br/><!-- note --></body></html>";
        assert_eq!(indent_markup(html), "<!DOCTYPE html>\n<html>\n  <head>\n    <meta charset=\"utf-8\">\n    <title>\n      Hi\n    </title>\n    <script>\n      if (a < b) { go(); }\n    </script>\n  </head>\n  <body>\n    <p class=\"x>y\">\n      Hello\n      <b>\n        you\n      </b>\n    </p>\n    <br/>\n    <!-- note -->\n  </body>\n</html>");
        let xml = "<?xml version=\"1.0\"?><a><b id='1'/><c>t</c></a>";
        assert_eq!(indent_markup(xml), "<?xml version=\"1.0\"?>\n<a>\n  <b id='1'/>\n  <c>\n    t\n  </c>\n</a>");
        // stray closing tags and an unterminated tag don't panic or underflow
        assert_eq!(indent_markup("</x></y><z"), "</x>\n</y>\n<z");
        let (_, kind) = pretty_message("HTTP/1.1 200 OK\nContent-Type: text/html\n\n<p>a</p>");
        assert_eq!(kind, BodyKind::Markup);
    }

    #[test]
    fn hex_dump_rows() {
        assert_eq!(hex_dump(b""), "");
        assert_eq!(hex_dump(b"HTTP/1.1 200 OK\r\n"),
            "00000000  48 54 54 50 2f 31 2e 31  20 32 30 30 20 4f 4b 0d  |HTTP/1.1 200 OK.|\n\
             00000010  0a                                                |.|");
        let all: Vec<u8> = (0..=255).collect();
        let dump = hex_dump(&all);
        assert_eq!(dump.lines().count(), 16);
        assert!(dump.lines().nth(15).unwrap().starts_with("000000f0  f0 f1"));
        assert!(dump.lines().all(|l| l.len() == 78), "every full row is the same width");
    }

    #[test]
    fn colour_jobs_keep_the_text() {
        let p = crate::theme::palette(crate::theme::ThemeMode::DarkWorkstation);
        for raw in ["", "HTTP/1.1 200 OK\n\n{\"a\":\"b\\\"c\",\"n\":1,\"t\":true}", "<a href=\"x\">t</a>", "\u{0}\u{1}binary\u{fffd}", "{\"unterminated"] {
            let (text, kind) = pretty_message(raw);
            let job = pretty_job(&p, &text, kind, 12.0);
            assert_eq!(job.text, text, "{raw:?}");
            let dump = hex_dump(raw.as_bytes());
            assert_eq!(hex_job(&p, &dump, 12.0).text, dump);
        }
        // keys and values get different colours
        let job = pretty_job(&p, "{\n  \"k\": \"v\"\n}", BodyKind::Json, 12.0);
        let colour_of = |needle: &str| {
            let at = job.text.find(needle).unwrap();
            job.sections.iter().find(|s| s.byte_range.contains(&at)).unwrap().format.color
        };
        assert_eq!(colour_of("\"k\""), p.syn_key);
        assert_eq!(colour_of("\"v\""), p.syn_string);
    }

    #[test]
    fn markup_spans_handles_quoted_gt_and_comments() {
        let p = crate::theme::palette(crate::theme::ThemeMode::DarkWorkstation);
        let html = "<a title=\"x > y\">ok</a><!-- a > b --><p>hi</p>";
        let job = pretty_job(&p, html, BodyKind::Markup, 12.0);
        assert_eq!(job.text, html);
        let colour_of = |needle: &str| {
            let at = job.text.find(needle).unwrap();
            job.sections.iter().find(|s| s.byte_range.contains(&at)).unwrap().format.color
        };
        assert_eq!(colour_of("\"x > y\""), p.syn_string, "> inside quotes must stay part of the attribute value");
        assert_eq!(colour_of("<!-- a > b -->"), p.ed_line_numbers, "comment containing > stays dimmed until -->");
        assert_eq!(colour_of("ok"), p.ed_text);
    }

    #[test]
    fn json_spans_handles_utf8_and_trailing_escape() {
        let p = crate::theme::palette(crate::theme::ThemeMode::LightWorkstation);
        for raw in ["{\"k\": \"héllo — café\"}", "{\"unterminated\\", "{\"a\": 1, \"b\": true, \"c\": null}"] {
            let job = pretty_job(&p, raw, BodyKind::Json, 12.0);
            assert_eq!(job.text, raw);
        }
    }

    #[test]
    fn graphql_job_highlights_keywords_vars_and_strings() {
        let p = crate::theme::palette(crate::theme::ThemeMode::DarkWorkstation);
        let doc = "query GetUser($id: ID!) {\n  user(name: \"alice\") {\n    id\n  }\n}";
        let job = pretty_job(&p, doc, BodyKind::GraphQl, 12.0);
        assert_eq!(job.text, doc);
        let colour_of = |needle: &str| {
            let at = job.text.find(needle).unwrap();
            job.sections.iter().find(|s| s.byte_range.contains(&at)).unwrap().format.color
        };
        assert_eq!(colour_of("query"), p.syn_literal);
        assert_eq!(colour_of("$id"), p.ed_param_name);
        assert_eq!(colour_of("\"alice\""), p.syn_string);
    }

    #[test]
    fn form_and_multipart_bodies_pretty_print_and_colour() {
        let p = crate::theme::palette(crate::theme::ThemeMode::DarkWorkstation);
        let form_raw = "POST /login HTTP/1.1\nHost: a.test\n\nuser=alice&role=admin";
        let (form_out, form_kind) = pretty_message(form_raw);
        assert_eq!(form_kind, BodyKind::Form);
        assert!(form_out.contains("user = alice\nrole = admin"));
        let fjob = pretty_job(&p, &form_out, form_kind, 12.0);
        assert_eq!(fjob.text, form_out);

        let mp_raw = "POST /upload HTTP/1.1\nHost: a.test\n\n--bound123\nContent-Disposition: form-data; name=\"file\"\n\nhello\n--bound123--";
        let (mp_out, mp_kind) = pretty_message(mp_raw);
        assert_eq!(mp_kind, BodyKind::Multipart);
        let mjob = pretty_job(&p, &mp_out, mp_kind, 12.0);
        assert_eq!(mjob.text, mp_out);
    }
}
