//! Minimal pure-Rust YAML 1.2 subset parser converting YAML text into [`serde_json::Value`].
//!
//! Designed for OpenAPI 3.x / Swagger 2.0 specification imports without adding an external YAML
//! dependency. Supports block/flow mappings and sequences, quoted and unquoted scalars, block
//! scalars (`|` and `>`), comments, anchors/aliases, and bounded recursion depth.

use serde_json::{Map, Number, Value};
use std::collections::HashMap;

const MAX_DEPTH: usize = 64;

/// Parse a YAML document (or the first document in a multi-document stream) into JSON [`Value`].
pub fn parse_yaml(input: &str) -> Result<Value, String> {
    let trimmed = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut lines = Vec::new();
    for raw in trimmed.lines() {
        let s = raw.trim_end_matches('\r');
        lines.push(s);
    }
    let mut parser = Parser {
        lines,
        idx: 0,
        anchors: HashMap::new(),
    };
    parser.skip_blank_and_comments();
    if parser.at_doc_start() {
        parser.idx += 1;
        parser.skip_blank_and_comments();
    }
    if parser.idx >= parser.lines.len() || parser.at_doc_end() {
        return Ok(Value::Null);
    }
    let indent = leading_spaces(parser.lines[parser.idx]);
    parser.parse_block(indent, 0)
}

struct Parser<'a> {
    lines: Vec<&'a str>,
    idx: usize,
    anchors: HashMap<String, Value>,
}

impl<'a> Parser<'a> {
    fn at_doc_start(&self) -> bool {
        self.lines
            .get(self.idx)
            .is_some_and(|l| l.trim() == "---" || l.starts_with("--- "))
    }

    fn at_doc_end(&self) -> bool {
        self.lines.get(self.idx).is_some_and(|l| l.trim() == "...")
    }

    fn skip_blank_and_comments(&mut self) {
        while let Some(line) = self.lines.get(self.idx) {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                self.idx += 1;
            } else {
                break;
            }
        }
    }

    fn parse_block(&mut self, min_indent: usize, depth: usize) -> Result<Value, String> {
        if depth > MAX_DEPTH {
            return Err("YAML nesting depth exceeds limit".into());
        }
        self.skip_blank_and_comments();
        let Some(&line) = self.lines.get(self.idx) else {
            return Ok(Value::Null);
        };
        if self.at_doc_end() {
            return Ok(Value::Null);
        }
        let indent = leading_spaces(line);
        if indent < min_indent {
            return Ok(Value::Null);
        }
        let content = &line[indent..];

        // Sequence item
        if is_seq_item(content) {
            return self.parse_sequence(indent, depth);
        }
        // Flow collection at block level
        if content.starts_with('{') || content.starts_with('[') {
            let mut full = String::new();
            let mut balance = 0i32;
            let mut in_single = false;
            let mut in_double = false;
            let mut esc = false;
            while let Some(&l) = self.lines.get(self.idx) {
                if self.idx > 0 && !full.is_empty() {
                    full.push(' ');
                }
                let stripped = strip_inline_comment(l);
                for ch in stripped.chars() {
                    if in_double {
                        if esc {
                            esc = false;
                        } else if ch == '\\' {
                            esc = true;
                        } else if ch == '"' {
                            in_double = false;
                        }
                    } else if in_single {
                        if ch == '\'' {
                            in_single = false;
                        }
                    } else {
                        match ch {
                            '"' => in_double = true,
                            '\'' => in_single = true,
                            '{' | '[' => balance += 1,
                            '}' | ']' => balance -= 1,
                            _ => {}
                        }
                    }
                }
                full.push_str(stripped.trim());
                self.idx += 1;
                if balance <= 0 {
                    break;
                }
            }
            return parse_flow_value(&full, &self.anchors, depth + 1);
        }
        // Mapping?
        if split_mapping_entry(strip_inline_comment(content)).is_some() {
            return self.parse_mapping(indent, depth);
        }
        // Single scalar line
        self.idx += 1;
        let (anchor, rest) = extract_anchor_or_alias(content.trim());
        if let Some(alias) = rest.strip_prefix('*') {
            let name = alias.trim();
            return self
                .anchors
                .get(name)
                .cloned()
                .ok_or_else(|| format!("Unknown YAML alias '*{name}'"));
        }
        let val = parse_scalar(strip_inline_comment(rest).trim());
        if let Some(name) = anchor {
            self.anchors.insert(name.to_string(), val.clone());
        }
        Ok(val)
    }

    fn parse_sequence(&mut self, seq_indent: usize, depth: usize) -> Result<Value, String> {
        let mut items = Vec::new();
        while self.idx < self.lines.len() {
            self.skip_blank_and_comments();
            let Some(&line) = self.lines.get(self.idx) else {
                break;
            };
            if self.at_doc_end() {
                break;
            }
            let indent = leading_spaces(line);
            if indent < seq_indent || indent > seq_indent {
                break;
            }
            let content = &line[indent..];
            if !is_seq_item(content) {
                break;
            }
            let after_dash = content[1..].trim_start();
            let dash_consumed = content.len() - after_dash.len();
            let item_indent = indent + dash_consumed;
            if after_dash.is_empty() {
                self.idx += 1;
                self.skip_blank_and_comments();
                let next_indent = self.lines.get(self.idx).map(|l| leading_spaces(l)).unwrap_or(0);
                if next_indent > seq_indent {
                    items.push(self.parse_block(next_indent, depth + 1)?);
                } else {
                    items.push(Value::Null);
                }
            } else if split_mapping_entry(strip_inline_comment(after_dash)).is_some() {
                // Inline mapping starting right after `- `
                let mut map = Map::new();
                self.idx += 1;
                let (k, v_part) = split_mapping_entry(strip_inline_comment(after_dash))
                    .ok_or_else(|| format!("Invalid YAML mapping entry: {after_dash}"))?;
                let key = unquote_key(k.trim());
                let val = self.parse_mapping_value(v_part.trim(), seq_indent + 1, item_indent, depth + 1)?;
                map.insert(key, val);
                // Parse sibling keys indented at `item_indent`
                self.parse_mapping_into(&mut map, item_indent, depth + 1)?;
                items.push(Value::Object(map));
            } else if is_seq_item(after_dash) {
                // Nested sequence on same line: `- - x`
                self.idx += 1;
                items.push(self.parse_inline_seq_item(after_dash, depth + 1)?);
            } else {
                self.idx += 1;
                let val = self.parse_mapping_value(after_dash, seq_indent + 1, item_indent, depth + 1)?;
                items.push(val);
            }
        }
        Ok(Value::Array(items))
    }

    fn parse_inline_seq_item(&mut self, content: &str, depth: usize) -> Result<Value, String> {
        if depth > MAX_DEPTH {
            return Err("YAML nesting depth exceeds limit".into());
        }
        let rest = content[1..].trim_start();
        let val = parse_flow_value(strip_inline_comment(rest).trim(), &self.anchors, depth + 1)?;
        Ok(Value::Array(vec![val]))
    }

    fn parse_mapping(&mut self, map_indent: usize, depth: usize) -> Result<Value, String> {
        let mut map = Map::new();
        self.parse_mapping_into(&mut map, map_indent, depth)?;
        Ok(Value::Object(map))
    }

    fn parse_mapping_into(&mut self, map: &mut Map<String, Value>, map_indent: usize, depth: usize) -> Result<(), String> {
        if depth > MAX_DEPTH {
            return Err("YAML nesting depth exceeds limit".into());
        }
        while self.idx < self.lines.len() {
            self.skip_blank_and_comments();
            let Some(&line) = self.lines.get(self.idx) else {
                break;
            };
            if self.at_doc_end() {
                break;
            }
            let indent = leading_spaces(line);
            if indent != map_indent {
                break;
            }
            let content = &line[indent..];
            if is_seq_item(content) {
                break;
            }
            let clean = strip_inline_comment(content);
            let Some((raw_key, raw_val)) = split_mapping_entry(clean) else {
                break;
            };
            let key = unquote_key(raw_key.trim());
            self.idx += 1;
            let val = self.parse_mapping_value(raw_val.trim(), map_indent + 1, map_indent, depth + 1)?;
            map.insert(key, val);
        }
        Ok(())
    }

    fn parse_mapping_value(
        &mut self,
        raw_val: &str,
        child_min_indent: usize,
        _parent_indent: usize,
        depth: usize,
    ) -> Result<Value, String> {
        if depth > MAX_DEPTH {
            return Err("YAML nesting depth exceeds limit".into());
        }
        let (anchor, val_part) = extract_anchor_or_alias(raw_val);
        let val_part = val_part.trim();
        let val = if let Some(alias) = val_part.strip_prefix('*') {
            let name = alias.trim();
            self.anchors
                .get(name)
                .cloned()
                .ok_or_else(|| format!("Unknown YAML alias '*{name}'"))?
        } else if val_part.is_empty() {
            self.skip_blank_and_comments();
            let next_indent = self.lines.get(self.idx).map(|l| leading_spaces(l)).unwrap_or(0);
            if self.idx < self.lines.len() && !self.at_doc_end() {
                let is_same_indent_seq =
                    next_indent == _parent_indent && is_seq_item(&self.lines[self.idx][next_indent..]);
                if next_indent >= child_min_indent || is_same_indent_seq {
                    self.parse_block(next_indent, depth + 1)?
                } else {
                    Value::Null
                }
            } else {
                Value::Null
            }
        } else if is_block_scalar_indicator(val_part) {
            self.parse_block_scalar(val_part, child_min_indent)
        } else if val_part.starts_with('{') || val_part.starts_with('[') {
            let mut full = val_part.to_string();
            let mut balance = bracket_balance(&full);
            while balance > 0 && self.idx < self.lines.len() {
                let next = strip_inline_comment(self.lines[self.idx]).trim();
                full.push(' ');
                full.push_str(next);
                balance = bracket_balance(&full);
                self.idx += 1;
            }
            parse_flow_value(&full, &self.anchors, depth + 1)?
        } else {
            parse_scalar(val_part)
        };

        if let Some(name) = anchor {
            self.anchors.insert(name.to_string(), val.clone());
        }
        Ok(val)
    }

    fn parse_block_scalar(&mut self, indicator: &str, min_indent: usize) -> Value {
        let folded = indicator.starts_with('>');
        let chomp_strip = indicator.contains('-');
        let chomp_keep = indicator.contains('+');
        let mut block_indent: Option<usize> = None;
        let mut parts: Vec<String> = Vec::new();
        while let Some(&line) = self.lines.get(self.idx) {
            if line.trim().is_empty() {
                parts.push(String::new());
                self.idx += 1;
                continue;
            }
            let indent = leading_spaces(line);
            let bi = *block_indent.get_or_insert(indent);
            if indent < min_indent || indent < bi {
                break;
            }
            parts.push(line[bi..].to_string());
            self.idx += 1;
        }
        while parts.last().is_some_and(String::is_empty) && !chomp_keep {
            parts.pop();
        }
        let mut joined = if folded {
            parts.join(" ")
        } else {
            parts.join("\n")
        };
        if !chomp_strip && !joined.is_empty() && !joined.ends_with('\n') {
            joined.push('\n');
        }
        Value::String(joined)
    }
}

fn leading_spaces(line: &str) -> usize {
    line.bytes().take_while(|&b| b == b' ').count()
}

fn is_seq_item(s: &str) -> bool {
    s == "-" || s.starts_with("- ") || s.starts_with("-\t")
}

fn is_block_scalar_indicator(s: &str) -> bool {
    matches!(s, "|" | "|-" | "|+" | ">" | ">-" | ">+")
}

fn extract_anchor_or_alias(s: &str) -> (Option<&str>, &str) {
    if let Some(rest) = s.strip_prefix('&') {
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        let name = &rest[..end];
        let after = rest[end..].trim_start();
        if !name.is_empty() {
            return (Some(name), after);
        }
    }
    (None, s)
}

fn strip_inline_comment(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else {
            match b {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b'#' => {
                    if i == 0 || bytes[i - 1].is_ascii_whitespace() {
                        return s[..i].trim_end();
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    s
}

/// Split `key: value` at the first unquoted `:` followed by whitespace or end-of-line.
fn split_mapping_entry(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else {
            match b {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b'{' | b'[' => return None,
                b':' => {
                    if i + 1 == bytes.len() || bytes[i + 1].is_ascii_whitespace() {
                        return Some((&s[..i], &s[i + 1..]));
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn unquote_key(s: &str) -> String {
    match parse_scalar(s) {
        Value::String(st) => st,
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn bracket_balance(s: &str) -> i32 {
    let mut bal = 0i32;
    let mut in_single = false;
    let mut in_double = false;
    let mut esc = false;
    for ch in s.chars() {
        if in_double {
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '{' | '[' => bal += 1,
                '}' | ']' => bal -= 1,
                _ => {}
            }
        }
    }
    bal
}

fn parse_flow_value(s: &str, anchors: &HashMap<String, Value>, depth: usize) -> Result<Value, String> {
    if depth > MAX_DEPTH {
        return Err("YAML nesting depth exceeds limit".into());
    }
    let t = s.trim();
    if let Some(alias) = t.strip_prefix('*') {
        let name = alias.trim();
        return anchors
            .get(name)
            .cloned()
            .ok_or_else(|| format!("Unknown YAML alias '*{name}'"));
    }
    if let Some(inner) = t.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
        let mut arr = Vec::new();
        for part in split_flow_items(inner) {
            let p = part.trim();
            if !p.is_empty() {
                arr.push(parse_flow_value(p, anchors, depth + 1)?);
            }
        }
        return Ok(Value::Array(arr));
    }
    if let Some(inner) = t.strip_prefix('{').and_then(|r| r.strip_suffix('}')) {
        let mut map = Map::new();
        for part in split_flow_items(inner) {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            let Some((k, v)) = split_mapping_entry(p) else {
                return Err(format!("Invalid YAML flow mapping entry: {p}"));
            };
            map.insert(unquote_key(k.trim()), parse_flow_value(v.trim(), anchors, depth + 1)?);
        }
        return Ok(Value::Object(map));
    }
    Ok(parse_scalar(t))
}

fn split_flow_items(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut depth = 0i32;
    let mut in_single = false;
    let mut in_double = false;
    let mut esc = false;
    for (i, ch) in s.char_indices() {
        if in_double {
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '{' | '[' => depth += 1,
                '}' | ']' => depth -= 1,
                ',' if depth == 0 => {
                    out.push(&s[start..i]);
                    start = i + 1;
                }
                _ => {}
            }
        }
    }
    if start <= s.len() {
        out.push(&s[start..]);
    }
    out
}

fn parse_scalar(s: &str) -> Value {
    if s.is_empty() || matches!(s, "null" | "Null" | "NULL" | "~") {
        return Value::Null;
    }
    if let Some(inner) = s.strip_prefix('"').and_then(|r| r.strip_suffix('"')) {
        return Value::String(unescape_double_quoted(inner));
    }
    if let Some(inner) = s.strip_prefix('\'').and_then(|r| r.strip_suffix('\'')) {
        return Value::String(inner.replace("''", "'"));
    }
    if matches!(s, "true" | "True" | "TRUE") {
        return Value::Bool(true);
    }
    if matches!(s, "false" | "False" | "FALSE") {
        return Value::Bool(false);
    }
    if let Ok(i) = s.parse::<i64>() {
        return Value::Number(Number::from(i));
    }
    if let Ok(u) = s.parse::<u64>() {
        return Value::Number(Number::from(u));
    }
    if let Ok(f) = s.parse::<f64>() {
        if f.is_finite() && (s.contains('.') || s.contains('e') || s.contains('E')) {
            if let Some(n) = Number::from_f64(f) {
                return Value::Number(n);
            }
        }
    }
    Value::String(s.to_string())
}

fn unescape_double_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            Some('/') => out.push('/'),
            Some('0') => out.push('\0'),
            Some('u') => {
                let hex: String = chars.by_ref().take(4).collect();
                if let Ok(code) = u32::from_str_radix(&hex, 16) {
                    if let Some(decoded) = char::from_u32(code) {
                        out.push(decoded);
                    }
                }
            }
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}
