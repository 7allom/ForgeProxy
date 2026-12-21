//! Zero-dependency lexer for the ForgeProxy search query language.

use super::{QueryError, QueryErrorKind};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Token {
    pub kind: TokenKind,
    pub span: (usize, usize),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValueTok {
    Plain(String),
    Quoted(String),
    Regex { pattern: String, case_sensitive: bool },
    Empty,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokenKind {
    LParen,
    RParen,
    Minus,
    Or,
    And,
    Not,
    KeyVal {
        key: String,
        key_span: (usize, usize),
        value: ValueTok,
    },
    Regex {
        pattern: String,
        case_sensitive: bool,
    },
    Phrase(String),
    Word(String),
}

/// Lex `src` into tokens with byte spans.
pub fn lex(src: &str) -> Result<Vec<Token>, QueryError> {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut out = Vec::new();

    while i < bytes.len() {
        // Skip whitespace.
        let ch = src[i..].chars().next().unwrap_or(' ');
        if ch.is_whitespace() {
            i += ch.len_utf8();
            continue;
        }
        let start = i;

        // Parentheses.
        if ch == '(' {
            i += 1;
            out.push(Token {
                kind: TokenKind::LParen,
                span: (start, i),
            });
            continue;
        }
        if ch == ')' {
            i += 1;
            out.push(Token {
                kind: TokenKind::RParen,
                span: (start, i),
            });
            continue;
        }

        // Boolean symbols `||` and `&&`.
        if src[i..].starts_with("||") {
            i += 2;
            out.push(Token {
                kind: TokenKind::Or,
                span: (start, i),
            });
            continue;
        }
        if src[i..].starts_with("&&") {
            i += 2;
            out.push(Token {
                kind: TokenKind::And,
                span: (start, i),
            });
            continue;
        }

        // Unary `-` when directly preceding a non-whitespace, non-`)` token.
        if ch == '-' {
            let next_i = i + 1;
            if let Some(next_ch) = src[next_i..].chars().next() {
                if !next_ch.is_whitespace() && next_ch != ')' {
                    i = next_i;
                    out.push(Token {
                        kind: TokenKind::Minus,
                        span: (start, i),
                    });
                    continue;
                }
            }
            i = next_i;
            out.push(Token {
                kind: TokenKind::Word("-".to_string()),
                span: (start, i),
            });
            continue;
        }

        // Quoted phrase starting with `"`.
        if ch == '"' {
            let (s, end) = lex_quoted(src, i)?;
            i = end;
            out.push(Token {
                kind: TokenKind::Phrase(s),
                span: (start, i),
            });
            continue;
        }

        // Slash literal: `/regex/[flags]` if a closing unescaped `/` ends the token
        // (with optional `i`/`c` flags); otherwise fall back to a bare word like `/api/v1`.
        if ch == '/' {
            if let Some((pattern, case_sensitive, end)) = try_lex_regex(src, i) {
                i = end;
                out.push(Token {
                    kind: TokenKind::Regex {
                        pattern,
                        case_sensitive,
                    },
                    span: (start, i),
                });
                continue;
            }
        }

        // Read word up to whitespace or `(` / `)`.
        let word_end = scan_bare_end(src, i);
        let raw = &src[start..word_end];

        // Check for `key:value` syntax where key matches `[a-zA-Z][a-zA-Z0-9._]*`
        // and the colon is NOT part of a URL scheme `://`.
        if let Some(colon_rel) = raw.find(':') {
            let key = &raw[..colon_rel];
            let after_colon_abs = start + colon_rel + 1;
            let is_scheme = src[after_colon_abs..].starts_with("//");
            if !key.is_empty() && is_key_name(key) && !is_scheme {
                let key_span = (start, start + colon_rel);
                let (value, val_end) = lex_value(src, after_colon_abs)?;
                i = val_end;
                out.push(Token {
                    kind: TokenKind::KeyVal {
                        key: key.to_string(),
                        key_span,
                        value,
                    },
                    span: (start, i),
                });
                continue;
            }
        }

        i = word_end;
        // Uppercase boolean keywords.
        let kind = match raw {
            "OR" => TokenKind::Or,
            "AND" => TokenKind::And,
            "NOT" => TokenKind::Not,
            _ => TokenKind::Word(raw.to_string()),
        };
        out.push(Token {
            kind,
            span: (start, i),
        });
    }

    Ok(out)
}

fn is_key_name(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_')
}

fn scan_bare_end(src: &str, mut i: usize) -> usize {
    while i < src.len() {
        let ch = src[i..].chars().next().unwrap_or(' ');
        if ch.is_whitespace() || matches!(ch, '(' | ')') {
            break;
        }
        i += ch.len_utf8();
    }
    i
}

fn lex_quoted(src: &str, start: usize) -> Result<(String, usize), QueryError> {
    let mut i = start + 1; // skip opening `"`
    let mut out = String::new();
    while i < src.len() {
        let ch = src[i..].chars().next().unwrap_or('"');
        if ch == '\\' {
            let next_i = i + 1;
            if let Some(esc) = src[next_i..].chars().next() {
                if matches!(esc, '"' | '\\') {
                    out.push(esc);
                    i = next_i + esc.len_utf8();
                    continue;
                }
            }
            out.push('\\');
            i = next_i;
            continue;
        }
        if ch == '"' {
            return Ok((out, i + 1));
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    Err(QueryError {
        kind: QueryErrorKind::Syntax,
        message: "Unclosed quote \"".to_string(),
        span: (start, src.len()),
    })
}

/// Attempt to lex `/pattern/[flags]` starting at `start` (which must point to `/`).
/// Succeeds only when:
/// - there is at least one character between the opening and closing `/`
/// - any characters after the closing `/` before whitespace or `)` are valid flags (`i`, `c`)
fn try_lex_regex(src: &str, start: usize) -> Option<(String, bool, usize)> {
    let bytes = src.as_bytes();
    if bytes.get(start) != Some(&b'/') {
        return None;
    }
    let mut i = start + 1;
    let mut pattern = String::new();
    let mut escaped = false;
    let mut in_class = false;
    let mut closed = false;

    while i < src.len() {
        let ch = src[i..].chars().next()?;
        if escaped {
            if ch == '/' {
                pattern.push('/');
            } else {
                pattern.push('\\');
                pattern.push(ch);
            }
            escaped = false;
            i += ch.len_utf8();
            continue;
        }
        if ch == '\\' {
            escaped = true;
            i += 1;
            continue;
        }
        if ch == '[' && !in_class {
            in_class = true;
            pattern.push(ch);
            i += 1;
            continue;
        }
        if ch == ']' && in_class {
            in_class = false;
            pattern.push(ch);
            i += 1;
            continue;
        }
        if ch == '/' && !in_class {
            closed = true;
            i += 1;
            break;
        }
        pattern.push(ch);
        i += ch.len_utf8();
    }

    if !closed {
        // An unclosed character class like `/[unclosed/` ends with `/` at end-of-token;
        // emit it as a regex token so the parser surfaces a clear InvalidRegex error.
        if in_class {
            let tok_end = scan_bare_end(src, start);
            let raw = &src[start..tok_end];
            if raw.len() > 2 && raw.ends_with('/') {
                let inner = &raw[1..raw.len() - 1];
                return Some((inner.to_string(), false, tok_end));
            }
        }
        return None;
    }
    if pattern.is_empty() {
        return None;
    }

    let mut case_sensitive = false;
    let flags_end = i;
    let mut j = flags_end;
    while j < src.len() {
        let ch = src[j..].chars().next()?;
        if ch.is_whitespace() || matches!(ch, ')' | '(') {
            break;
        }
        match ch {
            'c' => case_sensitive = true,
            'i' => case_sensitive = false,
            _ => return None, // Trailing non-flag chars (e.g. `/api/v1`) => not a regex.
        }
        j += ch.len_utf8();
    }

    Some((pattern, case_sensitive, j))
}

fn lex_value(src: &str, start: usize) -> Result<(ValueTok, usize), QueryError> {
    if start >= src.len() {
        return Ok((ValueTok::Empty, start));
    }
    let ch = src[start..].chars().next().unwrap_or(' ');
    if ch.is_whitespace() || ch == ')' {
        return Ok((ValueTok::Empty, start));
    }
    if ch == '"' {
        let (s, end) = lex_quoted(src, start)?;
        return Ok((ValueTok::Quoted(s), end));
    }
    if ch == '/' {
        if let Some((pattern, case_sensitive, end)) = try_lex_regex(src, start) {
            return Ok((
                ValueTok::Regex {
                    pattern,
                    case_sensitive,
                },
                end,
            ));
        }
    }
    let end = scan_bare_end(src, start);
    Ok((ValueTok::Plain(src[start..end].to_string()), end))
}
