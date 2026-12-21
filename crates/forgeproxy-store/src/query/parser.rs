//! Recursive-descent parser and preset expander for the ForgeProxy query DSL.

use super::ast::{
    FtsScope, HasFlag, HeaderScope, HeaderSpec, JsonOp, JsonSegment, JsonSpec, NumOp, Predicate,
    QueryNode, RegexSpec, StatusAtom, TextMatch, TextOp,
};
use super::lexer::{self, Token, TokenKind, ValueTok};
use super::{resolve_preset, FilterPreset, QueryError, QueryErrorKind};
use std::sync::Arc;

/// Maximum nested preset expansion depth.
pub const MAX_PRESET_DEPTH: usize = 8;
/// Maximum compiled regex NFA size limit (1 MiB, matching `filter.rs`).
pub const REGEX_SIZE_LIMIT: usize = 1 << 20;

/// Parse `src` into an expanded [`QueryNode`] AST.
pub fn parse_with_presets(
    src: &str,
    project_presets: &[FilterPreset],
    global_presets: &[FilterPreset],
) -> Result<QueryNode, QueryError> {
    let mut stack = Vec::new();
    parse_inner(src, project_presets, global_presets, &mut stack, None)
}

fn parse_inner(
    src: &str,
    project_presets: &[FilterPreset],
    global_presets: &[FilterPreset],
    preset_stack: &mut Vec<String>,
    // When expanding inside a preset, report errors against the root caller's span.
    caller_span: Option<(usize, usize)>,
) -> Result<QueryNode, QueryError> {
    let toks = lexer::lex(src).map_err(|mut e| {
        if let Some(sp) = caller_span {
            e.span = sp;
        }
        e
    })?;
    if toks.is_empty() {
        return Ok(QueryNode::All);
    }
    let mut p = Parser {
        toks,
        at: 0,
        project_presets,
        global_presets,
        preset_stack,
        caller_span,
    };
    let node = p.parse_or()?;
    if let Some(extra) = p.peek() {
        return Err(p.err(
            QueryErrorKind::Syntax,
            format!("Unexpected token {}", describe_tok(&extra.kind)),
            extra.span,
        ));
    }
    Ok(node)
}

struct Parser<'a> {
    toks: Vec<Token>,
    at: usize,
    project_presets: &'a [FilterPreset],
    global_presets: &'a [FilterPreset],
    preset_stack: &'a mut Vec<String>,
    caller_span: Option<(usize, usize)>,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&Token> {
        self.toks.get(self.at)
    }

    fn next(&mut self) -> Option<Token> {
        let tok = self.toks.get(self.at).cloned();
        if tok.is_some() {
            self.at += 1;
        }
        tok
    }

    fn err(&self, kind: QueryErrorKind, message: impl Into<String>, span: (usize, usize)) -> QueryError {
        QueryError {
            kind,
            message: message.into(),
            span: self.caller_span.unwrap_or(span),
        }
    }

    fn parse_or(&mut self) -> Result<QueryNode, QueryError> {
        let mut left = self.parse_and()?;
        while matches!(self.peek().map(|t| &t.kind), Some(TokenKind::Or)) {
            let or_tok = self.next();
            let or_span = or_tok.map(|t| t.span).unwrap_or((0, 0));
            if self.peek().is_none() || matches!(self.peek().map(|t| &t.kind), Some(TokenKind::RParen)) {
                return Err(self.err(
                    QueryErrorKind::Syntax,
                    "Expected a term after OR",
                    or_span,
                ));
            }
            let right = self.parse_and()?;
            left = QueryNode::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<QueryNode, QueryError> {
        let mut left = self.parse_unary()?;
        loop {
            match self.peek().map(|t| &t.kind) {
                None | Some(TokenKind::RParen) | Some(TokenKind::Or) => break,
                Some(TokenKind::And) => {
                    let and_tok = self.next();
                    let and_span = and_tok.map(|t| t.span).unwrap_or((0, 0));
                    if self.peek().is_none()
                        || matches!(self.peek().map(|t| &t.kind), Some(TokenKind::RParen))
                    {
                        return Err(self.err(
                            QueryErrorKind::Syntax,
                            "Expected a term after AND",
                            and_span,
                        ));
                    }
                    let right = self.parse_unary()?;
                    left = QueryNode::And(Box::new(left), Box::new(right));
                }
                _ => {
                    // Whitespace = implicit AND.
                    let right = self.parse_unary()?;
                    left = QueryNode::And(Box::new(left), Box::new(right));
                }
            }
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> Result<QueryNode, QueryError> {
        if matches!(
            self.peek().map(|t| &t.kind),
            Some(TokenKind::Minus) | Some(TokenKind::Not)
        ) {
            let tok = self.next();
            let span = tok.map(|t| t.span).unwrap_or((0, 0));
            if self.peek().is_none() || matches!(self.peek().map(|t| &t.kind), Some(TokenKind::RParen)) {
                return Err(self.err(
                    QueryErrorKind::Syntax,
                    "Expected a term after negation",
                    span,
                ));
            }
            let inner = self.parse_unary()?;
            return Ok(QueryNode::Not(Box::new(inner)));
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Result<QueryNode, QueryError> {
        let Some(tok) = self.next() else {
            return Err(self.err(
                QueryErrorKind::Syntax,
                "Unexpected end of query",
                (0, 0),
            ));
        };
        match tok.kind {
            TokenKind::LParen => {
                if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::RParen)) {
                    let rp = self.next();
                    let end = rp.map(|t| t.span.1).unwrap_or(tok.span.1);
                    return Err(self.err(
                        QueryErrorKind::Syntax,
                        "Empty parentheses ()",
                        (tok.span.0, end),
                    ));
                }
                let inner = self.parse_or()?;
                match self.next() {
                    Some(Token {
                        kind: TokenKind::RParen,
                        ..
                    }) => Ok(inner),
                    Some(other) => Err(self.err(
                        QueryErrorKind::Syntax,
                        format!("Expected ')' but found {}", describe_tok(&other.kind)),
                        other.span,
                    )),
                    None => Err(self.err(
                        QueryErrorKind::Syntax,
                        "Unclosed parenthesis '('",
                        tok.span,
                    )),
                }
            }
            TokenKind::RParen => Err(self.err(
                QueryErrorKind::Syntax,
                "Unexpected ')'",
                tok.span,
            )),
            TokenKind::Or | TokenKind::And => Err(self.err(
                QueryErrorKind::Syntax,
                format!("Unexpected operator {}", describe_tok(&tok.kind)),
                tok.span,
            )),
            TokenKind::Minus | TokenKind::Not => Err(self.err(
                QueryErrorKind::Syntax,
                "Unexpected negation",
                tok.span,
            )),
            TokenKind::Regex {
                pattern,
                case_sensitive,
            } => {
                let spec = compile_regex(&pattern, case_sensitive, tok.span, self.caller_span)?;
                Ok(QueryNode::Pred(Predicate::Regex {
                    scope: FtsScope::All,
                    spec,
                }))
            }
            TokenKind::Phrase(s) | TokenKind::Word(s) => {
                if s.is_empty() {
                    Ok(QueryNode::All)
                } else {
                    Ok(QueryNode::Pred(Predicate::FtsText {
                        scope: FtsScope::All,
                        text: s,
                    }))
                }
            }
            TokenKind::KeyVal {
                key,
                key_span,
                value,
            } => self.parse_key_val(&key, key_span, value, tok.span),
        }
    }

    fn parse_key_val(
        &mut self,
        key: &str,
        key_span: (usize, usize),
        value: ValueTok,
        full_span: (usize, usize),
    ) -> Result<QueryNode, QueryError> {
        let key_lower = key.to_ascii_lowercase();
        let val_str = match &value {
            ValueTok::Plain(s) | ValueTok::Quoted(s) => Some(s.as_str()),
            ValueTok::Regex { .. } | ValueTok::Empty => None,
        };

        // Check known key first so unknown keys yield a clear UnknownKey error.
        let is_known = matches!(
            key_lower.as_str(),
            "host"
                | "path"
                | "method"
                | "m"
                | "status"
                | "s"
                | "req"
                | "res"
                | "resp"
                | "header"
                | "h"
                | "req.header"
                | "res.header"
                | "resp.header"
                | "mime"
                | "ext"
                | "size"
                | "len"
                | "time"
                | "ms"
                | "has"
                | "source"
                | "tool"
                | "row"
                | "id"
                | "tag"
                | "tags"
                | "comment"
                | "note"
                | "highlight"
                | "op"
                | "graphql"
                | "proto"
                | "protocol"
                | "preset"
                | "p"
                | "json"
        );
        if !is_known {
            return Err(self.err(
                QueryErrorKind::UnknownKey,
                format!("Unknown filter key \"{key}\""),
                key_span,
            ));
        }

        if matches!(value, ValueTok::Empty) {
            return Err(self.err(
                QueryErrorKind::Syntax,
                format!("Expected a value after \"{key}:\""),
                full_span,
            ));
        }

        match key_lower.as_str() {
            "preset" | "p" => {
                let name = val_str.unwrap_or("").trim();
                if name.is_empty() {
                    return Err(self.err(
                        QueryErrorKind::InvalidValue,
                        "Preset name cannot be empty",
                        full_span,
                    ));
                }
                self.expand_preset(name, full_span)
            }
            "host" => self.parse_text_or_csv(value, full_span, Predicate::Host),
            "path" => self.parse_path_match(value, full_span),
            "tag" | "tags" => Ok(QueryNode::Pred(Predicate::Tag(self.parse_text_match(value, full_span)?))),
            "comment" | "note" => Ok(QueryNode::Pred(Predicate::Comment(self.parse_text_match(value, full_span)?))),
            "highlight" => Ok(QueryNode::Pred(Predicate::Highlight(self.parse_text_match(value, full_span)?))),
            "op" | "graphql" => Ok(QueryNode::Pred(Predicate::Op(self.parse_text_match(value, full_span)?))),
            "proto" | "protocol" => Ok(QueryNode::Pred(Predicate::Proto(self.parse_text_match(value, full_span)?))),
            "req" => self.parse_scoped_message(FtsScope::Req, value, full_span),
            "res" | "resp" => self.parse_scoped_message(FtsScope::Res, value, full_span),
            "header" | "h" => self.parse_header(HeaderScope::Any, value, full_span),
            "req.header" => self.parse_header(HeaderScope::Req, value, full_span),
            "res.header" | "resp.header" => self.parse_header(HeaderScope::Res, value, full_span),
            "method" | "m" => {
                let items = self.parse_text_list(value, full_span, TextOp::Eq)?;
                if items.is_empty() {
                    return Err(self.err(QueryErrorKind::InvalidValue, "Expected a method name", full_span));
                }
                Ok(QueryNode::Pred(Predicate::Method(items)))
            }
            "source" | "tool" => {
                let items = split_csv(val_str.unwrap_or(""));
                if items.is_empty() {
                    return Err(self.err(QueryErrorKind::InvalidValue, "Expected a source/tool name", full_span));
                }
                Ok(QueryNode::Pred(Predicate::Source(items)))
            }
            "mime" => {
                let items = self.parse_text_list(value, full_span, TextOp::Contains)?;
                if items.is_empty() {
                    return Err(self.err(QueryErrorKind::InvalidValue, "Expected a MIME substring", full_span));
                }
                Ok(QueryNode::Pred(Predicate::Mime(items)))
            }
            "json" => self.parse_json(value, full_span),
            "ext" => {
                let items: Vec<String> = split_csv(val_str.unwrap_or(""))
                    .into_iter()
                    .map(|s| s.trim_start_matches('.').to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .collect();
                if items.is_empty() {
                    return Err(self.err(QueryErrorKind::InvalidValue, "Expected a file extension", full_span));
                }
                Ok(QueryNode::Pred(Predicate::Ext(items)))
            }
            "status" | "s" => {
                let raw = val_str.ok_or_else(|| {
                    self.err(QueryErrorKind::InvalidValue, "status: does not accept regex", full_span)
                })?;
                let atoms = parse_status_list(raw).map_err(|msg| {
                    self.err(QueryErrorKind::InvalidNumber, msg, full_span)
                })?;
                Ok(QueryNode::Pred(Predicate::Status(atoms)))
            }
            "size" | "len" => {
                let raw = val_str.ok_or_else(|| {
                    self.err(QueryErrorKind::InvalidValue, "size: does not accept regex", full_span)
                })?;
                let ops = parse_num_list(raw, parse_size_bytes).map_err(|msg| {
                    self.err(QueryErrorKind::InvalidNumber, msg, full_span)
                })?;
                Ok(QueryNode::Pred(Predicate::Size(ops)))
            }
            "time" | "ms" => {
                let raw = val_str.ok_or_else(|| {
                    self.err(QueryErrorKind::InvalidValue, "time: does not accept regex", full_span)
                })?;
                let ops = parse_num_list(raw, parse_duration_ms).map_err(|msg| {
                    self.err(QueryErrorKind::InvalidNumber, msg, full_span)
                })?;
                Ok(QueryNode::Pred(Predicate::Time(ops)))
            }
            "row" | "id" => {
                let raw = val_str.ok_or_else(|| {
                    self.err(QueryErrorKind::InvalidValue, "id: does not accept regex", full_span)
                })?;
                let ops = parse_num_list(raw, parse_plain_int).map_err(|msg| {
                    self.err(QueryErrorKind::InvalidNumber, msg, full_span)
                })?;
                Ok(QueryNode::Pred(Predicate::Id(ops)))
            }
            "has" => {
                let raw = val_str.ok_or_else(|| {
                    self.err(QueryErrorKind::InvalidValue, "has: does not accept regex", full_span)
                })?;
                let mut flags = Vec::new();
                for item in split_csv(raw) {
                    let Some(flag) = HasFlag::parse(&item) else {
                        return Err(self.err(
                            QueryErrorKind::InvalidValue,
                            format!(
                                "Unknown has: flag \"{item}\" (expected cookie, auth, body, json, graphql, highlight, comment, tag)"
                            ),
                            full_span,
                        ));
                    };
                    flags.push(flag);
                }
                if flags.is_empty() {
                    return Err(self.err(QueryErrorKind::InvalidValue, "Expected a flag name after has:", full_span));
                }
                Ok(QueryNode::Pred(Predicate::Has(flags)))
            }
            _ => Err(self.err(
                QueryErrorKind::UnknownKey,
                format!("Unknown filter key \"{key}\""),
                key_span,
            )),
        }
    }

    fn expand_preset(&mut self, name: &str, span: (usize, usize)) -> Result<QueryNode, QueryError> {
        let lower = name.to_ascii_lowercase();
        if let Some(pos) = self.preset_stack.iter().position(|s| s == &lower) {
            let mut chain: Vec<&str> = self.preset_stack[pos..].iter().map(String::as_str).collect();
            chain.push(name);
            return Err(self.err(
                QueryErrorKind::PresetCycle,
                format!("Circular preset: {}", chain.join(" -> ")),
                span,
            ));
        }
        if self.preset_stack.len() >= MAX_PRESET_DEPTH {
            return Err(self.err(
                QueryErrorKind::PresetDepthExceeded,
                format!("Preset nesting depth exceeds {MAX_PRESET_DEPTH}"),
                span,
            ));
        }
        let Some(preset) = resolve_preset(name, self.project_presets, self.global_presets) else {
            return Err(self.err(
                QueryErrorKind::UnknownPreset,
                format!("Unknown preset \"{name}\""),
                span,
            ));
        };
        let effective_span = self.caller_span.unwrap_or(span);
        self.preset_stack.push(lower);
        let res = parse_inner(
            &preset.query,
            self.project_presets,
            self.global_presets,
            self.preset_stack,
            Some(effective_span),
        );
        self.preset_stack.pop();
        res
    }

    fn parse_text_or_csv(
        &self,
        value: ValueTok,
        span: (usize, usize),
        wrap: fn(TextMatch) -> Predicate,
    ) -> Result<QueryNode, QueryError> {
        if let ValueTok::Plain(ref s) = value {
            if s.contains(',') {
                let items = split_csv(s);
                if items.is_empty() {
                    return Err(self.err(QueryErrorKind::InvalidValue, "Expected a value", span));
                }
                let mut iter = items.into_iter().map(|item| {
                    let tm = self.parse_text_match(ValueTok::Plain(item), span)?;
                    Ok(QueryNode::Pred(wrap(tm)))
                });
                let mut acc = iter.next().transpose()?.unwrap_or(QueryNode::All);
                for next in iter {
                    acc = QueryNode::Or(Box::new(acc), Box::new(next?));
                }
                return Ok(acc);
            }
        }
        Ok(QueryNode::Pred(wrap(self.parse_text_match(value, span)?)))
    }

    fn parse_path_match(
        &self,
        value: ValueTok,
        span: (usize, usize),
    ) -> Result<QueryNode, QueryError> {
        // For `path:/v1/` with no regex metacharacters, treat `/.../` as a literal path
        // substring so `/v1/` matches `/v1/` rather than matching `v1` anywhere in the path.
        if let ValueTok::Regex {
            ref pattern,
            case_sensitive: false,
        } = value
        {
            if pattern
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '/'))
            {
                return Ok(QueryNode::Pred(Predicate::Path(TextMatch::Pattern(
                    TextOp::Contains,
                    format!("/{pattern}/"),
                ))));
            }
        }
        self.parse_text_or_csv(value, span, Predicate::Path)
    }

    fn parse_text_match(&self, value: ValueTok, span: (usize, usize)) -> Result<TextMatch, QueryError> {
        self.parse_text_match_default(value, span, TextOp::Contains)
    }

    fn parse_text_match_default(
        &self,
        value: ValueTok,
        span: (usize, usize),
        default_op: TextOp,
    ) -> Result<TextMatch, QueryError> {
        match value {
            ValueTok::Regex {
                pattern,
                case_sensitive,
            } => Ok(TextMatch::Regex(compile_regex(
                &pattern,
                case_sensitive,
                span,
                self.caller_span,
            )?)),
            ValueTok::Quoted(s) => Ok(TextMatch::Pattern(default_op, s)),
            ValueTok::Plain(s) => Ok(parse_plain_text_match(&s, default_op)),
            ValueTok::Empty => Err(self.err(QueryErrorKind::Syntax, "Expected a value", span)),
        }
    }

    fn parse_text_list(
        &self,
        value: ValueTok,
        span: (usize, usize),
        default_op: TextOp,
    ) -> Result<Vec<TextMatch>, QueryError> {
        match value {
            ValueTok::Regex { .. } | ValueTok::Quoted(_) => {
                Ok(vec![self.parse_text_match_default(value, span, default_op)?])
            }
            ValueTok::Plain(s) => Ok(split_csv(&s)
                .into_iter()
                .map(|item| parse_plain_text_match(&item, default_op))
                .collect()),
            ValueTok::Empty => Err(self.err(QueryErrorKind::Syntax, "Expected a value", span)),
        }
    }

    fn parse_json(&self, value: ValueTok, span: (usize, usize)) -> Result<QueryNode, QueryError> {
        let raw = match value {
            ValueTok::Plain(s) | ValueTok::Quoted(s) => s,
            ValueTok::Regex { .. } => {
                return Err(self.err(
                    QueryErrorKind::InvalidValue,
                    "json: expects path, path=value, path:=value, or path!=value",
                    span,
                ));
            }
            ValueTok::Empty => {
                return Err(self.err(QueryErrorKind::Syntax, "Expected a JSON path", span));
            }
        };
        let (path_str, op, val) = if let Some((p, v)) = raw.split_once("!=") {
            (p, JsonOp::Ne, Some(v.to_string()))
        } else if let Some((p, v)) = raw.split_once(":=") {
            (p, JsonOp::Eq, Some(v.to_string()))
        } else if let Some((p, v)) = raw.split_once('=') {
            (p, JsonOp::Eq, Some(v.to_string()))
        } else {
            (raw.as_str(), JsonOp::Exists, None)
        };
        let path = parse_json_path(path_str)
            .map_err(|msg| self.err(QueryErrorKind::InvalidValue, msg, span))?;
        Ok(QueryNode::Pred(Predicate::Json(JsonSpec {
            path,
            op,
            value: val,
        })))
    }

    fn parse_scoped_message(
        &self,
        scope: FtsScope,
        value: ValueTok,
        span: (usize, usize),
    ) -> Result<QueryNode, QueryError> {
        match value {
            ValueTok::Regex {
                pattern,
                case_sensitive,
            } => Ok(QueryNode::Pred(Predicate::Regex {
                scope,
                spec: compile_regex(&pattern, case_sensitive, span, self.caller_span)?,
            })),
            ValueTok::Plain(s) | ValueTok::Quoted(s) => {
                if s.is_empty() {
                    Ok(QueryNode::All)
                } else {
                    Ok(QueryNode::Pred(Predicate::FtsText { scope, text: s }))
                }
            }
            ValueTok::Empty => Err(self.err(QueryErrorKind::Syntax, "Expected a value", span)),
        }
    }

    fn parse_header(
        &self,
        scope: HeaderScope,
        value: ValueTok,
        span: (usize, usize),
    ) -> Result<QueryNode, QueryError> {
        let raw = match value {
            ValueTok::Plain(s) | ValueTok::Quoted(s) => s,
            ValueTok::Regex { .. } => {
                return Err(self.err(
                    QueryErrorKind::InvalidValue,
                    "header: expects name or name=value",
                    span,
                ));
            }
            ValueTok::Empty => {
                return Err(self.err(QueryErrorKind::Syntax, "Expected a header name", span));
            }
        };
        let (name_raw, val_match) = if let Some((n, v)) = raw.split_once(":=") {
            (n.trim(), Some(TextMatch::Pattern(TextOp::Eq, v.to_string())))
        } else if let Some((n, v)) = raw.split_once(":~") {
            (n.trim(), Some(TextMatch::Pattern(TextOp::Contains, v.to_string())))
        } else if let Some((n, v)) = raw.split_once('=') {
            (n.trim(), Some(parse_plain_text_match(v, TextOp::Contains)))
        } else {
            (raw.trim(), None)
        };
        if name_raw.is_empty() {
            return Err(self.err(
                QueryErrorKind::InvalidValue,
                "Header name cannot be empty",
                span,
            ));
        }
        let name = parse_plain_text_match(name_raw, TextOp::Eq);
        Ok(QueryNode::Pred(Predicate::Header(HeaderSpec {
            scope,
            name,
            value: val_match,
        })))
    }
}

fn compile_regex(
    pattern: &str,
    case_sensitive: bool,
    span: (usize, usize),
    caller_span: Option<(usize, usize)>,
) -> Result<RegexSpec, QueryError> {
    let compiled = regex::RegexBuilder::new(pattern)
        .case_insensitive(!case_sensitive)
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .map_err(|e| QueryError {
            kind: QueryErrorKind::InvalidRegex,
            message: format!("Invalid regex /{pattern}/: {e}"),
            span: caller_span.unwrap_or(span),
        })?;
    Ok(RegexSpec {
        pattern: pattern.to_string(),
        case_sensitive,
        compiled: Arc::new(compiled),
    })
}

fn describe_tok(kind: &TokenKind) -> String {
    match kind {
        TokenKind::LParen => "'('".into(),
        TokenKind::RParen => "')'".into(),
        TokenKind::Minus => "'-'".into(),
        TokenKind::Or => "OR".into(),
        TokenKind::And => "AND".into(),
        TokenKind::Not => "NOT".into(),
        TokenKind::KeyVal { key, .. } => format!("{key}:"),
        TokenKind::Regex { pattern, .. } => format!("/{pattern}/"),
        TokenKind::Phrase(s) => format!("\"{s}\""),
        TokenKind::Word(s) => format!("\"{s}\""),
    }
}

fn parse_plain_text_match(s: &str, default_op: TextOp) -> TextMatch {
    if let Some(rest) = s.strip_prefix('=') {
        TextMatch::Pattern(TextOp::Eq, rest.to_string())
    } else if let Some(rest) = s.strip_prefix('~') {
        TextMatch::Pattern(TextOp::Contains, rest.to_string())
    } else if let Some(rest) = s.strip_prefix('^') {
        TextMatch::Pattern(TextOp::Prefix, rest.to_string())
    } else if let Some(rest) = s.strip_prefix('$') {
        TextMatch::Pattern(TextOp::Suffix, rest.to_string())
    } else if s.contains('*') || s.contains('?') {
        TextMatch::Pattern(TextOp::Glob, s.to_string())
    } else {
        TextMatch::Pattern(default_op, s.to_string())
    }
}

fn parse_json_path(raw: &str) -> Result<Vec<JsonSegment>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("JSON path cannot be empty".into());
    }
    let mut segs = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = trimmed.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        match chars[i] {
            '.' => {
                if !cur.is_empty() {
                    segs.push(JsonSegment::Key(std::mem::take(&mut cur)));
                }
                i += 1;
            }
            '[' => {
                if !cur.is_empty() {
                    segs.push(JsonSegment::Key(std::mem::take(&mut cur)));
                }
                i += 1;
                let start = i;
                while i < chars.len() && chars[i] != ']' {
                    i += 1;
                }
                if i >= chars.len() {
                    return Err(format!("Unclosed '[' in JSON path \"{trimmed}\""));
                }
                let inner: String = chars[start..i].iter().collect();
                let idx = inner
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| format!("Invalid array index \"{inner}\" in JSON path \"{trimmed}\""))?;
                segs.push(JsonSegment::Index(idx));
                i += 1;
            }
            ch => {
                cur.push(ch);
                i += 1;
            }
        }
    }
    if !cur.is_empty() {
        segs.push(JsonSegment::Key(cur));
    }
    if segs.is_empty() {
        return Err(format!("Invalid JSON path \"{trimmed}\""));
    }
    Ok(segs)
}

fn split_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn parse_status_list(raw: &str) -> Result<Vec<StatusAtom>, String> {
    let mut out = Vec::new();
    for item in split_csv(raw) {
        if let Some((lo_s, hi_s)) = item.split_once("..") {
            let lo = parse_status_code(lo_s)?;
            let hi = parse_status_code(hi_s)?;
            out.push(StatusAtom::Cmp(NumOp::Range(i64::from(lo), i64::from(hi))));
        } else if let Some(rest) = item.strip_prefix(">=") {
            out.push(StatusAtom::Cmp(NumOp::Ge(i64::from(parse_status_code(rest)?))));
        } else if let Some(rest) = item.strip_prefix("<=") {
            out.push(StatusAtom::Cmp(NumOp::Le(i64::from(parse_status_code(rest)?))));
        } else if let Some(rest) = item.strip_prefix('>') {
            out.push(StatusAtom::Cmp(NumOp::Gt(i64::from(parse_status_code(rest)?))));
        } else if let Some(rest) = item.strip_prefix('<') {
            out.push(StatusAtom::Cmp(NumOp::Lt(i64::from(parse_status_code(rest)?))));
        } else if let Some(rest) = item.strip_prefix('=') {
            out.push(StatusAtom::Code(parse_status_code(rest)?));
        } else if item.len() == 3
            && item.as_bytes()[0].is_ascii_digit()
            && item[1..].eq_ignore_ascii_case("xx")
        {
            out.push(StatusAtom::Class(u16::from(item.as_bytes()[0] - b'0')));
        } else {
            out.push(StatusAtom::Code(parse_status_code(&item)?));
        }
    }
    if out.is_empty() {
        return Err("Expected a status code, class (e.g. 4xx), or range".into());
    }
    Ok(out)
}

fn parse_status_code(raw: &str) -> Result<u16, String> {
    let t = raw.trim();
    t.parse::<u16>()
        .map_err(|_| format!("Invalid status code \"{t}\""))
}

fn parse_num_list(raw: &str, parse_one: fn(&str) -> Result<i64, String>) -> Result<Vec<NumOp>, String> {
    let mut out = Vec::new();
    for item in split_csv(raw) {
        if let Some((lo_s, hi_s)) = item.split_once("..") {
            let lo = parse_one(lo_s)?;
            let hi = parse_one(hi_s)?;
            out.push(NumOp::Range(lo, hi));
        } else if let Some(rest) = item.strip_prefix(">=") {
            out.push(NumOp::Ge(parse_one(rest)?));
        } else if let Some(rest) = item.strip_prefix("<=") {
            out.push(NumOp::Le(parse_one(rest)?));
        } else if let Some(rest) = item.strip_prefix('>') {
            out.push(NumOp::Gt(parse_one(rest)?));
        } else if let Some(rest) = item.strip_prefix('<') {
            out.push(NumOp::Lt(parse_one(rest)?));
        } else if let Some(rest) = item.strip_prefix('=') {
            out.push(NumOp::Eq(parse_one(rest)?));
        } else {
            out.push(NumOp::Eq(parse_one(&item)?));
        }
    }
    if out.is_empty() {
        return Err("Expected a numeric value or range".into());
    }
    Ok(out)
}

fn parse_plain_int(raw: &str) -> Result<i64, String> {
    let t = raw.trim();
    t.parse::<i64>()
        .map_err(|_| format!("Invalid number \"{t}\""))
}

fn parse_scaled_value(raw: &str, num_str: &str, scale: f64) -> Result<i64, String> {
    let n: f64 = num_str
        .trim()
        .parse()
        .map_err(|_| format!("Invalid number \"{raw}\""))?;
    if !n.is_finite() || n < 0.0 {
        return Err(format!("Invalid number \"{raw}\""));
    }
    let val = n * scale;
    if val > i64::MAX as f64 {
        return Err(format!("Value \"{raw}\" is too large"));
    }
    Ok(val.round() as i64)
}

fn parse_size_bytes(raw: &str) -> Result<i64, String> {
    let t = raw.trim();
    let lower = t.to_ascii_lowercase();
    if let Some(n) = lower.strip_suffix("mib") {
        parse_scaled_value(t, n, (1024 * 1024) as f64)
    } else if let Some(n) = lower.strip_suffix("mb") {
        parse_scaled_value(t, n, (1024 * 1024) as f64)
    } else if let Some(n) = lower.strip_suffix("kib") {
        parse_scaled_value(t, n, 1024.0)
    } else if let Some(n) = lower.strip_suffix("kb") {
        parse_scaled_value(t, n, 1024.0)
    } else if let Some(n) = lower.strip_suffix('b') {
        parse_scaled_value(t, n, 1.0)
    } else {
        parse_scaled_value(t, t, 1.0)
    }
}

fn parse_duration_ms(raw: &str) -> Result<i64, String> {
    let t = raw.trim();
    let lower = t.to_ascii_lowercase();
    if let Some(n) = lower.strip_suffix("ms") {
        parse_scaled_value(t, n, 1.0)
    } else if let Some(n) = lower.strip_suffix('s') {
        parse_scaled_value(t, n, 1000.0)
    } else {
        parse_scaled_value(t, t, 1.0)
    }
}
