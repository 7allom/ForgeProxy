//! Traffic filter expressions: a small language for picking out recorded exchanges, as typed
//! into the history filter bar.
//!
//! ```text
//! method == POST and status >= 400
//! host contains api and not path ends .js
//! (tool == Repeater or tool == Intruder) and status == 5xx
//! resp.header("Set-Cookie") and not resp.header("Set-Cookie") contains secure
//! req.body matches "token=[a-f0-9]{32}"
//! ```
//!
//! An expression is conditions joined by `and`, `or` and `not`, grouped with parentheses.
//! A condition is a field, a comparison and a value:
//!
//! * fields of the row: `id`, `tool`, `method`, `host`, `path`, `url`, `status`, `length`,
//!   `mime`, `operation` (a GraphQL operation), `elapsed` (milliseconds);
//! * fields of the messages: `req`, `resp` (the whole message), `req.body`, `resp.body`, and
//!   `req.header("Name")`, `resp.header("Name")` (a header's value). A header on its own, with
//!   no comparison, asks whether the message has it at all.
//!
//! Comparisons: `==`, `!=`, `contains`, `starts`, `ends`, `matches` (a regular expression),
//! and for numbers `<`, `<=`, `>`, `>=`. Text compares without regard to case. `status`
//! also takes a class: `status == 4xx`. A value is a word, or text in double quotes (with `\"`
//! and `\\` inside).
//!
//! Fields of the row are in memory and are checked as the table is filtered; an expression that
//! reads the messages is checked against the store on a worker (see [`Expr::needs_messages`]).

use crate::http::{EntryRow, HttpEntry};
use std::sync::Arc;

#[derive(Clone, Debug, PartialEq)]
pub enum Expr {
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    Cond(Cond),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Cond {
    field: Field,
    /// `None` for a header on its own: is it there?
    test: Option<(Op, Value)>,
}

#[derive(Clone, Debug, PartialEq)]
enum Field {
    Id,
    Tool,
    Method,
    Host,
    Path,
    Url,
    Status,
    Length,
    Mime,
    Operation,
    Protocol,
    Elapsed,
    Highlight,
    Comment,
    Tag,
    Request,
    Response,
    RequestBody,
    ResponseBody,
    RequestHeader(String),
    ResponseHeader(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Eq,
    Ne,
    Contains,
    Starts,
    Ends,
    Matches,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Clone, Debug)]
enum Value {
    Text(String),
    /// A value written as a number, kept as typed too for comparing as text.
    Number(i64, String),
    /// `4xx`: the status class 4.
    StatusClass(u16, String),
    Regex(Arc<regex::Regex>, String),
}

impl PartialEq for Value {
    fn eq(&self, other: &Self) -> bool {
        self.text() == other.text()
    }
}

impl Value {
    fn text(&self) -> &str {
        match self {
            Value::Text(t) | Value::Number(_, t) | Value::StatusClass(_, t) | Value::Regex(_, t) => t,
        }
    }
}

impl Field {
    fn is_message(&self) -> bool {
        matches!(self, Field::Request | Field::Response | Field::RequestBody | Field::ResponseBody | Field::RequestHeader(_) | Field::ResponseHeader(_))
    }

    fn is_number(&self) -> bool {
        matches!(self, Field::Id | Field::Status | Field::Length | Field::Elapsed)
    }
}

// ---- parsing -----------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Word(String),
    Quoted(String),
    Op(&'static str),
    Open,
    Close,
}

fn tokens(src: &str) -> Result<Vec<Tok>, String> {
    let mut out = Vec::new();
    let chars: Vec<char> = src.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
        } else if c == '(' {
            out.push(Tok::Open);
            i += 1;
        } else if c == ')' {
            out.push(Tok::Close);
            i += 1;
        } else if c == '"' {
            let mut s = String::new();
            i += 1;
            loop {
                match chars.get(i) {
                    None => return Err("A quoted value is not closed with \"".into()),
                    Some('"') => {
                        i += 1;
                        break;
                    }
                    Some('\\') if matches!(chars.get(i + 1), Some('"') | Some('\\')) => {
                        s.push(chars[i + 1]);
                        i += 2;
                    }
                    Some(&ch) => {
                        s.push(ch);
                        i += 1;
                    }
                }
            }
            out.push(Tok::Quoted(s));
        } else if let Some(op) = ["==", "!=", "<=", ">=", "<", ">"].into_iter().find(|op| chars[i..].starts_with(&op.chars().collect::<Vec<_>>())) {
            out.push(Tok::Op(op));
            i += op.len();
        } else {
            let start = i;
            // a word runs to a space, a bracket, a quote or a comparison; a lone = or ! (as in
            // token=abc) is part of the word, == and != are not
            let ends_word = |at: usize| {
                let c = chars[at];
                c.is_whitespace() || matches!(c, '(' | ')' | '"' | '<' | '>') || (matches!(c, '=' | '!') && chars.get(at + 1) == Some(&'='))
            };
            while i < chars.len() && !ends_word(i) {
                i += 1;
            }
            if start == i {
                return Err(format!("Unexpected \"{c}\""));
            }
            out.push(Tok::Word(chars[start..i].iter().collect()));
        }
    }
    Ok(out)
}

struct Parser {
    toks: Vec<Tok>,
    at: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.at)
    }

    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.at).cloned();
        self.at += 1;
        t
    }

    fn keyword(&self, kw: &str) -> bool {
        matches!(self.peek(), Some(Tok::Word(w)) if w.eq_ignore_ascii_case(kw))
    }

    fn or(&mut self) -> Result<Expr, String> {
        let mut left = self.and()?;
        while self.keyword("or") {
            self.at += 1;
            left = Expr::Or(Box::new(left), Box::new(self.and()?));
        }
        Ok(left)
    }

    fn and(&mut self) -> Result<Expr, String> {
        let mut left = self.unary()?;
        while self.keyword("and") {
            self.at += 1;
            left = Expr::And(Box::new(left), Box::new(self.unary()?));
        }
        Ok(left)
    }

    fn unary(&mut self) -> Result<Expr, String> {
        if self.keyword("not") {
            self.at += 1;
            return Ok(Expr::Not(Box::new(self.unary()?)));
        }
        if self.peek() == Some(&Tok::Open) {
            self.at += 1;
            let inner = self.or()?;
            if self.next() != Some(Tok::Close) {
                return Err("A ( is not closed with )".into());
            }
            return Ok(inner);
        }
        self.cond().map(Expr::Cond)
    }

    fn field(&mut self) -> Result<Field, String> {
        let name = match self.next() {
            Some(Tok::Word(w)) => w.to_ascii_lowercase(),
            Some(Tok::Close) => return Err("Unexpected )".into()),
            Some(other) => return Err(format!("Expected a field, found {}", describe(&other))),
            None => return Err("Expected a field at the end".into()),
        };
        // req.header("Name") / resp.header("Name")
        if name == "req.header" || name == "resp.header" {
            if self.next() != Some(Tok::Open) {
                return Err(format!("{name} takes a header name: {name}(\"Name\")"));
            }
            let header = match self.next() {
                Some(Tok::Quoted(s)) | Some(Tok::Word(s)) => s,
                _ => return Err(format!("{name} takes a header name: {name}(\"Name\")")),
            };
            if self.next() != Some(Tok::Close) {
                return Err(format!("{name}(\"Name\") is not closed with )"));
            }
            return Ok(if name == "req.header" { Field::RequestHeader(header) } else { Field::ResponseHeader(header) });
        }
        Ok(match name.as_str() {
            "id" => Field::Id,
            "tool" => Field::Tool,
            "method" => Field::Method,
            "host" => Field::Host,
            "path" => Field::Path,
            "url" => Field::Url,
            "status" => Field::Status,
            "length" => Field::Length,
            "mime" => Field::Mime,
            "operation" => Field::Operation,
            "protocol" | "proto" => Field::Protocol,
            "elapsed" => Field::Elapsed,
            "highlight" => Field::Highlight,
            "comment" | "note" => Field::Comment,
            "tag" | "tags" => Field::Tag,
            "req" | "request" => Field::Request,
            "resp" | "response" => Field::Response,
            "req.body" => Field::RequestBody,
            "resp.body" => Field::ResponseBody,
            other => return Err(format!("Unknown field \"{other}\". Fields: id, tool, method, host, path, url, status, length, mime, operation, elapsed, highlight, comment, tag, req, resp, req.body, resp.body, req.header(\"Name\"), resp.header(\"Name\")")),
        })
    }

    fn cond(&mut self) -> Result<Cond, String> {
        let field = self.field()?;
        let op = match self.peek() {
            Some(Tok::Op(o)) => Some(match *o {
                "==" => Op::Eq,
                "!=" => Op::Ne,
                "<" => Op::Lt,
                "<=" => Op::Le,
                ">" => Op::Gt,
                _ => Op::Ge,
            }),
            Some(Tok::Word(w)) => match w.to_ascii_lowercase().as_str() {
                "contains" => Some(Op::Contains),
                "starts" => Some(Op::Starts),
                "ends" => Some(Op::Ends),
                "matches" => Some(Op::Matches),
                _ => None,
            },
            _ => None,
        };
        let Some(op) = op else {
            // a header or annotation field on its own: is it present?
            return match field {
                Field::RequestHeader(_) | Field::ResponseHeader(_) | Field::Highlight | Field::Comment | Field::Tag => {
                    Ok(Cond { field, test: None })
                }
                _ => Err(format!("Expected a comparison after {}: ==, !=, contains, starts, ends, matches, <, <=, >, >=", field_name(&field))),
            };
        };
        self.at += 1;
        let text = match self.next() {
            Some(Tok::Word(w)) => w,
            Some(Tok::Quoted(q)) => q,
            _ => return Err(format!("Expected a value after {}", op_name(op))),
        };
        if matches!(op, Op::Lt | Op::Le | Op::Gt | Op::Ge) && !field.is_number() {
            return Err(format!("{} compares as text: use ==, contains, starts, ends or matches", field_name(&field)));
        }
        let value = if op == Op::Matches {
            let re = regex::RegexBuilder::new(&text).case_insensitive(true).size_limit(1 << 20).build().map_err(|e| format!("Not a valid regular expression: {e}"))?;
            Value::Regex(Arc::new(re), text)
        } else if field == Field::Status && text.len() == 3 && text[1..].eq_ignore_ascii_case("xx") && text.as_bytes()[0].is_ascii_digit() {
            Value::StatusClass(u16::from(text.as_bytes()[0] - b'0'), text)
        } else if let Ok(n) = text.parse::<i64>() {
            Value::Number(n, text)
        } else if field.is_number() && !matches!(op, Op::Contains | Op::Starts | Op::Ends) {
            return Err(format!("{} takes a number, not \"{text}\"", field_name(&field)));
        } else {
            Value::Text(text)
        };
        Ok(Cond { field, test: Some((op, value)) })
    }
}

fn describe(t: &Tok) -> String {
    match t {
        Tok::Word(w) => format!("\"{w}\""),
        Tok::Quoted(q) => format!("\"{q}\""),
        Tok::Op(o) => o.to_string(),
        Tok::Open => "(".into(),
        Tok::Close => ")".into(),
    }
}

fn field_name(f: &Field) -> String {
    match f {
        Field::RequestHeader(h) => format!("req.header(\"{h}\")"),
        Field::ResponseHeader(h) => format!("resp.header(\"{h}\")"),
        other => format!("{other:?}").to_ascii_lowercase(),
    }
}

fn op_name(op: Op) -> &'static str {
    match op {
        Op::Eq => "==",
        Op::Ne => "!=",
        Op::Contains => "contains",
        Op::Starts => "starts",
        Op::Ends => "ends",
        Op::Matches => "matches",
        Op::Lt => "<",
        Op::Le => "<=",
        Op::Gt => ">",
        Op::Ge => ">=",
    }
}

impl Expr {
    /// Read an expression, or say what is wrong with it.
    pub fn parse(src: &str) -> Result<Expr, String> {
        let toks = tokens(src)?;
        if toks.is_empty() {
            return Err("The expression is empty".into());
        }
        let mut p = Parser { toks, at: 0 };
        let e = p.or()?;
        match p.peek() {
            None => Ok(e),
            Some(t) => Err(format!("Unexpected {} (join conditions with and / or)", describe(t))),
        }
    }

    /// Whether it reads a request or a response, which are on disk: such an expression is
    /// checked by a worker over the store rather than row by row as the table is drawn.
    pub fn needs_messages(&self) -> bool {
        match self {
            Expr::And(a, b) | Expr::Or(a, b) => a.needs_messages() || b.needs_messages(),
            Expr::Not(e) => e.needs_messages(),
            Expr::Cond(c) => c.field.is_message(),
        }
    }

    /// Check a row. Only for an expression that doesn't need the messages: a condition on a
    /// message is false here.
    pub fn matches_row(&self, row: &EntryRow) -> bool {
        self.eval(row, None)
    }

    /// Check an entry, messages and all.
    pub fn matches(&self, e: &HttpEntry) -> bool {
        self.eval(&e.row, Some(e))
    }

    fn eval(&self, row: &EntryRow, full: Option<&HttpEntry>) -> bool {
        match self {
            Expr::And(a, b) => a.eval(row, full) && b.eval(row, full),
            Expr::Or(a, b) => a.eval(row, full) || b.eval(row, full),
            Expr::Not(e) => !e.eval(row, full),
            Expr::Cond(c) => c.eval(row, full),
        }
    }
}

impl Cond {
    fn eval(&self, row: &EntryRow, full: Option<&HttpEntry>) -> bool {
        if self.field == Field::Tag {
            let Some((op, value)) = &self.test else {
                return !row.tags.is_empty();
            };
            let matches_one = |t: &str| match (op, value) {
                (Op::Matches, Value::Regex(re, _)) => re.is_match(t),
                (Op::Eq | Op::Ne, v) => t.eq_ignore_ascii_case(v.text()),
                (Op::Contains, v) => contains_ignore_case(t, v.text()),
                (Op::Starts, v) => {
                    let want = v.text();
                    t.len() >= want.len() && t.is_char_boundary(want.len()) && t[..want.len()].eq_ignore_ascii_case(want)
                }
                (Op::Ends, v) => {
                    let want = v.text();
                    t.len() >= want.len() && t.is_char_boundary(t.len() - want.len()) && t[t.len() - want.len()..].eq_ignore_ascii_case(want)
                }
                _ => false,
            };
            return if *op == Op::Ne {
                !row.tags.iter().any(|t| matches_one(t))
            } else {
                row.tags.iter().any(|t| matches_one(t))
            };
        }
        let number = match self.field {
            Field::Id => Some(row.id as i64),
            Field::Status => row.status_code().map(i64::from),
            Field::Length => Some(row.length as i64),
            Field::Elapsed => Some(row.elapsed_ms as i64),
            _ => None,
        };
        let text: Option<std::borrow::Cow<str>> = match &self.field {
            Field::Tool => Some(row.tool.as_str().into()),
            Field::Method => Some(row.method.as_str().into()),
            Field::Host => Some(row.host.as_str().into()),
            Field::Path => Some(row.path.as_str().into()),
            Field::Url => Some(crate::http::entry_url(row).into()),
            Field::Mime => Some(row.mime.as_str().into()),
            Field::Operation => Some(row.graphql.as_str().into()),
            Field::Protocol => Some(row.protocol_label().into()),
            Field::Highlight => Some(row.highlight_name().into()),
            Field::Comment => Some(row.comment.as_str().into()),
            Field::Tag => None,
            Field::Id | Field::Status | Field::Length | Field::Elapsed => number.map(|n| n.to_string().into()),
            Field::Request => full.map(|e| e.request.text()),
            Field::Response => full.map(|e| e.response.text()),
            Field::RequestBody => full.map(|e| body_of(&e.request.text()).to_string().into()),
            Field::ResponseBody => full.map(|e| body_of(&e.response.text()).to_string().into()),
            Field::RequestHeader(name) => full.and_then(|e| header_of(&e.request.text(), name)).map(Into::into),
            Field::ResponseHeader(name) => full.and_then(|e| header_of(&e.response.text(), name)).map(Into::into),
        };
        let Some((op, value)) = &self.test else {
            return match self.field {
                Field::Highlight => row.highlight.is_some(),
                Field::Comment => !row.comment.trim().is_empty(),
                _ => text.is_some(),
            };
        };
        // a field with nothing in it (no status, no such header, messages not to hand) only
        // satisfies "is not"
        let Some(text) = text else { return *op == Op::Ne };
        match (op, value) {
            (Op::Eq | Op::Ne, Value::StatusClass(class, _)) => {
                let is = number.is_some_and(|n| n / 100 == i64::from(*class));
                is == (*op == Op::Eq)
            }
            (Op::Eq | Op::Ne | Op::Lt | Op::Le | Op::Gt | Op::Ge, Value::Number(n, _)) if number.is_some() => {
                let have = number.unwrap_or_default();
                match op {
                    Op::Eq => have == *n,
                    Op::Ne => have != *n,
                    Op::Lt => have < *n,
                    Op::Le => have <= *n,
                    Op::Gt => have > *n,
                    _ => have >= *n,
                }
            }
            (Op::Matches, Value::Regex(re, _)) => re.is_match(&text),
            (op, value) => {
                let (have, want) = (text.as_ref(), value.text());
                match op {
                    Op::Eq => have.eq_ignore_ascii_case(want),
                    Op::Ne => !have.eq_ignore_ascii_case(want),
                    Op::Contains => contains_ignore_case(have, want),
                    Op::Starts => have.len() >= want.len() && have.is_char_boundary(want.len()) && have[..want.len()].eq_ignore_ascii_case(want),
                    Op::Ends => have.len() >= want.len() && have.is_char_boundary(have.len() - want.len()) && have[have.len() - want.len()..].eq_ignore_ascii_case(want),
                    _ => false,
                }
            }
        }
    }
}

fn contains_ignore_case(hay: &str, needle: &str) -> bool {
    let n = needle.as_bytes();
    n.is_empty() || hay.as_bytes().windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

/// What follows the head of a message (empty when it has no body).
fn body_of(message: &str) -> &str {
    crate::http::split_head_body(message).1
}

/// The value of the first header called `name` in a message's head (`None` when it has none).
fn header_of(message: &str, name: &str) -> Option<String> {
    let (head, _) = crate::http::split_head_body(message);
    head.lines().skip(1).find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name.trim()).then(|| v.trim().to_string())
    })
}

/// A parsed expression, from a small cache: the table checks every row against the same text,
/// and parsing it once per row would be waste.
pub fn compiled(src: &str) -> Result<Arc<Expr>, String> {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    type ExprCache = HashMap<String, Result<Arc<Expr>, String>>;
    static CACHE: OnceLock<Mutex<ExprCache>> = OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    let mut c = cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(hit) = c.get(src) {
        return hit.clone();
    }
    if c.len() > 64 {
        c.clear();
    }
    let parsed = Expr::parse(src).map(Arc::new);
    c.insert(src.to_string(), parsed.clone());
    parsed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::{assert_table, HttpFixture};

    fn entries() -> Vec<HttpEntry> {
        let mut login = HttpFixture::post("api.example.com", "/v1/login", "user=alice&token=abc123")
            .with_tls(true)
            .with_header("Authorization", "Bearer secret-jwt")
            .with_response("201 Created", "{\"id\":10}")
            .into_history_entry(1, "Proxy");
        login.length = 9;
        login.elapsed_ms = 340;
        let mut logo = HttpFixture::get("cdn.example.com", "/assets/logo.PNG?v=1").with_tls(true).with_response("200 OK", "png").into_history_entry(2, "Repeater");
        logo.mime = "image/png".into();
        let mut missing = HttpFixture::get("api.example.com", "/a/data.json").with_response("404 Not Found", "{\"error\":\"missing\"}").into_history_entry(3, "Intruder");
        missing.graphql = "query Me".into();
        let mut failed = HttpFixture::get("down.example.com", "/").into_history_entry(4, "Proxy");
        failed.status = crate::http::CONNECTION_FAILED.into();
        vec![login, logo, missing, failed]
    }

    /// Each expression against the same four entries, and which of them it keeps.
    #[test]
    fn expressions_matrix() {
        let all = entries();
        let cases: Vec<(&str, Vec<usize>)> = vec![
            ("method == POST", vec![1]),
            ("method == post", vec![1]),
            ("method != GET", vec![1]),
            ("host contains API", vec![1, 3]),
            ("host starts cdn. or host ends down.example.com", vec![2, 4]),
            ("path ends .png", vec![]),
            ("url contains .png", vec![2]),
            ("status == 404", vec![3]),
            ("status >= 200 and status < 300", vec![1, 2]),
            ("status == 4xx", vec![3]),
            ("status == 2xx and not tool == Repeater", vec![1]),
            ("status != 2xx", vec![3, 4]),
            ("tool == Proxy and (status == 2xx or status != 200)", vec![1, 4]),
            ("length > 5 and elapsed >= 300", vec![1]),
            ("id <= 2", vec![1, 2]),
            ("operation contains me", vec![3]),
            ("mime == \"image/png\"", vec![2]),
            ("url matches \"/v[0-9]+/\"", vec![1]),
            // the messages
            ("req.header(\"Authorization\")", vec![1]),
            ("req.header(Authorization) contains bearer", vec![1]),
            ("not req.header(\"Authorization\")", vec![2, 3, 4]),
            ("req.body contains token=", vec![1]),
            ("method==POST", vec![1]),
            ("method!=GET", vec![1]),
            ("resp.body contains missing", vec![3]),
            ("resp contains \"201 Created\"", vec![1]),
            ("req matches \"token=[a-z0-9]{6}\"", vec![1]),
        ];
        assert_table!(cases, |idx, (src, want)| {
            let e = Expr::parse(src).unwrap_or_else(|err| panic!("case #{idx} ({src}): {err}"));
            let got: Vec<usize> = all.iter().filter(|x| e.matches(x)).map(|x| x.id).collect();
            assert_eq!(got, want, "case #{idx} ({src})");
            if !e.needs_messages() {
                // a row-only expression gives the same answer from the row alone
                let by_row: Vec<usize> = all.iter().filter(|x| e.matches_row(&x.row)).map(|x| x.id).collect();
                assert_eq!(by_row, want, "case #{idx} ({src}): from the row");
            }
        });
    }

    #[test]
    fn what_needs_the_messages() {
        assert!(!Expr::parse("host contains a and status == 2xx").unwrap().needs_messages());
        assert!(Expr::parse("host contains a and not resp.body contains b").unwrap().needs_messages());
        assert!(Expr::parse("req.header(\"Cookie\")").unwrap().needs_messages());
    }

    /// A mistake is named, so the filter bar can say what to fix.
    #[test]
    fn errors_matrix() {
        let cases: Vec<(&str, &str)> = vec![
            ("", "empty"),
            ("hots == a", "Unknown field \"hots\""),
            ("method POST", "Expected a comparison after method"),
            ("method ==", "Expected a value after =="),
            ("host < a", "compares as text"),
            ("status == abc", "takes a number"),
            ("(method == GET", "not closed with )"),
            ("method == GET host == a", "join conditions with and / or"),
            ("url matches \"(\"", "Not a valid regular expression"),
            ("path == \"open", "not closed with \""),
            ("req.header == a", "takes a header name"),
            ("method == GET and", "Expected a field at the end"),
        ];
        assert_table!(cases, |idx, (src, says)| {
            let err = Expr::parse(src).expect_err(src);
            assert!(err.contains(says), "case #{idx} ({src}): {err}");
        });
        assert!(compiled("method == GET").is_ok());
        assert!(Arc::ptr_eq(&compiled("method == GET").unwrap(), &compiled("method == GET").unwrap()), "parsed once");
    }

    #[test]
    fn annotation_fields_match_highlight_comment_and_tags() {
        let mut a = HttpFixture::get("a.test", "/1").with_response("200 OK", "ok").into_history_entry(1, "Proxy");
        a.row.highlight = Some(0); // Red
        a.row.comment = "Possible IDOR on profile".into();
        a.row.tags = vec!["auth".into(), "idor".into()];

        let mut b = HttpFixture::get("a.test", "/2").with_response("200 OK", "ok").into_history_entry(2, "Proxy");
        b.row.tags = vec!["noise".into()];

        let c = HttpFixture::get("a.test", "/3").with_response("200 OK", "ok").into_history_entry(3, "Proxy");

        let all = [a, b, c];
        let cases: Vec<(&str, Vec<usize>)> = vec![
            ("highlight", vec![1]),
            ("not highlight", vec![2, 3]),
            ("highlight == red", vec![1]),
            ("highlight == none", vec![2, 3]),
            ("comment", vec![1]),
            ("note contains idor", vec![1]),
            ("tag", vec![1, 2]),
            ("not tag", vec![3]),
            ("tag == idor", vec![1]),
            ("tag != noise", vec![1, 3]),
            ("tag contains id", vec![1]),
            ("highlight and tag == auth", vec![1]),
        ];
        assert_table!(cases, |idx, (src, want)| {
            let e = Expr::parse(src).unwrap_or_else(|err| panic!("case #{idx} ({src}): {err}"));
            assert!(!e.needs_messages(), "annotation filters run on rows in memory");
            let got: Vec<usize> = all.iter().filter(|x| e.matches_row(&x.row)).map(|x| x.id).collect();
            assert_eq!(got, want, "case #{idx} ({src})");
        });
    }
}
