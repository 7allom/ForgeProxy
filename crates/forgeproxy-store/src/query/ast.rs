//! Typed AST for the ForgeProxy search query language.

use crate::fts::{
    FLAG_HAS_AUTH, FLAG_HAS_BODY, FLAG_HAS_COMMENT, FLAG_HAS_COOKIE, FLAG_HAS_GRAPHQL,
    FLAG_HAS_HIGHLIGHT, FLAG_HAS_JSON, FLAG_HAS_TAG,
};
use std::sync::Arc;

/// Column scope for full-text and message regex predicates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FtsScope {
    All,
    Req,
    Res,
    Headers,
}

/// Column scope for `header:` / `req.header:` / `res.header:` predicates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderScope {
    Any,
    Req,
    Res,
}

/// Text comparison operator for metadata predicates (`host:`, `path:`, `method:`, `mime:`, etc.).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextOp {
    Contains,
    Eq,
    Prefix,
    Suffix,
    Glob,
}

/// Compiled regular expression with source metadata.
#[derive(Clone, Debug)]
pub struct RegexSpec {
    pub pattern: String,
    pub case_sensitive: bool,
    pub compiled: Arc<regex::Regex>,
}

impl PartialEq for RegexSpec {
    fn eq(&self, other: &Self) -> bool {
        self.pattern == other.pattern && self.case_sensitive == other.case_sensitive
    }
}

impl Eq for RegexSpec {}

/// Either a text pattern (`=`, `^`, `$`, or default substring) or an inline regex.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TextMatch {
    Pattern(TextOp, String),
    Regex(RegexSpec),
}

/// Numeric comparison or inclusive range operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NumOp {
    Eq(i64),
    Gt(i64),
    Ge(i64),
    Lt(i64),
    Le(i64),
    Range(i64, i64),
}

impl NumOp {
    pub fn matches(self, val: i64) -> bool {
        match self {
            NumOp::Eq(n) => val == n,
            NumOp::Gt(n) => val > n,
            NumOp::Ge(n) => val >= n,
            NumOp::Lt(n) => val < n,
            NumOp::Le(n) => val <= n,
            NumOp::Range(lo, hi) => val >= lo && val <= hi,
        }
    }
}

/// One item in a `status:` filter list (exact code, class like `4xx`, or numeric comparison/range).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatusAtom {
    Code(u16),
    Class(u16),
    Cmp(NumOp),
}

impl StatusAtom {
    pub fn matches(self, code: u16) -> bool {
        match self {
            StatusAtom::Code(c) => code == c,
            StatusAtom::Class(cls) => code / 100 == cls,
            StatusAtom::Cmp(op) => op.matches(i64::from(code)),
        }
    }
}

/// Flags supported by `has:`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HasFlag {
    Cookie,
    Auth,
    Body,
    Json,
    Graphql,
    Highlight,
    Comment,
    Tag,
}

impl HasFlag {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.to_ascii_lowercase().as_str() {
            "cookie" | "cookies" => Some(Self::Cookie),
            "auth" | "authorization" => Some(Self::Auth),
            "body" => Some(Self::Body),
            "json" => Some(Self::Json),
            "graphql" | "gql" | "op" => Some(Self::Graphql),
            "highlight" | "highlighted" => Some(Self::Highlight),
            "comment" | "note" => Some(Self::Comment),
            "tag" | "tags" => Some(Self::Tag),
            _ => None,
        }
    }

    /// Bitmask in `entries.flags`.
    pub fn bit(self) -> i64 {
        match self {
            Self::Cookie => FLAG_HAS_COOKIE,
            Self::Auth => FLAG_HAS_AUTH,
            Self::Body => FLAG_HAS_BODY,
            Self::Json => FLAG_HAS_JSON,
            Self::Graphql => FLAG_HAS_GRAPHQL,
            Self::Highlight => FLAG_HAS_HIGHLIGHT,
            Self::Comment => FLAG_HAS_COMMENT,
            Self::Tag => FLAG_HAS_TAG,
        }
    }

    /// Whether this flag can be evaluated purely from an in-memory `EntryRow`.
    pub fn is_row_only(self) -> bool {
        matches!(self, Self::Graphql | Self::Highlight | Self::Comment | Self::Tag)
    }
}

/// Header presence or same-line `name=value` predicate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeaderSpec {
    pub scope: HeaderScope,
    pub name: TextMatch,
    pub value: Option<TextMatch>,
}

/// Comparison operator for `json:` path filters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JsonOp {
    Exists,
    Eq,
    Ne,
}

/// One path segment inside a `json:` dotted/bracket expression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsonSegment {
    Key(String),
    Index(usize),
}

/// JSON path existence or scalar comparison predicate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsonSpec {
    pub path: Vec<JsonSegment>,
    pub op: JsonOp,
    pub value: Option<String>,
}

/// Leaf predicate node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Predicate {
    FtsText { scope: FtsScope, text: String },
    Regex { scope: FtsScope, spec: RegexSpec },
    Host(TextMatch),
    Path(TextMatch),
    Method(Vec<TextMatch>),
    Status(Vec<StatusAtom>),
    Header(HeaderSpec),
    Mime(Vec<TextMatch>),
    Ext(Vec<String>),
    Size(Vec<NumOp>),
    Time(Vec<NumOp>),
    Has(Vec<HasFlag>),
    Source(Vec<String>),
    Id(Vec<NumOp>),
    Tag(TextMatch),
    Comment(TextMatch),
    Highlight(TextMatch),
    Op(TextMatch),
    Proto(TextMatch),
    Json(JsonSpec),
}

impl Predicate {
    /// Whether this predicate requires SQL/FTS5/raw message access (cannot run purely in RAM).
    pub fn needs_messages(&self) -> bool {
        match self {
            Predicate::FtsText { .. }
            | Predicate::Regex { .. }
            | Predicate::Header(_)
            | Predicate::Json(_) => true,
            Predicate::Has(flags) => flags.iter().any(|f| !f.is_row_only()),
            _ => false,
        }
    }
}

/// Boolean query AST (after preset expansion).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QueryNode {
    All,
    And(Box<QueryNode>, Box<QueryNode>),
    Or(Box<QueryNode>, Box<QueryNode>),
    Not(Box<QueryNode>),
    Pred(Predicate),
}

impl QueryNode {
    /// Returns `true` if evaluating this query requires SQLite/FTS5 or raw message bodies.
    pub fn needs_messages(&self) -> bool {
        match self {
            QueryNode::All => false,
            QueryNode::And(a, b) | QueryNode::Or(a, b) => {
                a.needs_messages() || b.needs_messages()
            }
            QueryNode::Not(inner) => inner.needs_messages(),
            QueryNode::Pred(p) => p.needs_messages(),
        }
    }
}
