//! Parameterized SQL + FTS5 compiler with polarity-aware candidate over-approximation.

use super::ast::{
    FtsScope, HeaderScope, HeaderSpec, NumOp, Predicate, QueryNode, StatusAtom, TextMatch, TextOp,
};
use crate::fts::{FLAG_FTS_PARTIAL, FTS_MAX_BODY_BYTES};
use rusqlite::types::Value as SqlValue;

/// Compiled SQL WHERE clause plus bound parameters.
#[derive(Clone, Debug)]
pub struct SqlPlan {
    pub where_sql: String,
    pub params: Vec<SqlValue>,
    /// When `true`, matching candidate IDs MUST be verified by Tier 2 `eval_entry`.
    pub needs_post_filter: bool,
}

/// Safely quote an arbitrary string as an FTS5 phrase literal.
///
/// Strips NUL bytes and doubles embedded `"`, neutralizing FTS5 operators
/// (`AND`, `OR`, `NOT`, `NEAR`, `*`, `^`, `:`, `(`, `)`).
pub fn fts_quote_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        if ch == '\0' {
            continue;
        }
        if ch == '"' {
            out.push('"');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

/// Whether `s` contains at least one character indexed by `unicode61` with `tokenchars '_'`.
pub fn has_fts_indexable_char(s: &str) -> bool {
    s.chars().any(|c| c.is_alphanumeric() || c == '_')
}

/// Whether `s` contains punctuation/delimiters that `unicode61` folds or drops, requiring an
/// exact case-insensitive substring post-filter so e.g. `foo.bar` does not match `foo/bar`.
pub fn needs_delimiter_postfilter(s: &str) -> bool {
    s.chars()
        .any(|c| !c.is_alphanumeric() && c != '_' && !c.is_whitespace())
}

/// Build an FTS5 column-scoped `MATCH` expression for `scope` and literal `text`.
pub fn fts_match_expr(scope: FtsScope, text: &str) -> String {
    let quoted = fts_quote_literal(text);
    match scope {
        FtsScope::All => quoted,
        FtsScope::Req => format!("{{req_headers req_body}} : {quoted}"),
        FtsScope::Res => format!("{{res_headers res_body}} : {quoted}"),
        FtsScope::Headers => format!("{{req_headers res_headers}} : {quoted}"),
    }
}

/// Extract a safe whole-token literal anchor (>= 3 indexable chars, delimited by non-token
/// boundaries on both sides, no top-level alternation) for FTS5 regex pre-filtering.
pub fn extract_fts_anchor(pattern: &str) -> Option<String> {
    if has_top_level_alternation(pattern) {
        return None;
    }
    let chars: Vec<char> = pattern.chars().collect();
    let mut best: Option<String> = None;
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut in_class = false;

    while i < chars.len() {
        let ch = chars[i];
        if in_class {
            if ch == '\\' {
                i += 2;
                continue;
            }
            if ch == ']' {
                in_class = false;
            }
            i += 1;
            continue;
        }
        if ch == '\\' {
            i += 2;
            continue;
        }
        if ch == '[' {
            in_class = true;
            i += 1;
            continue;
        }
        if ch == '(' {
            depth += 1;
            i += 1;
            continue;
        }
        if ch == ')' {
            depth = depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if depth > 0 {
            i += 1;
            continue;
        }

        // Start of a candidate run of indexable chars.
        if is_token_char(ch) {
            let left_ok = is_left_boundary(&chars, i);
            let run_start = i;
            let mut run_end = i;
            while run_end < chars.len() && is_token_char(chars[run_end]) {
                run_end += 1;
            }
            let right_ok = is_right_boundary(&chars, run_end);
            if left_ok && right_ok && run_end - run_start >= 3 {
                let candidate: String = chars[run_start..run_end].iter().collect();
                if best.as_ref().is_none_or(|b| candidate.len() > b.len()) {
                    best = Some(candidate);
                }
            }
            i = run_end;
            continue;
        }
        i += 1;
    }

    best
}

fn is_token_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn is_delimiter_literal(c: char) -> bool {
    matches!(
        c,
        '"' | '\'' | ':' | '=' | '/' | '.' | '-' | ',' | ';' | ' ' | '\t' | '\n' | '\r'
            | '?' | '&' | '[' | ']' | '{' | '}' | '(' | ')'
    )
}

fn is_left_boundary(chars: &[char], idx: usize) -> bool {
    if idx == 0 {
        return false;
    }
    let prev = chars[idx - 1];
    if idx >= 2 && chars[idx - 2] == '\\' {
        return matches!(prev, 's' | 'b' | 'n' | 'r' | 't' | '"' | '\'' | ':' | '=' | '/' | '.' | '-');
    }
    is_delimiter_literal(prev)
}

fn is_right_boundary(chars: &[char], idx: usize) -> bool {
    if idx >= chars.len() {
        return false;
    }
    let next = chars[idx];
    // Quantifiers that allow zero repetitions or extra token chars invalidate the boundary.
    if matches!(next, '?' | '*' | '+' | '{') {
        return false;
    }
    if next == '\\' {
        let Some(&esc) = chars.get(idx + 1) else {
            return false;
        };
        return matches!(esc, 's' | 'b' | 'n' | 'r' | 't' | '"' | '\'' | ':' | '=' | '/' | '.' | '-');
    }
    is_delimiter_literal(next)
}

fn has_top_level_alternation(pattern: &str) -> bool {
    let mut chars = pattern.chars().peekable();
    let mut depth = 0usize;
    let mut in_class = false;
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let _ = chars.next();
            continue;
        }
        if in_class {
            if ch == ']' {
                in_class = false;
            }
            continue;
        }
        match ch {
            '[' => in_class = true,
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            '|' if depth == 0 => return true,
            _ => {}
        }
    }
    false
}

/// Compile `node` into a parameterized SQLite `WHERE` clause over `entries`.
///
/// When `backfill_cursor` is `Some(cursor)`, rows with `id > cursor` are treated as unindexed
/// and preserved for Tier 2 verification so queries remain accurate mid-backfill.
pub fn compile_sql(node: &QueryNode, backfill_cursor: Option<usize>) -> SqlPlan {
    let mut c = Compiler {
        params: Vec::new(),
        backfill_cursor,
    };
    let (sql, exact) = c.compile_approx(node);
    SqlPlan {
        where_sql: sql,
        params: c.params,
        needs_post_filter: !exact,
    }
}

struct Compiler {
    params: Vec<SqlValue>,
    backfill_cursor: Option<usize>,
}

impl Compiler {
    fn push_param(&mut self, val: SqlValue) -> String {
        self.params.push(val);
        format!("?{}", self.params.len())
    }

    fn escape_like(raw: &str) -> String {
        let mut out = String::with_capacity(raw.len());
        for ch in raw.chars() {
            if matches!(ch, '\\' | '%' | '_') {
                out.push('\\');
            }
            out.push(ch);
        }
        out
    }

    /// Translate a glob pattern (`*` -> `%`, `?` -> `_`) into a SQL `LIKE` pattern
    /// escaped with `\` so literal `\`, `%`, and `_` never act as SQL wildcards.
    fn glob_to_like(glob: &str) -> String {
        let mut out = String::with_capacity(glob.len() + 4);
        for ch in glob.chars() {
            match ch {
                '*' => out.push('%'),
                '?' => out.push('_'),
                '\\' | '%' | '_' => {
                    out.push('\\');
                    out.push(ch);
                }
                other => out.push(other),
            }
        }
        out
    }

    /// Sound over-approximation: matches a superset of rows matching `node`.
    /// Returns `(sql, is_exact)`.
    fn compile_approx(&mut self, node: &QueryNode) -> (String, bool) {
        match node {
            QueryNode::All => ("1=1".into(), true),
            QueryNode::And(a, b) => {
                let (sa, ea) = self.compile_approx(a);
                let (sb, eb) = self.compile_approx(b);
                let sql = match (sa.as_str(), sb.as_str()) {
                    ("1=1", _) => sb,
                    (_, "1=1") => sa,
                    _ => format!("({sa} AND {sb})"),
                };
                (sql, ea && eb)
            }
            QueryNode::Or(a, b) => {
                let checkpoint = self.params.len();
                let (sa, ea) = self.compile_approx(a);
                let (sb, eb) = self.compile_approx(b);
                let sql = if sa == "1=1" || sb == "1=1" {
                    // Discard bound parameters pushed by the non-trivial branch when relaxing OR to 1=1.
                    self.params.truncate(checkpoint);
                    "1=1".into()
                } else {
                    format!("({sa} OR {sb})")
                };
                (sql, ea && eb)
            }
            QueryNode::Not(inner) => match self.compile_exact(inner) {
                Some(exact_sql) => (format!("NOT ({exact_sql})"), true),
                None => ("1=1".into(), false),
            },
            QueryNode::Pred(pred) => self.compile_pred_approx(pred),
        }
    }

    /// Exact SQL compilation: returns `Some(sql)` ONLY when SQL matches the exact same rows.
    /// Rewinds `self.params` if exactness fails.
    fn compile_exact(&mut self, node: &QueryNode) -> Option<String> {
        let checkpoint = self.params.len();
        let res = self.compile_exact_inner(node);
        if res.is_none() {
            self.params.truncate(checkpoint);
        }
        res
    }

    fn compile_exact_inner(&mut self, node: &QueryNode) -> Option<String> {
        match node {
            QueryNode::All => Some("1=1".into()),
            QueryNode::And(a, b) => {
                let sa = self.compile_exact_inner(a)?;
                let sb = self.compile_exact_inner(b)?;
                Some(format!("({sa} AND {sb})"))
            }
            QueryNode::Or(a, b) => {
                let sa = self.compile_exact_inner(a)?;
                let sb = self.compile_exact_inner(b)?;
                Some(format!("({sa} OR {sb})"))
            }
            QueryNode::Not(inner) => {
                let s = self.compile_exact_inner(inner)?;
                Some(format!("NOT ({s})"))
            }
            QueryNode::Pred(pred) => {
                let (sql, exact) = self.compile_pred_approx(pred);
                if exact { Some(sql) } else { None }
            }
        }
    }

    fn with_tail_guard(&self, sql: String) -> (String, bool) {
        if let Some(cursor) = self.backfill_cursor {
            (format!("({sql} OR entries.id > {cursor})"), false)
        } else {
            (sql, true)
        }
    }

    fn compile_pred_approx(&mut self, pred: &Predicate) -> (String, bool) {
        match pred {
            Predicate::FtsText { scope, text } => {
                if text.chars().all(|c| c == '\0') {
                    return ("1=1".into(), true);
                }
                if !has_fts_indexable_char(text) {
                    // Punctuation-only terms bypass FTS5 and run via Tier 2 substring check.
                    return ("1=1".into(), false);
                }
                let match_str = fts_match_expr(*scope, text);
                let p = self.push_param(SqlValue::Text(match_str));
                let fts_sql = format!(
                    "entries.id IN (SELECT rowid FROM entries_fts WHERE entries_fts MATCH {p})"
                );
                let (sql, tail_exact) = self.with_tail_guard(fts_sql);
                let delim_exact = !needs_delimiter_postfilter(text);
                (sql, tail_exact && delim_exact)
            }
            Predicate::Regex { scope, spec } => {
                let Some(anchor) = extract_fts_anchor(&spec.pattern) else {
                    return ("1=1".into(), false);
                };
                let match_str = fts_match_expr(*scope, &anchor);
                let p = self.push_param(SqlValue::Text(match_str));
                // Overflow union: include partial/truncated/binary-skipped bodies and unindexed rows.
                let sql = format!(
                    "(entries.id IN (SELECT rowid FROM entries_fts WHERE entries_fts MATCH {p}) \
                     OR (entries.flags & {FLAG_FTS_PARTIAL}) != 0 \
                     OR entries.length > {FTS_MAX_BODY_BYTES} \
                     OR entries.id NOT IN (SELECT rowid FROM entries_fts))"
                );
                let (sql, _) = self.with_tail_guard(sql);
                (sql, false)
            }
            Predicate::Header(HeaderSpec { scope, name, .. }) => {
                let TextMatch::Pattern(TextOp::Eq, ref exact_name) = name else {
                    return ("1=1".into(), false);
                };
                if !has_fts_indexable_char(exact_name) {
                    return ("1=1".into(), false);
                }
                let fts_scope = match scope {
                    HeaderScope::Any => FtsScope::Headers,
                    HeaderScope::Req => FtsScope::Req,
                    HeaderScope::Res => FtsScope::Res,
                };
                let match_str = fts_match_expr(fts_scope, exact_name);
                let p = self.push_param(SqlValue::Text(match_str));
                let sql = format!(
                    "(entries.id IN (SELECT rowid FROM entries_fts WHERE entries_fts MATCH {p}) \
                     OR (entries.flags & {FLAG_FTS_PARTIAL}) != 0 \
                     OR entries.id NOT IN (SELECT rowid FROM entries_fts))"
                );
                let (sql, _) = self.with_tail_guard(sql);
                (sql, false)
            }
            Predicate::Host(tm) => self.compile_text_col("entries.host", tm, false),
            Predicate::Path(tm) => self.compile_text_col("entries.path", tm, true),
            Predicate::Method(vals) => self.compile_text_match_list("entries.method", vals),
            Predicate::Source(vals) => self.compile_exact_list("entries.tool", vals),
            Predicate::Mime(vals) => self.compile_text_match_list("entries.mime", vals),
            Predicate::Json(_) => ("1=1".into(), false),
            Predicate::Status(atoms) => {
                let mut parts = Vec::with_capacity(atoms.len());
                for atom in atoms {
                    match atom {
                        StatusAtom::Code(c) => {
                            let p = self.push_param(SqlValue::Integer(i64::from(*c)));
                            parts.push(format!("entries.status_code = {p}"));
                        }
                        StatusAtom::Class(cls) => {
                            let lo = i64::from(*cls) * 100;
                            let hi = lo + 99;
                            let p_lo = self.push_param(SqlValue::Integer(lo));
                            let p_hi = self.push_param(SqlValue::Integer(hi));
                            parts.push(format!("(entries.status_code >= {p_lo} AND entries.status_code <= {p_hi})"));
                        }
                        StatusAtom::Cmp(op) => parts.push(self.compile_num_op("entries.status_code", *op)),
                    }
                }
                self.with_tail_guard(format!("({})", parts.join(" OR ")))
            }
            Predicate::Size(ops) => {
                let parts: Vec<String> = ops.iter().map(|op| self.compile_num_op("entries.length", *op)).collect();
                self.with_tail_guard(format!("({})", parts.join(" OR ")))
            }
            Predicate::Time(ops) => {
                let parts: Vec<String> = ops.iter().map(|op| self.compile_num_op("entries.elapsed_ms", *op)).collect();
                self.with_tail_guard(format!("({})", parts.join(" OR ")))
            }
            Predicate::Id(ops) => {
                let parts: Vec<String> = ops.iter().map(|op| self.compile_num_op("entries.id", *op)).collect();
                (format!("({})", parts.join(" OR ")), true)
            }
            Predicate::Has(flags) => {
                let mask = flags.iter().fold(0i64, |acc, f| acc | f.bit());
                self.with_tail_guard(format!("(entries.flags & {mask}) != 0"))
            }
            // Evaluated accurately on in-memory EntryRow in Tier 2 (zero extra BLOB reads).
            Predicate::Ext(_)
            | Predicate::Tag(_)
            | Predicate::Comment(_)
            | Predicate::Highlight(_)
            | Predicate::Op(_)
            | Predicate::Proto(_) => ("1=1".into(), false),
        }
    }

    fn compile_text_col(&mut self, col: &str, tm: &TextMatch, needs_v5_guard: bool) -> (String, bool) {
        let sql = match tm {
            TextMatch::Regex(_) => return ("1=1".into(), false),
            TextMatch::Pattern(op, val) => match op {
                TextOp::Eq => {
                    let p = self.push_param(SqlValue::Text(val.clone()));
                    format!("LOWER({col}) = LOWER({p})")
                }
                TextOp::Contains => {
                    let p = self.push_param(SqlValue::Text(format!("%{}%", Self::escape_like(val))));
                    format!("LOWER({col}) LIKE LOWER({p}) ESCAPE '\\'")
                }
                TextOp::Prefix => {
                    let p = self.push_param(SqlValue::Text(format!("{}%", Self::escape_like(val))));
                    format!("LOWER({col}) LIKE LOWER({p}) ESCAPE '\\'")
                }
                TextOp::Suffix => {
                    let p = self.push_param(SqlValue::Text(format!("%{}", Self::escape_like(val))));
                    format!("LOWER({col}) LIKE LOWER({p}) ESCAPE '\\'")
                }
                TextOp::Glob => {
                    let p = self.push_param(SqlValue::Text(Self::glob_to_like(val)));
                    format!("LOWER({col}) LIKE LOWER({p}) ESCAPE '\\'")
                }
            },
        };
        if needs_v5_guard {
            self.with_tail_guard(sql)
        } else {
            (sql, true)
        }
    }

    fn compile_text_match_list(&mut self, col: &str, vals: &[TextMatch]) -> (String, bool) {
        let checkpoint = self.params.len();
        let mut parts = Vec::with_capacity(vals.len());
        let mut all_exact = true;
        for tm in vals {
            let (s, exact) = self.compile_text_col(col, tm, false);
            if s == "1=1" {
                self.params.truncate(checkpoint);
                return ("1=1".into(), false);
            }
            all_exact &= exact;
            parts.push(s);
        }
        (format!("({})", parts.join(" OR ")), all_exact)
    }

    fn compile_exact_list(&mut self, col: &str, vals: &[String]) -> (String, bool) {
        let mut parts = Vec::with_capacity(vals.len());
        for v in vals {
            let p = self.push_param(SqlValue::Text(v.clone()));
            parts.push(format!("LOWER({col}) = LOWER({p})"));
        }
        (format!("({})", parts.join(" OR ")), true)
    }

    fn compile_num_op(&mut self, col: &str, op: NumOp) -> String {
        match op {
            NumOp::Eq(n) => {
                let p = self.push_param(SqlValue::Integer(n));
                format!("{col} = {p}")
            }
            NumOp::Gt(n) => {
                let p = self.push_param(SqlValue::Integer(n));
                format!("{col} > {p}")
            }
            NumOp::Ge(n) => {
                let p = self.push_param(SqlValue::Integer(n));
                format!("{col} >= {p}")
            }
            NumOp::Lt(n) => {
                let p = self.push_param(SqlValue::Integer(n));
                format!("{col} < {p}")
            }
            NumOp::Le(n) => {
                let p = self.push_param(SqlValue::Integer(n));
                format!("{col} <= {p}")
            }
            NumOp::Range(lo, hi) => {
                let p_lo = self.push_param(SqlValue::Integer(lo));
                let p_hi = self.push_param(SqlValue::Integer(hi));
                format!("({col} >= {p_lo} AND {col} <= {p_hi})")
            }
        }
    }
}
