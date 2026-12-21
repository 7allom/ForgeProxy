//! Tier 0 (in-memory `EntryRow`) and Tier 2 (full `HttpEntry`) evaluators.

use super::ast::{
    FtsScope, HasFlag, HeaderScope, HeaderSpec, JsonOp, JsonSegment, JsonSpec, Predicate,
    QueryNode, TextMatch, TextOp,
};
use crate::fts::{
    build_meta_text, extract_doc_parts, FLAG_HAS_AUTH, FLAG_HAS_BODY, FLAG_HAS_COOKIE,
    FLAG_HAS_JSON,
};
use crate::http::{self, EntryRow, HttpEntry};

/// Evaluate a row-only query against an in-memory `EntryRow` (Tier 0 fast path).
///
/// Message-dependent predicates return `false` here; callers should check
/// [`QueryNode::needs_messages`] first.
pub fn eval_row(node: &QueryNode, row: &EntryRow) -> bool {
    match node {
        QueryNode::All => true,
        QueryNode::And(a, b) => eval_row(a, row) && eval_row(b, row),
        QueryNode::Or(a, b) => eval_row(a, row) || eval_row(b, row),
        QueryNode::Not(inner) => !eval_row(inner, row),
        QueryNode::Pred(pred) => eval_pred(pred, row, None),
    }
}

/// Evaluate any query accurately against a full `HttpEntry` including raw message bytes (Tier 2).
pub fn eval_entry(node: &QueryNode, entry: &HttpEntry) -> bool {
    match node {
        QueryNode::All => true,
        QueryNode::And(a, b) => eval_entry(a, entry) && eval_entry(b, entry),
        QueryNode::Or(a, b) => eval_entry(a, entry) || eval_entry(b, entry),
        QueryNode::Not(inner) => !eval_entry(inner, entry),
        QueryNode::Pred(pred) => eval_pred(pred, &entry.row, Some(entry)),
    }
}

fn eval_pred(pred: &Predicate, row: &EntryRow, full: Option<&HttpEntry>) -> bool {
    match pred {
        Predicate::Host(tm) => match_text(tm, &row.host),
        Predicate::Path(tm) => match_text(tm, &row.path),
        Predicate::Method(vals) => vals.iter().any(|tm| match_text(tm, &row.method)),
        Predicate::Source(vals) => vals.iter().any(|v| row.tool.eq_ignore_ascii_case(v)),
        Predicate::Mime(vals) => vals.iter().any(|tm| match_text(tm, &row.mime)),
        Predicate::Ext(exts) => !crate::rules::would_intercept(&row.path, exts),
        Predicate::Status(atoms) => row
            .status_code()
            .is_some_and(|code| atoms.iter().any(|a| a.matches(code))),
        Predicate::Size(ops) => ops.iter().any(|op| op.matches(row.length as i64)),
        Predicate::Time(ops) => ops.iter().any(|op| op.matches(row.elapsed_ms as i64)),
        Predicate::Id(ops) => ops.iter().any(|op| op.matches(row.id as i64)),
        Predicate::Tag(tm) => row.tags.iter().any(|t| match_text(tm, t)),
        Predicate::Comment(tm) => match_text(tm, &row.comment),
        Predicate::Highlight(tm) => match tm {
            TextMatch::Pattern(TextOp::Eq, v) if v.eq_ignore_ascii_case("none") => {
                row.highlight.is_none()
            }
            TextMatch::Pattern(TextOp::Eq, v) if v.eq_ignore_ascii_case("any") => {
                row.highlight.is_some()
            }
            _ => match_text(tm, row.highlight_name()),
        },
        Predicate::Op(tm) => match_text(tm, &row.graphql),
        Predicate::Proto(tm) => {
            match_text(tm, row.protocol_label()) || match_text(tm, row.protocol_short())
        }
        Predicate::Has(flags) => {
            let doc_flags = full.map(|e| {
                extract_doc_parts(&e.row, e.request.bytes(), e.response.bytes()).flags
            });
            flags.iter().any(|f| match f {
                HasFlag::Graphql => !row.graphql.is_empty(),
                HasFlag::Highlight => row.highlight.is_some(),
                HasFlag::Comment => !row.comment.trim().is_empty(),
                HasFlag::Tag => !row.tags.is_empty(),
                HasFlag::Cookie => doc_flags.is_some_and(|fl| (fl & FLAG_HAS_COOKIE) != 0),
                HasFlag::Auth => doc_flags.is_some_and(|fl| (fl & FLAG_HAS_AUTH) != 0),
                HasFlag::Body => doc_flags.is_some_and(|fl| (fl & FLAG_HAS_BODY) != 0),
                HasFlag::Json => doc_flags.is_some_and(|fl| (fl & FLAG_HAS_JSON) != 0),
            })
        }
        Predicate::FtsText { scope, text } => {
            let Some(entry) = full else {
                return false;
            };
            let needle = text.replace('\0', "");
            if needle.is_empty() {
                return true;
            }
            let req = entry.request.text();
            let res = entry.response.text();
            match scope {
                FtsScope::Req => contains_ignore_case(&req, &needle),
                FtsScope::Res => contains_ignore_case(&res, &needle),
                FtsScope::Headers => {
                    let (req_h, _) = http::split_head_body(&req);
                    let (res_h, _) = http::split_head_body(&res);
                    contains_ignore_case(req_h, &needle) || contains_ignore_case(res_h, &needle)
                }
                FtsScope::All => {
                    let meta = build_meta_text(row);
                    contains_ignore_case(&row.host, &needle)
                        || contains_ignore_case(&row.path, &needle)
                        || contains_ignore_case(&meta, &needle)
                        || contains_ignore_case(&req, &needle)
                        || contains_ignore_case(&res, &needle)
                }
            }
        }
        Predicate::Regex { scope, spec } => {
            let Some(entry) = full else {
                return false;
            };
            let re = &spec.compiled;
            let req = entry.request.text();
            let res = entry.response.text();
            match scope {
                FtsScope::Req => re.is_match(&req),
                FtsScope::Res => re.is_match(&res),
                FtsScope::Headers => {
                    let (req_h, _) = http::split_head_body(&req);
                    let (res_h, _) = http::split_head_body(&res);
                    re.is_match(req_h) || re.is_match(res_h)
                }
                FtsScope::All => {
                    let meta = build_meta_text(row);
                    re.is_match(&row.host)
                        || re.is_match(&row.path)
                        || re.is_match(&meta)
                        || re.is_match(&req)
                        || re.is_match(&res)
                }
            }
        }
        Predicate::Header(spec) => {
            let Some(entry) = full else {
                return false;
            };
            match_header(spec, entry)
        }
        Predicate::Json(spec) => {
            let Some(entry) = full else {
                return false;
            };
            match_json(spec, entry)
        }
    }
}

fn match_header(spec: &HeaderSpec, entry: &HttpEntry) -> bool {
    let check_msg = |raw: &[u8]| -> bool {
        let (head, _) = http::split_head_body_bytes(raw);
        let head_text = String::from_utf8_lossy(head);
        for line in head_text.lines().skip(1) {
            let Some((k, v)) = line.split_once(':') else {
                continue;
            };
            if match_text(&spec.name, k.trim()) {
                match &spec.value {
                    None => return true,
                    Some(want) if match_text(want, v.trim()) => return true,
                    Some(_) => {}
                }
            }
        }
        false
    };
    match spec.scope {
        HeaderScope::Req => check_msg(entry.request.bytes()),
        HeaderScope::Res => check_msg(entry.response.bytes()),
        HeaderScope::Any => {
            check_msg(entry.request.bytes()) || check_msg(entry.response.bytes())
        }
    }
}

fn match_json(spec: &JsonSpec, entry: &HttpEntry) -> bool {
    let check_body = |raw: &[u8]| -> bool {
        let (_, body) = http::split_head_body_bytes(raw);
        if body.is_empty() {
            return false;
        }
        let Ok(root) = serde_json::from_slice::<serde_json::Value>(body) else {
            return false;
        };
        let Some(target) = resolve_json_path(&root, &spec.path) else {
            return false;
        };
        match spec.op {
            JsonOp::Exists => true,
            JsonOp::Eq => spec
                .value
                .as_deref()
                .is_some_and(|want| json_scalar_eq(target, want)),
            JsonOp::Ne => spec
                .value
                .as_deref()
                .is_some_and(|want| is_json_scalar(target) && !json_scalar_eq(target, want)),
        }
    };
    check_body(entry.response.bytes()) || check_body(entry.request.bytes())
}

fn resolve_json_path<'a>(
    mut cur: &'a serde_json::Value,
    path: &[JsonSegment],
) -> Option<&'a serde_json::Value> {
    for seg in path {
        cur = match seg {
            JsonSegment::Index(idx) => cur.as_array()?.get(*idx)?,
            JsonSegment::Key(key) => match cur {
                serde_json::Value::Object(map) => map.get(key)?,
                serde_json::Value::Array(arr) => {
                    let idx = key.parse::<usize>().ok()?;
                    arr.get(idx)?
                }
                _ => return None,
            },
        };
    }
    Some(cur)
}

fn is_json_scalar(val: &serde_json::Value) -> bool {
    matches!(
        val,
        serde_json::Value::String(_)
            | serde_json::Value::Number(_)
            | serde_json::Value::Bool(_)
            | serde_json::Value::Null
    )
}

fn json_scalar_eq(val: &serde_json::Value, want: &str) -> bool {
    match val {
        serde_json::Value::String(s) => s.eq_ignore_ascii_case(want),
        serde_json::Value::Number(n) => {
            if n.to_string() == want {
                return true;
            }
            if let (Some(a), Ok(b)) = (n.as_f64(), want.parse::<f64>()) {
                return a.is_finite() && b.is_finite() && (a - b).abs() <= f64::EPSILON;
            }
            false
        }
        serde_json::Value::Bool(b) => {
            (*b && want.eq_ignore_ascii_case("true")) || (!*b && want.eq_ignore_ascii_case("false"))
        }
        serde_json::Value::Null => want.eq_ignore_ascii_case("null"),
        serde_json::Value::Array(_) | serde_json::Value::Object(_) => false,
    }
}

fn match_text(tm: &TextMatch, hay: &str) -> bool {
    match tm {
        TextMatch::Regex(spec) => spec.compiled.is_match(hay),
        TextMatch::Pattern(op, want) => match op {
            TextOp::Eq => hay.eq_ignore_ascii_case(want),
            TextOp::Contains => contains_ignore_case(hay, want),
            TextOp::Prefix => {
                hay.len() >= want.len()
                    && hay.is_char_boundary(want.len())
                    && hay[..want.len()].eq_ignore_ascii_case(want)
            }
            TextOp::Suffix => {
                hay.len() >= want.len()
                    && hay.is_char_boundary(hay.len() - want.len())
                    && hay[hay.len() - want.len()..].eq_ignore_ascii_case(want)
            }
            TextOp::Glob => glob_match_ignore_case(want, hay),
        },
    }
}

/// Case-insensitive glob matcher supporting `*` (any sequence) and `?` (single char).
fn glob_match_ignore_case(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn contains_ignore_case(hay: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.is_ascii() {
        let n = needle.as_bytes();
        return hay.as_bytes().windows(n.len()).any(|w| w.eq_ignore_ascii_case(n));
    }
    hay.to_lowercase().contains(&needle.to_lowercase())
}
