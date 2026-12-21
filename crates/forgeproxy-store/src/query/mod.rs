//! Unified FTS5-backed query language, saved filter presets, SQL compiler, and evaluators.

pub mod ast;
pub mod compiler;
pub mod eval;
pub mod lexer;
pub mod parser;

#[cfg(test)]
mod tests;

pub use ast::QueryNode;
pub use compiler::{compile_sql, fts_quote_literal, SqlPlan};
pub use eval::{eval_entry, eval_row};

/// Saved or built-in reusable query preset.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FilterPreset {
    pub name: String,
    pub query: String,
    #[serde(default)]
    pub description: String,
}

/// Classification of query parsing and preset-expansion errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueryErrorKind {
    Syntax,
    InvalidRegex,
    InvalidNumber,
    UnknownKey,
    UnknownPreset,
    PresetCycle,
    PresetDepthExceeded,
    InvalidValue,
}

/// Structured query error carrying the byte span in the input query string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryError {
    pub kind: QueryErrorKind,
    pub message: String,
    pub span: (usize, usize),
}

impl std::fmt::Display for QueryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for QueryError {}

/// Built-in read-only presets (lowest precedence: overridden by global and project presets).
pub fn builtin_presets() -> Vec<FilterPreset> {
    vec![
        FilterPreset {
            name: "no-static".into(),
            query: "-ext:js,css,png,jpg,jpeg,gif,svg,ico,woff,woff2,ttf,eot,map -mime:image/,font/,audio/,video/,text/css".into(),
            description: "Hide static scripts, styles, images, fonts, and source maps".into(),
        },
        FilterPreset {
            name: "errors-only".into(),
            query: "status:>=400".into(),
            description: "Show HTTP 4xx and 5xx responses".into(),
        },
        FilterPreset {
            name: "api-json".into(),
            query: "mime:json OR path:\"/api/\" OR has:graphql".into(),
            description: "Show JSON, /api/, and GraphQL traffic".into(),
        },
        FilterPreset {
            name: "auth-traffic".into(),
            query: "has:auth OR has:cookie OR path:login,auth,oauth,token,session".into(),
            description: "Show requests with auth headers, cookies, or login paths".into(),
        },
        FilterPreset {
            name: "mutations".into(),
            query: "method:POST,PUT,PATCH,DELETE".into(),
            description: "Show state-changing HTTP methods".into(),
        },
        FilterPreset {
            name: "slow-requests".into(),
            query: "time:>1s".into(),
            description: "Show responses taking longer than 1 second".into(),
        },
    ]
}

/// Resolve a preset by name (case-insensitive) in precedence order:
/// **Project → Global → Built-in**.
pub fn resolve_preset(
    name: &str,
    project_presets: &[FilterPreset],
    global_presets: &[FilterPreset],
) -> Option<FilterPreset> {
    if let Some(p) = project_presets.iter().find(|p| p.name.eq_ignore_ascii_case(name)) {
        return Some(p.clone());
    }
    if let Some(p) = global_presets.iter().find(|p| p.name.eq_ignore_ascii_case(name)) {
        return Some(p.clone());
    }
    builtin_presets()
        .into_iter()
        .find(|p| p.name.eq_ignore_ascii_case(name))
}

/// Parse a query using only the built-in presets.
pub fn parse(src: &str) -> Result<QueryNode, QueryError> {
    parser::parse_with_presets(src, &[], &[])
}

/// Parse a query with project and global presets (precedence: Project → Global → Built-in).
pub fn parse_with_presets(
    src: &str,
    project_presets: &[FilterPreset],
    global_presets: &[FilterPreset],
) -> Result<QueryNode, QueryError> {
    parser::parse_with_presets(src, project_presets, global_presets)
}

/// A parsed query ready for 3-tier execution against a `Store`.
#[derive(Clone, Debug)]
pub struct CompiledQuery {
    pub ast: QueryNode,
}

impl CompiledQuery {
    /// Parse and compile `src` using Project → Global → Built-in preset resolution.
    pub fn compile(
        src: &str,
        project_presets: &[FilterPreset],
        global_presets: &[FilterPreset],
    ) -> Result<Self, QueryError> {
        let ast = parse_with_presets(src, project_presets, global_presets)?;
        Ok(Self { ast })
    }

    /// Whether this query can run purely in RAM against `EntryRow`s (Tier 0 fast path).
    pub fn is_row_only(&self) -> bool {
        !self.ast.needs_messages()
    }

    /// Build the parameterized SQL + FTS5 candidate plan (Tier 1).
    pub fn to_sql_plan(&self, backfill_cursor: Option<usize>) -> SqlPlan {
        compile_sql(&self.ast, backfill_cursor)
    }

    /// Evaluate directly on an in-memory row (Tier 0; only valid when `is_row_only()`).
    pub fn matches_row(&self, row: &crate::http::EntryRow) -> bool {
        eval_row(&self.ast, row)
    }

    /// Evaluate accurately on a full entry including raw messages (Tier 2).
    pub fn matches_entry(&self, entry: &crate::http::HttpEntry) -> bool {
        eval_entry(&self.ast, entry)
    }
}
