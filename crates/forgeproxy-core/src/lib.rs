//! Core primitives, scope, rules, events, highlights, tokenizer, view mode, findings/CWE
//! definitions, and browser discovery for ForgeProxy.

pub mod browser;
pub mod codec;
pub mod cwe_catalog;
pub mod events;
pub mod findings;
pub mod graphql;
pub mod highlights;
pub mod issue_defs;
pub mod paths;
pub mod regex_cache;
pub mod rules;
pub mod scope;
pub mod tokenize;
pub mod view_mode;

/// Table-driven test runner macro that iterates test cases, reporting the 0-based case index
/// when an assertion fails.
#[macro_export]
macro_rules! assert_table {
    ($cases:expr, |$idx:ident, $case:pat_param| $body:block) => {{
        for ($idx, $case) in ($cases).into_iter().enumerate() {
            $body
        }
    }};
    ($cases:expr, |$case:pat_param| $body:block) => {{
        for (_case_idx, $case) in ($cases).into_iter().enumerate() {
            $body
        }
    }};
}
