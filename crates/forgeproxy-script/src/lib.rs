//! Embedded sandboxed Rhai scripting engine and Match & Replace rewrite rules.

pub(crate) use forgeproxy_core::{codec, findings, regex_cache, tokenize};
pub(crate) use forgeproxy_net::http;

pub mod rewrite;
pub mod script;

#[cfg(test)]
pub(crate) mod test_utils {
    pub use forgeproxy_core::assert_table;
}
