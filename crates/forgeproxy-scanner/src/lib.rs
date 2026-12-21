//! Automated web security scanner, passive/active check registries, HTML/CDP crawlers,
//! and session/authorization replay engine.

pub(crate) use forgeproxy_core::{
    browser, codec, findings, graphql, paths, regex_cache, rules, scope, tokenize,
};
pub(crate) use forgeproxy_net::{
    auth, decoder_ops, http, insertion, interactor, pool, upstream, websocket,
};
pub(crate) use forgeproxy_script::script;

pub mod cdp;
pub mod checks;
pub mod crawler;
pub mod scan;
pub mod session;
pub mod session_capture;

#[cfg(test)]
pub(crate) mod test_utils {
    pub use forgeproxy_core::assert_table;
    pub use forgeproxy_net::test_support::*;
}
