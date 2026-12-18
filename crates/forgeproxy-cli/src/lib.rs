//! Headless CLI subcommands (`scan`, `intruder`, `repeat`, `proxy`, `sequence`, `decode`,
//! `discover`) and flat automation runner for ForgeProxy (zero GUI dependencies).

pub(crate) use forgeproxy_core::{codec, rules, scope};
pub(crate) use forgeproxy_net::{
    api_import, ca, decoder_ops, http, insertion, interactor, pool, upstream, websocket,
};
pub(crate) use forgeproxy_project::{project, settings};
pub(crate) use forgeproxy_proxy::proxy;
pub(crate) use forgeproxy_scanner::{cdp, checks, scan, session};
pub(crate) use forgeproxy_script::rewrite;
pub(crate) use forgeproxy_store::{export, store, target};
pub(crate) use forgeproxy_tools::{discovery, intruder, repeater, sequencer, tooling};

pub mod cli;

#[cfg(test)]
pub(crate) mod test_utils {
    pub use forgeproxy_core::assert_table;
    pub use forgeproxy_net::test_support::*;
}
