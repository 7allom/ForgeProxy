//! Manual and semi-automated web testing tools: Comparer, Intruder, Sequencer, Organizer,
//! Repeater models, Content Discovery, and External Tooling / Automation pipelines.

pub(crate) use forgeproxy_core::{
    codec, events, findings, highlights, paths, regex_cache, rules, scope, tokenize, view_mode,
};
pub(crate) use forgeproxy_net::{h2, http, insertion, pool};
pub(crate) use forgeproxy_scanner::{checks, session};
pub(crate) use forgeproxy_script::{rewrite, script};
pub(crate) use forgeproxy_store::{store, target};

pub mod comparer;
pub mod discovery;
pub mod intruder;
mod intruder_engine;
pub mod organizer;
pub mod repeater;
pub mod sequencer;
pub mod tooling;

#[cfg(test)]
pub(crate) mod test_utils {
    pub use forgeproxy_core::assert_table;
}
