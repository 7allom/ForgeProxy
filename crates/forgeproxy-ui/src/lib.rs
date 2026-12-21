//! Desktop `egui`/`eframe` workbench shell, theming, editors, viewers, panels, and App state.

pub(crate) use forgeproxy_core::{
    browser, codec, cwe_catalog, events, graphql, highlights, issue_defs, paths, rules, scope,
    view_mode,
};
#[cfg(test)]
pub(crate) use forgeproxy_core::tokenize;
pub(crate) use forgeproxy_net::{
    api_import, auth, autodecode, ca, decoder_ops, http, insertion, interactor, jwt,
    upstream, websocket,
};
pub(crate) use forgeproxy_project::{presets, project, settings};
pub(crate) use forgeproxy_proxy::proxy;
pub(crate) use forgeproxy_scanner::{cdp, checks, scan, session};
pub(crate) use forgeproxy_script::{rewrite, script};
pub(crate) use forgeproxy_store::{export, history, query, store, target};
pub(crate) use forgeproxy_tools::{
    comparer, discovery, intruder, organizer, repeater, sequencer, tooling,
};

pub mod actions;
pub mod editor;
pub mod hotkeys;
pub mod menus;
pub mod project_app;
pub mod state;
pub mod theme;
pub mod ui_auth_modals;
pub mod ui_automation;
pub mod ui_comparer;
pub mod ui_core;
pub mod ui_dash;
pub mod ui_inspector;
pub mod ui_organizer;
pub mod ui_palette;
pub mod ui_proxy;
pub mod ui_sequencer;
pub mod ui_settings;
pub mod ui_target;
pub mod ui_tools;
pub mod viewer;
pub mod windows;

#[cfg(test)]
pub use forgeproxy_core::assert_table;
#[cfg(test)]
pub mod test_utils;
