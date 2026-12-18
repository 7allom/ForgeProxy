//! Shared test harness: fluent `MockAppBuilder`, `HttpFixture` request/response builders,
//! and the `assert_table!` table-driven test runner macro.

use crate::http::HttpEntry;
use crate::state::{App, Tab};
use eframe::egui;

pub use forgeproxy_core::assert_table;
pub use forgeproxy_net::test_support::*;

/// Fluent builder for constructing an [`App`] instance in unit tests without boilerplate.
pub struct MockAppBuilder {
    start_tab: Option<Tab>,
    light: bool,
    int_target: Option<String>,
    int_template: Option<String>,
    repeater_tabs: Vec<(String, String, String)>,
    history_entries: Vec<HttpEntry>,
}

impl Default for MockAppBuilder {
    fn default() -> Self {
        Self::new()
    }
}

#[allow(dead_code)]
impl MockAppBuilder {
    pub fn new() -> Self {
        Self {
            start_tab: None,
            light: false,
            int_target: None,
            int_template: None,
            repeater_tabs: Vec::new(),
            history_entries: Vec::new(),
        }
    }

    pub fn with_tab(mut self, tab: Tab) -> Self {
        self.start_tab = Some(tab);
        self
    }

    pub fn with_light_theme(mut self, light: bool) -> Self {
        self.light = light;
        self
    }

    pub fn with_intruder_target(mut self, target: impl Into<String>) -> Self {
        self.int_target = Some(target.into());
        self
    }

    pub fn with_intruder_template(mut self, template: impl Into<String>) -> Self {
        self.int_template = Some(template.into());
        self
    }

    pub fn with_repeater_tab(
        mut self,
        method: impl Into<String>,
        url: impl Into<String>,
        request: impl Into<String>,
    ) -> Self {
        self.repeater_tabs.push((method.into(), url.into(), request.into()));
        self
    }

    pub fn with_history_entry(mut self, entry: HttpEntry) -> Self {
        self.history_entries.push(entry);
        self
    }

    pub fn build_with_ctx(self) -> (egui::Context, App) {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        let mut app = App::new(&cc, Some("/dev/null".into()), self.start_tab, self.light);
        if let Some(target) = self.int_target {
            app.int_target = target;
        }
        if let Some(template) = self.int_template {
            app.int_template = template;
        }
        for (method, url, req) in self.repeater_tabs {
            app.add_repeater_tab(&method, &url, &req);
        }
        if !self.history_entries.is_empty() {
            for entry in self.history_entries {
                app.global.history.push(entry);
            }
        }
        (ctx, app)
    }

    pub fn build(self) -> App {
        self.build_with_ctx().1
    }
}
