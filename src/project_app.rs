//! Application-state load, save, autosave, and reset glue for `.forge` project files.
//!
//! Pure `ProjectFile` serialization and SQLite I/O live in [`crate::project`]; this module
//! bridges `ProjectFile` with the live GUI [`crate::state::App`].

use crate::project::{self, ProjectFile, AUTOSAVE_EVERY, FORMAT};
use crate::scope::TargetScope;
use crate::state::App;

pub fn snapshot(app: &App) -> ProjectFile {
    ProjectFile {
        version: FORMAT,
        name: app.project_name.clone(),
        target_scope: app.target_scope.clone(),
        scope_include: Vec::new(),
        scope_exclude: Vec::new(),
        scope_advanced: false,
        match_replace: app.mr_rules.clone(),
        // the traffic is in the store's database already
        history: Vec::new(),
        next_entry_id: *app.next_id.lock().unwrap_or_else(|e| e.into_inner()),
        websocket_messages: app
            .proxy
            .ws_messages
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone(),
        tasks: app
            .tasks
            .iter()
            .cloned()
            .map(|mut t| {
                t.running = false;
                t
            })
            .collect(),
        organizer: app.organizer.clone(),
        org_collections: app.org_collections.clone(),
        // the active tab, also in the old fields (older versions read only those)
        repeater_url: app.rep().url.clone(),
        repeater_request: app.rep().request.clone(),
        repeater_tabs: app.repeater_tabs.clone(),
        repeater_active: app.active_repeater_tab,
        intruder_target: app.int_target.clone(),
        intruder_template: app.int_template.clone(),
        intruder_payloads: app.int_payloads.clone(),
        intruder_payloads_b: app.int_payloads_b.clone(),
        intruder_source_a: app.int_source_a.clone(),
        intruder_source_b: app.int_source_b.clone(),
        intruder_rules_a: app.int_rules_a.clone(),
        intruder_rules_b: app.int_rules_b.clone(),
        intruder_extra_sets: app.int_extra_sets.clone(),
        intruder_grep_match: app.int_grep_match.clone(),
        intruder_grep_extract: app.int_grep_extract.clone(),
        intruder_compare_baseline: app.int_compare_baseline,
        intruder_attack: app.int_attack,
        intruder_payload_encoding: app.int_payload_encoding,
        interactor_server: Some(app.interactor_server.clone()),
        interactor_token: app.interactor_token.clone(),
        interactor_session: app.interactor_session.clone(),
        scan_login_user: app.scan_login_user.clone(),
        scan_login_password: app.scan_login_password.clone(),
        interactor_payloads: app.interactor_payloads.clone(),
        interactor_interactions: app.interactor_interactions.clone(),
        intercept_at_startup: app.intercept_default,
        intercept_only_in_scope: app.intercept_only_in_scope,
        tls_passthrough: app.tls_passthrough.clone(),
        skip_extensions: app.skip_extensions.clone(),
        overrides: app.overrides.clone(),
        imported_findings: app.findings.clone(),
        scan_profiles: app.scan_profiles.clone(),
        session: app
            .session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone(),
    }
}

/// Save the open project to `path`.
pub fn save(app: &App, path: &str) -> Result<(), String> {
    let p = std::path::Path::new(path);
    project::make_parent(p)?;
    if app.history.path().as_deref() != Some(p) {
        app.history.save_as(p)?;
    }
    project::save_into(&snapshot(app), &app.history, path)
}

/// Save the open project's state, off the window's thread, when [`AUTOSAVE_EVERY`] has passed
/// and it has changed since it was last written.
pub fn autosave(app: &mut App) {
    let Some(path) = app.project_path.clone() else {
        return;
    };
    if app.autosave.last.elapsed() < AUTOSAVE_EVERY {
        return;
    }
    app.autosave.last = std::time::Instant::now();
    let file = snapshot(app);
    let (store, written, events) = (
        app.history.clone(),
        app.autosave.written.clone(),
        app.proxy.events.clone(),
    );
    std::thread::spawn(move || {
        if let Err(e) = project::autosave_now(&file, &store, &path, &written) {
            crate::events::log_error(&events, format!("Autosave: {e}"));
        }
    });
}

/// Open the project file at `path` in the app.
pub fn open(app: &mut App, path: &str) -> Result<(), String> {
    let p = std::path::Path::new(path);
    if !crate::store::is_database(p) {
        project::migrate(path)?;
    }
    let f = project::read(path)?;
    stop_running_work(app);
    app.history.open(p)?;
    apply_all(app, f);
    app.project_path = Some(path.to_string());
    Ok(())
}

/// Apply only the settings part (scope and rules).
pub fn apply_settings(app: &mut App, f: &ProjectFile) {
    app.target_scope = f.scope();
    app.intercept_only_in_scope = f.intercept_only_in_scope;
    app.tls_passthrough = f.tls_passthrough.clone();
    app.skip_extensions = f.skip_extensions.clone();
    app.overrides = f.overrides.clone();
    if !f.match_replace.is_empty() {
        app.mr_rules = f.match_replace.clone();
        for name in
            crate::rewrite::unregistered_programs(&app.mr_rules, &app.settings.external_tools)
        {
            let what = if name.is_empty() {
                "no program".to_string()
            } else {
                format!("the program \"{name}\"")
            };
            crate::events::log_warning(
                &app.proxy.events,
                format!(
                    "Match and replace: a rule from this project runs {what}, which is not registered in Settings > External tools. It does nothing until it is."
                ),
            );
        }
    }
}

fn default_relay(app: &App) -> String {
    let configured = app.settings.interactor_default_server.trim();
    if configured.is_empty() {
        crate::interactor::DEFAULT_SERVER.to_string()
    } else {
        configured.to_string()
    }
}

/// Stop everything still running on behalf of the open project before its state is replaced.
pub fn stop_running_work(app: &mut App) {
    for t in &app.tasks {
        t.request_stop();
    }
    app.int_stop
        .store(true, std::sync::atomic::Ordering::SeqCst);
    app.int_attack_id += 1;
    app.int_running = false;
    app.seq_stop
        .store(true, std::sync::atomic::Ordering::SeqCst);
    app.seq_run_id = app.seq_run_id.wrapping_add(1);
    app.seq_running = false;
    crate::actions::ws_replay_disconnect(app);
    crate::actions::stop_discovery(app);
}

pub fn reset(app: &mut App) {
    use crate::state::*;
    stop_running_work(app);
    app.history.reset_temporary();
    *app.next_id.lock().unwrap_or_else(|e| e.into_inner()) = 0;
    app.proxy
        .ws_messages
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
    *app.proxy
        .ws_next_id
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = 0;
    app.ws_sel = None;
    app.ws_compose.clear();
    app.ws_compose_msg.clear();
    app.history_sel = None;
    app.site_map = crate::target::SiteMap::default();
    app.site_map_cursor = 0;
    app.target_selected_node = None;
    app.target_selected_history_id = None;
    app.sitemap_path = None;
    app.site_map_global_search.clear();
    app.site_map_panel_tab = 0;
    app.site_map_insights_cache = None;
    app.target_scope = TargetScope::default();
    app.overrides = Overrides::default();
    app.mr_rules = crate::rewrite::defaults();
    app.intercept_only_in_scope = false;
    app.tls_passthrough.clear();
    app.skip_extensions = crate::rules::default_skip_extensions();
    app.skip_extensions_sel = None;
    app.tasks = default_tasks();
    app.task_sel = 0;
    app.findings.clear();
    app.finding_sel = 0;
    app.scan_profiles = crate::scan::ScanProfile::builtins();
    app.active_scan_profile = 0;
    *app.session.lock().unwrap_or_else(|e| e.into_inner()) =
        crate::session::SessionManager::default();
    app.sess_macro_sel = 0;
    app.sess_msg.clear();
    app.sess_macro_running = false;
    app.show_new_scan = false;
    app.new_scan_urls.clear();
    app.new_scan_crawl = true;
    app.organizer.clear();
    app.org_sel = None;
    app.org_collections = crate::organizer::default_collections();
    app.org_collection = crate::organizer::INBOX;
    app.org_view = crate::organizer::OrgView::default();
    app.org_renaming = None;
    app.org_new_collection = None;
    app.org_message.clear();
    app.reset_repeater();
    app.rep_renaming = None;
    app.rep_grouping = None;
    app.ws_rep_messages.clear();
    app.ws_rep_sel = None;
    app.ws_rep_draft.clear();
    app.ws_iter_list.clear();
    app.ws_iter_msg.clear();
    app.disc_hits.clear();
    app.disc_sel = None;
    app.disc_sent = 0;
    app.disc_max_shown = 0;
    app.disc_last_url.clear();
    app.disc_msg.clear();
    app.int_target = DEFAULT_INT_TARGET.into();
    app.int_template = DEFAULT_INT_TEMPLATE.into();
    app.int_payloads.clear();
    app.int_payloads_b.clear();
    app.int_source_a = Default::default();
    app.int_source_b = Default::default();
    app.int_rules_a.clear();
    app.int_rules_b.clear();
    app.int_extra_sets.clear();
    app.int_active_set = 0;
    app.int_grep_match.clear();
    app.int_grep_extract.clear();
    app.int_compare_baseline = false;
    app.int_result_extract_names.clear();
    app.int_filter = Default::default();
    app.int_results.clear();
    app.int_result_sel = None;
    app.interactor_server = default_relay(app);
    app.interactor_token.clear();
    app.interactor_session = None;
    app.scan_login_user.clear();
    app.scan_login_password.clear();
    app.interactor_registering = false;
    app.interactor_sel = None;
    app.interactor_payloads.clear();
    app.interactor_interactions.clear();
    app.interactor_polling = false;
    app.interactor_auto_poll = false;
    app.interactor_last_poll = None;
    app.interactor_view = crate::interactor::InteractorView::default();
    app.interactor_msg.clear();
    app.decoder_pending_delete = None;
    app.project_name.clear();
    app.project_path = None;
}

/// Apply the whole project (data and settings).
pub fn apply_all(app: &mut App, f: ProjectFile) {
    stop_running_work(app);
    apply_settings(app, &f);
    if f.match_replace.is_empty() {
        app.mr_rules = crate::rewrite::defaults();
    }
    app.project_name = f.name;
    let mut max_id = f
        .next_entry_id
        .max(app.history.rows().iter().map(|r| r.id).max().unwrap_or(0));
    for e in f.history {
        let mut e = std::sync::Arc::unwrap_or_clone(e);
        if e.graphql.is_empty() {
            e.graphql = crate::graphql::operation_label(&e.request.text());
        }
        max_id = max_id.max(e.id);
        app.history.push(e);
    }
    *app.next_id.lock().unwrap_or_else(|e| e.into_inner()) = max_id;
    app.history_sel = None;
    app.site_map = crate::target::SiteMap::default();
    app.site_map_cursor = 0;
    app.target_selected_node = None;
    app.target_selected_history_id = None;
    app.sitemap_path = None;
    app.site_map_global_search.clear();
    app.site_map_panel_tab = 0;
    app.site_map_insights_cache = None;
    let ws_max = f.websocket_messages.iter().map(|m| m.id).max().unwrap_or(0);
    *app.proxy
        .ws_messages
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = f.websocket_messages;
    *app.proxy
        .ws_next_id
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = ws_max;
    app.ws_sel = None;
    app.ws_compose.clear();
    app.ws_compose_msg.clear();
    app.tasks = if f.tasks.is_empty() {
        crate::settings::default_tasks()
    } else {
        f.tasks
    };
    app.task_sel = 0;
    app.findings = f.imported_findings;
    app.finding_sel = 0;
    app.scan_profiles = if f.scan_profiles.is_empty() {
        crate::scan::ScanProfile::builtins()
    } else {
        f.scan_profiles
    };
    app.active_scan_profile = 0;
    *app.session.lock().unwrap_or_else(|e| e.into_inner()) = f.session;
    app.sess_macro_sel = 0;
    app.sess_msg.clear();
    app.sess_macro_running = false;
    app.org_collections = f.org_collections;
    app.organizer = f.organizer;
    crate::organizer::renumber(&mut app.organizer);
    crate::organizer::adopt_orphans(&mut app.organizer, &mut app.org_collections);
    app.org_collection = crate::organizer::INBOX;
    app.org_sel = None;
    app.org_renaming = None;
    app.org_new_collection = None;
    app.org_message.clear();
    app.rep_renaming = None;
    app.rep_grouping = None;
    app.ws_rep_messages.clear();
    app.ws_rep_sel = None;
    app.ws_rep_draft.clear();
    app.ws_iter_list.clear();
    app.ws_iter_msg.clear();
    app.disc_hits.clear();
    app.disc_sel = None;
    app.disc_sent = 0;
    app.disc_max_shown = 0;
    app.disc_last_url.clear();
    app.disc_msg.clear();
    if !f.repeater_tabs.is_empty() {
        app.load_repeater_tabs(f.repeater_tabs, f.repeater_active);
    } else if !f.repeater_request.is_empty() {
        let method =
            crate::http::request_method(&f.repeater_request).unwrap_or_else(|| "GET".into());
        let tab = crate::repeater::RepeaterTab::new(
            1,
            "1".into(),
            &method,
            &f.repeater_url,
            &f.repeater_request,
        );
        app.load_repeater_tabs(vec![tab], 0);
    } else {
        app.reset_repeater();
    }
    if !f.intruder_template.is_empty() {
        app.int_target = f.intruder_target;
        app.int_template = f.intruder_template;
    } else {
        app.int_target = crate::settings::DEFAULT_INT_TARGET.into();
        app.int_template = crate::settings::DEFAULT_INT_TEMPLATE.into();
    }
    app.int_payloads = f.intruder_payloads;
    app.int_payloads_b = f.intruder_payloads_b;
    app.int_source_a = f.intruder_source_a;
    app.int_source_b = f.intruder_source_b;
    app.int_rules_a = f.intruder_rules_a;
    app.int_rules_b = f.intruder_rules_b;
    app.int_extra_sets = f.intruder_extra_sets;
    app.int_active_set = 0;
    app.int_grep_match = f.intruder_grep_match;
    app.int_grep_extract = f.intruder_grep_extract;
    app.int_compare_baseline = f.intruder_compare_baseline;
    app.int_attack = f.intruder_attack;
    app.int_payload_encoding = f.intruder_payload_encoding;
    app.int_result_extract_names.clear();
    app.int_filter = Default::default();
    app.int_results.clear();
    app.int_result_sel = None;
    app.interactor_server = match f.interactor_server {
        Some(named) => named,
        None => default_relay(app),
    };
    app.interactor_token = f.interactor_token;
    app.interactor_session = f.interactor_session;
    app.scan_login_user = f.scan_login_user;
    app.scan_login_password = f.scan_login_password;
    app.interactor_registering = false;
    app.interactor_sel = None;
    app.interactor_payloads = f.interactor_payloads;
    app.interactor_interactions = f.interactor_interactions;
    crate::interactor::renumber(&mut app.interactor_interactions);
    app.interactor_auto_poll = false;
    app.interactor_last_poll = None;
    app.interactor_view = crate::interactor::InteractorView::default();
    app.intercept_default = f.intercept_at_startup;
    if app
        .proxy
        .intercept
        .load(std::sync::atomic::Ordering::SeqCst)
        != app.intercept_default
    {
        crate::ui_proxy::toggle_intercept(app);
    }
}
