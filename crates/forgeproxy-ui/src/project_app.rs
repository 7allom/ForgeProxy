//! Application-state load, save, autosave, and reset glue for `.forge` project files.
//!
//! Pure `ProjectFile` serialization and SQLite I/O live in [`crate::project`]; this module
//! bridges `ProjectFile` with the live GUI [`crate::state::App`].

use crate::project::{self, ProjectFile, AUTOSAVE_EVERY, FORMAT};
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
        next_entry_id: *app.global.next_id.lock().unwrap_or_else(|e| e.into_inner()),
        websocket_messages: app
            .global
            .proxy
            .ws_messages
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone(),
        tool_runs: Vec::new(),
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
        scan_login_url: app.scan_login_url.clone(),
        scan_login_in_indicator: app.scan_login_in_indicator.clone(),
        scan_login_out_indicator: app.scan_login_out_indicator.clone(),
        interactor_payloads: app.interactor_payloads.clone(),
        interactor_interactions: app.interactor_interactions.clone(),
        intercept_at_startup: app.intercept_default,
        intercept_only_in_scope: app.intercept_only_in_scope,
        tls_passthrough: app.tls_passthrough.clone(),
        skip_extensions: app.skip_extensions.clone(),
        overrides: app.overrides.clone(),
        imported_findings: app.findings.clone(),
        scan_profiles: app.scan_profiles.clone(),
        active_scan_profile: app.active_scan_profile,
        filter_presets: app.project.filter_presets.clone(),
        session: app
            .session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone(),
        seq_template: app.seq_template.clone(),
        seq_origin: app.seq_origin.clone(),
        seq_location: app.seq_location.clone(),
        seq_format: app.seq_format,
        seq_target_samples: app.seq_target_samples,
        seq_samples: app.seq_samples.clone(),
        seq_paste: app.seq_paste.clone(),
        seq_analysis: app.seq_analysis.clone(),
        comparer_items: app.comparer_items.clone(),
        comparer_sel_a: app.comparer_sel_a,
        comparer_sel_b: app.comparer_sel_b,
        comparer_next_id: app.comparer_next_id,
        dec_blocks: app
            .dec_blocks
            .iter()
            .map(|b| project::DecoderBlock {
                text: b.text.clone(),
                hex: b.hex,
                label: b.label.clone(),
            })
            .collect(),
        dec_raw: app.dec_raw.clone(),
        dec_hex_input: app.dec_hex_input.clone(),
        dec_view: app.dec_view,
        dec_hmac_key: app.dec_hmac_key.clone(),
        jwt_input: app.jwt_input.clone(),
        disc_base_url: app.disc_base_url.clone(),
        disc_source: app.disc_source.clone(),
        disc_list: app.disc_list.clone(),
        disc_include_sitemap: app.disc_include_sitemap,
        disc_extensions: app.disc_extensions.clone(),
        disc_max_depth: app.disc_max_depth,
        disc_max_requests: app.disc_max_requests,
        disc_concurrency: app.disc_concurrency,
        disc_delay_ms: app.disc_delay_ms,
        disc_respect_scope: app.disc_respect_scope,
        disc_hits: app.disc_hits.clone(),
        rep_ws_mode: app.rep_ws_mode,
        ws_rep_url: app.ws_rep_url.clone(),
        ws_rep_headers: app.ws_rep_headers.clone(),
        ws_rep_messages: app.ws_rep_messages.clone(),
        ws_rep_draft: app.ws_rep_draft.clone(),
        ws_rep_binary: app.ws_rep_binary,
        ws_iter_source: app.ws_iter_source.clone(),
        ws_iter_list: app.ws_iter_list.clone(),
        ws_iter_delay_ms: app.ws_iter_delay_ms,
    }
}

/// Remove orphaned temporary project databases left behind by crashed sessions.
pub fn sweep_orphaned_temporary_stores() -> usize {
    crate::store::sweep_orphaned_temporary_stores()
}

/// Save the open project to `path`.
///
/// Serializes with background [`autosave`] using `write_lock` and advances `seq`/`committed_seq`
/// so an in-flight autosave with an older snapshot cannot overwrite this save.
pub fn save(app: &App, path: &str) -> Result<(), String> {
    let p = std::path::Path::new(path);
    project::make_parent(p)?;
    let _guard = app.autosave.write_lock.lock().unwrap_or_else(|e| e.into_inner());
    let gen = app
        .autosave
        .seq
        .fetch_add(1, std::sync::atomic::Ordering::AcqRel)
        + 1;
    if app.global.history.path().as_deref() != Some(p) {
        app.global.history.save_as(p)?;
    }
    project::save_into(&snapshot(app), &app.global.history, path)?;
    app.autosave
        .committed_seq
        .fetch_max(gen, std::sync::atomic::Ordering::Release);
    Ok(())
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
    let gen = app
        .autosave
        .seq
        .fetch_add(1, std::sync::atomic::Ordering::AcqRel)
        + 1;
    let file = snapshot(app);
    let (store, written, write_lock, committed_seq, events) = (
        app.global.history.clone(),
        app.autosave.written.clone(),
        app.autosave.write_lock.clone(),
        app.autosave.committed_seq.clone(),
        app.global.proxy.events.clone(),
    );
    std::thread::spawn(move || {
        if let Err(e) = project::autosave_serialized(
            &file,
            &store,
            &path,
            &written,
            &write_lock,
            &committed_seq,
            gen,
        ) {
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
    app.global.history.open(p)?;
    apply_all(app, f);
    if let Ok(runs) = app.global.history.list_tool_runs() {
        app.runs.replace_with_persisted(runs);
    }
    app.automation_run_sel = None;
    app.project_path = Some(path.to_string());
    Ok(())
}

/// Apply only the settings part (scope and rules).
pub fn apply_settings(app: &mut App, f: &ProjectFile) {
    app.target_scope = f.scope();
    app.intercept_only_in_scope = f.intercept_only_in_scope;
    app.intercept_default = f.intercept_at_startup;
    app.tls_passthrough = f.tls_passthrough.clone();
    app.skip_extensions = f.skip_extensions.clone();
    app.overrides = f.overrides.clone();
    if !f.scan_profiles.is_empty() {
        app.scan_profiles = f.scan_profiles.clone();
        app.active_scan_profile = app
            .active_scan_profile
            .min(app.scan_profiles.len().saturating_sub(1));
    }
    if !f.filter_presets.is_empty() {
        app.project.filter_presets = f.filter_presets.clone();
    }
    app.scan_login_user = f.scan_login_user.clone();
    app.scan_login_password = f.scan_login_password.clone();
    app.scan_login_url = f.scan_login_url.clone();
    app.scan_login_in_indicator = f.scan_login_in_indicator.clone();
    app.scan_login_out_indicator = f.scan_login_out_indicator.clone();
    *app.session.lock().unwrap_or_else(|e| e.into_inner()) = f.session.clone();
    if !f.match_replace.is_empty() {
        app.mr_rules = f.match_replace.clone();
    }
    app.mark_config_dirty();
}

fn default_relay(app: &App) -> String {
    let configured = app.global.settings.interactor_default_server.trim();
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
    for t in &mut app.repeater_tabs {
        t.cancel_send();
    }
    app.int_stop
        .store(true, std::sync::atomic::Ordering::SeqCst);
    app.int_pause
        .store(false, std::sync::atomic::Ordering::SeqCst);
    app.int_attack_id = app.int_attack_id.wrapping_add(1);
    app.int_running = false;
    app.seq_stop
        .store(true, std::sync::atomic::Ordering::SeqCst);
    app.seq_run_id = app.seq_run_id.wrapping_add(1);
    app.seq_running = false;
    app.ws_iter_stop
        .store(true, std::sync::atomic::Ordering::SeqCst);
    app.ws_iter_running = false;
    app.runs.cancel_all();
    if let Some(handle) = app.project.browser_signin_handle.take() {
        handle.cancel();
    }
    app.project.browser_signin_modal = None;
    app.project.reauth_prompt = None;
    crate::ui_proxy::drop_all(app);
    crate::actions::ws_replay_disconnect(app);
    crate::actions::stop_discovery(app);
}

fn clear_shared_runtime(app: &mut App) {
    *app.global.next_id.lock().unwrap_or_else(|e| e.into_inner()) = 0;
    app.global
        .proxy
        .ws_messages
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
    *app.global
        .proxy
        .ws_next_id
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = 0;
    app.global
        .proxy
        .events
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
    app.global.project_epoch = app.global.project_epoch.wrapping_add(1);
}

fn replace_workspace(app: &mut App) {
    let relay = default_relay(app);
    let encoding = app.global.settings.int_payload_encoding;
    let repaint = app.global.repaint.clone();
    let run_ids = app.project.next_run_ids();
    app.project = crate::state::ProjectWorkspaceState::fresh(relay, encoding, repaint, run_ids);
}

fn sync_intercept_default(app: &mut App) {
    if app
        .global
        .proxy
        .intercept
        .load(std::sync::atomic::Ordering::SeqCst)
        != app.project.intercept_default
    {
        crate::ui_proxy::toggle_intercept(app);
    }
}

pub fn reset(app: &mut App) {
    stop_running_work(app);
    app.global.history.reset_temporary();
    clear_shared_runtime(app);
    replace_workspace(app);
    sync_intercept_default(app);
    app.mark_config_dirty();
    app.sync_proxy_config();
}

/// Apply the whole project (data and settings).
pub fn apply_all(app: &mut App, f: ProjectFile) {
    stop_running_work(app);
    clear_shared_runtime(app);
    replace_workspace(app);
    apply_settings(app, &f);
    if f.match_replace.is_empty() {
        app.mr_rules = crate::rewrite::defaults();
    }
    app.project_name = f.name;
    let mut max_id = f
        .next_entry_id
        .max(app.global.history.rows().iter().map(|r| r.id).max().unwrap_or(0));
    for e in f.history {
        let mut e = std::sync::Arc::unwrap_or_clone(e);
        if e.graphql.is_empty() {
            e.graphql = crate::graphql::operation_label(&e.request.text());
        }
        max_id = max_id.max(e.id);
        app.global.history.push(e);
    }
    *app.global.next_id.lock().unwrap_or_else(|e| e.into_inner()) = max_id;
    let ws_max = f.websocket_messages.iter().map(|m| m.id).max().unwrap_or(0);
    *app.global
        .proxy
        .ws_messages
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = f.websocket_messages;
    *app.global
        .proxy
        .ws_next_id
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = ws_max;
    app.tasks = if f.tasks.is_empty() {
        crate::settings::default_tasks()
    } else {
        f.tasks
    };
    app.findings = f.imported_findings;
    app.bump_findings_rev();
    app.scan_profiles = if f.scan_profiles.is_empty() {
        crate::scan::ScanProfile::builtins()
    } else {
        f.scan_profiles
    };
    app.active_scan_profile = f
        .active_scan_profile
        .min(app.scan_profiles.len().saturating_sub(1));
    app.project.filter_presets = f.filter_presets;
    *app.session.lock().unwrap_or_else(|e| e.into_inner()) = f.session;
    app.project.proxy_sync_cursor = app.global.history.rows().back().map(|e| e.id).unwrap_or(0);
    // Sequencer
    app.seq_template = f.seq_template;
    app.seq_origin = f.seq_origin;
    app.seq_location = f.seq_location;
    app.seq_format = f.seq_format;
    app.seq_target_samples = f.seq_target_samples.max(1);
    app.seq_samples = f.seq_samples;
    app.seq_paste = f.seq_paste;
    app.seq_analysis = f.seq_analysis;
    // Comparer
    let cmp_max = f.comparer_items.iter().map(|it| it.id).max().unwrap_or(0);
    app.comparer_items = f.comparer_items;
    app.comparer_sel_a = f
        .comparer_sel_a
        .filter(|id| app.comparer_items.iter().any(|it| it.id == *id));
    app.comparer_sel_b = f
        .comparer_sel_b
        .filter(|id| app.comparer_items.iter().any(|it| it.id == *id));
    app.comparer_next_id = f.comparer_next_id.max(cmp_max);
    // Decoder & JWT
    if !f.dec_blocks.is_empty() {
        let blocks: Vec<crate::state::DecBlock> = f
            .dec_blocks
            .into_iter()
            .map(|b| crate::state::DecBlock {
                text: b.text,
                hex: b.hex,
                label: b.label,
            })
            .collect();
        let mut raw = f.dec_raw;
        if raw.len() < blocks.len() {
            for b in blocks.iter().skip(raw.len()) {
                raw.push(b.text.as_bytes().to_vec());
            }
        } else if raw.len() > blocks.len() {
            raw.truncate(blocks.len());
        }
        app.dec_blocks = blocks;
        app.dec_raw = raw;
    }
    app.dec_hex_input = f.dec_hex_input;
    app.dec_view = f.dec_view;
    app.dec_hmac_key = f.dec_hmac_key;
    app.jwt_input = f.jwt_input;
    // Discovery
    app.disc_base_url = f.disc_base_url;
    app.disc_source = f.disc_source;
    app.disc_list = f.disc_list;
    app.disc_include_sitemap = f.disc_include_sitemap;
    app.disc_extensions = f.disc_extensions;
    app.disc_max_depth = f.disc_max_depth;
    app.disc_max_requests = f.disc_max_requests;
    app.disc_concurrency = f.disc_concurrency.max(1);
    app.disc_delay_ms = f.disc_delay_ms;
    app.disc_respect_scope = f.disc_respect_scope;
    app.disc_hits = f.disc_hits;
    // WebSocket Replay & WS Iterator
    app.rep_ws_mode = f.rep_ws_mode;
    app.ws_rep_url = f.ws_rep_url;
    app.ws_rep_headers = f.ws_rep_headers;
    app.ws_rep_messages = f.ws_rep_messages;
    app.ws_rep_draft = f.ws_rep_draft;
    app.ws_rep_binary = f.ws_rep_binary;
    app.ws_iter_source = f.ws_iter_source;
    app.ws_iter_list = f.ws_iter_list;
    app.ws_iter_delay_ms = f.ws_iter_delay_ms;
    app.org_collections = f.org_collections;
    app.organizer = f.organizer;
    crate::organizer::renumber(&mut app.project.organizer);
    crate::organizer::adopt_orphans(&mut app.project.organizer, &mut app.project.org_collections);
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
    }
    app.int_payloads = f.intruder_payloads;
    app.int_payloads_b = f.intruder_payloads_b;
    app.int_source_a = f.intruder_source_a;
    app.int_source_b = f.intruder_source_b;
    app.int_rules_a = f.intruder_rules_a;
    app.int_rules_b = f.intruder_rules_b;
    app.int_extra_sets = f.intruder_extra_sets;
    app.int_grep_match = f.intruder_grep_match;
    app.int_grep_extract = f.intruder_grep_extract;
    app.int_compare_baseline = f.intruder_compare_baseline;
    app.int_attack = f.intruder_attack;
    app.int_payload_encoding = f.intruder_payload_encoding;
    app.interactor_server = match f.interactor_server {
        Some(named) => named,
        None => default_relay(app),
    };
    app.interactor_token = f.interactor_token;
    app.interactor_session = f.interactor_session;
    app.scan_login_user = f.scan_login_user;
    app.scan_login_password = f.scan_login_password;
    app.scan_login_url = f.scan_login_url;
    app.scan_login_in_indicator = f.scan_login_in_indicator;
    app.scan_login_out_indicator = f.scan_login_out_indicator;
    app.interactor_payloads = f.interactor_payloads;
    app.interactor_interactions = f.interactor_interactions;
    crate::interactor::renumber(&mut app.interactor_interactions);
    app.intercept_default = f.intercept_at_startup;
    sync_intercept_default(app);
    app.mark_config_dirty();
    app.sync_proxy_config();
}

#[cfg(test)]
mod tests {
    use crate::project::*;
    use crate::project_app::{apply_all, apply_settings, autosave, open, reset, save, snapshot};
    use crate::scope::ScopeRule;
    use crate::state::App;
    use crate::test_utils::assert_table;

    /// Repeater and Intruder start a new project on the same baseline origin, and the Intruder
    /// template's Host header agrees with its target: the default request is sendable as written,
    /// and the Target/Host sync has nothing to correct on the first frame.
    #[test]
    fn a_new_project_starts_both_tools_on_the_same_origin() {
        use crate::http::{DEFAULT_REP_REQUEST, DEFAULT_REP_URL, host_header, host_header_value, url_parts};
        use crate::settings::{DEFAULT_INT_TARGET, DEFAULT_INT_TEMPLATE};
        use crate::test_utils::assert_table;
        let (rep_scheme, rep_authority, _) = url_parts(DEFAULT_REP_URL);
        let (int_scheme, int_authority, _) = url_parts(DEFAULT_INT_TARGET);
        // positions are the user's to move, so the header is read with the markers stripped
        let template = DEFAULT_INT_TEMPLATE.replace('§', "");
        let cases: [(&str, String, String); 4] = [
            ("Intruder and Repeater share the scheme", int_scheme.clone(), rep_scheme),
            ("Intruder and Repeater share the authority", int_authority.clone(), rep_authority),
            ("the template's Host header matches the target", host_header(&template).unwrap_or_default(), host_header_value(&int_scheme, &int_authority)),
            ("Repeater's request still matches its own bar", host_header(DEFAULT_REP_REQUEST).unwrap_or_default(), "example.com".to_string()),
        ];
        assert_table!(cases, |idx, (what, got, want)| {
            assert_eq!(got, want, "case #{idx} ({what})");
        });
    }
    #[test]
    fn project_round_trip() {
        let mut f = ProjectFile { version: 1, name: "t".into(), ..Default::default() };
        f.target_scope.include.push(ScopeRule::new("https://a.test/"));
        f.target_scope.exclude.push(ScopeRule::new("https://a.test/logout"));
        f.match_replace = crate::rewrite::defaults();
        let json = serde_json::to_string(&f).unwrap();
        assert!(!json.contains("scope_include"), "old fields aren't written");
        let back: ProjectFile = serde_json::from_str(&json).unwrap();
        assert_eq!(back.scope(), f.target_scope);
        assert_eq!(back.match_replace.len(), 12);
    }

    /// An app with an Organizer worth saving: two collections, an item in each, with the
    /// statuses, highlights and notes that make a triage worth keeping.
    fn organized_app() -> App {
        let ctx = eframe::egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        let mut app = App::new(&cc, Some("/dev/null".into()), None, false);
        crate::actions::send_to_organizer(
            &mut app,
            "http://shop.test/cart?id=2",
            "GET /cart?id=2 HTTP/1.1\nHost: shop.test\n\n",
            "HTTP/1.1 200 OK\ncontent-length: 2\n\nok",
        );
        crate::actions::send_to_organizer(
            &mut app,
            "http://api.test/v1/login",
            "POST /v1/login HTTP/1.1\nHost: api.test\n\nuser=root",
            "HTTP/1.1 401 Unauthorized\n\ndenied",
        );
        let auth = crate::organizer::add_collection(&mut app.org_collections, "Auth flows");
        app.organizer[1].collection = auth;
        app.organizer[0].status = crate::state::OrgStatus::Postponed;
        app.organizer[0].highlight = Some(3);
        app.organizer[0].note = "comes back twice\nsecond line".into();
        app.organizer[1].status = crate::state::OrgStatus::Done;
        app.organizer[1].note = "401 as it should".into();
        app
    }

    /// A project file carries the whole of the Organizer: its collections, which collection
    /// each item is in, the raw request and response, and the status, highlight and notes the
    /// triage put on them. Work done in the Organizer is the kind nobody wants to do twice.
    #[test]
    fn a_project_keeps_the_organizer_whole() {
        let app = organized_app();
        let saved = serde_json::to_string(&snapshot(&app)).unwrap();
        let back: ProjectFile = serde_json::from_str(&saved).unwrap();

        let mut loaded = {
            let ctx = eframe::egui::Context::default();
            let cc = eframe::CreationContext::_new_kittest(ctx);
            App::new(&cc, Some("/dev/null".into()), None, false)
        };
        apply_all(&mut loaded, back);

        assert_eq!(loaded.org_collections, app.org_collections, "the collections, with their ids and names");
        assert_eq!(loaded.organizer.len(), 2);
        for (got, want) in loaded.organizer.iter().zip(app.organizer.iter()) {
            let what = format!("item #{}", want.id);
            assert_eq!((got.id, got.collection), (want.id, want.collection), "{what}: its id and the collection it is in");
            assert_eq!((&got.method, &got.host, &got.path, &got.url), (&want.method, &want.host, &want.path, &want.url), "{what}: its address");
            assert_eq!(got.request, want.request, "{what}: the raw request");
            assert_eq!(got.response, want.response, "{what}: the raw response");
            assert_eq!(got.status, want.status, "{what}: its status");
            assert_eq!(got.highlight, want.highlight, "{what}: its highlight");
            assert_eq!(got.note, want.note, "{what}: its notes, line breaks and all");
        }
        assert_eq!(loaded.organizer[0].note.lines().count(), 2, "a note of two lines comes back as two");
        // and the table can be drawn from what came back: each collection shows its own item
        let view = crate::organizer::OrgView::default();
        let auth = loaded.org_collections[1].id;
        assert_eq!(crate::organizer::rows(&loaded.organizer, crate::organizer::INBOX, &view).len(), 1);
        assert_eq!(crate::organizer::rows(&loaded.organizer, auth, &view).len(), 1);
    }

    /// A project saved before the Organizer had collections, or ids for its items, has to
    /// open without either -- with everything in the inbox and an id apiece, rather than a
    /// table of items that cannot be told apart.
    #[test]
    fn an_organizer_from_an_older_project_opens_in_the_inbox() {
        let old = r#"{"version":1,"name":"o","match_replace":[],"history":[],"tasks":[],
            "organizer":[
                {"method":"GET","host":"shop.test","path":"/cart","note":"had a look","highlight":2,"status":"Postponed"},
                {"method":"POST","host":"api.test","path":"/login","note":"","highlight":null,"status":"New"}
            ],
            "repeater_url":"","repeater_request":"","intruder_target":"","intruder_template":"","intruder_payloads":"","intruder_payloads_b":"","interactor_server":""}"#;
        let f: ProjectFile = serde_json::from_str(old).expect("an older project file still reads");
        assert_eq!(f.org_collections, crate::organizer::default_collections(), "the inbox stands in for the collections it has none of");

        let ctx = eframe::egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        let mut app = App::new(&cc, Some("/dev/null".into()), None, false);
        apply_all(&mut app, f);

        assert_eq!(app.organizer.iter().map(|it| it.id).collect::<Vec<_>>(), [1, 2], "an id apiece");
        assert!(app.organizer.iter().all(|it| it.collection == crate::organizer::INBOX), "everything in the inbox");
        assert_eq!(app.organizer[0].note, "had a look", "and what the file did hold is kept");
        assert_eq!(app.organizer[0].highlight, Some(2));
        assert_eq!(app.organizer[0].status, crate::state::OrgStatus::Postponed);
        // both rows are in the table, and they are two rows and not one
        let rows = crate::organizer::rows(&app.organizer, crate::organizer::INBOX, &crate::organizer::OrgView::default());
        assert_eq!(rows.len(), 2);
        assert_eq!(app.organizer[rows[0]].id, 1);
    }

    /// Saving and reading a real file on disk, rather than the JSON in between.
    #[test]
    fn the_organizer_survives_a_file_on_disk() {
        let app = organized_app();
        let dir = std::env::temp_dir().join(format!("forgeproxy-organizer-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("triage.forge").display().to_string();
        save(&app, &path).unwrap();
        let f = read(&path).expect("the file reads back");
        assert_eq!(f.org_collections, app.org_collections);
        assert_eq!(f.organizer.len(), 2);
        assert_eq!(f.organizer[1].note, "401 as it should");
        assert_eq!(f.organizer[1].collection, app.org_collections[1].id);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A project keeps the session its payloads were handed out under, and what has come
    /// back so far. Payloads live out in the world for as long as whatever they were put
    /// into does: a project reopened next week has to be able to go on collecting for them,
    /// which it can only do with the same correlation id and the same key.
    #[test]
    fn a_project_keeps_the_interactor_session_and_what_it_caught() {
        let ctx = eframe::egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        let mut app = App::new(&cc, Some("/dev/null".into()), None, false);
        app.interactor_server = "relay.test".into();
        app.interactor_token = "s3cret".into();
        let mut session = crate::interactor::OastSession::begin("relay.test");
        session.prepare().expect("a session key");
        session.registered = true;
        let payload = session.new_payload("Login Flow", true);
        app.interactor_payloads.push(payload.clone());
        app.interactor_session = Some(session.clone());
        app.interactor_interactions.push(crate::interactor::InteractorInteraction {
            id: 1,
            interaction_type: "DNS".into(),
            client_ip: "203.0.113.7".into(),
            timestamp: "2026-11-14T09:30:00Z".into(),
            protocol_details: "A lookup".into(),
            comment: "Custom data: login-flow".into(),
            payload: payload.clone(),
            query_type: "A".into(),
            raw_request: ";; QUESTION\nlogin-flow.relay.test. IN A".into(),
            raw_response: ";; ANSWER\nlogin-flow.relay.test. 60 IN A 203.0.113.1".into(),
            unique_id: session.payloads[0].unique_id.clone(),
        });

        let saved = serde_json::to_string(&snapshot(&app)).unwrap();
        let back: ProjectFile = serde_json::from_str(&saved).unwrap();
        let mut loaded = {
            let ctx = eframe::egui::Context::default();
            let cc = eframe::CreationContext::_new_kittest(ctx);
            App::new(&cc, Some("/dev/null".into()), None, false)
        };
        apply_all(&mut loaded, back);

        assert_eq!(loaded.interactor_server, "relay.test");
        assert_eq!(loaded.interactor_token, "s3cret");
        assert_eq!(loaded.interactor_payloads, std::slice::from_ref(&payload));
        let kept = loaded.interactor_session.as_ref().expect("the session came back");
        assert_eq!(kept, &session, "the whole session: its ids, its key and the payloads it handed out");
        assert!(kept.private_key_pem.contains("PRIVATE KEY"), "with the key that can still read what the relay sends");
        assert_eq!(kept.payloads[0].custom_data, "login-flow");


        let hits = &loaded.interactor_interactions;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].raw_request, ";; QUESTION\nlogin-flow.relay.test. IN A", "the message it carried");
        assert_eq!(hits[0].raw_response, ";; ANSWER\nlogin-flow.relay.test. 60 IN A 203.0.113.1");
        assert_eq!(hits[0].query_type, "A");
        assert_eq!(hits[0].unique_id, session.payloads[0].unique_id);
        assert_eq!(hits[0].comment, "Custom data: login-flow");
    }

    /// A project saved before any of this opens with no session and nothing collected, on
    /// the relay a new project starts on.
    #[test]
    fn a_project_from_before_the_interactor_session_opens_clean() {
        let old = r#"{"version":1,"name":"o","match_replace":[],"history":[],"tasks":[],"organizer":[],
            "repeater_url":"","repeater_request":"","intruder_target":"","intruder_template":"","intruder_payloads":"","intruder_payloads_b":"","interactor_server":""}"#;
        let f: ProjectFile = serde_json::from_str(old).expect("an older project file still reads");
        assert!(f.interactor_session.is_none());
        assert!(f.interactor_interactions.is_empty());

        let ctx = eframe::egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        let mut app = App::new(&cc, Some("/dev/null".into()), None, false);
        apply_all(&mut app, f);
        assert_eq!(app.interactor_server, crate::interactor::DEFAULT_SERVER, "a file with no server named opens on the one a new project uses");
        assert!(app.interactor_session.is_none());
        assert!(app.interactor_token.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn project_files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let ctx = eframe::egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        let app = App::new(&cc, Some("/dev/null".into()), None, false);
        let dir = std::env::temp_dir().join(format!("forgeproxy-project-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("p.forge");
        let path_s = path.display().to_string();
        save(&app, &path_s).unwrap();
        let mode = || std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(), 0o600);
        // an older, world-readable file is tightened when saved over
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        save(&app, &path_s).unwrap();
        assert_eq!(mode(), 0o600);
        assert!(read(&path_s).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_in_scope_is_saved() {
        let f = ProjectFile { intercept_only_in_scope: true, tls_passthrough: vec!["*.pinned.test".into()], ..Default::default() };
        let back: ProjectFile = serde_json::from_str(&serde_json::to_string(&f).unwrap()).unwrap();
        assert!(back.intercept_only_in_scope);
        assert_eq!(back.tls_passthrough, ["*.pinned.test"]);
        // projects saved before the setting existed load with it off
        let old: ProjectFile = serde_json::from_str(r#"{"version":1,"name":"o","scope_include":[],"scope_exclude":[],"scope_advanced":false,"match_replace":[],"history":[],"tasks":[],"organizer":[],
            "repeater_url":"","repeater_request":"","intruder_target":"","intruder_template":"","intruder_payloads":"","intruder_payloads_b":"","interactor_server":""}"#).unwrap();
        assert!(!old.intercept_only_in_scope);
        assert!(old.tls_passthrough.is_empty());
        assert_eq!(old.skip_extensions, crate::rules::default_skip_extensions(), "older files get the default list");
    }

    #[test]
    fn old_scope_fields_migrate() {
        let json = r#"{"version":1,"name":"old","scope_include":[{"enabled":true,"prefix":"https://a.test/","subdomains":true}],
            "scope_exclude":[],"scope_advanced":false,"match_replace":[],"history":[],"tasks":[],"organizer":[],
            "repeater_url":"","repeater_request":"","intruder_target":"","intruder_template":"","intruder_payloads":"",
            "intruder_payloads_b":"","interactor_server":""}"#;
        let f: ProjectFile = serde_json::from_str(json).unwrap();
        let s = f.scope();
        assert_eq!(s.include.len(), 1);
        assert!(s.include[0].subdomains);
        assert!(s.is_in_scope("https://api.a.test/"));
    }

    #[test]
    fn project_file_names() {
        assert_eq!(default_file_name("My shop"), "My_shop.forge");
        assert_eq!(default_file_name(""), "project.forge");
        assert!(default_path("x").ends_with("x.forge"));
        use std::path::PathBuf;
        assert_eq!(with_extension(PathBuf::from("/a/b")), PathBuf::from("/a/b.forge"));
        assert_eq!(with_extension(PathBuf::from("/a/b.forge")), PathBuf::from("/a/b.forge"));
        assert_eq!(with_extension(PathBuf::from("/a/b.json")), PathBuf::from("/a/b.json"));
    }

    #[test]
    fn reset_starts_an_empty_temporary_project() {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        // a screenshot path keeps the proxy listener off
        let mut app = crate::state::App::new(&cc, Some("/dev/null".into()), None, false);
        app.global.history.push(crate::http::HttpEntry {
            row: crate::http::EntryRow {
                id: 1, tool: "Proxy".into(), method: "GET".into(), host: "h".into(), path: "/".into(), status: "200 OK".into(),
                length: 0, mime: String::new(), url: String::new(), truncated: false, time: 0, elapsed_ms: 0, graphql: String::new(),
                ..Default::default()
            }, request: Default::default(), response: Default::default(),
        });
        *app.global.next_id.lock().unwrap() = 1;
        app.target_scope.add("https://shop.test");
        app.add_repeater_tab("GET", "https://x.test/", "GET / HTTP/1.1\n\n");
        app.int_payloads = "a\nb".into();
        app.tls_passthrough.push("pinned.test".into());
        app.project_name = "Old".into();
        app.project_path = Some("/tmp/old.forge".into());
        assert!(app.has_project_data());
        reset(&mut app);
        assert!(!app.has_project_data());
        assert!(!app.has_unsaved_data());
        assert!(app.global.history.entries().is_empty());
        assert_eq!(*app.global.next_id.lock().unwrap(), 0);
        assert_eq!(app.repeater_tabs, crate::repeater::default_tabs());
        assert_eq!(app.active_repeater_tab, 0);
        assert!(app.tls_passthrough.is_empty());
        assert!(app.project_name.is_empty() && app.project_path.is_none());
    }

    /// What the Logger shows is the shared traffic store, and a project keeps it: every entry
    /// is there again when the project is reopened, whole, whichever tool recorded it -- and
    /// the next id carries on past the highest restored, so a new entry cannot be handed an id
    /// that one of them already holds.
    #[test]
    fn logger_entries_survive_a_save_and_reload() {
        let fresh = || {
            let ctx = egui::Context::default();
            let cc = eframe::CreationContext::_new_kittest(ctx);
            // a screenshot path keeps the proxy listener off
            crate::state::App::new(&cc, Some("/dev/null".into()), None, false)
        };
        let entry = |id: usize, tool: &str, host: &str, path: &str| crate::http::HttpEntry {
            row: crate::http::EntryRow {
                id,
                tool: tool.into(),
                method: "GET".into(),
                host: host.into(),
                path: path.into(),
                status: "200 OK".into(),
                length: 2,
                mime: "text/html".into(),
                url: format!("http://{host}{path}"),
                truncated: false,
                time: 1_700_000_000,
                elapsed_ms: 12,
                graphql: String::new(),
                ..Default::default()
            },
            request: format!("GET {path} HTTP/1.1\nHost: {host}\n\n").into(),
            response: "HTTP/1.1 200 OK\n\nok".into(),
        };

        // the store is behind a lock, so filling it needs no mutable borrow of the app
        let app = fresh();
        // the Logger shows every tool's traffic, not the proxy's alone
        for e in [
            entry(1, "Proxy", "shop.test", "/cart"),
            entry(2, "Repeater", "api.test", "/v1/users"),
            entry(3, "Intruder", "shop.test", "/pay"),
        ] {
            app.global.history.push(e);
        }
        *app.global.next_id.lock().unwrap() = 3;

        let dir = std::env::temp_dir().join(format!("forge-logger-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("p.forge").display().to_string();
        save(&app, &path).expect("it saves");
        assert_eq!(app.global.history.path().as_deref(), Some(std::path::Path::new(&path)), "the app carries on in the file it saved to");
        drop(app);
        // the temporary project's database went when the project moved into the file
        let mut loaded = fresh();
        open(&mut loaded, &path).expect("and opens again");

        let kept: Vec<(usize, String, String, String)> = loaded
            .global
            .history
            .entries()
            .iter()
            .map(|e| (e.id, e.tool.clone(), e.host.clone(), e.path.clone()))
            .collect();
        assert_eq!(kept.len(), 3, "every entry came back");
        assert_eq!(kept[0], (1, "Proxy".into(), "shop.test".into(), "/cart".into()));
        assert_eq!(kept[1], (2, "Repeater".into(), "api.test".into(), "/v1/users".into()));
        assert_eq!(kept[2], (3, "Intruder".into(), "shop.test".into(), "/pay".into()));

        // the messages come back whole, which is what the detail pane under the table reads
        let first = loaded.global.history.entries()[0].clone();
        assert_eq!(first.request, "GET /cart HTTP/1.1\nHost: shop.test\n\n".into());
        assert_eq!(first.response, "HTTP/1.1 200 OK\n\nok".into());
        assert_eq!(first.url, "http://shop.test/cart");
        assert_eq!((first.status.as_str(), first.length, first.mime.as_str()), ("200 OK", 2, "text/html"));
        assert_eq!((first.time, first.elapsed_ms), (1_700_000_000, 12));
        assert_eq!(*loaded.global.next_id.lock().unwrap(), 3, "and the next id carries on past the highest restored");
        drop(loaded);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An entry saved by a version before entries carried an address, a duration or a
    /// truncation flag still opens, with those at their defaults rather than failing the whole
    /// project file.
    #[test]
    fn a_logger_entry_from_an_older_project_still_reads() {
        let old = r#"{"id":9,"tool":"Proxy","method":"GET","host":"h.test","path":"/","status":"200 OK",
            "length":0,"mime":"","request":"GET / HTTP/1.1\n\n","response":""}"#;
        let e: crate::http::HttpEntry = serde_json::from_str(old).expect("an older entry still reads");
        assert_eq!((e.id, e.tool.as_str(), e.host.as_str()), (9, "Proxy", "h.test"));
        assert!(e.url.is_empty(), "with no address recorded");
        assert_eq!((e.truncated, e.time, e.elapsed_ms), (false, 0, 0));
    }

    /// The open project's state is saved on its own, off the window's thread, once it has
    /// changed; an unchanged project is not written again, and a save meant for a project that
    /// has since been closed does not land in the one opened after it.
    #[test]
    fn autosave_writes_what_changed_and_only_into_its_own_project() {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        let mut app = App::new(&cc, Some("/dev/null".into()), None, false);
        let dir = std::env::temp_dir().join(format!("forge-autosave-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (a, b) = (dir.join("a.forge").display().to_string(), dir.join("b.forge").display().to_string());
        app.project_name = "first".into();
        save(&app, &a).expect("saved");
        app.project_path = Some(a.clone());
        let written = std::sync::atomic::AtomicU64::new(0);

        app.int_payloads = "one\ntwo".into();
        assert_eq!(autosave_now(&snapshot(&app), &app.global.history, &a, &written), Ok(true), "a change is written");
        assert_eq!(read(&a).unwrap().intruder_payloads, "one\ntwo");
        assert_eq!(autosave_now(&snapshot(&app), &app.global.history, &a, &written), Ok(false), "and not again while nothing changes");

        // traffic needs no autosave: it is in the file as soon as it is recorded (after batch flush)
        app.global.history.push(crate::test_utils::HttpFixture::get("h.test", "/live").into_history_entry(1, "Proxy"));
        app.global.history.flush();
        assert_eq!(crate::store::read_project(std::path::Path::new(&a)).unwrap().max_entry_id, 1);

        // a save taken for `a` arrives after the app has moved on to `b`
        app.int_payloads = "a's last".into();
        let stale = snapshot(&app);
        app.int_payloads = "b's own".into();
        save(&app, &b).expect("saved as b");
        autosave_now(&stale, &app.global.history, &a, &written).expect("dropped quietly");
        assert_eq!(read(&b).unwrap().intruder_payloads, "b's own", "b is not overwritten with a's state");

        // the timer: nothing is attempted before the interval has passed
        app.autosave.last = std::time::Instant::now();
        app.project_path = Some(b.clone());
        app.int_payloads = "not yet".into();
        autosave(&mut app);
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert_eq!(read(&b).unwrap().intruder_payloads, "b's own", "too soon");
        drop(app);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A project keeps where each Intruder input iteration set comes from; one saved before
    /// sets had sources opens with both as lists.
    #[test]
    fn intruder_input_sources_survive_a_save() {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        let mut app = App::new(&cc, Some("/dev/null".into()), None, false);
        app.int_source_a = crate::intruder::InputSource::Numbers { from: 1, to: 9, step: 2, pad: 3, prefix: "u".into() };
        app.int_source_b = crate::intruder::InputSource::Characters { charset: "xy".into(), min_len: 1, max_len: 2, prefix: String::new() };
        let dir = std::env::temp_dir().join(format!("forge-sources-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("p.forge").display().to_string();
        let expected_a = app.int_source_a.clone();
        let expected_b = app.int_source_b.clone();
        save(&app, &path).expect("saved");
        drop(app);
        let ctx2 = egui::Context::default();
        let cc2 = eframe::CreationContext::_new_kittest(ctx2);
        let mut back = App::new(&cc2, Some("/dev/null".into()), None, false);
        open(&mut back, &path).expect("opened");
        assert_eq!(back.int_source_a, expected_a);
        assert_eq!(back.int_source_b, expected_b);
        let old: ProjectFile = serde_json::from_str(r#"{"version":1,"name":"o","match_replace":[],"tasks":[],"organizer":[],
            "repeater_url":"","repeater_request":"","intruder_target":"","intruder_template":"",
            "intruder_payloads":"a","intruder_payloads_b":""}"#).expect("an older project reads");
        assert_eq!(old.intruder_source_a, crate::intruder::InputSource::List);
        drop(back);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// "Save project as" moves a temporary project, traffic and all, into the file chosen, and
    /// the temporary database goes; saving that project as another file copies it there.
    #[test]
    fn save_as_carries_the_traffic_into_the_new_file() {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        let app = App::new(&cc, Some("/dev/null".into()), None, false);
        let temporary = app.global.history.path().expect("a temporary database");
        let mut e = crate::test_utils::HttpFixture::get("h.test", "/kept").into_history_entry(1, "Proxy");
        e.response = vec![0u8, 0xff, 0x10].into();
        app.global.history.push(e);
        let dir = std::env::temp_dir().join(format!("forge-saveas-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let first = dir.join("first.forge").display().to_string();
        save(&app, &first).expect("saved");
        assert!(!temporary.exists(), "the temporary project's database is gone");
        let second = dir.join("second.forge").display().to_string();
        save(&app, &second).expect("saved as another file");
        drop(app);
        for path in [&first, &second] {
            let store = crate::store::Store::at(std::path::Path::new(path)).unwrap();
            let kept = store.entries();
            assert_eq!(kept.len(), 1, "{path}");
            assert_eq!(kept[0].response.bytes(), &[0u8, 0xff, 0x10], "{path}: byte for byte");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A format-1 project (one JSON document) is turned into a format-2 one in place when it
    /// is opened: every entry byte for byte (a binary body saved as `{"b64": ...}`, a text one
    /// as a plain string, as every older build wrote them), the operations an older build
    /// never worked out filled in, the WebSocket messages and the settings kept, and nothing
    /// left beside the file. No backup copy is kept.
    #[test]
    fn a_format_1_project_is_migrated_in_place_when_opened() {
        // a body that is not UTF-8, worked out here rather than written into the fixture
        let body: Vec<u8> = (0..=255u8).rev().collect();
        let response: Vec<u8> = [b"HTTP/1.1 200 OK\nContent-Type: image/png\n\n".as_slice(), &body].concat();
        assert!(std::str::from_utf8(&response).is_err(), "the fixture really is binary");
        let binary = crate::http::HttpEntry {
            row: crate::http::EntryRow {
                id: 3, tool: "Proxy".into(), method: "GET".into(), host: "h.test".into(), path: "/logo.png".into(),
                status: "200 OK".into(), length: body.len(), mime: "image/png".into(),
                url: "http://h.test/logo.png".into(), time: 1, elapsed_ms: 2, ..Default::default()
            },
            request: "GET /logo.png HTTP/1.1\nHost: h.test\n\n".into(),
            response: response.clone().into(),
        };
        let binary_json = serde_json::to_value(&binary).unwrap();
        assert!(binary_json["response"]["b64"].is_string(), "a binary message is written as base64");
        let gql_body = r#"{"query":"mutation SignIn { signIn { token } }"}"#;
        let v1 = serde_json::json!({
            "version": crate::project::FORMAT, "name": "older", "match_replace": [], "tasks": [], "organizer": [],
            "repeater_url": "", "repeater_request": "", "intruder_target": "", "intruder_template": "",
            "intruder_payloads": "", "intruder_payloads_b": "", "interactor_server": "",
            "skip_extensions": ["png"],
            "history": [
                binary_json,
                // exactly as an older build wrote it: strings for both messages, no address,
                // duration or operation
                {"id": 9, "tool": "Proxy", "method": "POST", "host": "h.test", "path": "/graphql", "status": "200 OK",
                 "length": 2, "mime": "", "request": format!("POST /graphql HTTP/1.1\nContent-Type: application/json\n\n{gql_body}"),
                 "response": "HTTP/1.1 200 OK\n\nok"}
            ],
            "websocket_messages": [{"id": 4, "entry_id": 9, "host": "h.test", "path": "/socket", "direction": "ServerToClient",
                "opcode": "Text", "frames": 1, "compressed": false, "truncated": false, "length": 2, "payload": "hi", "time": 5}],
        });
        let dir = std::env::temp_dir().join(format!("forge-migrate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("old.forge");
        let path_s = path.display().to_string();
        std::fs::write(&path, serde_json::to_vec_pretty(&v1).unwrap()).unwrap();

        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        let mut app = App::new(&cc, Some("/dev/null".into()), None, false);
        open(&mut app, &path_s).expect("an older project opens");

        assert!(crate::store::is_database(&path), "the file itself is now a database");
        let left: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| !n.ends_with("-wal") && !n.ends_with("-shm") && !n.ends_with(".lock"))
            .collect();
        assert_eq!(left, vec!["old.forge".to_string()], "with no backup or half-written file beside it");
        let entries = app.global.history.entries();
        assert_eq!(entries.iter().map(|e| e.id).collect::<Vec<_>>(), vec![3, 9]);
        assert_eq!(entries[0].response.bytes(), response.as_slice(), "the binary body byte for byte");
        assert_eq!(entries[1].request.text(), format!("POST /graphql HTTP/1.1\nContent-Type: application/json\n\n{gql_body}"));
        assert_eq!(entries[1].graphql, "mutation SignIn", "the operation an older build never worked out");
        assert_eq!(app.project_name, "older");
        assert_eq!(app.skip_extensions, vec!["png".to_string()], "and the settings");
        assert_eq!(app.global.proxy.ws_messages.lock().unwrap().iter().map(|m| m.payload.clone()).collect::<Vec<_>>(), vec!["hi".to_string()]);
        assert_eq!(*app.global.next_id.lock().unwrap(), 9, "numbering carries on past the highest id");
        assert_eq!(app.project_path.as_deref(), Some(path_s.as_str()));

        // and it opens again as it is now, migrated once
        drop(app);
        let ctx2 = egui::Context::default();
        let cc2 = eframe::CreationContext::_new_kittest(ctx2);
        let mut again = App::new(&cc2, Some("/dev/null".into()), None, false);
        open(&mut again, &path_s).expect("the migrated file opens");
        assert_eq!(again.global.history.len(), 2);
        drop(again);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A format-1 file that cannot be read whole is left exactly as it was, and the app keeps
    /// the project it had open.
    #[test]
    fn a_failed_migration_leaves_the_old_file_alone() {
        let dir = std::env::temp_dir().join(format!("forge-migrate-bad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cut.forge");
        // cut off part-way through its traffic, as a full disk or an interrupted copy leaves one
        let cut = r#"{"version":1,"name":"cut","history":[{"id":1,"tool":"Proxy","method":"GET","host":"h","path":"/","status":"","length":0,"mime":"","request":"GET / HTTP/1.1\n\n","response":""},{"id":2,"#;
        std::fs::write(&path, cut).unwrap();
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        let mut app = App::new(&cc, Some("/dev/null".into()), None, false);
        app.global.history.push(crate::test_utils::HttpFixture::get("keep.test", "/").into_history_entry(1, "Proxy"));
        let err = open(&mut app, &path.display().to_string()).expect_err("it does not open");
        assert!(err.contains("Not a project file"), "{err}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), cut, "the file is untouched");
        let left: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
        assert_eq!(left.len(), 1, "nothing half-written is left beside it");
        assert_eq!(app.global.history.rows()[0].host, "keep.test", "and the open project is still open");
        drop(app);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Captured WebSocket messages belong in the project beside the traffic, and a project
    /// saved before any were captured has to open with none rather than refusing to open.
    #[test]
    fn websocket_messages_survive_a_save_and_a_project_without_them_still_opens() {
        let ctx = eframe::egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        let app = App::new(&cc, Some("/dev/null".into()), None, false);
        app.global.proxy.ws_messages.lock().unwrap().push(std::sync::Arc::new(crate::websocket::WsMessage {
            id: 1,
            entry_id: 7,
            host: "shop.test".into(),
            path: "/socket".into(),
            tls: Some(false),
            direction: crate::websocket::Direction::ServerToClient,
            opcode: crate::websocket::Opcode::Text,
            frames: 2,
            compressed: false,
            truncated: false,
            length: 5,
            payload: "hello".into(),
            time: 1234,
        }));
        let dir = std::env::temp_dir().join(format!("forge-ws-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("p.forge").display().to_string();
        save(&app, &path).expect("it saves");
        let read_back = read(&path).expect("and reads back");
        assert_eq!(read_back.websocket_messages.len(), 1);
        drop(app);
        let _ = std::fs::remove_dir_all(&dir);

        let ctx2 = eframe::egui::Context::default();
        let cc2 = eframe::CreationContext::_new_kittest(ctx2);
        let mut fresh = App::new(&cc2, Some("/dev/null".into()), None, false);
        fresh.ws_sel = Some(1);
        apply_all(&mut fresh, read_back);
        let kept = fresh.global.proxy.ws_messages.lock().unwrap().clone();
        assert_eq!(kept.len(), 1, "and the messages come back with the project");
        assert_eq!((kept[0].entry_id, kept[0].payload.as_str()), (7, "hello"));
        assert_eq!(kept[0].direction, crate::websocket::Direction::ServerToClient);
        assert_eq!(*fresh.global.proxy.ws_next_id.lock().unwrap(), 1, "and numbering carries on from what was kept");

        // a project saved before any of this opens with none, and nothing else is disturbed
        let old = r#"{"version":1,"name":"o","match_replace":[],"history":[],"tasks":[],"organizer":[],
            "repeater_url":"","repeater_request":"","intruder_target":"","intruder_template":"",
            "intruder_payloads":"","intruder_payloads_b":"","interactor_server":""}"#;
        let f: ProjectFile = serde_json::from_str(old).expect("an older project file still reads");
        assert!(f.websocket_messages.is_empty());
        apply_all(&mut fresh, f);
        assert!(fresh.global.proxy.ws_messages.lock().unwrap().is_empty(), "and opening it clears what the last project had");
        assert_eq!(fresh.ws_sel, None, "and the selection does not point into the project that was closed");
    }

    /// A project captured before operations were worked out holds the requests but not the
    /// operations. Reading them back off the requests on load is what stops an old project
    /// opening with an Operation column that is blank all the way down.
    #[test]
    fn an_older_projects_graphql_operations_are_filled_in_on_load() {
        let request = "POST /graphql HTTP/1.1\nHost: shop.test\nContent-Type: application/json\n\n                       {\"query\":\"mutation SignIn { signIn { token } }\"}";
        let old = format!(
            r#"{{"version":1,"name":"o","match_replace":[],"tasks":[],"organizer":[],
               "history":[{{"id":4,"tool":"Proxy","method":"POST","host":"shop.test","path":"/graphql",
                           "status":"200 OK","length":2,"mime":"application/json",
                           "request":{request},"response":"HTTP/1.1 200 OK\n\nok"}}],
               "repeater_url":"","repeater_request":"","intruder_target":"","intruder_template":"",
               "intruder_payloads":"","intruder_payloads_b":"","interactor_server":""}}"#,
            request = serde_json::to_string(request).expect("the request encodes"),
        );
        let f: ProjectFile = serde_json::from_str(&old).expect("an older project file still reads");
        assert!(f.history[0].graphql.is_empty(), "the file itself carries no operation");

        let ctx = eframe::egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        let mut app = App::new(&cc, Some("/dev/null".into()), None, false);
        apply_all(&mut app, f);

        let kept = app.global.history.entries();
        assert_eq!(kept[0].graphql, "mutation SignIn", "and the load works it out from the request");
    }

    /// A project saved while the app still had a separate browsing view opens unchanged. That
    /// view kept its own selection, and a file from then may carry a `discovered_items` of its
    /// own; nothing reads it any more, and a field nothing asks for is passed over rather than
    /// refused, so the rest of the project still loads.
    #[test]
    fn a_project_naming_a_view_that_no_longer_exists_still_opens() {
        let old = r#"{"version":1,"name":"older","match_replace":[],"tasks":[],"organizer":[],
            "discovered_items":[{"id":7,"host":"shop.test","path":"/cart"}],
            "discover_sel":3,
            "history":[{"id":4,"tool":"Proxy","method":"GET","host":"shop.test","path":"/pay",
                        "status":"200 OK","length":2,"mime":"text/html",
                        "request":"GET /pay HTTP/1.1\nHost: shop.test\n\n","response":"HTTP/1.1 200 OK\n\nok"}],
            "repeater_url":"","repeater_request":"","intruder_target":"","intruder_template":"",
            "intruder_payloads":"","intruder_payloads_b":"","interactor_server":"relay.test"}"#;
        let f: ProjectFile = serde_json::from_str(old).expect("a file naming the old view still reads");
        assert_eq!(f.name, "older", "the project's own fields came through");
        assert_eq!(f.history.len(), 1, "and so did its traffic");
        assert_eq!(f.interactor_server.as_deref(), Some("relay.test"));

        // and it applies to a running app, with the traffic where the Logger will find it
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        let mut app = crate::state::App::new(&cc, Some("/dev/null".into()), None, false);
        apply_all(&mut app, f);
        assert_eq!(app.project_name, "older");
        let kept = app.global.history.entries();
        assert_eq!(kept.len(), 1, "the entry survived the load");
        assert_eq!((kept[0].id, kept[0].path.as_str()), (4, "/pay"));
    }

    /// Nothing in the project file refuses a field it does not know, which is what lets a file
    /// from an older build open at all. A guard on the shape of the struct itself.
    #[test]
    fn the_project_file_passes_over_fields_it_does_not_know() {
        let with_junk = r#"{"version":1,"name":"n","match_replace":[],"history":[],"tasks":[],"organizer":[],
            "repeater_url":"","repeater_request":"","intruder_target":"","intruder_template":"",
            "intruder_payloads":"","intruder_payloads_b":"","interactor_server":"",
            "a_setting_from_a_later_build":{"nested":[1,2,3]},"another":"x"}"#;
        let f: ProjectFile = serde_json::from_str(with_junk).expect("unknown fields are passed over");
        assert_eq!(f.name, "n");
    }

    /// Where a project's relay comes from. A file that names one keeps it, cleared or not; only
    /// a file that never carried the field takes the workstation's default, so turning a
    /// default on cannot put a relay back into a project that deliberately has none.
    #[test]
    fn a_projects_relay_comes_from_the_file_or_the_default_matrix() {
        struct Case {
            name: &'static str,
            in_file: Option<&'static str>,
            configured: &'static str,
            want: &'static str,
        }
        let cases = [
            Case { name: "the file names one", in_file: Some("relay.test"), configured: "default.example.com", want: "relay.test" },
            Case { name: "the file names one and there is no default", in_file: Some("relay.test"), configured: "", want: "relay.test" },
            Case { name: "the file cleared it on purpose", in_file: Some(""), configured: "default.example.com", want: "" },
            Case { name: "the file never carried the field", in_file: None, configured: "default.example.com", want: "default.example.com" },
            Case { name: "no field and no default", in_file: None, configured: "", want: "" },
            Case { name: "a default with space around it", in_file: None, configured: "  default.example.com  ", want: "default.example.com" },
        ];
        assert_table!(cases, |idx, case| {
            let ctx = egui::Context::default();
            let cc = eframe::CreationContext::_new_kittest(ctx);
            let mut app = crate::state::App::new(&cc, Some("/dev/null".into()), None, false);
            app.global.settings.interactor_default_server = case.configured.to_string();

            let relay = match case.in_file {
                Some(named) => format!(r#","interactor_server":"{named}""#),
                None => String::new(),
            };
            let text = format!(
                r#"{{"version":1,"name":"p","match_replace":[],"history":[],"tasks":[],"organizer":[],
                   "repeater_url":"","repeater_request":"","intruder_target":"","intruder_template":"",
                   "intruder_payloads":"","intruder_payloads_b":""{relay}}}"#
            );
            let f: ProjectFile = serde_json::from_str(&text).expect("the project file reads");
            apply_all(&mut app, f);
            assert_eq!(app.interactor_server, case.want, "case #{idx} ({})", case.name);
        });
    }

    /// A new project starts on the configured default relay, and on nothing when there is none.
    #[test]
    fn a_new_project_starts_on_the_configured_relay() {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        let mut app = crate::state::App::new(&cc, Some("/dev/null".into()), None, false);
        app.global.settings.interactor_default_server = "default.example.com".into();
        app.interactor_server = "something.else".into();
        reset(&mut app);
        assert_eq!(app.interactor_server, "default.example.com", "a new project opens on the default");

        app.global.settings.interactor_default_server.clear();
        app.interactor_server = "something.else".into();
        reset(&mut app);
        assert_eq!(app.interactor_server, "", "and on nothing when none is set");
    }

    /// Legacy Match & Replace rules saved with removed external-command fields deserialize cleanly
    /// without retaining any command line.
    #[test]
    fn legacy_match_replace_rule_drops_removed_command_fields() {
        let mut app = crate::test_utils::MockAppBuilder::new().build();
        app.global.settings.external_tools.clear();
        let json = r#"{"enabled":true,"kind":"RequestHeader","regex":false,"match_text":"","replace_text":"",
            "comment":"Emulate desktop UA","case_sensitive":false,"action":"TransformCommand",
            "command":"touch /tmp/forgeproxy-should-never-exist","program":"helper","timeout_ms":60000}"#;
        let mut f = snapshot(&app);
        f.match_replace = vec![serde_json::from_str(json).unwrap()];
        apply_settings(&mut app, &f);

        assert_eq!(app.mr_rules.len(), 1, "the rule itself is kept");
        let saved = serde_json::to_string(&snapshot(&app)).unwrap();
        assert!(!saved.contains("touch /tmp"), "the command line was not kept: it is gone on the next save");
        assert_eq!(crate::rewrite::apply(&app.mr_rules, true, "Accept: */*", "").0, "Accept: */*");
    }

    #[test]
    fn opening_another_project_stops_what_the_last_one_had_running() {
        let mut app = crate::test_utils::MockAppBuilder::new().build();
        let scan_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        app.tasks.push(crate::state::Task {
            id: crate::state::next_task_id(),
            stop: Some(scan_stop.clone()),
            pause: None,
            kind: crate::state::TaskKind::Scan { crawl: true },
            url: "https://a.test/".into(),
            capturing: false,
            running: true,
            requests: 0,
            findings: Vec::new(),
            log: Vec::new(),
        });
        let attack = app.int_stop.clone();
        let capture = app.seq_stop.clone();
        let old_ids: Vec<u64> = app.tasks.iter().map(|t| t.id).collect();
        apply_all(&mut app, ProjectFile::fresh("next"));
        assert!(scan_stop.load(std::sync::atomic::Ordering::SeqCst), "the scan was told to stop");
        assert!(attack.load(std::sync::atomic::Ordering::SeqCst) && capture.load(std::sync::atomic::Ordering::SeqCst));
        assert!(app.tasks.iter().all(|t| !old_ids.contains(&t.id)), "the new project's tasks answer to new ids");
    }

    #[test]
    fn session_manager_round_trips_through_project_file() {
        let mut app = crate::test_utils::MockAppBuilder::new().build();
        {
            let mut mgr = app.session.lock().unwrap_or_else(|e| e.into_inner());
            mgr.cookie_jar.ingest_set_cookie("https://app.test/login", "Set-Cookie: sid=tok123; Path=/; HttpOnly; Secure\n");
            mgr.macros.push(crate::session::LoginMacro::new_http(
                "PrimaryLogin",
                vec![crate::session::MacroStep {
                    method: "POST".into(),
                    url: "https://app.test/login".into(),
                    headers: vec![("Content-Type".into(), "application/json".into())],
                    body: r#"{"user":"alice"}"#.into(),
                    extractors: vec![crate::session::MacroExtractor {
                        var_name: "jwt".into(),
                        target: crate::session::ExtractorTarget::JsonPointer,
                        pattern: "/token".into(),
                    }],
                }],
            ));
            mgr.rules.push(crate::session::SessionRule {
                name: "KeepAlive".into(),
                macro_name: "PrimaryLogin".into(),
                inject_headers: vec![("Authorization".into(), "Bearer {{jwt}}".into())],
                ..Default::default()
            });
            mgr.identities.push(crate::session::UserIdentity {
                name: "Bob".into(),
                enabled: true,
                role: "peer".into(),
                cookie_header: "sid=bob456".into(),
                ..Default::default()
            });
            mgr.vars.insert("jwt".into(), "eyJ.test".into());
        }
        let expected = app.session.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let file = snapshot(&app);
        let dir = std::env::temp_dir().join(format!("forge-sess-rt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sess.forge");
        let path_str = path.to_string_lossy().to_string();
        write(&file, &path_str).unwrap();
        let loaded = read(&path_str).unwrap();
        assert_eq!(loaded.session, expected);
        reset(&mut app);
        assert!(app.session.lock().unwrap_or_else(|e| e.into_inner()).macros.is_empty());
        apply_all(&mut app, loaded);
        assert_eq!(*app.session.lock().unwrap_or_else(|e| e.into_inner()), expected);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn finished_tool_runs_persist_hydrate_on_reopen_and_clear() {
        let mut app = crate::test_utils::MockAppBuilder::new().build();
        let dir = std::env::temp_dir().join(format!("forge-tool-runs-ui-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("runs.forge").to_string_lossy().to_string();

        let ctx = crate::tooling::tool_context("https://app.test/api", "", "");
        let run_id = app.runs.begin(
            "echo-check",
            crate::tooling::RunOrigin::Program("echo-check".into()),
            &ctx,
        );
        app.runs.set_command_line(run_id, "echo hi");
        app.runs.append_stdout(run_id, "line one\n");
        app.runs.append_stderr(run_id, "warn one\n");
        app.runs
            .finish(run_id, crate::tooling::RunStatus::Succeeded, Some(0), 123);

        // Draining findings persists finished runs to the active store.
        crate::actions::drain_tool_findings(&mut app);
        save(&app, &path).unwrap();
        drop(app);

        // Reopening into a fresh app hydrates the saved run into RunLog.
        let mut reopened = crate::test_utils::MockAppBuilder::new().build();
        open(&mut reopened, &path).unwrap();
        let hydrated = reopened.runs.snapshot();
        assert_eq!(hydrated.len(), 1);
        assert_eq!(hydrated[0].id, run_id);
        assert_eq!(hydrated[0].label, "echo-check");
        assert_eq!(hydrated[0].target_url, "https://app.test/api");
        assert_eq!(hydrated[0].command_line, "echo hi");
        assert_eq!(hydrated[0].status, crate::tooling::RunStatus::Succeeded);
        assert_eq!(hydrated[0].exit_code, Some(0));
        assert_eq!(hydrated[0].elapsed_ms, 123);
        assert_eq!(hydrated[0].stdout, "line one\n");
        assert_eq!(hydrated[0].stderr, "warn one\n");

        // Starting a new run after hydration gets an id strictly greater than the hydrated id.
        let next_id = reopened.runs.begin(
            "second",
            crate::tooling::RunOrigin::Program("second".into()),
            &ctx,
        );
        assert!(next_id > run_id);

        // Clearing removes persisted runs from SQLite too.
        reopened.runs.clear_finished();
        reopened.global.history.clear_tool_runs().unwrap();
        assert!(reopened.global.history.list_tool_runs().unwrap().is_empty());

        drop(reopened);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Switching projects via `reset()` or `apply_all()` replaces `ProjectWorkspaceState`
    /// wholesale and cleans up shared runtime buffers (held intercept items, active external
    /// tool runs, proxy events, and `project_epoch`) while preserving `GlobalAppState`.
    #[test]
    fn reset_and_apply_all_isolate_project_workspace_and_preserve_global_state() {
        use std::sync::atomic::Ordering;
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        let mut app = App::new(&cc, Some("/dev/null".into()), None, false);

        // Configure global state that must survive project switches.
        app.global.settings.theme = crate::theme::ThemeMode::LightWorkstation;
        app.global.proxy_host = "127.0.0.2".into();
        app.global.rail_collapsed = true;
        app.mark_config_dirty();

        let dirty_workspace = |app: &mut App| -> std::sync::mpsc::Receiver<crate::proxy::Decision> {
            // Comparer
            crate::ui_comparer::add_text(app, "Item A", "alpha");
            app.comparer_paste = "stale paste".into();
            // Sequencer
            app.seq_template = "GET /token HTTP/1.1\n\n".into();
            app.seq_samples = vec!["tok1".into(), "tok2".into()];
            app.seq_paste = "manual".into();
            // Decoder / JWT
            app.dec_blocks[0].text = "secret".into();
            app.dec_raw = vec![b"secret".to_vec()];
            app.dec_hmac_key = "hmac-secret".into();
            app.jwt_input = "a.b.c".into();
            // Discovery / WS Replay / Automation forms
            app.disc_base_url = "https://old.test/".into();
            app.disc_list = "admin\nlogin".into();
            app.ws_rep_url = "wss://old.test/ws".into();
            app.ws_rep_headers = "Cookie: old=1".into();
            app.ws_iter_list = "one\ntwo".into();
            app.automation_target = "https://old.test/".into();
            app.script_test_exchange = Some(42);
            // Divergent fields between old reset() and apply_all()
            app.interactor_polling = true;
            app.show_new_scan = true;
            app.org_view.search = "old filter".into();
            app.overrides.theme = Some(crate::theme::ThemeMode::DarkWorkstation);
            app.mark_config_dirty();
            // Proxy intercept flipped away from default + a held item waiting on a channel
            app.global.proxy.intercept.store(!crate::rules::INTERCEPT_AT_STARTUP, Ordering::SeqCst);
            let (tx, rx) = std::sync::mpsc::channel();
            app.global.proxy.held.lock().unwrap().push(crate::proxy::Held {
                id: 99,
                kind: crate::proxy::HeldKind::Request,
                raw: "GET /old HTTP/1.1\r\n\r\n".into(),
                url: "http://old.test/old".into(),
                note: String::new(),
                reply: tx,
            });
            // Active external tool run & proxy event log
            let tctx = crate::tooling::ToolContext::default();
            let _ = app.runs.begin("old-tool", crate::tooling::RunOrigin::Program("old".into()), &tctx);
            crate::proxy::log(&app.global.proxy.events, "old project event");
            rx
        };

        // 1. Verify reset() clears everything project-scoped and preserves global state.
        let held_rx = dirty_workspace(&mut app);
        let epoch_before = app.global.project_epoch;
        let run_ids_before = (app.int_attack_id, app.seq_run_id, app.ws_rep_conn_id, app.disc_run_id);
        reset(&mut app);

        assert!(matches!(held_rx.try_recv(), Ok(crate::proxy::Decision::Drop)), "reset must drop held proxy items");
        assert!(app.global.proxy.held.lock().unwrap().is_empty());
        assert!(app.global.proxy.events.lock().unwrap().is_empty(), "reset must clear proxy events");
        assert_eq!(app.global.proxy.intercept.load(Ordering::SeqCst), crate::rules::INTERCEPT_AT_STARTUP);
        assert_eq!(app.global.project_epoch, epoch_before + 1, "reset must bump project_epoch for egui temp caches");
        assert!(app.int_attack_id > run_ids_before.0);
        assert!(app.seq_run_id > run_ids_before.1);
        assert!(app.ws_rep_conn_id > run_ids_before.2);
        assert!(app.disc_run_id > run_ids_before.3);
        assert!(app.comparer_items.is_empty() && app.comparer_paste.is_empty());
        assert!(app.seq_samples.is_empty() && app.seq_template.is_empty() && app.seq_paste.is_empty());
        assert!(app.dec_blocks[0].text.is_empty() && app.dec_hmac_key.is_empty() && app.jwt_input.is_empty());
        assert!(app.disc_list.is_empty() && app.ws_rep_headers.is_empty() && app.ws_iter_list.is_empty());
        assert!(app.automation_target.is_empty() && app.script_test_exchange.is_none());
        assert!(app.runs.snapshot().is_empty());
        assert!(!app.interactor_polling && !app.show_new_scan && app.org_view.search.is_empty());
        // Global state preserved & effective theme reverted to global setting.
        assert_eq!(app.global.settings.theme, crate::theme::ThemeMode::LightWorkstation);
        assert_eq!(app.eff().theme, crate::theme::ThemeMode::LightWorkstation);
        assert_eq!(app.global.proxy_host, "127.0.0.2");
        assert!(app.global.rail_collapsed);

        // 2. Verify apply_all() clears the same stale state when opening another project.
        let held_rx2 = dirty_workspace(&mut app);
        let epoch_before_apply = app.global.project_epoch;
        let mut incoming = ProjectFile { name: "next".into(), ..Default::default() };
        incoming.intercept_at_startup = !crate::rules::INTERCEPT_AT_STARTUP;
        apply_all(&mut app, incoming);

        assert!(matches!(held_rx2.try_recv(), Ok(crate::proxy::Decision::Drop)), "apply_all must drop held proxy items");
        assert!(app.global.proxy.events.lock().unwrap().is_empty());
        assert_eq!(app.global.project_epoch, epoch_before_apply + 1);
        assert_eq!(app.global.proxy.intercept.load(Ordering::SeqCst), !crate::rules::INTERCEPT_AT_STARTUP);
        assert!(app.comparer_items.is_empty() && app.seq_samples.is_empty() && app.dec_hmac_key.is_empty() && app.jwt_input.is_empty());
        assert!(!app.interactor_polling && !app.show_new_scan && app.org_view.search.is_empty());
        assert_eq!(app.project_name, "next");
        assert_eq!(app.global.proxy_host, "127.0.0.2");
        assert!(app.global.rail_collapsed);
    }

    /// `apply_settings()` restores session state even if the session mutex was previously poisoned.
    #[test]
    fn apply_settings_recovers_from_poisoned_session_mutex() {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        let mut app = App::new(&cc, Some("/dev/null".into()), None, false);
        let ses = app.session.clone();
        let _ = std::thread::spawn(move || {
            let _g = ses.lock().unwrap();
            panic!("poison session mutex");
        })
        .join();
        assert!(app.session.lock().is_err());

        let mut f = ProjectFile::default();
        f.session.macros.push(crate::session::LoginMacro::new_http("restored", Vec::new()));
        apply_settings(&mut app, &f);
        let restored = app.session.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(restored.macros.len(), 1);
        assert_eq!(restored.macros[0].name, "restored");
    }

    #[test]
    fn full_workspace_state_round_trips_across_save_reset_and_open() {
        let dir = std::env::temp_dir().join(format!("fp_ws_rt_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("workspace.forge").display().to_string();

        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        let mut app = App::new(&cc, Some("/dev/null".into()), None, false);

        // Scan profile index.
        app.scan_profiles = crate::scan::ScanProfile::builtins();
        app.active_scan_profile = app.scan_profiles.len().saturating_sub(1);

        // Sequencer config, samples, and analysis.
        app.seq_template = "GET /tok HTTP/1.1\r\nHost: seq.test\r\n\r\n".into();
        app.seq_origin = "https://seq.test".into();
        app.seq_location = crate::sequencer::TokenLocation::Header("X-Token".into());
        app.seq_format = crate::sequencer::TokenFormat::Hex;
        app.seq_target_samples = 250;
        app.seq_samples = vec!["aabb".into(), "ccdd".into()];
        app.seq_paste = "aabb\nccdd".into();
        app.seq_analysis = Some(crate::sequencer::SequencerAnalysis {
            sample_count: 2,
            min_len: 4,
            max_len: 4,
            overall_entropy: 2.0,
            max_possible_entropy: 2.0,
            per_char_entropy: vec![1.0, 1.0, 1.0, 1.0],
            char_distribution: [('a', 2), ('b', 2)].into_iter().collect(),
            monobit_ratio: 0.5,
            fips_monobit_passed: true,
            fips_applicable: true,
            detected_format: crate::sequencer::TokenFormat::Hex,
            compression_ratio: 0.9,
            correlation_warning: None,
        });

        // Comparer items & selection.
        app.comparer_items = vec![
            crate::comparer::ComparerItem::from_text(1, "Item A", "hello"),
            crate::comparer::ComparerItem::from_text(2, "Item B", "world"),
        ];
        app.comparer_sel_a = Some(1);
        app.comparer_sel_b = Some(2);
        app.comparer_next_id = 2;

        // Decoder pipeline (including binary raw stage) & JWT.
        app.dec_blocks = vec![
            crate::state::DecBlock { text: "raw".into(), hex: true, label: None },
            crate::state::DecBlock { text: "out".into(), hex: false, label: Some("Base64".into()) },
        ];
        app.dec_raw = vec![vec![0x00, 0xff, 0x41], b"AP9B".to_vec()];
        app.dec_hex_input = "00 ff 41".into();
        app.dec_view = 1;
        app.dec_hmac_key = "test-hmac-key".into();
        app.jwt_input = "hdr.pay.sig".into();

        // Discovery config & hits.
        app.disc_base_url = "https://disc.test/".into();
        app.disc_source = crate::intruder::InputSource::List;
        app.disc_list = "admin\napi".into();
        app.disc_include_sitemap = false;
        app.disc_extensions = ".json".into();
        app.disc_max_depth = 3;
        app.disc_max_requests = 500;
        app.disc_concurrency = 4;
        app.disc_delay_ms = 25;
        app.disc_respect_scope = true;
        app.disc_hits = vec![crate::discovery::DiscoveryHit {
            url: "https://disc.test/admin".into(),
            status: "200 OK".into(),
            status_code: 200,
            length: 42,
            mime: "text/html".into(),
            is_dir: false,
            depth: 1,
            history_id: 1,
        }];

        // WebSocket Replay & Iterator state.
        app.rep_ws_mode = true;
        app.ws_rep_url = "wss://ws.test/socket".into();
        app.ws_rep_headers = "Origin: https://ws.test".into();
        app.ws_rep_messages = vec![crate::websocket::WsReplayMsg {
            id: 1,
            direction: crate::websocket::Direction::ClientToServer,
            opcode: crate::websocket::Opcode::Text,
            payload: "ping".into(),
            length: 4,
            time_ms: 99,
            note: "greeting".into(),
        }];
        app.ws_rep_draft = "next".into();
        app.ws_rep_binary = true;
        app.ws_iter_list = "m1\nm2".into();
        app.ws_iter_delay_ms = 75;

        // Repeater tab history & Organizer payload (offloaded to SQLite v4).
        app.repeater_tabs[0].record_exchange(crate::repeater::RepeaterExchange {
            method: "GET".into(),
            url: "https://rep.test/1".into(),
            request: "GET /1 HTTP/1.1\r\nHost: rep.test\r\n\r\n".into(),
            response: Some("HTTP/1.1 200 OK\r\n\r\nrep-body".into()),
            response_status: Some(200),
            response_time_ms: Some(10),
            response_bytes: Some(8),
            status_text: "200 OK".into(),
            time_ms: 111,
        });
        app.organizer.push(crate::organizer::OrgItem {
            id: 1,
            collection: crate::organizer::INBOX,
            method: "GET".into(),
            host: "org.test".into(),
            path: "/item".into(),
            note: "kept".into(),
            highlight: None,
            status: crate::organizer::OrgStatus::New,
            request: "GET /item HTTP/1.1\r\nHost: org.test\r\n\r\n".into(),
            response: "HTTP/1.1 200 OK\r\n\r\norg-body".into(),
            url: "https://org.test/item".into(),
        });

        save(&app, &path).unwrap();
        reset(&mut app);
        assert!(app.comparer_items.is_empty());
        assert!(app.seq_samples.is_empty());
        assert!(app.disc_hits.is_empty());

        open(&mut app, &path).unwrap();

        assert_eq!(app.active_scan_profile, app.scan_profiles.len().saturating_sub(1));
        assert_eq!(app.seq_origin, "https://seq.test");
        assert_eq!(app.seq_location, crate::sequencer::TokenLocation::Header("X-Token".into()));
        assert_eq!(app.seq_format, crate::sequencer::TokenFormat::Hex);
        assert_eq!(app.seq_target_samples, 250);
        assert_eq!(app.seq_samples, vec!["aabb", "ccdd"]);
        assert_eq!(app.seq_analysis.as_ref().unwrap().sample_count, 2);

        assert_eq!(app.comparer_items.len(), 2);
        assert_eq!(app.comparer_sel_a, Some(1));
        assert_eq!(app.comparer_sel_b, Some(2));
        assert_eq!(app.comparer_next_id, 2);

        assert_eq!(app.dec_blocks.len(), 2);
        assert_eq!(app.dec_raw[0], vec![0x00, 0xff, 0x41]);
        assert_eq!(app.dec_hex_input, "00 ff 41");
        assert_eq!(app.dec_view, 1);
        assert_eq!(app.dec_hmac_key, "test-hmac-key");
        assert_eq!(app.jwt_input, "hdr.pay.sig");

        assert_eq!(app.disc_base_url, "https://disc.test/");
        assert!(!app.disc_include_sitemap);
        assert_eq!(app.disc_max_depth, 3);
        assert_eq!(app.disc_hits.len(), 1);
        assert_eq!(app.disc_hits[0].url, "https://disc.test/admin");

        assert!(app.rep_ws_mode);
        assert_eq!(app.ws_rep_url, "wss://ws.test/socket");
        assert_eq!(app.ws_rep_messages.len(), 1);
        assert_eq!(app.ws_rep_draft, "next");
        assert!(app.ws_rep_binary);
        assert_eq!(app.ws_iter_list, "m1\nm2");
        assert_eq!(app.ws_iter_delay_ms, 75);

        assert_eq!(app.repeater_tabs[0].history.len(), 1);
        assert!(app.repeater_tabs[0].history[0].response.as_deref().unwrap().contains("rep-body"));
        assert!(app.organizer[0].response.contains("org-body"));

        drop(app);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn forge_v5_round_trip_never_writes_runtime_secrets_to_disk() {
        let dir = std::env::temp_dir().join(format!("fp_v5_secrets_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("browser_auth.forge");
        let path_str = path.display().to_string();

        let mut f = ProjectFile::fresh("browser-auth");
        assert_eq!(f.version, 5);
        f.session.proxy_sync.enabled = true;
        f.session.proxy_sync.bearer_var = "access_token".into();
        f.session.macros.push(crate::session::LoginMacro::new_browser(
            "RecordedLogin",
            vec![
                crate::cdp::BrowserLoginStep::Fill {
                    selector: "input[type='password']".into(),
                    value: "{{secret:password}}".into(),
                },
                crate::cdp::BrowserLoginStep::WaitForUrl {
                    pattern: "/app".into(),
                    timeout_ms: 4000,
                },
            ],
            Some("https://app.test/login".into()),
        ));
        f.session.set_runtime_secret("password", "never-write-me-to-disk");
        f.session.set_runtime_secret("totp", "JBSWY3DPEHPK3PXP");

        crate::project::write(&f, &path_str).unwrap();

        let raw = crate::store::read_project(&path).unwrap();
        let meta = raw.meta.as_deref().unwrap();
        assert!(!meta.contains("never-write-me-to-disk"), "password leaked into .forge meta");
        assert!(!meta.contains("JBSWY3DPEHPK3PXP"), "totp seed leaked into .forge meta");

        let loaded = crate::project::read(&path_str).unwrap();
        assert_eq!(loaded.version, 5);
        assert!(loaded.session.proxy_sync.enabled);
        assert!(loaded.session.runtime_secrets.is_empty());
        assert_eq!(loaded.session.macros.len(), 1);
        assert!(loaded.session.macros[0].is_browser());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn manual_save_advances_autosave_seq_so_stale_autosave_is_dropped() {
        let dir = std::env::temp_dir().join(format!(
            "forgeproxy-save-vs-autosave-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("race.forge");
        let path_str = path.display().to_string();

        let cc = eframe::CreationContext::_new_kittest(egui::Context::default());
        let mut app = App::new(&cc, Some("/dev/null".into()), None, false);
        app.project_name = "stale-autosave-name".into();
        let stale_gen = app
            .autosave
            .seq
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel)
            + 1;
        let stale_file = snapshot(&app);

        app.project_name = "newer-manual-save-name".into();
        save(&app, &path_str).unwrap();

        let wrote = autosave_serialized(
            &stale_file,
            &app.global.history,
            &path_str,
            &app.autosave.written,
            &app.autosave.write_lock,
            &app.autosave.committed_seq,
            stale_gen,
        )
        .unwrap();
        assert!(!wrote, "stale autosave must not overwrite newer manual save");
        assert_eq!(read(&path_str).unwrap().name, "newer-manual-save-name");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
