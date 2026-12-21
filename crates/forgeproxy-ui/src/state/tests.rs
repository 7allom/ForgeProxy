use super::*;

#[cfg(test)]
mod close_tests {
    use super::*;

    fn new_app() -> (egui::Context, App) {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        // a screenshot path keeps the proxy listener off; then behave like a normal run
        let mut app = App::new(&cc, Some("/dev/null".into()), None, false);
        app.global.force_exit = false;
        (ctx, app)
    }

    /// Run one frame (with a close request if `close`), returning the viewport commands sent.
    fn frame(ctx: &egui::Context, app: &mut App, close: bool) -> Vec<egui::ViewportCommand> {
        let mut input = egui::RawInput::default();
        if close {
            input.viewports.entry(egui::ViewportId::ROOT).or_default().events.push(egui::ViewportEvent::Close);
        }
        let out = ctx.run(input, |ctx| app.handle_close(ctx));
        out.viewport_output.get(&egui::ViewportId::ROOT).map(|v| v.commands.clone()).unwrap_or_default()
    }

    fn entry() -> crate::http::HttpEntry {
        crate::http::HttpEntry {
            row: crate::http::EntryRow { id: 1, tool: "Proxy".into(), method: "GET".into(), host: "a.test".into(), path: "/".into(), status: "200 OK".into(),
                length: 0, mime: String::new(), url: "http://a.test/".into(), truncated: false, time: 0, elapsed_ms: 0, graphql: String::new(),
                ..Default::default()
            }, request: Default::default(), response: Default::default(),
        }
    }

    #[test]
    fn https_interception_is_on_by_default() {
        let (_, app) = new_app();
        assert!(app.global.proxy.config().decrypt_https);
    }

    #[test]
    fn what_counts_as_unsaved() {
        let (_, mut app) = new_app();
        assert!(!app.has_unsaved_data(), "a fresh temporary project has nothing to lose");
        app.global.history.push(entry());
        assert!(app.has_unsaved_data());
        app.project_path = Some("/tmp/x.forge".into());
        assert!(!app.has_unsaved_data(), "saved projects are written on exit anyway");
        let (_, mut app) = new_app();
        app.rep_mut().request = "GET /edited HTTP/1.1\n\n".into();
        assert!(app.has_unsaved_data(), "a Repeater request");
        let (_, mut app) = new_app();
        app.target_scope.include.push(crate::scope::ScopeRule::new("a.test"));
        assert!(app.has_unsaved_data(), "scope rules");
    }

    #[test]
    fn closing_asks_only_when_there_is_something_to_lose() {
        let (ctx, mut app) = new_app();
        // nothing to lose: the close goes ahead
        assert!(!frame(&ctx, &mut app, true).contains(&egui::ViewportCommand::CancelClose));
        assert!(!app.global.show_exit_save_dialog);
        // history in a temporary project: cancelled, and the dialog shows
        app.global.history.push(entry());
        assert!(frame(&ctx, &mut app, true).contains(&egui::ViewportCommand::CancelClose));
        assert!(app.global.show_exit_save_dialog);
        // "Discard & Exit" sets force_exit: the next close goes through
        app.global.show_exit_save_dialog = false;
        app.global.force_exit = true;
        assert!(!frame(&ctx, &mut app, true).contains(&egui::ViewportCommand::CancelClose));
    }

    #[test]
    fn save_then_exit() {
        let (ctx, mut app) = new_app();
        app.global.history.push(entry());
        // "Save Project": the Save As dialog is open, nothing happens yet
        app.global.exit_after_save = true;
        app.global.project_dialog = Some(ProjectDialog::SaveAs);
        assert!(frame(&ctx, &mut app, false).is_empty());
        // the save worked (dialog closed, project has a path): close
        app.global.project_dialog = None;
        app.project_path = Some("/tmp/x.forge".into());
        assert!(frame(&ctx, &mut app, false).contains(&egui::ViewportCommand::Close));
        assert!(app.global.force_exit && !app.global.exit_after_save);
        // the Save As dialog was cancelled instead: stay in the app
        let (ctx, mut app) = new_app();
        app.global.history.push(entry());
        app.global.exit_after_save = true;
        assert!(frame(&ctx, &mut app, false).is_empty());
        assert!(!app.global.force_exit && !app.global.exit_after_save);
    }

    #[test]
    fn interactor_poll_updates_interactions_and_logs_errors() {
        let (_ctx, mut app) = new_app();
        let hit = crate::interactor::InteractorInteraction {
            interaction_type: "DNS".into(),
            client_ip: "192.0.2.10".into(),
            timestamp: "18:55:00".into(),
            protocol_details: "A query".into(),
            comment: "Custom data: test1".into(),
            payload: "abc.interactor.test".into(),
            ..Default::default()
        };
        app.apply_interactor_poll(Ok(crate::interactor::PollRun { session: None, hits: vec![hit.clone()], note: String::new() }));
        assert_eq!(app.interactor_interactions.len(), 1);
        assert!(app.interactor_msg.contains("Received 1 new interaction(s)"));

        // Unreachable server logs an error to event_log and sets a failure notice
        app.apply_interactor_poll(Err("Interactor server 127.0.0.1:1 is unreachable: connection refused".into()));
        assert!(app.interactor_msg.starts_with("Poll failed:"));
        let log = app.global.event_log.lock().unwrap();
        assert!(log.iter().any(|e| e.level == crate::proxy::Level::Error && e.message.contains("Interactor poll failed")));
    }

    #[test]
    fn decoder_cascading_delete_and_modal_messages() {
        let (_ctx, mut app) = new_app();
        app.dec_blocks = vec![
            DecBlock { text: "root".into(), hex: false, label: None },
            DecBlock { text: "stage1".into(), hex: false, label: Some("Encoded as Base64".into()) },
            DecBlock { text: "stage2".into(), hex: false, label: Some("Encoded as URL".into()) },
            DecBlock { text: "stage3".into(), hex: false, label: Some("SHA-256 hash".into()) },
        ];
        assert_eq!(
            crate::ui_tools::decoder_delete_message(0, 4),
            "Reset Decoder? This will clear all input and remove all transformation stages."
        );
        assert_eq!(
            crate::ui_tools::decoder_delete_message(1, 4),
            "Delete this stage? This will also remove the 2 subsequent transformation(s) below it."
        );
        assert_eq!(
            crate::ui_tools::decoder_delete_message(3, 4),
            "Remove this transformation stage?"
        );

        // Delete last stage (count == 1)
        app.decoder_pending_delete = Some(3);
        app.confirm_decoder_delete(3);
        assert_eq!(app.dec_blocks.len(), 3);
        assert!(app.decoder_pending_delete.is_none());

        // Cascade delete stage 1 (removes stage 1 and stage 2)
        app.decoder_pending_delete = Some(1);
        app.confirm_decoder_delete(1);
        assert_eq!(app.dec_blocks.len(), 1);
        assert_eq!(app.dec_blocks[0].text, "root");

        // Reset root stage 0
        app.decoder_pending_delete = Some(0);
        app.confirm_decoder_delete(0);
        assert_eq!(app.dec_blocks.len(), 1);
        assert!(app.dec_blocks[0].text.is_empty());
        assert!(app.decoder_pending_delete.is_none());
    }

    #[test]
    fn decoder_box1_hex_edit_updates_downstream_and_handles_invalid_hex() {
        let (_ctx, mut app) = new_app();
        app.dec_blocks = vec![
            DecBlock { text: String::new(), hex: true, label: None },
            DecBlock { text: String::new(), hex: false, label: Some("Encoded as Base64".into()) },
        ];
        app.dec_raw = vec![Vec::new(), Vec::new()];

        // Formatted hex "61 64 6d" -> "adm" -> Base64 "YWRt"
        app.dec_hex_input = "61 64 6d".into();
        crate::ui_tools::apply_box1_hex_edit(&mut app);
        assert!(app.dec_hex_error.is_none());
        assert_eq!(app.dec_raw[0], b"adm");
        assert_eq!(app.dec_blocks[0].text, "adm");
        assert_eq!(app.dec_blocks[1].text, "YWRt");

        // Unformatted hex "61646d696e" -> "admin" -> Base64 "YWRtaW4="
        app.dec_hex_input = "61646d696e".into();
        crate::ui_tools::apply_box1_hex_edit(&mut app);
        assert!(app.dec_hex_error.is_none());
        assert_eq!(app.dec_raw[0], b"admin");
        assert_eq!(app.dec_blocks[1].text, "YWRtaW4=");

        // Odd-length or invalid hex while typing sets warning without clearing buffer or panicking
        app.dec_hex_input = "61 64 6".into();
        crate::ui_tools::apply_box1_hex_edit(&mut app);
        assert!(app.dec_hex_error.as_deref().unwrap_or("").contains("Invalid hex sequence"));
        assert_eq!(app.dec_hex_input, "61 64 6");
        assert_eq!(app.dec_raw[0], b"admin");
    }

    #[test]
    fn comparer_remove_selected_respects_active_pane_and_fallback() {
        let (_ctx, mut app) = new_app();
        crate::ui_comparer::add_text(&mut app, "first", "one");
        crate::ui_comparer::add_text(&mut app, "second", "two");
        crate::ui_comparer::add_text(&mut app, "third", "three");
        assert_eq!(app.comparer_items.len(), 3);

        // Select row 0 in Item 1, row 2 in Item 2 with pane 1 active -> removes row 2
        app.comparer_sel_a = Some(0);
        app.comparer_sel_b = Some(2);
        app.comparer_active_pane = 1;
        crate::ui_comparer::remove_selected(&mut app);
        assert_eq!(app.comparer_items.len(), 2);
        assert_eq!(app.comparer_sel_a, Some(0));
        assert_eq!(app.comparer_sel_b, None);

        // Fallback: pane 0 is active, but only Item 2 has a selection -> removes Item 2's selection
        app.comparer_sel_a = None;
        app.comparer_sel_b = Some(1);
        app.comparer_active_pane = 0;
        crate::ui_comparer::remove_selected(&mut app);
        assert_eq!(app.comparer_items.len(), 1);
        assert_eq!(app.comparer_items[0].label, "first");
        assert_eq!(app.comparer_sel_b, None);

        // Out-of-bounds selection is safely clamped without panicking
        app.comparer_sel_a = Some(99);
        crate::ui_comparer::remove_selected(&mut app);
        assert_eq!(app.comparer_sel_a, Some(0));
    }
}

#[cfg(test)]
mod startup_tests {
    use super::App;
    use crate::settings::Startup;
    use eframe::egui;

    /// An app built as a run started from the command line would build it, with the proxy
    /// listener kept off (a screenshot path does that) so the test binds nothing.
    fn launched(startup: &Startup) -> App {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        App::new_with(&cc, Some("/dev/null".into()), None, false, startup)
    }

    /// `--bind` and `--port` reach the live listener address, and `--target` the Automation
    /// tab's target bar, before anything is drawn or started.
    #[test]
    fn the_command_line_has_the_last_word_over_the_saved_settings() {
        let plain = launched(&Startup::default());
        let (saved_host, saved_port) = (plain.global.proxy_host.clone(), plain.global.proxy_port.clone());
        assert!(plain.automation_target.is_empty(), "and nothing is filled in that was not asked for");

        let app = launched(&Startup {
            bind: Some("0.0.0.0".into()),
            port: Some(8081),
            target: Some("  http://shop.test/account  ".into()),
            project: None,
        });
        assert_eq!(app.global.proxy_host, "0.0.0.0");
        assert_eq!(app.global.proxy_port, "8081");
        assert_eq!(app.automation_target, "http://shop.test/account", "trimmed, as a typed one would be");
        assert_ne!((saved_host.as_str(), saved_port.as_str()), ("0.0.0.0", "8081"), "which is not what was saved");

        // an address given as nothing but spaces is not an address, and the saved one stands
        let blank = launched(&Startup { bind: Some("   ".into()), ..Default::default() });
        assert_eq!(blank.global.proxy_host, saved_host);
    }

    /// A project named on the command line is open before the window is, and one that cannot
    /// be read leaves the app open without it rather than refusing to start.
    #[test]
    fn a_project_named_on_the_command_line_is_open_from_the_start() {
        let dir = std::env::temp_dir().join(format!("forge-startup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a place to work");
        let path = dir.join("triage.forge").display().to_string();
        let mut file = crate::project::ProjectFile::fresh("Saved triage");
        file.imported_findings = vec![crate::scan::Finding {
            cwe: crate::scan::NO_CWE,
            name: "Folder contents listed".into(),
            severity: crate::scan::Severity::Low,
            confidence: crate::scan::Confidence::Firm,
            host: "shop.test".into(),
            path: "/files/".into(),
            detail: String::new(),
            remediation: String::new(),
            request: String::new(),
            response: String::new(),
            point: String::new(),
            payload: String::new(),
            ..Default::default()
        }];
        crate::project::write(&file, &path).expect("the project");

        let app = launched(&Startup { project: Some(path.clone()), ..Default::default() });
        assert_eq!(app.project_name, "Saved triage");
        assert_eq!(app.project_path.as_deref(), Some(path.as_str()), "and it saves back over itself");
        let names: Vec<&str> = app.findings.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["Folder contents listed"], "with what it was holding");

        // a path that is not a project: the app opens, the Event log says why it is empty
        let not_a_project = dir.join("notes.txt").display().to_string();
        std::fs::write(&not_a_project, b"nothing like a project").expect("a file");
        let app = launched(&Startup { project: Some(not_a_project), ..Default::default() });
        assert_eq!(app.project_path, None, "nothing was opened");
        let log = app.global.proxy.events.lock().unwrap_or_else(|e| e.into_inner());
        assert!(log.iter().any(|e| e.message.contains("Not a project file")), "the Event log says why: {log:?}");
        drop(log);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod settings_tests {
    use super::*;
    use crate::settings::SETTINGS_FILE;

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("forgeproxy-settings-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn missing_file_gives_defaults() {
        let dir = temp_dir("missing");
        let s = UserSettings::load(&dir).unwrap();
        assert_eq!(s, UserSettings::default());
        assert_eq!((s.http_timeout_secs, s.proxy_read_timeout_secs), (15, 120));
    }

    #[test]
    fn settings_round_trip_owner_only() {
        let dir = temp_dir("round");
        let s = UserSettings {
            theme: ThemeMode::LightWorkstation, editor_font_size: 15.5, http_timeout_secs: 45, proxy_read_timeout_secs: 300,
            upstream_proxy: UpstreamProxyConfig { enabled: true, proxy_type: UpstreamProxyType::Socks5, host: "10.1.2.3".into(), port: 1080, ..Default::default() },
            protocol: ProtocolSettings { verify_upstream_tls: true, ..Default::default() },
            ..Default::default()
        };
        s.save(&dir).unwrap();
        assert_eq!(UserSettings::load(&dir).unwrap(), s);
        let text = std::fs::read_to_string(dir.join(SETTINGS_FILE)).unwrap();
        assert!(text.contains("\"proxy_type\": \"socks5\"") && text.contains("\"verify_upstream_tls\": true"), "{text}");
        assert!(text.contains("\"theme\": \"light_workstation\""), "{text}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(dir.join(SETTINGS_FILE)).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The Intruder payload encoding is remembered between sessions, and a settings file
    /// written before the setting existed opens with payloads encoded rather than raw.
    ///
    /// The default matters: a file from an older build must not silently reinstate the
    /// behaviour where a payload with a space is cut short on the wire.
    #[test]
    fn the_payload_encoding_is_remembered_and_defaults_to_encoding() {
        let dir = temp_dir("payload-encoding");
        let s = UserSettings { int_payload_encoding: crate::intruder::PayloadEncoding::Raw, ..Default::default() };
        s.save(&dir).unwrap();
        assert_eq!(UserSettings::load(&dir).unwrap().int_payload_encoding, crate::intruder::PayloadEncoding::Raw);

        // a file written before the setting existed
        std::fs::write(dir.join(SETTINGS_FILE), r#"{"http_timeout_secs": 30}"#).unwrap();
        assert_eq!(
            UserSettings::load(&dir).unwrap().int_payload_encoding,
            crate::intruder::PayloadEncoding::Auto,
            "an older settings file opens with payloads encoded for their positions"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn partial_and_out_of_range_files_are_fixed_up() {
        let dir = temp_dir("partial");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(SETTINGS_FILE), r#"{"http_timeout_secs": 9999, "editor_font_size": 2.0, "unknown": 1}"#).unwrap();
        let s = UserSettings::load(&dir).unwrap();
        assert_eq!(s.http_timeout_secs, 120);
        assert_eq!(s.editor_font_size, 9.0);
        assert_eq!(s.theme, ThemeMode::default(), "missing fields take the defaults");
        assert_eq!(s.proxy_read_timeout_secs, DEFAULT_PROXY_READ_TIMEOUT);
        // files from before the network settings: off, and certificates not checked
        assert_eq!(s.upstream_proxy, UpstreamProxyConfig::default());
        assert!(!s.upstream_proxy.enabled && !s.protocol.verify_upstream_tls);
        std::fs::write(dir.join(SETTINGS_FILE), "not json").unwrap();
        assert!(UserSettings::load(&dir).unwrap_err().contains("Using default settings"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The newer workstation settings survive a write and a read, and a hand-written file with
    /// a nonsense interval in it is brought back into range rather than used as written.
    #[test]
    fn the_newer_settings_round_trip_and_are_clamped() {
        let dir = temp_dir("newer");
        std::fs::create_dir_all(&dir).unwrap();
        let mut s = UserSettings {
            interactor_default_server: "relay.example.com".into(),
            interactor_poll_secs: 45,
            default_message_view: crate::viewer::MessageViewMode::Pretty,
            ca_export_dir: "/tmp/forge-export".into(),
            ..Default::default()
        };
        s.hotkeys.insert("send_to_repeater".into(), "Ctrl+Alt+R".into());
        s.save(&dir).unwrap();

        let back = UserSettings::load(&dir).unwrap();
        assert_eq!(back, s, "everything came back as written");

        // a file edited by hand, with an interval nobody wants and an action that is not real
        std::fs::write(
            dir.join(SETTINGS_FILE),
            r#"{"interactor_poll_secs": 99999, "hotkeys": {"nonsense_action": "Ctrl+Q", "send_to_repeater": "not a shortcut"}}"#,
        )
        .unwrap();
        let fixed = UserSettings::load(&dir).expect("a hand-edited file still loads");
        assert_eq!(fixed.interactor_poll_secs, *UserSettings::INTERACTOR_POLL_RANGE.end(), "brought into range");
        assert_eq!(fixed.interactor_default_server, "", "and the missing fields take their defaults");
        assert_eq!(fixed.default_message_view, crate::viewer::MessageViewMode::Raw);
        // the unusable shortcut entries are kept in the file but cost nothing: every action
        // still answers to a key
        let live = crate::hotkeys::bindings(&fixed.hotkeys);
        assert_eq!(live.len(), crate::hotkeys::ACTIONS.len());
        let repeater = live.iter().find(|(a, _)| a.id == "send_to_repeater").expect("the action");
        assert_eq!(repeater.1, crate::hotkeys::Binding::ctrl(eframe::egui::Key::R), "back to its default");

        // a file written before any of these fields existed
        std::fs::write(dir.join(SETTINGS_FILE), r#"{"theme":"classic98"}"#).unwrap();
        let older = UserSettings::load(&dir).unwrap();
        assert_eq!(older.theme, ThemeMode::LightWorkstation, "what it did say");
        assert_eq!(older.interactor_poll_secs, DEFAULT_INTERACTOR_POLL_SECS, "and defaults for what it did not");
        assert!(older.hotkeys.is_empty() && older.ca_export_dir.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The storage budget, the registry and the browser profile survive a write and a read,
    /// and a hand-written file with impossible figures in it is brought into range.
    #[test]
    fn the_workstation_settings_round_trip_and_are_clamped() {
        let dir = temp_dir("workstation");
        std::fs::create_dir_all(&dir).unwrap();
        let mut s = UserSettings {
            max_entries: 120_000,
            max_body_kib: 2048,
            display_limit_kib: 512,
            pause_when_full: true,
            browser_binary: "/opt/browser/run".into(),
            browser_profile_dir: "/home/a/profile".into(),
            browser_extra_args: "--window-size=1280,900".into(),
            browser_start_url: "http://shop.test/".into(),
            ..Default::default()
        };
        s.external_tools = vec![crate::tooling::ExternalTool {
            name: "Inspect in script".into(),
            description: "Reads the response and reports what it finds.".into(),
            command: "python3".into(),
            args: "-u check.py {url} {req_file}".into(),
            stdin_mode: crate::tooling::ToolStdinMode::JsonEnvelope,
            launch_mode: crate::tooling::ToolLaunchMode::Console,
            edit_before_run: false,
            route_via_proxy: true,
            findings_format: crate::tooling::FindingsFormat::ForgeJson,
            timeout_secs: 120,
        }];
        s.save(&dir).unwrap();
        assert_eq!(UserSettings::load(&dir).unwrap(), s, "everything came back as written");

        // figures nobody wants, from a file edited by hand
        std::fs::write(
            dir.join(SETTINGS_FILE),
            r#"{"max_entries": 1, "max_body_kib": 99999999, "display_limit_kib": 1}"#,
        )
        .unwrap();
        let fixed = UserSettings::load(&dir).expect("it still loads");
        assert_eq!(fixed.max_entries, *crate::rules::ENTRY_LIMIT_RANGE.start());
        assert_eq!(fixed.max_body_kib, *crate::rules::BODY_LIMIT_KIB_RANGE.end());
        assert_eq!(fixed.display_limit_kib, *crate::rules::DISPLAY_LIMIT_KIB_RANGE.start());

        // a file from before any of this: the defaults, and no tools offered
        std::fs::write(dir.join(SETTINGS_FILE), r#"{"theme":"dark_workstation"}"#).unwrap();
        let older = UserSettings::load(&dir).unwrap();
        assert_eq!(older.max_entries, crate::rules::MAX_RECORDED_REQUESTS);
        assert_eq!(older.max_body_kib, crate::rules::DEFAULT_BODY_LIMIT_KIB);
        assert_eq!(older.display_limit_kib, crate::rules::DEFAULT_DISPLAY_LIMIT_KIB);
        assert!(!older.pause_when_full, "the oldest entries give way, as they always did");
        assert!(older.external_tools.is_empty(), "no program is offered that was not set up");
        assert!(older.browser_binary.is_empty() && older.browser_profile_dir.is_empty());
        assert_eq!(older.browser_start_url, crate::browser::DEFAULT_START_URL);

        // a tool entry missing its fields is read as an unfinished one, not a failure
        std::fs::write(dir.join(SETTINGS_FILE), r#"{"external_tools":[{"name":"half"}]}"#).unwrap();
        let partial = UserSettings::load(&dir).expect("a partial tool still loads");
        assert_eq!(partial.external_tools.len(), 1);
        assert!(!partial.external_tools[0].is_runnable(), "and it is not offered on a menu");
        assert_eq!(partial.external_tools[0].stdin_mode, crate::tooling::ToolStdinMode::None);
        assert_eq!(
            partial.external_tools[0].timeout_secs,
            crate::tokenize::DEFAULT_TIMEOUT_SECS,
            "and it is given the usual amount of time, not none at all"
        );
        assert_eq!(
            partial.external_tools[0].findings_format,
            crate::tooling::FindingsFormat::None
        );

        // legacy show_in_menu field is ignored on load and runnable tools stay runnable
        std::fs::write(
            dir.join(SETTINGS_FILE),
            r#"{"external_tools":[{"name":"a","command":"b","show_in_menu":false},{"name":"c","command":"d","show_in_menu":true}]}"#,
        )
        .unwrap();
        let loaded = UserSettings::load(&dir).expect("it still loads");
        assert!(loaded.external_tools[0].is_runnable());
        assert!(loaded.external_tools[1].is_runnable());

        // a timeout nobody wants, from a file edited by hand, is brought into range on load
        std::fs::write(
            dir.join(SETTINGS_FILE),
            r#"{"external_tools":[{"name":"a","command":"b","timeout_secs":0},{"name":"c","command":"d","timeout_secs":999999}]}"#,
        )
        .unwrap();
        let clamped = UserSettings::load(&dir).expect("it still loads");
        let range = crate::tooling::TIMEOUT_RANGE;
        assert_eq!(clamped.external_tools[0].timeout_secs, *range.start());
        assert_eq!(clamped.external_tools[1].timeout_secs, *range.end());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod repeater_tests {
    use crate::repeater::*;
    use crate::state::App;
    use crate::view_mode::MessageViewMode;

    fn app() -> App {
        app_ctx().1
    }

    /// An app and the context it was made with (its fonts are installed there).
    fn app_ctx() -> (egui::Context, App) {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        // a screenshot path keeps the proxy listener off
        let app = App::new(&cc, Some("/dev/null".into()), None, false);
        (ctx, app)
    }

    fn titles(app: &App) -> Vec<&str> {
        app.repeater_tabs.iter().map(|t| t.title.as_str()).collect()
    }

    #[test]
    fn starts_with_the_example_tab() {
        let app = app();
        assert_eq!(titles(&app), ["1"]);
        assert_eq!(app.rep().url, "https://example.com/");
        assert!(app.rep().request.starts_with("GET / HTTP/1.1"));
        assert!(!app.has_project_data(), "the example tab alone isn't data");
    }

    #[test]
    fn has_project_data_detects_session_tools_and_settings() {
        let base = app();
        assert!(!base.has_project_data());

        let mut a = app();
        a.comparer_items.push(crate::comparer::ComparerItem {
            id: 1,
            label: "a".into(),
            data: b"hi".to_vec(),
            length: 2,
            is_text: true,
        });
        assert!(a.has_project_data(), "comparer_items");

        let mut a = app();
        a.seq_samples.push("tok1".into());
        assert!(a.has_project_data(), "seq_samples");

        let mut a = app();
        a.seq_template = "GET /tok HTTP/1.1\r\n\r\n".into();
        assert!(a.has_project_data(), "seq_template");

        let mut a = app();
        a.disc_hits.push(crate::discovery::DiscoveryHit {
            url: "https://example.com/admin".into(),
            status: "200 OK".into(),
            status_code: 200,
            length: 42,
            mime: "text/html".into(),
            is_dir: false,
            depth: 1,
            history_id: 1,
        });
        assert!(a.has_project_data(), "disc_hits");

        let mut a = app();
        a.ws_rep_messages.push(crate::websocket::WsReplayMsg {
            id: 1,
            direction: crate::websocket::Direction::ClientToServer,
            opcode: crate::websocket::Opcode::Text,
            payload: "ping".into(),
            length: 4,
            time_ms: 1,
            note: String::new(),
        });
        assert!(a.has_project_data(), "ws_rep_messages");

        let mut a = app();
        let mut p = crate::scan::ScanProfile::builtins()[0].clone();
        p.name = "Custom".into();
        a.scan_profiles.push(p);
        assert!(a.has_project_data(), "custom scan_profiles");

        let mut a = app();
        a.tls_passthrough.push("pin.example.com".into());
        assert!(a.has_project_data(), "tls_passthrough");

        let mut a = app();
        a.skip_extensions.push(".custom".into());
        assert!(a.has_project_data(), "skip_extensions");

        let mut a = app();
        a.dec_blocks[0].text = "hello".into();
        assert!(a.has_project_data(), "dec_blocks");

        let mut a = app();
        a.jwt_input = "a.b.c".into();
        assert!(a.has_project_data(), "jwt_input");

        let a = app();
        a.session.lock().unwrap().vars.insert("k".into(), "v".into());
        assert!(a.has_project_data(), "session");
    }

    #[test]
    fn titles_fill_the_first_free_number() {
        let mut tabs = default_tabs();
        assert_eq!(next_title(&tabs), "2");
        tabs.push(RepeaterTab::blank(5, "3".into()));
        assert_eq!(next_title(&tabs), "2");
        tabs[0].title = "login".into();
        assert_eq!(next_title(&tabs), "1");
    }

    #[test]
    fn create_duplicate_and_close() {
        let mut app = app();
        app.add_blank_repeater_tab();
        assert_eq!((titles(&app), app.active_repeater_tab), (vec!["1", "2"], 1));
        assert!(app.rep().request.is_empty() && !app.rep().can_send(), "a blank tab can't be sent");
        app.repeater_tabs[0].response = Some("200 OK\n\nhi".into());
        app.duplicate_repeater_tab(0);
        assert_eq!((titles(&app), app.active_repeater_tab), (vec!["1", "3", "2"], 1));
        assert_eq!(app.rep().response.as_deref(), Some("200 OK\n\nhi"), "the copy has the response too");
        let ids: std::collections::HashSet<usize> = app.repeater_tabs.iter().map(|t| t.id).collect();
        assert_eq!(ids.len(), 3, "ids are unique");
        // closing a tab left of the active one keeps the same tab active
        app.active_repeater_tab = 2;
        app.close_repeater_tab(0);
        assert_eq!((titles(&app), app.rep().title.as_str()), (vec!["3", "2"], "2"));
        // closing the active last tab moves left
        app.close_repeater_tab(1);
        assert_eq!((titles(&app), app.active_repeater_tab), (vec!["3"], 0));
        // closing the final tab leaves a single blank tab 1
        app.close_repeater_tab(0);
        assert_eq!(titles(&app), ["1"]);
        assert!(app.rep().request.is_empty() && app.rep().response.is_none());
        assert_eq!(app.active_repeater_tab, 0);
        // out-of-range requests are ignored
        app.close_repeater_tab(9);
        app.duplicate_repeater_tab(9);
        assert_eq!(titles(&app), ["1"]);
    }

    #[test]
    fn close_others_and_rename() {
        let mut app = app();
        app.add_blank_repeater_tab();
        app.add_blank_repeater_tab();
        app.rename_repeater_tab(1, "  login  ");
        app.rename_repeater_tab(2, "   ");
        assert_eq!(titles(&app), ["1", "login", "3"], "trimmed; blank names are ignored");
        app.close_other_repeater_tabs(1);
        assert_eq!((titles(&app), app.active_repeater_tab), (vec!["login"], 0));
    }

    #[test]
    fn send_to_repeater_appends_and_focuses() {
        let mut app = app();
        app.rep_mut().request = "GET /mine HTTP/1.1\nHost: keep.test\n\n".into();
        app.global.tab = crate::state::Tab::Proxy;
        crate::actions::send_to_repeater(&mut app, "POST", "https://shop.test/cart", "POST /cart HTTP/1.1\nHost: shop.test\n\nqty=1");
        assert_eq!(titles(&app), ["1", "2"]);
        assert_eq!(app.active_repeater_tab, 1);
        assert!(app.global.tab == crate::state::Tab::Repeater);
        assert_eq!(app.rep().method, "POST");
        assert_eq!(app.rep().url, "https://shop.test/cart");
        assert!(app.rep().response.is_none());
        assert!(app.repeater_tabs[0].request.contains("/mine"), "the existing tab is untouched");
        // from history: the same path
        let e = crate::http::HttpEntry {
            row: crate::http::EntryRow {
                id: 7, tool: "Proxy".into(), method: "GET".into(), host: "a.test".into(), path: "/x".into(), status: "200 OK".into(),
                length: 0, mime: String::new(),
                url: "http://a.test/x".into(), truncated: false, time: 0, elapsed_ms: 0, graphql: String::new(),
                ..Default::default()
            }, request: "GET /x HTTP/1.1\nHost: a.test\n\n".into(), response: Default::default(),
        };
        crate::actions::send_to(&mut app, &e, crate::actions::SendTo::Repeater);
        assert_eq!((titles(&app), app.active_repeater_tab), (vec!["1", "2", "3"], 2));
        assert_eq!(app.rep().url, "http://a.test/x");
    }

    #[test]
    fn responses_land_in_the_tab_that_sent_them() {
        let (ctx, mut app) = app_ctx();
        app.add_blank_repeater_tab();
        let first = app.repeater_tabs[0].id;
        app.active_repeater_tab = 1;
        let r = crate::http::SendResult { status: "404 Not Found".into(), version: "HTTP/1.1".into(), body: "nope".into(), raw_body: None, elapsed: Default::default(), headers: "Server: x\n".into(), length: 4, mime: String::new(), error: None };
        app.global.tx.send(crate::state::Job::Repeater { tab: first, gen: 0, sent_method: "GET".into(), sent_url: "https://example.com/".into(), sent_request: "GET / HTTP/1.1\n\n".into(), result: r, elapsed_ms: 12 }).unwrap();
        let _ = ctx.run(egui::RawInput::default(), |ctx| eframe::App::update(&mut app, ctx, &mut eframe::Frame::_new_kittest()));
        let t = &app.repeater_tabs[0];
        assert_eq!(t.response.as_deref(), Some("HTTP/1.1 404 Not Found\nServer: x\n\nnope"));
        assert_eq!((t.response_status, t.response_time_ms, t.response_bytes), (Some(404), Some(12), Some(4)));
        assert!(app.repeater_tabs[1].response.is_none(), "the shown tab is untouched");
        // a response for a tab closed meanwhile is dropped
        app.global.tx.send(crate::state::Job::Repeater { tab: 999, gen: 0, sent_method: "GET".into(), sent_url: String::new(), sent_request: String::new(), result: crate::http::SendResult { status: String::new(), version: String::new(), body: String::new(), raw_body: None, elapsed: Default::default(), headers: String::new(), length: 0, mime: String::new(), error: Some("x".into()) }, elapsed_ms: 1 }).unwrap();
        let _ = ctx.run(egui::RawInput::default(), |ctx| eframe::App::update(&mut app, ctx, &mut eframe::Frame::_new_kittest()));
        assert_eq!(app.repeater_tabs.len(), 2);
    }

    #[test]
    fn compare_two_tabs() {
        let mut app = app();
        app.repeater_tabs[0].response = Some("200 OK\n\nalpha beta".into());
        app.add_blank_repeater_tab();
        assert!(!app.compare_repeater_responses(0, 1), "tab 2 has no response");
        app.repeater_tabs[1].response = Some("200 OK\n\nalpha gamma".into());
        assert!(app.compare_repeater_responses(0, 1));
        let view = app.comparer_active_diff.as_ref().expect("the diff window opens");
        assert_eq!((view.a.label.as_str(), view.b.label.as_str()), ("Repeater tab 1 response", "Repeater tab 2 response"));
        assert_eq!(app.comparer_items.len(), 2);
    }

    #[test]
    fn project_round_trip_with_tabs() {
        let mut app = app();
        crate::actions::send_to_repeater(&mut app, "POST", "https://shop.test/a", "POST /a HTTP/1.1\nHost: shop.test\n\nx=1");
        app.rep_mut().response = Some("200 OK\n\n{}".into());
        app.rep_mut().response_status = Some(200);
        app.rep_mut().view_mode = MessageViewMode::Pretty;
        app.rep_mut().waiting = true;
        app.rename_repeater_tab(1, "api");
        let file = crate::project_app::snapshot(&app);
        let json = serde_json::to_string(&file).unwrap();
        let back: crate::project::ProjectFile = serde_json::from_str(&json).unwrap();
        let mut other = self::app();
        crate::project_app::apply_all(&mut other, back);
        assert_eq!(titles(&other), ["1", "api"]);
        assert_eq!(other.active_repeater_tab, 1);
        let t = other.rep();
        assert_eq!((t.method.as_str(), t.response_status, t.view_mode), ("POST", Some(200), MessageViewMode::Pretty));
        assert!(!t.waiting, "nothing is in flight in a reopened project");
        // a new tab after loading gets a fresh id
        let ids: Vec<usize> = other.repeater_tabs.iter().map(|t| t.id).collect();
        other.add_blank_repeater_tab();
        assert!(!ids.contains(&other.rep().id));
    }

    #[test]
    fn older_projects_open_their_one_request_as_tab_1() {
        let old: crate::project::ProjectFile = serde_json::from_str(r#"{"version":1,"name":"o","scope_include":[],"scope_exclude":[],"scope_advanced":false,"match_replace":[],"history":[],"tasks":[],"organizer":[],
            "repeater_url":"https://old.test/","repeater_request":"PUT /old HTTP/1.1\nHost: old.test\n\n","intruder_target":"","intruder_template":"","intruder_payloads":"","intruder_payloads_b":"","interactor_server":""}"#).unwrap();
        let mut app = app();
        app.add_blank_repeater_tab();
        crate::project_app::apply_all(&mut app, old);
        assert_eq!(titles(&app), ["1"]);
        assert_eq!((app.rep().method.as_str(), app.rep().url.as_str()), ("PUT", "https://old.test/"));
    }

    #[test]
    fn tab_history_back_forward_cancel_and_groups() {
        let (ctx, mut app) = app_ctx();
        let first = app.repeater_tabs[0].id;
        app.set_repeater_tab_group(0, Some("Race".into()));
        app.add_blank_repeater_tab();
        app.set_repeater_tab_group(1, Some("Race".into()));
        assert_eq!(app.repeater_groups(), vec!["Race"]);
        assert_eq!(app.repeater_tabs_in_group("Race"), vec![0, 1]);

        let mk = |body: &str| crate::http::SendResult {
            status: "200 OK".into(), version: "HTTP/1.1".into(), body: body.into(), raw_body: None,
            elapsed: Default::default(), headers: String::new(), length: body.len(), mime: String::new(), error: None,
        };
        app.global.tx.send(crate::state::Job::Repeater {
            tab: first, gen: 0, sent_method: "GET".into(), sent_url: "https://a.test/1".into(),
            sent_request: "GET /1 HTTP/1.1\nHost: a.test\n\n".into(), result: mk("first"), elapsed_ms: 5,
        }).unwrap();
        app.global.tx.send(crate::state::Job::Repeater {
            tab: first, gen: 0, sent_method: "POST".into(), sent_url: "https://a.test/2".into(),
            sent_request: "POST /2 HTTP/1.1\nHost: a.test\n\nx=1".into(), result: mk("second"), elapsed_ms: 9,
        }).unwrap();
        let _ = ctx.run(egui::RawInput::default(), |ctx| eframe::App::update(&mut app, ctx, &mut eframe::Frame::_new_kittest()));

        let t = &mut app.repeater_tabs[0];
        assert_eq!(t.history.len(), 2);
        assert_eq!(t.history_pos, Some(1));
        assert!(t.can_go_back());
        assert!(!t.can_go_forward());
        assert!(t.go_back());
        assert_eq!(t.history_pos, Some(0));
        assert!(t.response.as_deref().unwrap().contains("first"));
        assert_eq!(t.method, "GET");
        assert!(t.go_forward());
        assert_eq!(t.history_pos, Some(1));
        assert!(t.response.as_deref().unwrap().contains("second"));
        assert_eq!(t.method, "POST");

        // Cancelling bumps send_gen so a stale reply for the cancelled generation is ignored
        t.waiting = true;
        t.send_gen = 7;
        t.cancel_send();
        assert!(!t.waiting);
        assert_eq!(t.status_text, "Cancelled");
        app.global.tx.send(crate::state::Job::Repeater {
            tab: first, gen: 7, sent_method: "GET".into(), sent_url: "https://a.test/stale".into(),
            sent_request: "GET /stale HTTP/1.1\n\n".into(), result: mk("stale"), elapsed_ms: 1,
        }).unwrap();
        let _ = ctx.run(egui::RawInput::default(), |ctx| eframe::App::update(&mut app, ctx, &mut eframe::Frame::_new_kittest()));
        assert_eq!(app.repeater_tabs[0].history.len(), 2, "cancelled response was dropped");
        assert_eq!(app.repeater_tabs[0].status_text, "Cancelled");
    }

    #[test]
    fn repeater_send_syncs_content_length_in_editor_logger_and_wire() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut captured = Vec::new();
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                while let Ok(n) = stream.read(&mut tmp) {
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..pos]);
                        let cl = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok()).flatten()
                            })
                            .unwrap_or(0);
                        if buf.len() >= pos + 4 + cl {
                            break;
                        }
                    }
                }
                captured.push(String::from_utf8_lossy(&buf).into_owned());
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            }
            captured
        });

        let mut app = app();
        let url = format!("http://{addr}/rest/user/login");
        let body = r#"{"email":"a@b.c","password":"short"}"#; // 36 bytes (stale header says 43)
        app.repeater_tabs[0].url = url.clone();
        app.repeater_tabs[0].request = format!(
            "POST /rest/user/login HTTP/1.1\nHost: {addr}\nContent-Type: application/json\nContent-Length: 43\n\n{body}"
        );
        crate::actions::send_repeater_tab(&mut app, 0);

        // 1. Repeater editor itself is synced to the actual body length
        assert!(
            app.repeater_tabs[0].request.contains(&format!("Content-Length: {}", body.len())),
            "editor should update stale Content-Length, got:\n{}",
            app.repeater_tabs[0].request
        );
        assert!(!app.repeater_tabs[0].request.contains("Content-Length: 43"));

        // Wait for the send job to complete
        let job = app.global.rx.recv_timeout(std::time::Duration::from_secs(5)).expect("repeater job");
        let sent_request = match job {
            crate::state::Job::Repeater { sent_request, .. } => sent_request,
            _ => panic!("expected Job::Repeater"),
        };
        assert!(
            sent_request.contains(&format!("Content-Length: {}", body.len())),
            "sent_request should carry synced Content-Length, got:\n{sent_request}"
        );
        let logged_req = {
            let logged = app.global.history.entries().into_iter().last().expect("logged entry");
            String::from_utf8_lossy(logged.request.bytes()).into_owned()
        };
        assert!(
            logged_req.contains(&format!("Content-Length: {}", body.len())),
            "Logger entry should carry synced Content-Length, got:\n{logged_req}"
        );

        // 2. When a Match & Replace rule alters the body length, Logger also reflects the new Content-Length
        app.repeater_tabs[0].waiting = false;
        app.mr_rules.push(crate::rewrite::Rule {
            enabled: true,
            kind: crate::rewrite::RuleType::RequestBody,
            match_text: "short".into(),
            replace_text: "much_longer_password".into(),
            ..crate::rewrite::Rule::new(crate::rewrite::RuleType::RequestBody)
        });
        crate::actions::send_repeater_tab(&mut app, 0);
        let job2 = app.global.rx.recv_timeout(std::time::Duration::from_secs(5)).expect("second repeater job");
        let sent_request2 = match job2 {
            crate::state::Job::Repeater { sent_request, .. } => sent_request,
            _ => panic!("expected Job::Repeater"),
        };
        let rewritten_body = body.replace("short", "much_longer_password");
        assert!(
            sent_request2.contains(&format!("Content-Length: {}", rewritten_body.len())),
            "rewritten sent_request should carry updated Content-Length ({}), got:\n{sent_request2}",
            rewritten_body.len()
        );

        let captured = server.join().unwrap();
        assert!(captured[0].contains(&format!("Content-Length: {}\r\n", body.len())));
        assert!(captured[1].contains(&format!("Content-Length: {}\r\n", rewritten_body.len())));
    }

    /// `eff()` is cached via `config_rev` and `sync_proxy_config()` only swaps the immutable
    /// `Arc<ProxyConfig>` snapshot when configuration inputs actually mutate.
    #[test]
    fn eff_cache_and_proxy_config_sync_only_on_mutation() {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        let mut app = App::new(&cc, Some("/dev/null".into()), None, false);
        app.sync_proxy_config();

        let snap_initial = app.global.proxy.config();
        let rev_initial = app.global.config_rev;

        // Repeated steady-frame syncs must not re-allocate or swap the Arc<ProxyConfig>.
        app.sync_eff_cache();
        app.sync_proxy_config();
        assert_eq!(app.global.config_rev, rev_initial);
        assert!(std::sync::Arc::ptr_eq(&snap_initial, &app.global.proxy.config()));

        // Mutating a project override and marking config dirty updates both eff() and ProxyConfig.
        app.overrides.proxy_read_timeout_secs = Some(42);
        app.mark_config_dirty();
        assert_eq!(app.eff().proxy_read_timeout_secs, 42);
        app.sync_proxy_config();
        let snap_after = app.global.proxy.config();
        assert!(!std::sync::Arc::ptr_eq(&snap_initial, &snap_after));
        assert_eq!(snap_after.read_timeout_secs, 42);

        // Subsequent steady syncs keep the same snapshot pointer.
        app.sync_proxy_config();
        assert!(std::sync::Arc::ptr_eq(&snap_after, &app.global.proxy.config()));
    }

    /// Background producers (`JobSender` including async Settings tests, `Store`, and
    /// `proxy::Shared`) wake the UI via producer-driven callbacks instead of an idle timer.
    #[test]
    fn producers_trigger_event_driven_repaints_without_idle_proxy_timer() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        let mut app = App::new(&cc, Some("/dev/null".into()), None, false);

        let wakes = std::sync::Arc::new(AtomicUsize::new(0));
        let wake_cb: std::sync::Arc<dyn Fn() + Send + Sync> = {
            let w = wakes.clone();
            std::sync::Arc::new(move || {
                w.fetch_add(1, Ordering::SeqCst);
            })
        };
        let (raw_tx, raw_rx) = std::sync::mpsc::channel();
        app.global.tx = crate::state::JobSender::new(raw_tx, wake_cb.clone());
        app.global.rx = raw_rx;
        app.global.history.set_on_change(Some(wake_cb.clone()));
        app.global.proxy.on_activity = Some(wake_cb);

        // 1. Settings async test jobs wake the UI immediately even when proxy is off.
        app.global.proxy.running.store(false, Ordering::SeqCst);
        let before = wakes.load(Ordering::SeqCst);
        app.global.tx.send(crate::state::Job::SessionMacroDone { msg: "ok".into(), trace: None }).unwrap();
        app.global.tx.send(crate::state::Job::PlatformAuthTestDone("ok".into())).unwrap();
        app.global.tx.send(crate::state::Job::ScanLoginTestDone("ok".into())).unwrap();
        assert_eq!(wakes.load(Ordering::SeqCst), before + 3);

        // 2. Store traffic writes wake the UI immediately.
        let before = wakes.load(Ordering::SeqCst);
        app.global.history.push(
            crate::test_utils::HttpFixture::get("example.test", "/ping").into_history_entry(1, "Proxy"),
        );
        assert!(wakes.load(Ordering::SeqCst) > before);

        // 3. Proxy activity notifications wake the UI immediately.
        let before = wakes.load(Ordering::SeqCst);
        app.global.proxy.notify_ui();
        assert_eq!(wakes.load(Ordering::SeqCst), before + 1);
    }
}
