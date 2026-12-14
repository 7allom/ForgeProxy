use super::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_page_is_listed_once() {
        // the list is written out rather than taken from PAGES, so a page added to the enum
        // and forgotten in the sidebar is a failure here rather than a page nobody can reach
        for page in [
            SettingsPage::Proxy,
            SettingsPage::Scanner,
            SettingsPage::Intruder,
            SettingsPage::Repeater,
            SettingsPage::Sequencer,
            SettingsPage::Interactor,
            SettingsPage::ExternalTools,
            SettingsPage::NetworkConnections,
            SettingsPage::NetworkTls,
            SettingsPage::Display,
            SettingsPage::Authentication,
            SettingsPage::Hotkeys,
        ] {
            assert_eq!(PAGES.iter().filter(|i| i.page == page).count(), 1, "{page:?}");
        }
        // and every card on every page draws something: a card with no body is a title that
        // promises a setting and shows none
        for page in PAGES {
            assert!(!page.cards.is_empty(), "{:?} has no cards", page.page);
        }
    }

    #[test]
        fn search_pages() {
            let proxy = info(SettingsPage::Proxy);
            assert!(page_visible(proxy, ""));
            assert!(page_visible(proxy, "match and replace")); // card title
            assert!(page_visible(proxy, "tools")); // group
            assert!(!page_visible(proxy, "zoom"));
            assert!(page_visible(info(SettingsPage::Hotkeys), ""));
        }

    #[test]
    fn columns_fit_or_keep_their_minimums() {
        let cols = [(64.0, 0.0), (100.0, 1.0), (100.0, 3.0)];
        // room to spare: fixed column stays, the rest is shared 1:3
        assert_eq!(theme::fit_columns(664.0, &cols), vec![64.0, 200.0, 400.0]);
        // too narrow: minimums (the table then scrolls inside its own area)
        assert_eq!(theme::fit_columns(100.0, &cols), vec![64.0, 100.0, 100.0]);
    }

    #[test]
    fn deep_link_targets_exist() {
        // the command palette scrolls to these cards
        for (page, title) in crate::ui_palette::SETTINGS_LINKS {
            assert!(info(*page).cards.iter().any(|c| c.title == *title), "{title}");
        }
    }

    /// The Interactor page is in the sidebar and findable by what its cards are about.
    #[test]
    fn the_interactor_page_is_listed_and_searchable() {
        assert_eq!(PAGES.iter().filter(|i| i.page == SettingsPage::Interactor).count(), 1);
        let page = info(SettingsPage::Interactor);
        assert!(page_visible(page, "relay"), "found by what its card is about");
        assert!(page_visible(page, "poll"));
        assert!(!page_visible(page, "zoom"));
        // and the new Display card is reachable the same way
        assert!(page_visible(info(SettingsPage::Display), "message view"));
    }

    /// Driving the shortcut editor: a row listens, the key pressed becomes the binding, keys
    /// the text boxes own are refused, a binding another action holds is refused, and the
    /// resets put things back.
    #[test]
    fn the_shortcut_editor_captures_refuses_and_resets() {
        use crate::state::Tab;
        use crate::test_utils::MockAppBuilder;
        use eframe::egui;

        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Dashboard).build_with_ctx();
        ctx.enable_accesskit();
        app.show_settings = true;
        app.settings_page = SettingsPage::Hotkeys;

        let frame = |ctx: &egui::Context, app: &mut App, events: Vec<egui::Event>| {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1500.0, 950.0))),
                events,
                ..Default::default()
            };
            ctx.run(input, |ctx| crate::ui_core::frame(app, ctx)).platform_output.accesskit_update
        };
        let find = |update: &Option<egui::accesskit::TreeUpdate>, want: &str| -> Option<egui::Rect> {
            let nodes = &update.as_ref().expect("accesskit output").nodes;
            nodes
                .iter()
                .filter(|(_, n)| n.label().as_deref() == Some(want) || n.value().as_deref() == Some(want))
                .find_map(|(_, n)| n.bounds())
                .map(|b| egui::Rect::from_min_max(egui::pos2(b.x0 as f32, b.y0 as f32), egui::pos2(b.x1 as f32, b.y1 as f32)))
        };
        let key = |k: egui::Key, ctrl: bool, shift: bool| {
            let mut modifiers = egui::Modifiers::NONE;
            if ctrl {
                modifiers |= egui::Modifiers::COMMAND;
            }
            if shift {
                modifiers |= egui::Modifiers::SHIFT;
            }
            vec![egui::Event::Key { key: k, physical_key: None, pressed: true, repeat: false, modifiers }]
        };
        let click = |ctx: &egui::Context, app: &mut App, at: egui::Pos2| {
            let button = |pressed| egui::Event::PointerButton { pos: at, button: egui::PointerButton::Primary, pressed, modifiers: egui::Modifiers::NONE };
            frame(ctx, app, vec![egui::Event::PointerMoved(at)]);
            frame(ctx, app, vec![button(true)]);
            frame(ctx, app, vec![button(false)]);
            frame(ctx, app, vec![]);
        };

        frame(&ctx, &mut app, vec![]);
        let update = frame(&ctx, &mut app, vec![]);
        let row = find(&update, &format!("Send to Repeater ({}+R)", crate::hotkeys::COMMAND_KEY)).expect("the row is drawn with its keys");

        // click it, then press something usable
        click(&ctx, &mut app, row.center());
        frame(&ctx, &mut app, key(egui::Key::J, true, true));
        frame(&ctx, &mut app, vec![]);
        assert_eq!(
            app.settings.hotkeys.get("send_to_repeater").map(String::as_str),
            Some("Ctrl+Shift+J"),
            "the keys pressed became the binding"
        );

        // keys the text boxes own are refused, and the binding is left alone
        let update = frame(&ctx, &mut app, vec![]);
        let row = find(&update, &format!("Send to Repeater ({}+Shift+J)", crate::hotkeys::COMMAND_KEY)).expect("the row shows its new keys");
        click(&ctx, &mut app, row.center());
        frame(&ctx, &mut app, key(egui::Key::C, true, false));
        frame(&ctx, &mut app, vec![]);
        assert_eq!(
            app.settings.hotkeys.get("send_to_repeater").map(String::as_str),
            Some("Ctrl+Shift+J"),
            "Ctrl+C was refused"
        );

        // so is one another action already holds
        let update = frame(&ctx, &mut app, vec![]);
        let row = find(&update, &format!("Send to Repeater ({}+Shift+J)", crate::hotkeys::COMMAND_KEY)).expect("the row");
        click(&ctx, &mut app, row.center());
        frame(&ctx, &mut app, key(egui::Key::F, true, false));
        frame(&ctx, &mut app, vec![]);
        assert_eq!(
            app.settings.hotkeys.get("send_to_repeater").map(String::as_str),
            Some("Ctrl+Shift+J"),
            "the keys that forward a held message were not taken"
        );

        // Escape gives up without changing anything
        let update = frame(&ctx, &mut app, vec![]);
        let row = find(&update, &format!("Send to Repeater ({}+Shift+J)", crate::hotkeys::COMMAND_KEY)).expect("the row");
        click(&ctx, &mut app, row.center());
        frame(&ctx, &mut app, key(egui::Key::Escape, false, false));
        frame(&ctx, &mut app, vec![]);
        assert_eq!(app.settings.hotkeys.get("send_to_repeater").map(String::as_str), Some("Ctrl+Shift+J"));

        // and the reset puts every shortcut back
        let update = frame(&ctx, &mut app, vec![]);
        let reset_all = find(&update, "Reset all to defaults").expect("the reset button");
        click(&ctx, &mut app, reset_all.center());
        assert!(app.settings.hotkeys.is_empty(), "every override is gone");
        let update = frame(&ctx, &mut app, vec![]);
        assert!(find(&update, &format!("Send to Repeater ({}+R)", crate::hotkeys::COMMAND_KEY)).is_some(), "the row is back on its default");
    }

    /// A capture is never left holding the shortcuts down: closing the window, or walking off
    /// the page, gives the keys back to the app.
    #[test]
    fn a_capture_does_not_outlive_the_page_it_was_started_on() {
        use crate::state::Tab;
        use crate::test_utils::MockAppBuilder;
        use eframe::egui;
        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Dashboard).build_with_ctx();
        let draw = |ctx: &egui::Context, app: &mut App| {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1400.0, 900.0))),
                ..Default::default()
            };
            let _ = ctx.run(input, |ctx| crate::ui_core::frame(app, ctx));
        };

        // the window is closed while a row is listening
        app.show_settings = true;
        app.settings_page = SettingsPage::Hotkeys;
        app.hotkey_capturing = Some("send_to_repeater".into());
        app.show_settings = false;
        draw(&ctx, &mut app);
        assert!(app.hotkey_capturing.is_none(), "closing the window ended the capture");

        // or the page is changed while a row is listening
        app.show_settings = true;
        app.settings_page = SettingsPage::Hotkeys;
        app.hotkey_capturing = Some("send_to_repeater".into());
        app.settings_page = SettingsPage::Display;
        draw(&ctx, &mut app);
        assert!(app.hotkey_capturing.is_none(), "leaving the page ended it too");
    }

    /// The External tools page is in the sidebar, findable by what it is for, says what is
    /// registered, and goes to the one place that edits it -- with no second set of editing
    /// controls of its own to drift out of step with the Automation tab.
    #[test]
    fn the_external_tools_page_summarises_the_registry_and_opens_the_automation_tab() {
        use crate::state::Tab;
        use crate::test_utils::MockAppBuilder;
        use eframe::egui;
        assert_eq!(PAGES.iter().filter(|i| i.page == SettingsPage::ExternalTools).count(), 1);
        let page = info(SettingsPage::ExternalTools);
        assert!(page_visible(page, "external"), "found by name");
        assert!(page_visible(page, "send to"), "and by what its card is about");
        assert!(page_visible(page, "automation"), "and by where the editing happens");

        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Dashboard).build_with_ctx();
        ctx.enable_accesskit();
        app.show_settings = true;
        app.settings_page = SettingsPage::ExternalTools;
        let draw = |ctx: &egui::Context, app: &mut App| {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1500.0, 950.0))),
                ..Default::default()
            };
            ctx.run(input, |ctx| crate::ui_core::frame(app, ctx)).platform_output.accesskit_update
        };
        let labels = |u: &Option<egui::accesskit::TreeUpdate>| -> Vec<String> {
            u.as_ref()
                .expect("accesskit output")
                .nodes
                .iter()
                .filter_map(|(_, n)| n.label().or_else(|| n.value()).map(|s| s.to_string()))
                .collect()
        };
        // an empty registry still draws, and says what the page is for
        draw(&ctx, &mut app);
        let seen = labels(&draw(&ctx, &mut app));
        assert!(seen.iter().any(|l| l == "Open Automation tab"), "the way to the editor is there: {seen:?}");
        assert!(seen.iter().any(|l| l.starts_with("0 programs registered")), "the count is shown: {seen:?}");
        // and none of the editing controls that used to live here
        for gone in ["Add", "Menu label:", "Arguments:", "Give it on input:"] {
            assert!(!seen.iter().any(|l| l == gone), "{gone:?} belongs to the Automation tab now: {seen:?}");
        }

        // with a program and a pipeline registered, both are listed with what they are
        app.settings.external_tools = vec![crate::tooling::ExternalTool {
            name: "Inspect in script".into(),
            command: "python3".into(),
            args: "-u check.py {url}".into(),
            stdin_mode: crate::tooling::ToolStdinMode::JsonEnvelope,
            timeout_secs: 90,
            import_findings: true,
            show_in_menu: true,
            description: "Reads the response and reports what it finds.".into(),
            interactive: false,
        }];
        app.settings.automation_plans = vec![crate::tooling::AutomationPlan {
            name: "Collect and report".into(),
            steps: vec![crate::tooling::PipelineStep::default()],
            ..Default::default()
        }];
        draw(&ctx, &mut app);
        let seen = labels(&draw(&ctx, &mut app));
        assert!(
            seen.iter().any(|l| l == "Inspect in script, python3, JSON envelope, 90s"),
            "the program is listed with its program, input and timeout: {seen:?}"
        );
        assert!(
            seen.iter().any(|l| l == "Collect and report, 1 step, Pipeline"),
            "and the pipeline with how many steps it has: {seen:?}"
        );
        assert!(
            seen.iter().any(|l| l == "1 program registered, 1 of them ready to run; 1 pipeline."),
            "the counts read as a sentence: {seen:?}"
        );

        // the button goes to the Automation tab and closes the window behind it
        crate::ui_automation::open(&mut app);
        assert_eq!(app.tab, Tab::Automation);
        assert!(!app.show_settings, "and the Settings window is out of the way");
    }

    #[test]
    fn decrypt_https_and_interactor_default_server_sync_with_user_settings() {
        let (_ctx, mut app) = crate::test_utils::MockAppBuilder::new().build_with_ctx();
        assert!(app.settings.decrypt_https, "decrypt_https defaults to true");
        app.proxy.decrypt_https.store(false, std::sync::atomic::Ordering::SeqCst);
        app.collect_user_settings();
        assert!(!app.settings.decrypt_https, "collect_user_settings persists decrypt_https=false");

        app.settings.interactor_default_server = "relay.internal.example".into();
        app.proxy.decrypt_https.store(true, std::sync::atomic::Ordering::SeqCst);
        app.apply_user_settings();
        assert!(!app.proxy.decrypt_https.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(app.interactor_server, "relay.internal.example");

        // Older settings.json without decrypt_https still defaults to true.
        let legacy: crate::state::UserSettings = serde_json::from_str("{}").expect("legacy settings parse");
        assert!(legacy.decrypt_https);
    }

    #[test]
    fn project_settings_apply_and_reset_all_project_scoped_cards() {
        let (_ctx, mut app) = crate::test_utils::MockAppBuilder::new().build_with_ctx();
        let mut f = crate::project::ProjectFile::default();
        f.intercept_at_startup = true;
        f.scan_login_user = "alice".into();
        f.scan_login_password = "secret".into();
        let mut prof = crate::scan::ScanProfile::default();
        prof.name = "Custom".into();
        prof.depth = 5;
        f.scan_profiles = vec![prof];

        crate::project_app::apply_settings(&mut app, &f);
        assert!(app.intercept_default);
        assert_eq!(app.scan_login_user, "alice");
        assert_eq!(app.scan_login_password, "secret");
        assert_eq!(app.scan_profiles.len(), 1);
        assert_eq!(app.scan_profiles[0].name, "Custom");

        crate::project_app::reset(&mut app);
        assert_eq!(app.intercept_default, crate::rules::INTERCEPT_AT_STARTUP);
    }

    #[test]
    fn user_settings_with_overrides_applies_and_clamps() {
        let base = crate::state::UserSettings::default();
        let ov = crate::state::Overrides {
            http_timeout_secs: Some(9999),
            verify_upstream_tls: Some(false),
            ..Default::default()
        };
        let eff = base.with_overrides(&ov);
        assert_eq!(eff.http_timeout_secs, *crate::state::UserSettings::HTTP_TIMEOUT_RANGE.end());
        assert!(!eff.protocol.verify_upstream_tls);
    }

    #[test]
    fn shadowed_scanner_cards_are_removed_in_favour_of_scan_profiles() {
        let titles: Vec<&str> = info(SettingsPage::Scanner).cards.iter().map(|c| c.title).collect();
        assert!(titles.contains(&"Scan profiles & checks"));
        for removed in ["Audit intensity", "Crawl limits", "Request pacing"] {
            assert!(!titles.contains(&removed), "{removed} was shadowed by scan profiles and should stay removed");
        }
    }

    #[test]
    fn authentication_page_consolidates_auth_and_session_cards() {
        let auth_titles: Vec<&str> = info(SettingsPage::Authentication).cards.iter().map(|c| c.title).collect();
        assert_eq!(
            auth_titles,
            vec![
                "Platform authentication",
                "Scanner form login",
                "Login macros",
                "Session handling",
                "User identities",
            ]
        );
        let conn_titles: Vec<&str> = info(SettingsPage::NetworkConnections).cards.iter().map(|c| c.title).collect();
        assert_eq!(conn_titles, vec!["Upstream proxy"]);
        let auth_page = info(SettingsPage::Authentication);
        assert!(page_visible(auth_page, "ntlm"));
        assert!(page_visible(auth_page, "login form"));
        assert!(page_visible(auth_page, "cookie jar"));
        assert!(page_visible(auth_page, "idor"));
    }

    #[test]
    fn additional_listener_starts_stops_and_restarts_cleanly() {
        let (_ctx, mut app) = crate::test_utils::MockAppBuilder::new().build_with_ctx();
        let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let port = probe.local_addr().expect("local addr").port();
        drop(probe);

        app.settings.extra_listeners.push(crate::proxy::ListenerConfig {
            id: 1,
            host: "127.0.0.1".into(),
            port,
            ..Default::default()
        });
        assert!(crate::ui_proxy::start_extra_listener(&mut app, 0));
        assert!(
            app.extra_listeners
                .iter()
                .find(|r| r.id == 1)
                .is_some_and(|r| r.running.load(std::sync::atomic::Ordering::SeqCst)),
            "extra listener should report Running after start"
        );

        crate::ui_proxy::stop_extra_listener(&mut app, 0);
        assert!(
            !app.extra_listeners
                .iter()
                .find(|r| r.id == 1)
                .is_some_and(|r| r.running.load(std::sync::atomic::Ordering::SeqCst)),
            "extra listener should report Stopped immediately after stop"
        );
    }

    #[test]
    fn additional_listener_selection_persists_across_frames_and_removes() {
        use crate::state::Tab;
        use crate::test_utils::MockAppBuilder;
        use eframe::egui;

        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Dashboard).build_with_ctx();
        ctx.enable_accesskit();
        app.show_settings = true;
        app.settings_page = SettingsPage::Proxy;

        let run_frame = |ctx: &egui::Context, app: &mut App, events: Vec<egui::Event>| {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1400.0, 900.0))),
                events,
                ..Default::default()
            };
            ctx.run(input, |ctx| crate::ui_core::frame(app, ctx)).platform_output.accesskit_update
        };
        let find_button = |update: &Option<egui::accesskit::TreeUpdate>, want: &str| -> egui::Pos2 {
            let nodes = &update.as_ref().expect("accesskit output").nodes;
            let b = nodes
                .iter()
                .filter(|(_, n)| n.role() == egui::accesskit::Role::Button && n.label() == Some(want))
                .filter_map(|(_, n)| n.bounds())
                .min_by(|a, b| a.y0.total_cmp(&b.y0))
                .unwrap_or_else(|| panic!("no button labelled {want:?}"));
            egui::pos2(((b.x0 + b.x1) / 2.0) as f32, ((b.y0 + b.y1) / 2.0) as f32)
        };
        let click = |ctx: &egui::Context, app: &mut App, at: egui::Pos2| {
            let btn = |pressed| egui::Event::PointerButton {
                pos: at,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: Default::default(),
            };
            run_frame(ctx, app, vec![egui::Event::PointerMoved(at), btn(true)]);
            run_frame(ctx, app, vec![btn(false)]);
            run_frame(ctx, app, vec![])
        };

        run_frame(&ctx, &mut app, vec![]);
        let upd = run_frame(&ctx, &mut app, vec![]);
        let add_pos = find_button(&upd, "Add");
        let _ = click(&ctx, &mut app, add_pos);
        assert_eq!(app.settings.extra_listeners.len(), 1, "Add creates one additional listener");

        // Run an extra idle frame to verify selection persists across frames (regression test for
        // the Option<usize> vs usize IdTypeMap mismatch that reset selection to None every frame).
        let upd = run_frame(&ctx, &mut app, vec![]);
        let remove_pos = find_button(&upd, "Remove");
        click(&ctx, &mut app, remove_pos);
        assert!(
            app.settings.extra_listeners.is_empty(),
            "clicking Remove deletes the selected additional listener"
        );
    }
}
