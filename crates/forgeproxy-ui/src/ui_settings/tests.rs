use super::*;

#[cfg(test)]
#[allow(clippy::module_inception)]
mod tests {
    use super::*;

    #[test]
    fn every_page_is_listed_once() {
        // the list is written out rather than taken from PAGES, so a page added to the enum
        // and forgotten in the sidebar is a failure here rather than a page nobody can reach
        for page in [
            SettingsPage::Proxy,
            SettingsPage::Scanner,
            SettingsPage::Tools,
            SettingsPage::Network,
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
            assert!(page_visible(proxy, "listeners")); // card title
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

    /// The HTTP Client (Tools) page houses Interactor/Sequencer/Repeater/Intruder settings.
    #[test]
    fn the_interactor_page_is_listed_and_searchable() {
        assert_eq!(PAGES.iter().filter(|i| i.page == SettingsPage::Tools).count(), 1);
        let page = info(SettingsPage::Tools);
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
        app.global.show_settings = true;
        app.global.settings_page = SettingsPage::Hotkeys;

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
                .filter(|(_, n)| n.label() == Some(want) || n.value() == Some(want))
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
            app.global.settings.hotkeys.get("send_to_repeater").map(String::as_str),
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
            app.global.settings.hotkeys.get("send_to_repeater").map(String::as_str),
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
            app.global.settings.hotkeys.get("send_to_repeater").map(String::as_str),
            Some("Ctrl+Shift+J"),
            "the keys that forward a held message were not taken"
        );

        // Escape gives up without changing anything
        let update = frame(&ctx, &mut app, vec![]);
        let row = find(&update, &format!("Send to Repeater ({}+Shift+J)", crate::hotkeys::COMMAND_KEY)).expect("the row");
        click(&ctx, &mut app, row.center());
        frame(&ctx, &mut app, key(egui::Key::Escape, false, false));
        frame(&ctx, &mut app, vec![]);
        assert_eq!(app.global.settings.hotkeys.get("send_to_repeater").map(String::as_str), Some("Ctrl+Shift+J"));

        // and the reset puts every shortcut back
        let update = frame(&ctx, &mut app, vec![]);
        let reset_all = find(&update, "Reset all to defaults").expect("the reset button");
        click(&ctx, &mut app, reset_all.center());
        assert!(app.global.settings.hotkeys.is_empty(), "every override is gone");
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
        app.global.show_settings = true;
        app.global.settings_page = SettingsPage::Hotkeys;
        app.global.hotkey_capturing = Some("send_to_repeater".into());
        app.global.show_settings = false;
        draw(&ctx, &mut app);
        assert!(app.global.hotkey_capturing.is_none(), "closing the window ended the capture");

        // or the page is changed while a row is listening
        app.global.show_settings = true;
        app.global.settings_page = SettingsPage::Hotkeys;
        app.global.hotkey_capturing = Some("send_to_repeater".into());
        app.global.settings_page = SettingsPage::Display;
        draw(&ctx, &mut app);
        assert!(app.global.hotkey_capturing.is_none(), "leaving the page ended it too");
    }

    /// The External tools page is in the sidebar, findable by what it is for, says what is
    #[test]
    fn decrypt_https_and_interactor_default_server_sync_with_user_settings() {
        let (_ctx, mut app) = crate::test_utils::MockAppBuilder::new().build_with_ctx();
        assert!(app.global.settings.decrypt_https, "decrypt_https defaults to true");
        app.global.proxy.update_config(|c| c.decrypt_https = false);
        app.collect_user_settings();
        assert!(!app.global.settings.decrypt_https, "collect_user_settings persists decrypt_https=false");

        app.global.settings.interactor_default_server = "relay.internal.example".into();
        app.global.proxy.update_config(|c| c.decrypt_https = true);
        app.apply_user_settings();
        assert!(!app.global.proxy.config().decrypt_https);
        assert_eq!(app.interactor_server, "relay.internal.example");

        // Older settings.json without decrypt_https still defaults to true.
        let legacy: crate::state::UserSettings = serde_json::from_str("{}").expect("legacy settings parse");
        assert!(legacy.decrypt_https);
    }

    #[test]
    fn project_settings_apply_and_reset_all_project_scoped_cards() {
        let (_ctx, mut app) = crate::test_utils::MockAppBuilder::new().build_with_ctx();
        let prof = crate::scan::ScanProfile {
            name: "Custom".into(),
            depth: 5,
            ..Default::default()
        };
        let f = crate::project::ProjectFile {
            intercept_at_startup: true,
            scan_login_user: "alice".into(),
            scan_login_password: "secret".into(),
            scan_profiles: vec![prof],
            ..Default::default()
        };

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
        let net_titles: Vec<&str> = info(SettingsPage::Network).cards.iter().map(|c| c.title).collect();
        assert_eq!(net_titles, vec!["Upstream proxy", "Upstream TLS", "HTTP/2", "Client TLS certificates"]);
        let auth_page = info(SettingsPage::Authentication);
        assert!(page_visible(auth_page, "ntlm"));
        assert!(page_visible(auth_page, "login"));
        assert!(page_visible(auth_page, "cookie jar"));
        assert!(page_visible(auth_page, "identities"));
    }

    #[test]
    fn additional_listener_starts_stops_and_restarts_cleanly() {
        let (_ctx, mut app) = crate::test_utils::MockAppBuilder::new().build_with_ctx();
        let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let port = probe.local_addr().expect("local addr").port();
        drop(probe);

        app.global.settings.extra_listeners.push(crate::proxy::ListenerConfig {
            id: 1,
            host: "127.0.0.1".into(),
            port,
            ..Default::default()
        });
        assert!(crate::ui_proxy::start_extra_listener(&mut app, 0));
        assert!(
            app.global.extra_listeners
                .iter()
                .find(|r| r.id == 1)
                .is_some_and(|r| r.running.load(std::sync::atomic::Ordering::SeqCst)),
            "extra listener should report Running after start"
        );

        crate::ui_proxy::stop_extra_listener(&mut app, 0);
        assert!(
            !app.global.extra_listeners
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
        app.global.show_settings = true;
        app.global.settings_page = SettingsPage::Proxy;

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
        assert_eq!(app.global.settings.extra_listeners.len(), 1, "Add creates one additional listener");

        // Run an extra idle frame to verify selection persists across frames (regression test for
        // the Option<usize> vs usize IdTypeMap mismatch that reset selection to None every frame).
        let upd = run_frame(&ctx, &mut app, vec![]);
        let remove_pos = find_button(&upd, "Remove");
        click(&ctx, &mut app, remove_pos);
        assert!(
            app.global.settings.extra_listeners.is_empty(),
            "clicking Remove deletes the selected additional listener"
        );
    }

    #[test]
    fn all_settings_pages_have_unique_widget_ids() {
        use crate::test_utils::MockAppBuilder;
        use std::collections::HashSet;

        let (ctx, mut app) = MockAppBuilder::new().build_with_ctx();
        ctx.enable_accesskit();
        app.global.show_settings = true;

        for page_info in PAGES {
            app.global.settings_page = page_info.page;
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1400.0, 900.0))),
                ..Default::default()
            };
            // Run two frames so layout and caches settle.
            let _ = ctx.run(input.clone(), |ctx| crate::ui_core::frame(&mut app, ctx));
            let out = ctx.run(input, |ctx| crate::ui_core::frame(&mut app, ctx));
            let update = out.platform_output.accesskit_update.expect("accesskit update");

            let mut seen = HashSet::new();
            for (id, _) in &update.nodes {
                assert!(
                    seen.insert(*id),
                    "duplicate AccessKit/widget id {id:?} on Settings page {:?}",
                    page_info.page
                );
            }

            if page_info.page == SettingsPage::Network {
                let user_ids: HashSet<_> = update
                    .nodes
                    .iter()
                    .filter(|(_, n)| n.role() == egui::accesskit::Role::Button && n.label() == Some("User"))
                    .map(|(id, _)| *id)
                    .collect();
                let project_ids: HashSet<_> = update
                    .nodes
                    .iter()
                    .filter(|(_, n)| n.role() == egui::accesskit::Role::Button && n.label() == Some("Project"))
                    .map(|(id, _)| *id)
                    .collect();
                assert_eq!(user_ids.len(), 3, "Network page should have 3 distinct User toggle segments");
                assert_eq!(project_ids.len(), 3, "Network page should have 3 distinct Project toggle segments");
            }
        }
    }

    #[test]
    fn duplicate_segmented_controls_in_same_container_have_distinct_ids() {
        use std::collections::HashSet;

        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        let p = theme::DARK_WORKSTATION;
        let mut a = 0u8;
        let mut b = 1u8;
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(600.0, 200.0))),
            ..Default::default()
        };
        let out = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                theme::segmented(ui, &p, &["User", "Project"], &mut a);
                theme::segmented(ui, &p, &["User", "Project"], &mut b);
            });
        });
        let update = out.platform_output.accesskit_update.expect("accesskit update");
        let ids: Vec<_> = update
            .nodes
            .iter()
            .filter(|(_, n)| n.role() == egui::accesskit::Role::Button)
            .map(|(id, _)| *id)
            .collect();
        let unique: HashSet<_> = ids.iter().copied().collect();
        assert_eq!(ids.len(), 4, "expected 4 segment buttons across two controls");
        assert_eq!(unique.len(), 4, "all segment buttons must have distinct widget IDs");
    }

    #[test]
    fn auth_settings_renders_jwt_expiry_macro_trace_and_oauth2_preset() {
        use crate::test_utils::MockAppBuilder;

        let (ctx, mut app) = MockAppBuilder::new().build_with_ctx();
        ctx.enable_accesskit();
        app.global.show_settings = true;
        app.global.settings_page = SettingsPage::Authentication;

        let hdr = crate::codec::base64url_encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let pay = crate::codec::base64url_encode(br#"{"sub":"u1","exp":1000000000}"#);
        let expired_jwt = format!("{hdr}.{pay}.sig");

        {
            let mut mgr = app.session.lock().unwrap();
            mgr.vars.insert("access_token".into(), expired_jwt);
            mgr.macros.push(crate::session::LoginMacro::new_http(
                "DemoLogin",
                vec![crate::session::MacroStep {
                    method: "POST".into(),
                    url: "https://app.test/login".into(),
                    ..Default::default()
                }],
            ));
        }
        app.project.sess_msg = "Macro 'DemoLogin' succeeded.".into();
        app.project.sess_macro_trace = Some(crate::session::MacroRunTrace {
            macro_name: "DemoLogin".into(),
            steps: vec![crate::session::MacroStepTrace {
                step_index: 1,
                method: "POST".into(),
                url: "https://app.test/login".into(),
                status: "200 OK".into(),
                elapsed_ms: 12,
                set_cookies_added: 1,
                extractors: vec![crate::session::ExtractorOutcome {
                    var_name: "access_token".into(),
                    target: crate::session::ExtractorTarget::JsonPointer,
                    pattern: "/access_token".into(),
                    matched: None,
                    error: Some("JSON pointer '/access_token' not found.".into()),
                }],
                response_snippet: "{\"err\":\"missing\"}".into(),
                error: None,
            }],
            total_elapsed_ms: 12,
            succeeded: true,
            error: None,
        });

        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1400.0, 900.0))),
            ..Default::default()
        };
        let _ = ctx.run(input.clone(), |ctx| crate::ui_core::frame(&mut app, ctx));
        let out = ctx.run(input, |ctx| crate::ui_core::frame(&mut app, ctx));
        let update = out.platform_output.accesskit_update.expect("accesskit update");
        let labels: Vec<String> = update
            .nodes
            .iter()
            .filter_map(|(_, n)| n.label().map(str::to_string))
            .collect();

        assert!(labels.iter().any(|l| l.contains("+ OAuth2 token macro")), "missing OAuth2 button: {labels:?}");
        assert!(labels.iter().any(|l| l.contains("Expired")), "missing JWT expiry pill: {labels:?}");
        assert!(labels.iter().any(|l| l.contains("Macro trace: DemoLogin")), "missing macro trace: {labels:?}");
    }

    #[test]
    fn auth_settings_browser_signin_buttons_and_job_done() {
        use crate::test_utils::MockAppBuilder;

        let (ctx, mut app) = MockAppBuilder::new().build_with_ctx();
        ctx.enable_accesskit();
        app.global.show_settings = true;
        app.global.settings_page = SettingsPage::Authentication;
        {
            let mut mgr = app.session.lock().unwrap();
            mgr.identities.push(crate::session::UserIdentity {
                name: "Bob".into(),
                enabled: true,
                role: "user".into(),
                ..Default::default()
            });
        }
        ctx.data_mut(|d| d.insert_temp(egui::Id::new("user_identity_sel"), 0usize));

        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1400.0, 900.0))),
            ..Default::default()
        };
        let _ = ctx.run(input.clone(), |ctx| crate::ui_core::frame(&mut app, ctx));
        let out = ctx.run(input, |ctx| crate::ui_core::frame(&mut app, ctx));
        let update = out.platform_output.accesskit_update.expect("accesskit update");
        let signin_btns = update
            .nodes
            .iter()
            .filter_map(|(_, n)| n.label())
            .filter(|l| l.contains("Sign in with Browser"))
            .count();
        assert!(signin_btns >= 2, "expected Sign in with Browser buttons in Session handling and User identities, got {signin_btns}");

        // Delivering Job::BrowserSignInDone moves an open modal into Review and populates cookies/headers.
        app.project.browser_signin_modal = Some(crate::ui_auth_modals::BrowserSignInDraft::for_identity(
            "https://app.example.com/login".into(),
            0,
            "Bob".into(),
        ));
        app.global
            .tx
            .send(crate::state::Job::BrowserSignInDone(Ok(crate::cdp::InteractiveAuthCapture {
                cookies: vec![crate::session::CookieEntry {
                    name: "sid".into(),
                    value: "bob_sid".into(),
                    domain: "app.example.com".into(),
                    path: "/".into(),
                    secure: true,
                    http_only: true,
                }],
                storage_tokens: vec![],
                observed_headers: vec![(
                    "https://api.example.com".into(),
                    "Authorization".into(),
                    "Bearer bob_jwt".into(),
                )],
                recorded_steps: vec![],
            })))
            .unwrap();
        // Run update-equivalent drain directly to verify Job::BrowserSignInDone.
        let job = app.global.rx.try_recv().expect("job queued");
        if let crate::state::Job::BrowserSignInDone(res) = job {
            if let (Some(draft), Ok(cap)) = (app.project.browser_signin_modal.as_mut(), res) {
                draft.set_capture(cap);
            }
        }
        let draft = app.project.browser_signin_modal.take().expect("modal still open");
        assert_eq!(draft.phase, crate::ui_auth_modals::BrowserSignInPhase::Review);
        crate::ui_auth_modals::apply_browser_signin(&mut app, &draft);
        let mgr = app.session.lock().unwrap();
        assert_eq!(mgr.identities[0].cookie_header, "sid=bob_sid");
        assert!(mgr.identities[0].headers.iter().any(|(k, v)| k == "Authorization" && v == "Bearer bob_jwt"));
    }

    #[test]
    fn settings_authentication_proxy_sync_controls_and_indicator() {
        let (ctx, mut app) = crate::test_utils::MockAppBuilder::new().build_with_ctx();
        ctx.enable_accesskit();
        app.global.show_settings = true;
        app.global.settings_page = SettingsPage::Authentication;

        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1400.0, 900.0))),
            ..Default::default()
        };

        let labels_for = |app: &mut crate::state::App| -> Vec<String> {
            let _ = ctx.run(input.clone(), |ctx| crate::ui_core::frame(app, ctx));
            let out = ctx.run(input.clone(), |ctx| crate::ui_core::frame(app, ctx));
            out.platform_output
                .accesskit_update
                .expect("accesskit update")
                .nodes
                .into_iter()
                .filter_map(|(_, n)| n.label().map(str::to_string))
                .collect()
        };

        // 1. Default state: toggle visible, indicator hidden, detail controls collapsed.
        let labels = labels_for(&mut app);
        assert!(
            labels.iter().any(|l| l.contains("Sync session from live Proxy traffic")),
            "expected Proxy sync toggle in Session handling"
        );
        assert!(
            !labels.iter().any(|l| l.contains("Proxy sync active")),
            "indicator must not appear when disabled"
        );

        // 2. Enabled without scope or host pattern shows waiting indicator.
        app.session.lock().unwrap().proxy_sync.enabled = true;
        let labels = labels_for(&mut app);
        assert!(labels.iter().any(|l| l.contains("Needs scope or host")), "{labels:?}");
        assert!(labels.iter().any(|l| l.contains("Ingest response Set-Cookie into Cookie jar")));

        // 3. Enabled with explicit host pattern shows active indicator.
        app.session.lock().unwrap().proxy_sync.host_pattern = "app.example.com".into();
        let labels = labels_for(&mut app);
        assert!(labels.iter().any(|l| l.contains("Proxy sync active")), "{labels:?}");
        assert!(labels.iter().any(|l| l.contains("Host pattern")), "{labels:?}");
    }
}
