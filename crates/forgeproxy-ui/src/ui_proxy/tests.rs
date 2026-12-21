    use super::*;
    use crate::proxy::Held;
    use crate::test_utils::assert_table;
    use std::sync::mpsc::{channel, Receiver};

    /// An app on Proxy > Intercept with Intercept on (no listener, no real config).
    fn intercept_app() -> (egui::Context, App) {
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        let mut app = App::new(&cc, Some("/dev/null".into()), None, false);
        app.global.tab = crate::state::Tab::Proxy;
        app.proxy_sub = 0;
        app.global.proxy.intercept.store(true, Ordering::SeqCst);
        (ctx, app)
    }

    fn hold(app: &App, path: &str) -> Receiver<Decision> {
        let (tx, rx) = channel();
        let raw = format!("GET {path} HTTP/1.1\nHost: shop.test\n\n");
        app.global.proxy.held.lock().unwrap().push(Held {
            id: crate::proxy::next_held_id(),
            kind: HeldKind::Request,
            raw,
            url: format!("http://shop.test{path}"),
            note: String::new(),
            reply: tx,
        });
        rx
    }

    /// One full frame of the app with these input events; returns the accessibility update.
    fn frame(ctx: &egui::Context, app: &mut App, events: Vec<egui::Event>) -> Option<egui::accesskit::TreeUpdate> {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1400.0, 800.0))),
            events,
            ..Default::default()
        };
        ctx.run(input, |ctx| crate::ui_core::frame(app, ctx)).platform_output.accesskit_update
    }

    /// Centre of the widget labelled `label`, from a frame's accessibility tree.
    fn find(update: &Option<egui::accesskit::TreeUpdate>, label: &str) -> egui::Pos2 {
        let nodes = &update.as_ref().expect("accesskit output").nodes;
        let r = nodes.iter().find(|(_, n)| n.label() == Some(label)).and_then(|(_, n)| n.bounds())
            .unwrap_or_else(|| panic!("no widget labelled {label:?}"));
        egui::pos2(((r.x0 + r.x1) / 2.0) as f32, ((r.y0 + r.y1) / 2.0) as f32)
    }

    /// Click `label` (press and release over a frame each), the way a user would.
    fn click(ctx: &egui::Context, app: &mut App, label: &str) {
        // settle the layout, then find the button where it's drawn
        frame(ctx, app, vec![]);
        let at = find(&frame(ctx, app, vec![]), label);
        let button = |pressed| egui::Event::PointerButton { pos: at, button: egui::PointerButton::Primary, pressed, modifiers: Default::default() };
        frame(ctx, app, vec![egui::Event::PointerMoved(at), button(true)]);
        frame(ctx, app, vec![button(false)]);
        frame(ctx, app, vec![]);
    }

    #[test]
    fn turning_intercept_off_with_a_held_request_does_not_panic() {
        let (ctx, mut app) = intercept_app();
        let rx = hold(&app, "/cart");
        frame(&ctx, &mut app, vec![]);
        assert!(app.held_edit.contains("/cart"), "the held request is shown");
        // the toolbar button empties the queue mid-frame; the view below must cope
        click(&ctx, &mut app, "Intercept on");
        assert!(!app.global.proxy.intercept.load(Ordering::SeqCst));
        assert!(app.global.proxy.held.lock().unwrap().is_empty());
        assert!(matches!(rx.try_recv(), Ok(Decision::Forward(raw)) if raw.contains("/cart")), "released unchanged");
        assert_eq!(app.held_loaded, None);
        assert!(app.held_edit.is_empty());
    }

    #[test]
    fn forwarding_or_dropping_the_last_request_does_not_panic() {
        let (ctx, mut app) = intercept_app();
        let rx = hold(&app, "/one");
        click(&ctx, &mut app, "Forward");
        assert!(matches!(rx.try_recv(), Ok(Decision::Forward(_))));
        let rx = hold(&app, "/two");
        click(&ctx, &mut app, "Drop");
        assert!(matches!(rx.try_recv(), Ok(Decision::Drop)));
        assert!(app.global.proxy.held.lock().unwrap().is_empty());
        assert_eq!(app.held_loaded, None);
    }

    #[test]
    fn queue_emptied_between_frames_shows_the_idle_view() {
        let (ctx, mut app) = intercept_app();
        let _rx = hold(&app, "/a");
        frame(&ctx, &mut app, vec![]);
        assert!(app.held_loaded.is_some());
        app.global.proxy.held.lock().unwrap().clear();
        frame(&ctx, &mut app, vec![]);
        assert_eq!(app.held_loaded, None);
        assert!(app.held_edit.is_empty());
    }

    #[test]
    fn forward_sends_the_edit_only_for_the_request_it_belongs_to() {
        let (ctx, mut app) = intercept_app();
        let rx1 = hold(&app, "/first");
        frame(&ctx, &mut app, vec![]);
        app.held_edit = app.held_edit.replace("/first", "/edited");
        forward(&mut app);
        assert!(matches!(rx1.try_recv(), Ok(Decision::Forward(raw)) if raw.contains("/edited")));
        // the next request was never shown (e.g. Ctrl+F from another tab): forwarded as is
        let rx2 = hold(&app, "/second");
        forward(&mut app);
        assert!(matches!(rx2.try_recv(), Ok(Decision::Forward(raw)) if raw.contains("/second") && !raw.contains("/edited")));
    }

    #[test]
    fn switching_intercept_off_keeps_the_edit_in_progress() {
        let (ctx, mut app) = intercept_app();
        let rx = hold(&app, "/first");
        frame(&ctx, &mut app, vec![]);
        app.held_edit = app.held_edit.replace("/first", "/edited");
        toggle_intercept(&mut app);
        assert!(matches!(rx.try_recv(), Ok(Decision::Forward(raw)) if raw.contains("/edited")));
    }

    #[test]
    fn queue_pills_show_distinct_endpoint_paths_on_same_host() {
        let u1 = "https://juice-shop.example.com:3000/rest/user/whoami";
        let u2 = "https://juice-shop.example.com:3000/rest/products/search?q=apple";
        let p1 = queue_pill_label(0, HeldKind::Request, u1, false);
        let p2 = queue_pill_label(1, HeldKind::Request, u2, false);
        assert_eq!(p1, "#1 Req /rest/user/whoami");
        assert_eq!(p2, "#2 Req /rest/products/search?q=apple");
        assert_ne!(p1, p2);

        // Multi-host queues keep both a bounded host and the endpoint path visible.
        let pm = queue_pill_label(0, HeldKind::Request, u1, true);
        assert!(pm.contains("/rest/user/whoami"), "multi-host pill should keep path: {pm}");
        assert!(!pm.contains("https://"), "pill should omit scheme: {pm}");

        // Root path retains the host so it isn't reduced to "/".
        let root = queue_pill_label(0, HeldKind::Response, "http://127.0.0.1:3001/", false);
        assert_eq!(root, "#1 Resp 127.0.0.1:3001/");
    }

    /// Every label a frame's accessibility tree carries, menus included.
    fn labels(update: &Option<egui::accesskit::TreeUpdate>) -> Vec<String> {
        update
            .as_ref()
            .expect("accesskit output")
            .nodes
            .iter()
            .filter_map(|(_, n)| n.label().map(str::to_string))
            .collect()
    }

    /// Centre of the first row of the table whose header holds `column`. Table cells are
    /// painted rather than laid out, so there is no node of their own to find: inside a table
    /// well the rows follow the header with no spacing between them, so the first one sits one
    /// half-row below the header's bottom edge.
    fn first_row_under(update: &Option<egui::accesskit::TreeUpdate>, column: &str) -> egui::Pos2 {
        let nodes = &update.as_ref().expect("accesskit output").nodes;
        let r = nodes
            .iter()
            .find(|(_, n)| n.label() == Some(column))
            .and_then(|(_, n)| n.bounds())
            .unwrap_or_else(|| panic!("no column header labelled {column:?}"));
        egui::pos2(((r.x0 + r.x1) / 2.0) as f32, r.y1 as f32 + theme::ROW_HEIGHT / 2.0)
    }

    /// An app on Proxy > HTTP history with one recorded exchange to right-click.
    fn history_app() -> (egui::Context, App) {
        let (ctx, mut app) = intercept_app();
        app.proxy_sub = 1; // HTTP history
        let entry = crate::test_utils::HttpFixture::get("shop.test", "/orders")
            .with_response("200 OK", "{\"orders\":[]}")
            .into_history_entry(1, "Proxy");
        app.global.history.push(entry);
        (ctx, app)
    }

    /// A registered program that can run, by the name its menu entry carries.
    fn tool(name: &str) -> crate::tooling::ExternalTool {
        crate::tooling::ExternalTool { name: name.into(), command: "/bin/echo".into(), ..Default::default() }
    }

    /// Right-click at `at` and return the labels of the frame the menu goes up in.
    ///
    /// That frame is the one the click completes in, which for a traffic row is also the frame
    /// it is selected in: the detail pane the selection opens moves the table out from under
    /// the menu and closes it again, so there is no later frame to read it from.
    fn right_click_labels(ctx: &egui::Context, app: &mut App, at: egui::Pos2) -> Vec<String> {
        let button = |pressed| egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Secondary,
            pressed,
            modifiers: Default::default(),
        };
        frame(ctx, app, vec![egui::Event::PointerMoved(at), button(true)]);
        labels(&frame(ctx, app, vec![button(false)]))
    }

    /// Right-click the first row of HTTP history and return what the menu offers.
    fn history_row_menu(ctx: &egui::Context, app: &mut App) -> Vec<String> {
        frame(ctx, app, vec![]);
        let at = first_row_under(&frame(ctx, app, vec![]), "Host");
        let open = right_click_labels(ctx, app, at);
        assert_eq!(app.history_sel, Some(1), "the right-click landed on the history row");
        assert!(open.iter().any(|l| l == "Add to scope"), "the row's menu is open: {open:?}");
        open
    }

    /// A program registered in the Automation tab belongs on a history row's right-click menu,
    /// not only on the menus the message editors and viewers put up.
    #[test]
    fn a_history_row_offers_the_programs_the_user_registered() {
        let (ctx, mut app) = history_app();
        app.global.settings.external_tools = vec![
            tool("Header survey"),
            crate::tooling::ExternalTool { command: String::new(), ..tool("Unfinished") },
        ];
        let open = history_row_menu(&ctx, &mut app);
        assert!(
            open.iter().any(|l| l == "Header survey"),
            "the registered program is offered on the row's menu: {open:?}"
        );
        assert!(!open.iter().any(|l| l == "Unfinished"), "nor one that cannot run: {open:?}");
        assert!(
            !open.iter().any(|l| l == crate::ui_tools::MENU_TOOLS_SUBMENU),
            "and one program needs no submenu to hold it: {open:?}"
        );
    }

    #[test]
    fn history_multiselect_shift_command_and_filter_pruning() {
        let (ctx, mut app) = history_app();
        app.global.history.push(
            crate::test_utils::HttpFixture::get("shop.test", "/profile")
                .with_response("200 OK", "ok")
                .into_history_entry(2, "Proxy"),
        );
        app.global.history.push(
            crate::test_utils::HttpFixture::get("other.test", "/health")
                .with_response("200 OK", "ok")
                .into_history_entry(3, "Proxy"),
        );

        let first = first_row_under(&frame(&ctx, &mut app, vec![]), "Host");
        let row2 = egui::pos2(first.x, first.y + theme::ROW_HEIGHT);
        let row3 = egui::pos2(first.x, first.y + theme::ROW_HEIGHT * 2.0);

        // Plain click selects row 1
        frame(
            &ctx,
            &mut app,
            vec![
                egui::Event::PointerMoved(first),
                egui::Event::PointerButton {
                    pos: first,
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
        );
        frame(
            &ctx,
            &mut app,
            vec![egui::Event::PointerButton {
                pos: first,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: egui::Modifiers::NONE,
            }],
        );
        assert_eq!(app.history_sel, Some(1));
        assert!(app.history_multi_sel.is_empty());

        // Shift+click row 3 selects 1..=3
        let shift_mods = egui::Modifiers { shift: true, ..Default::default() };
        let run_with_mods = |app: &mut App, events: Vec<egui::Event>, modifiers: egui::Modifiers| {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1400.0, 800.0))),
                events,
                modifiers,
                ..Default::default()
            };
            let _ = ctx.run(input, |ctx| crate::ui_core::frame(app, ctx));
        };
        run_with_mods(
            &mut app,
            vec![
                egui::Event::PointerMoved(row3),
                egui::Event::PointerButton {
                    pos: row3,
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: shift_mods,
                },
            ],
            shift_mods,
        );
        run_with_mods(
            &mut app,
            vec![egui::Event::PointerButton {
                pos: row3,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: shift_mods,
            }],
            shift_mods,
        );
        assert_eq!(app.history_multi_sel.iter().copied().collect::<Vec<_>>(), vec![1, 2, 3]);

        // Cmd/Ctrl+click row 2 toggles it off
        let cmd_mods = egui::Modifiers { command: true, ..Default::default() };
        run_with_mods(
            &mut app,
            vec![
                egui::Event::PointerMoved(row2),
                egui::Event::PointerButton {
                    pos: row2,
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: cmd_mods,
                },
            ],
            cmd_mods,
        );
        run_with_mods(
            &mut app,
            vec![egui::Event::PointerButton {
                pos: row2,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: cmd_mods,
            }],
            cmd_mods,
        );
        assert_eq!(app.history_multi_sel.iter().copied().collect::<Vec<_>>(), vec![1, 3]);

        // Filtering out `other.test` prunes id 3 from history_multi_sel
        app.history_filter.search_term = "shop.test".into();
        let _ = frame(&ctx, &mut app, vec![]);
        assert_eq!(app.history_multi_sel.iter().copied().collect::<Vec<_>>(), vec![1]);
    }

    #[test]
    fn history_context_menu_offers_session_capture_and_macro_builder() {
        let (ctx, mut app) = intercept_app();
        app.proxy_sub = 1;
        let mut entry = crate::test_utils::HttpFixture::get("api.shop.test", "/me")
            .with_response("200 OK", "{\"ok\":true}")
            .into_history_entry(1, "Proxy");
        entry.request = "GET /me HTTP/1.1\r\nHost: api.shop.test\r\nAuthorization: Bearer jwt_xyz\r\n\r\n".into();
        app.global.history.push(entry);

        let open = history_row_menu(&ctx, &mut app);
        assert!(open.iter().any(|l| l == "Use as session…"), "menu: {open:?}");
        assert!(open.iter().any(|l| l == "Create login macro…"), "menu: {open:?}");

        let row = app.global.history.rows()[0].clone();
        scope_menu_apply(&mut app, &row, "https://api.shop.test", RowAction::UseAsSession);
        let cap = app.project.auth_capture_modal.as_ref().expect("auth capture modal opened");
        assert_eq!(cap.destination, crate::ui_auth_modals::AuthCaptureDestination::PlatformAuth);
        app.project.auth_capture_modal = None;

        scope_menu_apply(&mut app, &row, "https://api.shop.test", RowAction::CreateLoginMacro);
        assert!(app.project.macro_builder_modal.is_some());
    }

    /// A registry too long to list is grouped behind a submenu, so a row's menu cannot grow
    /// taller than the screen it is drawn on.
    #[test]
    fn a_large_registry_is_grouped_behind_one_submenu() {
        let inline_max = crate::ui_tools::MENU_TOOLS_INLINE_MAX;
        assert_table!([inline_max, inline_max + 1], |idx, count| {
            let (ctx, mut app) = history_app();
            app.global.settings.external_tools = (1..=count).map(|n| tool(&format!("Survey {n}"))).collect();
            let open = history_row_menu(&ctx, &mut app);
            let grouped = open.iter().any(|l| l == crate::ui_tools::MENU_TOOLS_SUBMENU);
            let listed = open.iter().filter(|l| l.starts_with("Survey ")).count();
            if count <= inline_max {
                assert!(!grouped, "case #{idx}: {count} programs are listed outright: {open:?}");
                assert_eq!(listed, count, "case #{idx}: all {count} of them: {open:?}");
            } else {
                assert!(grouped, "case #{idx}: {count} programs go behind the submenu: {open:?}");
                assert_eq!(listed, 0, "case #{idx}: and none of them is listed beside it: {open:?}");
            }
        });
    }

    /// Centre of the node labelled `label`, if there is one.
    fn try_find(update: &Option<egui::accesskit::TreeUpdate>, label: &str) -> Option<egui::Pos2> {
        let nodes = &update.as_ref()?.nodes;
        let r = nodes.iter().find(|(_, n)| n.label() == Some(label) || n.value() == Some(label)).and_then(|(_, n)| n.bounds())?;
        Some(egui::pos2(((r.x0 + r.x1) / 2.0) as f32, ((r.y0 + r.y1) / 2.0) as f32))
    }

    /// Put two messages on a captured connection, with the WebSockets view open.
    fn ws_app() -> (egui::Context, App) {
        let (ctx, mut app) = intercept_app();
        app.proxy_sub = 2; // WebSockets
        app.global.history.push(crate::http::HttpEntry {
            row: crate::http::EntryRow {
                id: 1, tool: "Proxy".into(), method: "GET".into(), host: "shop.test".into(), path: "/socket".into(),
                status: "101 Switching Protocols".into(), length: 0, mime: String::new(),
                url: "http://shop.test/socket".into(), truncated: false, time: 1000, elapsed_ms: 1, graphql: String::new(),
                ..Default::default()
            },
            request: "GET /socket HTTP/1.1\nHost: shop.test\n\n".into(), response: Default::default(),
        });
        for (id, direction, payload) in [
            (1usize, crate::websocket::Direction::ClientToServer, "{\"type\":\"subscribe\"}"),
            (2, crate::websocket::Direction::ServerToClient, "{\"type\":\"data\"}"),
        ] {
            app.global.proxy.ws_messages.lock().unwrap().push(std::sync::Arc::new(crate::websocket::WsMessage {
                id, entry_id: 1, host: "shop.test".into(), path: "/socket".into(), tls: Some(false), direction,
                opcode: crate::websocket::Opcode::Text, frames: 1, compressed: false, truncated: false,
                length: payload.len(), payload: payload.into(), time: 1000 + id as u64, 
            }));
        }
        (ctx, app)
    }

    /// The frame stream needs a place of its own: a sub-tab under Proxy, listing what went
    /// each way with the payload of whichever message is picked.
    #[test]
    fn the_websockets_view_lists_messages_and_shows_the_one_picked() {
        let (ctx, mut app) = ws_app();
        frame(&ctx, &mut app, vec![]);
        let update = frame(&ctx, &mut app, vec![]);
        let nodes = &update.as_ref().expect("accesskit").nodes;
        let has = |text: &str| nodes.iter().any(|(_, n)| n.label() == Some(text) || n.value() == Some(text));
        assert!(has("WebSockets"), "the sub-tab is there");
        // the table's headings are painted rather than laid out, as the site map's are, so
        // what a reader can be shown to see is the rows: each says which way it went and what
        // kind of frame carried it
        assert!(has("Message #1 To server Text"), "the client's message is listed");
        assert!(has("Message #2 To client Text"), "and so is the server's");

        // picking a message shows its payload
        click(&ctx, &mut app, "Message #2 To client Text");
        assert_eq!(app.ws_sel, Some(2), "clicking a row selects that message");
        let update = frame(&ctx, &mut app, vec![]);
        let nodes = &update.as_ref().expect("accesskit").nodes;
        assert!(
            nodes.iter().any(|(_, n)| n.value().is_some_and(|v| v.contains("\"type\":\"data\""))),
            "and its payload is shown",
        );
    }

    #[test]
    fn the_websockets_table_sorts_newest_first_and_supports_column_sorting() {
        let (ctx, mut app) = ws_app();
        frame(&ctx, &mut app, vec![]);
        let update = frame(&ctx, &mut app, vec![]);
        let y1 = find(&update, "Message #1 To server Text").y;
        let y2 = find(&update, "Message #2 To client Text").y;
        assert!(y2 < y1, "newest WebSocket frame (#2) should appear above older frame (#1): y2={y2}, y1={y1}");

        // Clicking '#' reverses to oldest-first.
        click(&ctx, &mut app, "#");
        let update = frame(&ctx, &mut app, vec![]);
        let y1 = find(&update, "Message #1 To server Text").y;
        let y2 = find(&update, "Message #2 To client Text").y;
        assert!(y1 < y2, "clicking '#' should reverse to oldest-first: y1={y1}, y2={y2}");

        // Clicking 'Length' sorts by payload length (#2 is 15 B, #1 is 20 B) ascending, then descending.
        click(&ctx, &mut app, "Length");
        let update = frame(&ctx, &mut app, vec![]);
        let y1 = find(&update, "Message #1 To server Text").y;
        let y2 = find(&update, "Message #2 To client Text").y;
        assert!(y2 < y1, "clicking 'Length' should sort ascending (15 B before 20 B): y2={y2}, y1={y1}");

        click(&ctx, &mut app, "Length");
        let update = frame(&ctx, &mut app, vec![]);
        let y1 = find(&update, "Message #1 To server Text").y;
        let y2 = find(&update, "Message #2 To client Text").y;
        assert!(y1 < y2, "clicking 'Length' again should sort descending (20 B before 15 B): y1={y1}, y2={y2}");
    }

    #[test]
    fn send_ws_to_replay_preserves_scheme_and_non_default_port() {
        let (_ctx, mut app) = intercept_app();
        crate::actions::send_ws_to_replay(&mut app, "127.0.0.1:3001", "/socket.io/?EIO=4", "42[\"hi\"]", false, Some(false));
        assert_eq!(app.ws_rep_url, "ws://127.0.0.1:3001/socket.io/?EIO=4");
        assert!(app.rep_ws_mode);
        assert_eq!(app.global.tab, crate::state::Tab::Repeater);

        crate::actions::send_ws_to_replay(&mut app, "example.com:8443", "/ws", "hello", false, Some(true));
        assert_eq!(app.ws_rep_url, "wss://example.com:8443/ws");
    }

    /// A composer is only useful while there is something to send on. With a connection open
    /// it sends what was typed; with none it says so rather than pretending.
    #[test]
    fn the_composer_sends_on_a_live_connection_and_is_disabled_without_one() {
        let (ctx, mut app) = ws_app();
        frame(&ctx, &mut app, vec![]);
        let update = frame(&ctx, &mut app, vec![]);
        let nodes = &update.as_ref().expect("accesskit").nodes;
        let send = nodes
            .iter()
            .find(|(_, n)| n.label() == Some("Send"))
            .expect("the composer has a Send");
        assert!(send.1.is_disabled(), "with nothing open there is nothing to send on");

        // a connection opens
        let (tx, rx) = std::sync::mpsc::channel();
        app.global.proxy.ws_live.lock().unwrap().push(crate::websocket::LiveLink {
            link_id: crate::websocket::next_link_id(), entry_id: 1, host: "shop.test".into(), path: "/socket".into(), opened: 1000, send: tx,
        });
        app.ws_compose = "{\"type\":\"ping\"}".into();
        click(&ctx, &mut app, "Send");

        let sent = rx.try_recv().expect("the connection was given a frame");
        let (parsed, _) = crate::websocket::next_frame(&sent).expect("it is a frame").expect("whole");
        assert_eq!(parsed.payload, b"{\"type\":\"ping\"}".to_vec(), "with what was typed in it");
        assert_eq!(parsed.opcode, crate::websocket::Opcode::Text);
        assert!(sent[1] & 0x80 != 0, "and masked, as anything a client sends must be");
        assert!(app.ws_compose.is_empty(), "the box is cleared once it has gone");
    }

    /// Binary mode takes hex. Text that is not hex would be silently thrown away by the
    /// decoder and sent as an empty frame, which looks like the message went.
    #[test]
    fn the_composer_will_not_send_text_that_is_not_hex_as_binary() {
        let (ctx, mut app) = ws_app();
        let (tx, rx) = std::sync::mpsc::channel();
        app.global.proxy.ws_live.lock().unwrap().push(crate::websocket::LiveLink {
            link_id: crate::websocket::next_link_id(), entry_id: 1, host: "shop.test".into(), path: "/socket".into(), opened: 1000, send: tx,
        });
        app.ws_compose_binary = true;
        app.ws_compose = "hello".into();
        frame(&ctx, &mut app, vec![]);
        let update = frame(&ctx, &mut app, vec![]);
        let send = update.as_ref().expect("accesskit").nodes.iter().find(|(_, n)| n.label() == Some("Send")).expect("a Send");
        assert!(send.1.is_disabled(), "\"hello\" is not hex, so there is nothing to send");
        assert!(rx.try_recv().is_err(), "and nothing went");

        app.ws_compose = "48 65 6c 6c 6f".into();
        click(&ctx, &mut app, "Send");
        let sent = rx.try_recv().expect("hex does go");
        let (parsed, _) = crate::websocket::next_frame(&sent).expect("a frame").expect("whole");
        assert_eq!(parsed.payload, b"Hello".to_vec());
        assert_eq!(parsed.opcode, crate::websocket::Opcode::Binary);
    }

    /// The other sub-tabs still answer to their names after one was added before them.
    #[test]
    fn the_proxy_sub_tabs_still_reach_what_they_name() {
        let (ctx, mut app) = intercept_app();
        for (label, want) in [("HTTP history", 1u8), ("WebSockets", 2), ("Match and replace", 3), ("Proxy settings", 4), ("Intercept", 0)] {
            frame(&ctx, &mut app, vec![]);
            click(&ctx, &mut app, label);
            assert_eq!(app.proxy_sub, want, "{label}");
        }
    }

    /// Every GraphQL request is the same method on the same path. The Operation column is what
    /// tells them apart, so it has to be in the header and has to sort like the rest.
    #[test]
    fn the_history_table_sorts_by_operation() {
        let (ctx, mut app) = intercept_app();
        app.proxy_sub = 1; // HTTP history
        for (id, op) in [(1, "query Me"), (2, "mutation SignIn")] {
            app.global.history.push(crate::http::HttpEntry {
                row: crate::http::EntryRow {
                    id, tool: "Proxy".into(), method: "POST".into(), url: "http://shop.test/graphql".into(),
                    host: "shop.test".into(), path: "/graphql".into(), status: "200 OK".into(), length: 0,
                    mime: "application/json".into(),
                    truncated: false, time: id as u64 * 1000, elapsed_ms: 0, graphql: op.into(),
                    ..Default::default()
                }, request: Default::default(), response: Default::default(),
            });
        }
        frame(&ctx, &mut app, vec![]);
        frame(&ctx, &mut app, vec![]);

        click(&ctx, &mut app, "Operation");
        assert_eq!(
            (app.history_filter.sort_column, app.history_filter.sort_ascending),
            (Some(crate::history::HistorySortColumn::Operation), true),
        );
    }

    #[test]
    fn ribbon_and_sortable_headers() {
        let (ctx, mut app) = intercept_app();
        app.proxy_sub = 1; // HTTP history
        for (id, path, status, length) in [(1, "/a", "404 Not Found", 30), (2, "/logo.png", "200 OK", 500), (3, "/b", "200 OK", 10)] {
            let (host, path) = ("shop.test".to_string(), path.to_string());
            app.global.history.push(crate::http::HttpEntry {
                row: crate::http::EntryRow {
                    id, tool: "Proxy".into(), method: "GET".into(), url: format!("http://{host}{path}"), host, path, status: status.into(), length,
                    mime: "HTML".into(), truncated: false, time: id as u64 * 1000, elapsed_ms: 0, graphql: String::new(), ..Default::default()
                }, request: Default::default(), response: Default::default(),
            });
        }
        frame(&ctx, &mut app, vec![]);
        assert!(app.history_filter.hide_static_assets, "Hide static is enabled by default");
        assert!(app.history_filter.hide_browser_noise, "Hide noise is enabled by default");
        assert!(try_find(&frame(&ctx, &mut app, vec![]), "Showing 2 of 3 requests").is_some());
        // header clicks: Length ascending, then descending
        click(&ctx, &mut app, "Length");
        assert_eq!((app.history_filter.sort_column, app.history_filter.sort_ascending), (Some(crate::history::HistorySortColumn::Length), true));
        click(&ctx, &mut app, "Length");
        assert!(!app.history_filter.sort_ascending);
        let ids: Vec<usize> = app.global.history.entries().iter().map(|e| e.id).collect();
        assert_eq!(ids, [1, 2, 3], "sorting the table never reorders the recorded history");
        // open Filter popover: toggle Hide static assets off to reveal static asset, then hide 4xx
        click(&ctx, &mut app, "Filter (2)");
        click(&ctx, &mut app, "Hide static assets");
        assert!(!app.history_filter.hide_static_assets);
        assert!(try_find(&frame(&ctx, &mut app, vec![]), "Showing 3 of 3 requests").is_some());
        click(&ctx, &mut app, "4xx");
        assert!(!app.history_filter.show_4xx);
        assert!(try_find(&frame(&ctx, &mut app, vec![]), "Showing 2 of 3 requests").is_some());
        click(&ctx, &mut app, "Reset");
        assert!(app.history_filter.is_default_filter());
        assert_eq!(app.history_filter.sort_column, Some(crate::history::HistorySortColumn::Length), "Reset keeps the sort");
    }

    /// The Intercept toolbar's controls are one toolbar height and share a centreline, so the
    /// buttons and the checkbox line up along the top and the bottom alike.
    #[test]
    fn the_intercept_toolbar_controls_share_one_height_and_centreline() {
        let (ctx, mut app) = intercept_app();
        let _rx = hold(&app, "/cart");
        frame(&ctx, &mut app, vec![]);
        let update = frame(&ctx, &mut app, vec![]);
        let nodes = &update.as_ref().expect("accesskit output").nodes;
        let rect = |label: &str| {
            let r = nodes.iter().find(|(_, n)| n.label() == Some(label)).and_then(|(_, n)| n.bounds())
                .unwrap_or_else(|| panic!("no widget labelled {label:?}"));
            egui::Rect::from_min_max(egui::pos2(r.x0 as f32, r.y0 as f32), egui::pos2(r.x1 as f32, r.y1 as f32))
        };
        let first = rect("Intercept on");
        for label in ["Intercept on", "Forward", "Forward + resp", "Drop", "Inspector"] {
            let r = rect(label);
            assert!((r.height() - theme::TOOLBAR_H).abs() < 0.5, "{label:?} is one toolbar height: {:.1}", r.height());
            assert!((r.center().y - first.center().y).abs() < 0.5, "{label:?} shares the row's centreline");
        }
        let hold_first = rect("Requests");
        for label in ["Requests", "Responses", "Only in scope"] {
            let r = rect(label);
            assert!((r.center().y - hold_first.center().y).abs() < 0.5, "{label:?} shares the hold row's centreline");
        }
    }

    #[test]
    fn startup_listener_falls_back_when_default_port_is_busy_unless_pinned() {
        // Avoid ephemeral ports near u16::MAX where checked_add(1..=16) cannot advance.
        let mut guards = Vec::new();
        let (blocker, busy_port) = loop {
            let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
            let p = l.local_addr().expect("local addr").port();
            if p < 65500 {
                break (l, p);
            }
            guards.push(l);
        };
        drop(guards);

        // Explicit --port is respected and fails without silently switching ports.
        let mut pinned = crate::test_utils::MockAppBuilder::new().build();
        pinned.global.proxy_host = "127.0.0.1".into();
        pinned.global.proxy_port = busy_port.to_string();
        pinned.global.cli_proxy_port = Some(busy_port.to_string());
        assert!(!start_listener_at_startup(&mut pinned));
        assert_eq!(pinned.global.proxy_port, busy_port.to_string());

        // Without an explicit --port, startup falls back to a nearby free port, notifies,
        // and keeps the fallback session-only (cli_proxy_port set so settings.json stays intact).
        let mut app = crate::test_utils::MockAppBuilder::new().build();
        app.global.proxy_host = "127.0.0.1".into();
        app.global.proxy_port = busy_port.to_string();
        app.global.cli_proxy_port = None;
        assert!(start_listener_at_startup(&mut app));
        assert_ne!(app.global.proxy_port, busy_port.to_string());
        assert_eq!(app.global.cli_proxy_port.as_deref(), Some(app.global.proxy_port.as_str()));
        assert!(app.global.proxy_msg.contains(&busy_port.to_string()));
        assert!(app.global.pending_toasts.iter().any(|(k, _)| *k == theme::NoticeKind::Warning));
        app.global.proxy.stop.store(true, Ordering::SeqCst);
        drop(blocker);
    }

    #[test]
    fn scope_menu_apply_marks_config_dirty() {
        let mut app = crate::test_utils::MockAppBuilder::new().build();
        let row = crate::http::EntryRow {
            id: 1,
            tool: "Proxy".into(),
            method: "GET".into(),
            url: "https://example.com/api".into(),
            host: "example.com".into(),
            path: "/api".into(),
            status: "200 OK".into(),
            ..Default::default()
        };
        let rev_before = app.global.config_rev;
        scope_menu_apply(&mut app, &row, "https://example.com", RowAction::AddToScope);
        assert_ne!(app.global.config_rev, rev_before, "AddToScope must mark config dirty");

        let rev_before = app.global.config_rev;
        scope_menu_apply(&mut app, &row, "https://example.com", RowAction::RemoveFromScope);
        assert_ne!(app.global.config_rev, rev_before, "RemoveFromScope must mark config dirty");
    }

    #[test]
    fn start_listener_allocates_fresh_running_and_stop_atomics() {
        let mut app = crate::test_utils::MockAppBuilder::new().build();
        let old_running = app.global.proxy.running.clone();
        let old_stop = app.global.proxy.stop.clone();
        app.global.proxy_host = "127.0.0.1".into();
        app.global.proxy_port = "0".into();
        let _ = start_listener(&mut app);
        assert!(old_stop.load(Ordering::SeqCst), "previous listener stop flag must be raised");
        assert!(!std::sync::Arc::ptr_eq(&old_running, &app.global.proxy.running));
        assert!(!std::sync::Arc::ptr_eq(&old_stop, &app.global.proxy.stop));
        app.global.proxy.stop.store(true, Ordering::SeqCst);
        let _ = old_running;
    }

