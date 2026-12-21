use super::*;

#[cfg(test)]
mod external_tools_menu_tests {
    use crate::state::UserSettings;
    use crate::test_utils::{assert_table, HttpFixture, MockAppBuilder};
    use crate::tooling::ExternalTool;
    use eframe::egui;

    fn tool(name: &str, command: &str) -> ExternalTool {
        ExternalTool { name: name.into(), command: command.into(), ..Default::default() }
    }

    /// What a right-click menu offers: every runnable program, labelled by its trimmed name and
    /// carrying the place in the registry it is dispatched by.
    #[test]
    fn the_menus_offer_all_runnable_programs() {
        let settings = UserSettings {
            external_tools: vec![
                tool("  Header survey  ", "/bin/echo"),
                tool("Unfinished", ""),
                tool("", "/bin/echo"),
                tool("Token report", "/bin/echo"),
            ],
            ..Default::default()
        };
        let offered = super::menu_external_tools(&settings);
        assert_eq!(
            offered,
            vec![(0, "Header survey".to_string()), (3, "Token report".to_string())],
            "the index is the place in the registry, whatever the filtering left out"
        );
    }

    /// One full frame of the app with these input events; returns the accessibility update.
    fn frame(ctx: &egui::Context, app: &mut crate::state::App, events: Vec<egui::Event>) -> Option<egui::accesskit::TreeUpdate> {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1600.0, 1000.0))),
            events,
            ..Default::default()
        };
        ctx.run(input, |ctx| crate::ui_core::frame(app, ctx)).platform_output.accesskit_update
    }

    fn labels(update: &Option<egui::accesskit::TreeUpdate>) -> Vec<String> {
        update
            .as_ref()
            .expect("accesskit output")
            .nodes
            .iter()
            .filter_map(|(_, n)| n.label().map(str::to_string))
            .collect()
    }

    /// Centre of the first row of the table whose header holds `column`, which must be on the
    /// screen exactly once. Table cells are painted rather than laid out, so there is no node
    /// of their own to find: inside a table well the rows follow the header with no spacing
    /// between them, so the first one sits one half-row below the header's bottom edge.
    fn first_row_under(update: &Option<egui::accesskit::TreeUpdate>, column: &str) -> egui::Pos2 {
        let found: Vec<egui::accesskit::Rect> = update
            .as_ref()
            .expect("accesskit output")
            .nodes
            .iter()
            .filter(|(_, n)| n.label() == Some(column))
            .filter_map(|(_, n)| n.bounds())
            .collect();
        assert_eq!(found.len(), 1, "exactly one column header labelled {column:?} is on the screen");
        let r = &found[0];
        egui::pos2(((r.x0 + r.x1) / 2.0) as f32, r.y1 as f32 + crate::theme::ROW_HEIGHT / 2.0)
    }

    /// The Intruder's attack window over one finished request, recorded in history so the row
    /// has a message behind it, with `tools` registered.
    fn attack_app(tools: Vec<ExternalTool>) -> (egui::Context, crate::state::App) {
        let entry = HttpFixture::get("shop.test", "/orders?page=1")
            .with_response("200 OK", "{}")
            .into_history_entry(1, "Intruder");
        let (ctx, mut app) = MockAppBuilder::new()
            .with_tab(crate::state::Tab::Intruder)
            .with_intruder_target("http://shop.test/orders")
            .with_history_entry(entry)
            .build_with_ctx();
        ctx.enable_accesskit();
        app.int_results = vec![crate::state::IntResult {
            request: 1,
            payload: "alpha".into(),
            status: "200 OK".into(),
            length: 2,
            error: String::new(),
            history_id: 1,
            ..Default::default()
        }];
        app.int_total = 1;
        app.show_attack = true;
        app.global.settings.external_tools = tools;
        (ctx, app)
    }

    /// A result row in the attack window offers the registered programs, the same as any other
    /// traffic row. Its menu cannot run one where it is drawn -- the rows hold a borrow of the
    /// results while it is up -- so this also covers the deferred route.
    #[test]
    fn an_intruder_result_row_offers_the_registered_programs() {
        let cases = [1usize, super::MENU_TOOLS_INLINE_MAX + 1];
        assert_table!(cases, |idx, count| {
            let (ctx, mut app) = attack_app((1..=count).map(|n| tool(&format!("Survey {n}"), "/bin/echo")).collect());
            frame(&ctx, &mut app, vec![]);
            let at = first_row_under(&frame(&ctx, &mut app, vec![]), "Status code");
            let button = |pressed| egui::Event::PointerButton {
                pos: at,
                button: egui::PointerButton::Secondary,
                pressed,
                modifiers: Default::default(),
            };
            frame(&ctx, &mut app, vec![egui::Event::PointerMoved(at), button(true)]);
            let open = labels(&frame(&ctx, &mut app, vec![button(false)]));
            assert!(open.iter().any(|l| l == "Send to Repeater"), "case #{idx}: the row's menu is open: {open:?}");
            if count <= super::MENU_TOOLS_INLINE_MAX {
                assert!(open.iter().any(|l| l == "Survey 1"), "case #{idx}: the program is offered: {open:?}");
            } else {
                assert!(
                    open.iter().any(|l| l == super::MENU_TOOLS_SUBMENU),
                    "case #{idx}: {count} programs go behind the submenu here too: {open:?}"
                );
            }
        });
    }
}

#[cfg(test)]
mod intruder_sync_tests {
    use super::sync_intruder_target;
    use crate::state::App;
    use crate::test_utils::{assert_table, MockAppBuilder};

    const REQ: &str = "GET /a HTTP/1.1\r\nHost: shop.test\r\nAccept: */*\r\n\r\n";

    fn app(target: &str, template: &str) -> App {
        MockAppBuilder::default()
            .with_intruder_target(target)
            .with_intruder_template(template)
            .build_with_ctx()
            .1
    }

    struct SyncCase<'a> {
        name: &'a str,
        /// What the two sides said before this frame...
        target_before: &'a str,
        template_before: &'a str,
        /// ...and what they say after the user typed in one of them.
        target: &'a str,
        template: &'a str,
        want_target: &'a str,
        want_template: &'a str,
    }

    /// The target and the Host header follow each other both ways. Each case edits one side
    /// and says what both should read afterwards.
    #[test]
    fn target_and_host_header_follow_each_other_matrix() {
        let no_host = "GET /a HTTP/1.1\r\nAccept: */*\r\n\r\nbody";
        let marked = "GET /a HTTP/1.1\r\nHost: §shop.test§\r\nAccept: */*\r\n\r\n";
        let part_marked = "GET /a HTTP/1.1\r\nHost: §sub§.shop.test\r\nAccept: */*\r\n\r\n";
        let marked_name = "GET /a HTTP/1.1\r\n§Host§: shop.test\r\nAccept: */*\r\n\r\n";

        let cases = [
            SyncCase {
                name: "a new target host rewrites the Host header",
                target_before: "http://shop.test", template_before: REQ,
                target: "http://api.shop.test", template: REQ,
                want_target: "http://api.shop.test",
                want_template: "GET /a HTTP/1.1\r\nHost: api.shop.test\r\nAccept: */*\r\n\r\n",
            },
            SyncCase {
                name: "a non-standard port joins the Host header",
                target_before: "http://shop.test", template_before: REQ,
                target: "http://shop.test:8080", template: REQ,
                want_target: "http://shop.test:8080",
                want_template: "GET /a HTTP/1.1\r\nHost: shop.test:8080\r\nAccept: */*\r\n\r\n",
            },
            SyncCase {
                name: "8443 over https joins it too",
                target_before: "http://shop.test", template_before: REQ,
                target: "https://shop.test:8443", template: REQ,
                want_target: "https://shop.test:8443",
                want_template: "GET /a HTTP/1.1\r\nHost: shop.test:8443\r\nAccept: */*\r\n\r\n",
            },
            SyncCase {
                name: "the default port for the scheme is left off (https:443)",
                target_before: "http://shop.test", template_before: REQ,
                target: "https://other.test:443", template: REQ,
                want_target: "https://other.test:443",
                want_template: "GET /a HTTP/1.1\r\nHost: other.test\r\nAccept: */*\r\n\r\n",
            },
            SyncCase {
                name: "and for http:80, which the header already says, so nothing is written",
                target_before: "http://shop.test", template_before: REQ,
                target: "http://shop.test:80", template: REQ,
                want_target: "http://shop.test:80",
                want_template: REQ,
            },
            SyncCase {
                name: "a template with no Host header gains one after the request line",
                target_before: "http://shop.test", template_before: no_host,
                target: "http://api.shop.test:8080", template: no_host,
                want_target: "http://api.shop.test:8080",
                want_template: "GET /a HTTP/1.1\r\nHost: api.shop.test:8080\r\nAccept: */*\r\n\r\nbody",
            },
            SyncCase {
                name: "an emptied target is not written into the Host header",
                target_before: "http://shop.test", template_before: REQ,
                target: "", template: REQ,
                want_target: "", want_template: REQ,
            },
            SyncCase {
                name: "editing the Host header moves the target",
                target_before: "http://shop.test", template_before: REQ,
                target: "http://shop.test",
                template: "GET /a HTTP/1.1\r\nHost: other.test\r\nAccept: */*\r\n\r\n",
                want_target: "http://other.test",
                want_template: "GET /a HTTP/1.1\r\nHost: other.test\r\nAccept: */*\r\n\r\n",
            },
            SyncCase {
                name: "a port in the Host header moves the target to it",
                target_before: "http://shop.test", template_before: REQ,
                target: "http://shop.test",
                template: "GET /a HTTP/1.1\r\nHost: other.test:8443\r\nAccept: */*\r\n\r\n",
                want_target: "http://other.test:8443",
                want_template: "GET /a HTTP/1.1\r\nHost: other.test:8443\r\nAccept: */*\r\n\r\n",
            },
            SyncCase {
                name: "a Host header that is one payload position is left as written",
                target_before: "http://shop.test", template_before: marked,
                target: "http://api.shop.test", template: marked,
                want_target: "http://api.shop.test", want_template: marked,
            },
            SyncCase {
                name: "so is one that is only partly marked",
                target_before: "http://shop.test", template_before: part_marked,
                target: "http://api.shop.test", template: part_marked,
                want_target: "http://api.shop.test", want_template: part_marked,
            },
            SyncCase {
                name: "and one whose field name is the position",
                target_before: "http://shop.test", template_before: marked_name,
                target: "http://api.shop.test", template: marked_name,
                want_target: "http://api.shop.test", want_template: marked_name,
            },
            SyncCase {
                name: "with neither side edited, neither side moves",
                target_before: "http://shop.test", template_before: REQ,
                target: "http://shop.test", template: REQ,
                want_target: "http://shop.test", want_template: REQ,
            },
        ];

        assert_table!(cases, |idx, case| {
            let mut app = app(case.target, case.template);
            sync_intruder_target(&mut app, case.target_before, case.template_before);
            assert_eq!(app.int_target, case.want_target, "case #{idx} ({}) target", case.name);
            assert_eq!(app.int_template, case.want_template, "case #{idx} ({}) template", case.name);
        });
    }

    /// A target edit must not disturb the payload positions: not their number, and not where
    /// they sit, since every position after a moved marker would be filled from the wrong text.
    #[test]
    fn a_target_edit_leaves_payload_positions_where_they_were() {
        let templates = [
            "GET /a?id=§1§ HTTP/1.1\r\nHost: §shop.test§\r\nAccept: */*\r\n\r\n",
            "GET /a?id=§1§ HTTP/1.1\r\nHost: §sub§.shop.test\r\nCookie: s=§abc§\r\n\r\n",
            "POST /a HTTP/1.1\r\n§Host§: shop.test\r\n\r\nname=§v§",
        ];

        assert_table!(templates, |idx, template| {
            let before: Vec<usize> = template.char_indices().filter(|(_, c)| *c == '§').map(|(i, _)| i).collect();
            let mut app = app("https://moved.test:8443", template);
            sync_intruder_target(&mut app, "http://shop.test", template);
            let after: Vec<usize> = app.int_template.char_indices().filter(|(_, c)| *c == '§').map(|(i, _)| i).collect();
            assert_eq!(app.int_template, template, "case #{idx}: the template is untouched");
            assert_eq!(before, after, "case #{idx}: every marker is still at the same byte offset");
            assert_eq!(
                crate::intruder::count_positions(&app.int_template),
                crate::intruder::count_positions(template),
                "case #{idx}: the same number of payload positions"
            );
        });
    }

    /// Repeater writes the Host header by the same rule, so the two tools agree about ports.
    #[test]
    fn repeater_host_header_follows_the_same_port_rule() {
        let cases: [(&str, &str, &str, &str); 4] = [
            ("a non-standard port is sent", "http://shop.test:8080/a", "shop.test:8080", "/a"),
            ("http on 80 sends the bare host", "http://shop.test:80/a", "shop.test", "/a"),
            ("https on 443 sends the bare host", "https://shop.test:443/b", "shop.test", "/b"),
            ("no port at all sends the bare host", "https://shop.test/b", "shop.test", "/b"),
        ];

        assert_table!(cases, |idx, (name, url, want_host, want_path)| {
            let (_ctx, mut app) = MockAppBuilder::default()
                .with_repeater_tab("GET", "http://shop.test/a", "GET /a HTTP/1.1\r\nHost: shop.test\r\n\r\n")
                .build_with_ctx();
            let before = app.repeater_tabs[0].clone();
            app.repeater_tabs[0].url = url.to_string();
            super::sync_repeater_target(&mut app.repeater_tabs[0], &before.url, &before.request);
            let req = &app.repeater_tabs[0].request;
            assert_eq!(crate::actions::host_header(req).as_deref(), Some(want_host), "case #{idx} ({name}) Host header");
            assert_eq!(crate::actions::request_target(req).as_deref(), Some(want_path), "case #{idx} ({name}) request line");
        });
    }
}

#[cfg(test)]
mod repeater_host_tests {
    use crate::test_utils::MockAppBuilder;

    /// Editing the Host header changes what is sent, not where it goes: the address bar keeps
    /// its host, so a spoofed Host reaches the real server.
    #[test]
    fn editing_the_host_header_leaves_the_target_alone() {
        let (_ctx, mut app) = MockAppBuilder::default()
            .with_repeater_tab("GET", "https://real.test/a", "GET /a HTTP/1.1\r\nHost: real.test\r\n\r\n")
            .build_with_ctx();
        // the builder's tab comes after the example tab every app opens with
        let i = app.repeater_tabs.len() - 1;
        let before = app.repeater_tabs[i].clone();
        app.repeater_tabs[i].request = "GET /b HTTP/1.1\r\nHost: other.test\r\n\r\n".into();
        super::sync_repeater_target(&mut app.repeater_tabs[i], &before.url, &before.request);
        assert_eq!(app.repeater_tabs[i].url, "https://real.test/b", "the path follows, the host does not");
    }
}

#[cfg(test)]
mod sort_header_tests {
    use super::*;
    use crate::intruder::IntruderSortColumn as C;
    use crate::test_utils::assert_table;

    /// The Intruder results header, as the attack window lays it out.
    const COLS: [(&str, f32, C); 5] = [("Request", 70.0, C::Request), ("Payload", 220.0, C::Payload),
        ("Status code", 170.0, C::StatusCode), ("Length", 80.0, C::Length), ("Error", 280.0, C::Error)];

    /// Draw the header twice and click `x` pixels into it on the second pass: the first pass
    /// registers the column rects, the second lands a press and a release on them. Returns the
    /// column `sort_header` reports as clicked.
    fn click_header(x: f32) -> Option<C> {
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1000.0, 600.0));
        // (where the header was drawn, which column the click landed on)
        let frame = |events: Vec<egui::Event>| {
            let (mut origin, mut clicked) = (egui::Pos2::ZERO, None);
            let input = egui::RawInput { screen_rect: Some(screen), events, ..Default::default() };
            let _ = ctx.run(input, |ctx| {
                crate::theme::apply_theme(ctx, crate::theme::ThemeMode::DarkWorkstation);
                egui::CentralPanel::default().show(ctx, |ui| {
                    origin = ui.cursor().min;
                    clicked = crate::theme::sort_header(ui, &crate::theme::DARK_WORKSTATION, &COLS, Some(C::Request), true);
                });
            });
            (origin, clicked)
        };
        let (origin, _) = frame(Vec::new());
        let pos = origin + egui::vec2(x, 10.0);
        let (_, clicked) = frame(vec![
            egui::Event::PointerMoved(pos),
            egui::Event::PointerButton { pos, button: egui::PointerButton::Primary, pressed: true, modifiers: egui::Modifiers::NONE },
            egui::Event::PointerButton { pos, button: egui::PointerButton::Primary, pressed: false, modifiers: egui::Modifiers::NONE },
        ]);
        clicked
    }

    /// A status cell draws its text into `width - 8` pixels and clips the rest, so the column
    /// has to be wider than the longest phrase that routinely lands in it. The two in the brief
    /// ("405 Method Not Allowed", "500 Internal Server Error") are the widest of them. All
    /// three tables that show a status -- Intruder results, HTTP history and the site map --
    /// are checked against the same phrases.
    #[test]
    fn standard_status_phrases_fit_the_status_column() {
        let width = COLS[2].1.min(HISTORY_COLS[7].0).min(crate::ui_target::SITE_MAP_COLS[6].0) - 8.0;
        let ctx = egui::Context::default();
        // fonts installed by a pass of their own: a new set only takes effect the pass after
        let _ = ctx.run(egui::RawInput::default(), |ctx| crate::theme::install_fonts(ctx));
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            let phrases = ["200 OK", "404 Not Found", "403 Forbidden", "301 Moved Permanently",
                "405 Method Not Allowed", "500 Internal Server Error", "503 Service Unavailable", "Status code"];
            assert_table!(phrases, |idx, phrase| {
                let drawn = ctx.fonts(|f| f.layout_no_wrap(phrase.to_string(), FontId::proportional(12.5), Color32::WHITE).rect.width());
                assert!(drawn <= width, "case #{idx} ({phrase}): {drawn:.1}px of text in a {width:.1}px cell");
            });
        });
    }

    /// A table whose column minimums come to more than the width the app hands it scrolls
    /// sideways, and the scrollbar it grows lands on the splitter below it, which then cannot
    /// be grabbed. Both tables are measured at the default window: HTTP history gets 1162px
    /// and the site map 962px, so their minimums have to stay under those.
    #[test]
    fn both_traffic_tables_fit_the_width_they_are_given() {
        // the well's own padding, as `theme::fitted_table` counts it
        const PADDING: f32 = 12.0;
        for (what, cols, budget) in [
            ("HTTP history", HISTORY_COLS.as_slice(), 1162.0),
            ("the site map", crate::ui_target::SITE_MAP_COLS.as_slice(), 962.0),
        ] {
            let total: f32 = cols.iter().map(|c| c.0).sum::<f32>() + PADDING;
            assert!(total <= budget, "{what}: columns need {total:.0}px of a {budget:.0}px table");
        }
    }

    /// The last column has no slack to grow into, so it carries its own room: "application/
    /// javascript" has to read in full rather than stopping mid-word at the table's edge.
    #[test]
    fn common_mime_types_fit_the_last_history_column() {
        let width = HISTORY_COLS[9].0 - 8.0;
        let ctx = egui::Context::default();
        let _ = ctx.run(egui::RawInput::default(), |ctx| crate::theme::install_fonts(ctx));
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            let types = ["text/html", "application/json", "application/javascript", "image/svg+xml", "text/css", "MIME type"];
            assert_table!(types, |idx, mime| {
                let drawn = ctx.fonts(|f| f.layout_no_wrap(mime.to_string(), FontId::proportional(12.5), Color32::WHITE).rect.width());
                assert!(drawn <= width, "case #{idx} ({mime}): {drawn:.1}px of text in a {width:.1}px cell");
            });
        });
    }

    /// Every header cell is a button, and it is the column under the pointer that gets sorted:
    /// the cells are laid out end to end at their declared widths, so a click is placed by
    /// adding them up.
    #[test]
    fn clicking_a_header_cell_reports_that_column() {
        let cases: [(&str, f32, Option<C>); 7] = [
            ("the first column starts at the left edge", 10.0, Some(C::Request)),
            ("Payload spans 70..290", 100.0, Some(C::Payload)),
            ("Status code spans 290..460", 300.0, Some(C::StatusCode)),
            ("its widened right edge is still Status code", 455.0, Some(C::StatusCode)),
            ("Length spans 460..540", 480.0, Some(C::Length)),
            ("Error spans 540..820", 600.0, Some(C::Error)),
            ("past the last column nothing is sorted", 900.0, None),
        ];
        assert_table!(cases, |idx, (what, x, want)| {
            assert_eq!(click_header(x), want, "case #{idx} ({what})");
        });
    }
}

#[cfg(test)]
mod logger_tests {
    use crate::state::{App, Tab};
    use crate::test_utils::MockAppBuilder;
    use eframe::egui;
    use std::sync::atomic::Ordering;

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
        frame(ctx, app, vec![]);
        let at = find(&frame(ctx, app, vec![]), label);
        let button = |pressed| egui::Event::PointerButton { pos: at, button: egui::PointerButton::Primary, pressed, modifiers: Default::default() };
        frame(ctx, app, vec![egui::Event::PointerMoved(at), button(true)]);
        frame(ctx, app, vec![button(false)]);
        frame(ctx, app, vec![]);
    }

    /// The capture switch is one button over the whole store, and the button says which way
    /// round it is. Nothing else in the app reads a copy of the flag, so what the tools' own
    /// threads see is what this toggles.
    #[test]
    fn the_capture_switch_pauses_and_resumes_recording() {
        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Proxy).build_with_ctx();
        app.proxy_sub = 1; // HTTP history
        ctx.enable_accesskit();
        assert!(!app.global.capture_paused.load(Ordering::Relaxed), "recording out of the box");

        click(&ctx, &mut app, "Pause capture");
        assert!(app.global.capture_paused.load(Ordering::Relaxed), "the switch is on");
        assert!(app.recorder().paused(), "and the store the tools record through is paused");

        click(&ctx, &mut app, "Resume capture");
        assert!(!app.global.capture_paused.load(Ordering::Relaxed), "and off again");
        assert!(!app.recorder().paused());
    }

    #[test]
    fn http_history_merges_logger_with_tool_filter_and_dynamic_tool_column() {
        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Proxy).build_with_ctx();
        app.proxy_sub = 1; // HTTP history
        ctx.enable_accesskit();

        // Default tool filter is Proxy
        assert_eq!(app.history_tool_filter.as_deref(), Some("Proxy"));

        // Logger tab is removed from Tab::ALL, Command Palette, and Hotkeys
        assert!(!Tab::ALL.iter().any(|t| t.label() == "Logger"));
        assert!(!crate::ui_palette::default_commands().iter().any(|c| c.title.contains("Logger")));
        assert!(!crate::hotkeys::ACTIONS.iter().any(|a| a.id == "go_logger"));

        // Empty state offers Open browser
        frame(&ctx, &mut app, vec![]);
        let empty_tree = frame(&ctx, &mut app, vec![]);
        let labels_of = |t: &Option<egui::accesskit::TreeUpdate>| -> Vec<String> {
            t.as_ref().expect("accesskit output").nodes.iter().filter_map(|(_, n)| n.label().or_else(|| n.value()).map(str::to_string)).collect()
        };
        let empty_labels = labels_of(&empty_tree);
        assert!(empty_labels.iter().any(|l| l == "Open browser"), "empty state shows Open browser: {empty_labels:?}");
        assert!(empty_labels.iter().any(|l| l == "Pause capture"), "capture toggle visible in empty state");

        // Push only Repeater + Scanner traffic (no Proxy entries yet)
        let rep_entry = crate::test_utils::HttpFixture::get("api.test", "/repeater")
            .with_response("200 OK", "ok")
            .into_history_entry(1, "Repeater");
        let scan_entry = crate::test_utils::HttpFixture::get("api.test", "/scanner")
            .with_response("200 OK", "ok")
            .into_history_entry(2, "Scanner");
        app.global.history.push(rep_entry);
        app.global.history.push(scan_entry);

        // Tool options pin Proxy first, followed by sorted distinct tools
        assert_eq!(
            crate::ui_tools::history_tool_options(&app.global.history),
            vec!["Proxy".to_string(), "Repeater".to_string(), "Scanner".to_string()]
        );

        // With default Tool: Proxy and 0 Proxy rows, Tool column is hidden and empty-state shortcut appears
        frame(&ctx, &mut app, vec![]);
        let proxy_only_labels = labels_of(&frame(&ctx, &mut app, vec![]));
        assert!(!proxy_only_labels.iter().any(|l| l == "Tool"), "Tool column hidden for single tool: {proxy_only_labels:?}");
        assert!(
            proxy_only_labels.iter().any(|l| l == "Switch to All tools"),
            "empty-state shortcut to All tools should appear: {proxy_only_labels:?}"
        );

        // Clicking the empty-state shortcut switches to All tools and shows Tool column + rows
        click(&ctx, &mut app, "Switch to All tools");
        assert_eq!(app.history_tool_filter, None);
        frame(&ctx, &mut app, vec![]);
        let all_labels = labels_of(&frame(&ctx, &mut app, vec![]));
        assert!(all_labels.iter().any(|l| l == "Tool"), "Tool column shown for All tools: {all_labels:?}");
        assert!(
            all_labels.iter().any(|l| l == "Showing 2 of 2 requests"),
            "both Repeater and Scanner rows visible under All tools: {all_labels:?}"
        );

        // Filtering by a specific tool hides other tools and hides the Tool column again
        app.history_tool_filter = Some("Repeater".to_string());
        frame(&ctx, &mut app, vec![]);
        let rep_labels = labels_of(&frame(&ctx, &mut app, vec![]));
        assert!(!rep_labels.iter().any(|l| l == "Tool"), "Tool column hidden when filtering to Repeater");
        assert!(
            rep_labels.iter().any(|l| l == "Showing 1 of 1 requests"),
            "only Repeater row visible when filtering to Repeater: {rep_labels:?}"
        );
        // Reset button must appear when only history_tool_filter is non-default, and clicking it
        // must restore the default Proxy tool filter.
        assert!(
            rep_labels.iter().any(|l| l == "Reset"),
            "Reset button must be visible when only history_tool_filter is non-default: {rep_labels:?}"
        );
        click(&ctx, &mut app, "Reset");
        assert_eq!(app.history_tool_filter.as_deref(), Some("Proxy"));
    }

    #[test]
    fn repeater_honours_default_message_view_until_user_overrides() {
        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Repeater).build_with_ctx();
        app.global.settings.default_message_view = crate::view_mode::MessageViewMode::Pretty;
        app.rep_mut().response = Some("HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"a\":1}".into());
        app.rep_mut().status_text = "200 OK".into();

        let _ = frame(&ctx, &mut app, vec![]);
        let view_id = format!("rep_resp:{}", app.rep().id);
        assert_eq!(
            crate::editor::view_mode(&ctx, &view_id),
            crate::view_mode::MessageViewMode::Pretty,
            "fresh Repeater tab must follow Settings > Display > Default message view"
        );
        assert!(
            !crate::editor::has_view_mode(&ctx, &view_id),
            "untouched Repeater tab must not pin a per-pane override"
        );

        // Changing the global default updates the untouched Repeater tab immediately.
        app.global.settings.default_message_view = crate::view_mode::MessageViewMode::Hex;
        let _ = frame(&ctx, &mut app, vec![]);
        assert_eq!(crate::editor::view_mode(&ctx, &view_id), crate::view_mode::MessageViewMode::Hex);
    }

    #[test]
    fn repeater_identity_selector_hidden_when_empty_and_selectable_when_populated() {
        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Repeater).build_with_ctx();
        ctx.enable_accesskit();
        let labels_of = |t: &Option<egui::accesskit::TreeUpdate>| -> Vec<String> {
            t.as_ref()
                .expect("accesskit output")
                .nodes
                .iter()
                .flat_map(|(_, n)| [n.label(), n.value()].into_iter().flatten().map(str::to_string))
                .collect()
        };
        // Hidden when session.identities is empty.
        let empty_labels = labels_of(&frame(&ctx, &mut app, vec![]));
        assert!(
            !empty_labels.iter().any(|l| l == "Identity:"),
            "Identity selector must stay hidden when no identities exist: {empty_labels:?}"
        );

        // Populate an enabled identity and verify selector appears and updates tab.identity.
        app.session.lock().unwrap_or_else(|e| e.into_inner()).identities.push(
            crate::session::UserIdentity {
                name: "peer-user".into(),
                enabled: true,
                role: "peer".into(),
                cookie_header: "sid=peer".into(),
                headers: vec![("Authorization".into(), "Bearer tok".into())],
                macro_name: String::new(),
            },
        );
        let pop_labels = labels_of(&frame(&ctx, &mut app, vec![]));
        assert!(
            pop_labels.iter().any(|l| l == "Identity:"),
            "Identity selector must appear when enabled identities exist: {pop_labels:?}"
        );

        // Verify tab.identity can be set to Anonymous or a named identity without hiding the selector.
        app.rep_mut().identity = Some(crate::repeater::ANONYMOUS_IDENTITY.into());
        let anon_labels = labels_of(&frame(&ctx, &mut app, vec![]));
        assert!(
            anon_labels.iter().any(|l| l == "Identity:"),
            "Identity selector must remain visible with Anonymous selected: {anon_labels:?}"
        );
        assert_eq!(app.rep().identity.as_deref(), Some(crate::repeater::ANONYMOUS_IDENTITY));

        app.rep_mut().identity = Some("peer-user".into());
        let peer_labels = labels_of(&frame(&ctx, &mut app, vec![]));
        assert!(
            peer_labels.iter().any(|l| l == "Identity:"),
            "Identity selector must remain visible with named identity selected: {peer_labels:?}"
        );
        assert_eq!(app.rep().identity.as_deref(), Some("peer-user"));

        // Deleting/disabling the selected identity so zero enabled identities remain must keep
        // the selector visible and mark the stale identity as missing so it can be reset to Primary.
        app.session.lock().unwrap_or_else(|e| e.into_inner()).identities[0].enabled = false;
        let disabled_labels = labels_of(&frame(&ctx, &mut app, vec![]));
        assert!(
            disabled_labels.iter().any(|l| l == "Identity:"),
            "Identity selector must stay visible when selected identity is disabled: {disabled_labels:?}"
        );
        assert!(
            disabled_labels.iter().any(|l| l == "peer-user (missing)"),
            "Disabled identity must be marked missing: {disabled_labels:?}"
        );

        app.session.lock().unwrap_or_else(|e| e.into_inner()).identities.clear();
        let deleted_labels = labels_of(&frame(&ctx, &mut app, vec![]));
        assert!(
            deleted_labels.iter().any(|l| l == "Identity:"),
            "Identity selector must stay visible when selected identity is deleted: {deleted_labels:?}"
        );
        assert!(
            deleted_labels.iter().any(|l| l == "peer-user (missing)"),
            "Deleted identity must be marked missing: {deleted_labels:?}"
        );
    }

    #[test]
    fn decoder_uses_dec_raw_as_single_source_of_truth_after_send_to_decoder() {
        let mut app = MockAppBuilder::new().with_tab(Tab::Decoder).build();
        app.dec_error = Some((0, "stale error".into()));
        crate::actions::send_text_to_decoder(&mut app, "hello world".into());
        assert_eq!(super::decoder_tab::dec_stage_bytes(&app, 0), b"hello world");
        assert!(app.dec_error.is_none());

        // Sending a second payload immediately replaces dec_raw with no stale temp cache.
        crate::actions::send_text_to_decoder(&mut app, "second payload".into());
        assert_eq!(super::decoder_tab::dec_stage_bytes(&app, 0), b"second payload");
    }

    #[test]
    fn revision_keyed_view_caches_reuse_rows_on_steady_frames() {
        // 1. Proxy > WebSockets cache
        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Proxy).build_with_ctx();
        app.proxy_sub = 2;
        app.global.proxy.ws_messages.lock().unwrap().push(std::sync::Arc::new(crate::websocket::WsMessage {
            id: 1,
            entry_id: 1,
            time: 1000,
            host: "ws.test".into(),
            path: "/chat".into(),
            direction: crate::websocket::Direction::ClientToServer,
            opcode: crate::websocket::Opcode::Text,
            payload: "hi".into(),
            length: 2,
            tls: Some(false),
            frames: 1,
            compressed: false,
            truncated: false,
        }));
        let _ = frame(&ctx, &mut app, vec![]);
        assert_eq!(crate::ui_proxy::ws_rows_cache_rebuilds(&ctx), 1);
        let _ = frame(&ctx, &mut app, vec![]);
        assert_eq!(crate::ui_proxy::ws_rows_cache_rebuilds(&ctx), 1, "steady WS frame must hit cache");

        // 2. Target > Site Map cache
        app.global.tab = Tab::Target;
        app.target_sub = 0;
        let e = crate::test_utils::HttpFixture::get("site.test", "/api")
            .with_response("200 OK", "ok")
            .into_history_entry(1, "Proxy");
        app.global.history.push(e);
        crate::actions::sync_site_map(&mut app);
        let _ = frame(&ctx, &mut app, vec![]);
        assert_eq!(crate::ui_target::site_map_rows_cache_rebuilds(&ctx), 1);
        let _ = frame(&ctx, &mut app, vec![]);
        assert_eq!(crate::ui_target::site_map_rows_cache_rebuilds(&ctx), 1, "steady Site Map frame must hit cache");

        // 3. Intruder Results cache (in-memory)
        app.global.tab = Tab::Intruder;
        app.int_results.push(crate::intruder::IntResult {
            request: 1,
            payload: "p1".into(),
            status: "200 OK".into(),
            length: 2,
            elapsed_ms: 1,
            ..Default::default()
        });
        ctx.data_mut(|d| d.insert_temp(egui::Id::new("intruder_subtab"), 1u8));
        let _ = frame(&ctx, &mut app, vec![]);
        assert_eq!(super::intruder_tab::intruder_order_cache_rebuilds(&ctx), 1);
        let _ = frame(&ctx, &mut app, vec![]);
        assert_eq!(super::intruder_tab::intruder_order_cache_rebuilds(&ctx), 1, "steady Intruder frame must hit cache");

        // 4. Interactor cache
        app.global.tab = Tab::Interactor;
        app.interactor_interactions.push(crate::interactor::InteractorInteraction {
            id: 1,
            interaction_type: "dns".into(),
            payload: "abc.oast.test".into(),
            client_ip: "127.0.0.1".into(),
            timestamp: "2026-01-01T00:00:00Z".into(),
            unique_id: "abc".into(),
            raw_request: String::new(),
            raw_response: String::new(),
            protocol_details: String::new(),
            query_type: String::new(),
            comment: String::new(),
        });
        let _ = frame(&ctx, &mut app, vec![]);
        assert_eq!(super::interactor_tab::interactor_rows_cache_rebuilds(&ctx), 1);
        let _ = frame(&ctx, &mut app, vec![]);
        assert_eq!(super::interactor_tab::interactor_rows_cache_rebuilds(&ctx), 1, "steady Interactor frame must hit cache");
    }
}

#[cfg(test)]
mod interactor_tests {
    use super::interactor_time_text;
    use crate::interactor::{InteractorInteraction, OastSession};
    use crate::state::{App, Tab};
    use crate::test_utils::{assert_table, MockAppBuilder};
    use eframe::egui;

    /// The Interactor tab with a session that handed out six labelled payloads and seven
    /// interactions collected against them: one of every protocol the filter bar knows a
    /// colour for, one protocol it has never heard of, and two lookups for the same payload.
    ///
    /// The payload hostnames deliberately carry none of the labels, so a search that matches a
    /// label can only have matched through the session.
    fn interactor_app() -> (egui::Context, App) {
        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Interactor).build_with_ctx();
        ctx.enable_accesskit();
        let mut session = OastSession::begin("relay.test");
        session.registered = true;
        for custom in ["alpha", "beta", "gamma", "delta", "epsilon", "zeta"] {
            session.new_payload(custom, false);
        }
        let ids: Vec<String> = session.payloads.iter().map(|p| p.unique_id.clone()).collect();
        let hit = |id: usize, kind: &str, host: &str, ip: &str, unique: &str| InteractorInteraction {
            id,
            interaction_type: kind.into(),
            timestamp: format!("2026-11-14T09:0{id}:00Z"),
            payload: host.into(),
            client_ip: ip.into(),
            unique_id: unique.into(),
            ..Default::default()
        };
        app.interactor_interactions = vec![
            InteractorInteraction { query_type: "A".into(), ..hit(1, "DNS", "r1.relay.test", "203.0.113.11", &ids[0]) },
            InteractorInteraction {
                raw_request: "GET /hook?x=1 HTTP/1.1\nHost: r2.relay.test\n\n".into(),
                raw_response: "HTTP/1.1 200 OK\ncontent-length: 2\n\nok".into(),
                ..hit(2, "HTTP", "r2.relay.test", "203.0.113.22", &ids[1])
            },
            hit(3, "LDAP", "r3.relay.test", "203.0.113.33", &ids[2]),
            InteractorInteraction {
                raw_request: "RCPT TO:<root@r4.relay.test>".into(),
                ..hit(4, "SMTP", "r4.relay.test", "203.0.113.44", &ids[3])
            },
            hit(5, "SMB", "r5.relay.test", "203.0.113.55", &ids[4]),
            hit(6, "QUIC-ODDITY", "r6.relay.test", "203.0.113.66", &ids[5]),
            InteractorInteraction { query_type: "AAAA".into(), ..hit(7, "DNS", "r1.relay.test", "203.0.113.77", &ids[0]) },
        ];
        app.interactor_session = Some(session);
        app.interactor_server = "relay.test".into();
        app.interactor_sel = None;
        app.global.tab = Tab::Interactor;
        (ctx, app)
    }

    /// One full frame of the app with these input events; returns the accessibility update.
    fn frame(ctx: &egui::Context, app: &mut App, events: Vec<egui::Event>) -> Option<egui::accesskit::TreeUpdate> {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1600.0, 1000.0))),
            events,
            ..Default::default()
        };
        ctx.run(input, |ctx| crate::ui_core::frame(app, ctx)).platform_output.accesskit_update
    }

    /// Everything in a frame labelled `label`, with its rectangle.
    fn find_all(update: &Option<egui::accesskit::TreeUpdate>, label: &str) -> Vec<egui::Rect> {
        let nodes = &update.as_ref().expect("accesskit output").nodes;
        nodes
            .iter()
            .filter(|(_, n)| n.label().as_deref() == Some(label) || n.value().as_deref() == Some(label))
            .filter_map(|(_, n)| n.bounds())
            .map(|r| egui::Rect::from_min_max(egui::pos2(r.x0 as f32, r.y0 as f32), egui::pos2(r.x1 as f32, r.y1 as f32)))
            .collect()
    }

    fn find(update: &Option<egui::accesskit::TreeUpdate>, label: &str) -> egui::Rect {
        let found = find_all(update, label);
        assert!(!found.is_empty(), "no widget labelled {label:?}");
        found[0]
    }

    fn button(pos: egui::Pos2, pressed: bool, secondary: bool) -> egui::Event {
        egui::Event::PointerButton {
            pos,
            button: if secondary { egui::PointerButton::Secondary } else { egui::PointerButton::Primary },
            pressed,
            modifiers: Default::default(),
        }
    }

    /// Click a point, press and release over a frame each, the way a user would.
    fn click_at(ctx: &egui::Context, app: &mut App, at: egui::Pos2, secondary: bool) {
        frame(ctx, app, vec![egui::Event::PointerMoved(at)]);
        frame(ctx, app, vec![button(at, true, secondary)]);
        frame(ctx, app, vec![button(at, false, secondary)]);
        frame(ctx, app, vec![]);
    }

    /// Click the widget labelled `label`, settling the layout first.
    fn click(ctx: &egui::Context, app: &mut App, label: &str) {
        frame(ctx, app, vec![]);
        let at = find(&frame(ctx, app, vec![]), label).center();
        click_at(ctx, app, at, false);
    }

    fn key(k: egui::Key) -> Vec<egui::Event> {
        vec![egui::Event::Key { key: k, physical_key: None, pressed: true, repeat: false, modifiers: Default::default() }]
    }

    /// How the row for this interaction announces itself.
    fn row_label(app: &App, id: usize) -> String {
        let hit = app.interactor_interactions.iter().find(|h| h.id == id).expect("the interaction");
        format!("Interaction #{} ({} {})", hit.id, hit.interaction_type, hit.payload)
    }

    /// Where that row is drawn.
    fn row_rect(ctx: &egui::Context, app: &mut App, id: usize) -> egui::Rect {
        let label = row_label(app, id);
        frame(ctx, app, vec![]);
        find(&frame(ctx, app, vec![]), &label)
    }

    /// The ids the table is showing, in the order it shows them.
    fn shown(app: &App) -> Vec<usize> {
        crate::interactor::rows(&app.interactor_interactions, app.interactor_session.as_ref(), &app.interactor_view)
            .iter()
            .map(|&i| app.interactor_interactions[i].id)
            .collect()
    }

    /// The filter bar offers a pill per protocol that actually came in, counted, and filters
    /// by whichever one is clicked -- including a protocol the app has never heard of.
    #[test]
    fn the_protocol_pills_are_built_from_what_came_in_and_filter_by_it() {
        let (ctx, mut app) = interactor_app();
        let update = frame(&ctx, &mut app, vec![]);
        // the known protocols in the bar's own order, then the one the relay invented
        for want in ["All (7)", "DNS (2)", "HTTP (1)", "SMTP (1)", "LDAP (1)", "SMB (1)", "QUIC-ODDITY (1)"] {
            assert!(!find_all(&update, want).is_empty(), "the bar offers {want:?}");
        }
        for missing in ["FTP (0)", "HTTPS (0)", "FTP (1)"] {
            assert!(find_all(&update, missing).is_empty(), "but nothing for {missing:?}, which never came in");
        }

        click(&ctx, &mut app, "LDAP (1)");
        assert_eq!(app.interactor_view.protocol.as_deref(), Some("LDAP"));
        assert_eq!(shown(&app), [3], "only the one interaction of that protocol");

        click(&ctx, &mut app, "LDAP (1)");
        assert_eq!(app.interactor_view.protocol, None, "the pill that is on puts the filter back");
        assert_eq!(shown(&app), [1, 2, 3, 4, 5, 6, 7]);

        // a protocol no one has heard of filters exactly like the ones that are known
        click(&ctx, &mut app, "QUIC-ODDITY (1)");
        assert_eq!(shown(&app), [6]);
        click(&ctx, &mut app, "All (7)");
        assert_eq!(app.interactor_view.protocol, None, "and All takes any filter off");
        assert_eq!(shown(&app), [1, 2, 3, 4, 5, 6, 7]);
    }

    /// The search box matches what a row shows, the label included -- which it can only know
    /// through the session that handed the payload out.
    #[test]
    fn the_search_box_matches_what_a_row_shows_matrix() {
        let cases: [(&str, &str, Vec<usize>); 6] = [
            ("the payload", "r3.relay", vec![3]),
            ("the label, which is not in the payload", "gamma", vec![3]),
            ("a label two lookups share", "alpha", vec![1, 7]),
            ("the address", "203.0.113.44", vec![4]),
            ("nothing at all", "", vec![1, 2, 3, 4, 5, 6, 7]),
            ("something no row has", "nothing-here", vec![]),
        ];
        assert_table!(cases, |idx, (what, search, want)| {
            let (ctx, mut app) = interactor_app();
            app.interactor_view.search = search.to_string();
            frame(&ctx, &mut app, vec![]);
            assert_eq!(shown(&app), want, "case #{idx} ({what})");
            // every row the table says it is showing is really drawn
            for id in shown(&app) {
                assert!(!find_all(&frame(&ctx, &mut app, vec![]), &row_label(&app, id)).is_empty(), "case #{idx}: row {id} is drawn");
            }
        });
    }

    /// A protocol pill and the search box narrow the table together, and the arrow keys walk
    /// only the rows that survive both -- in the order they are shown.
    #[test]
    fn the_arrow_keys_walk_the_rows_that_are_shown() {
        let (ctx, mut app) = interactor_app();
        app.interactor_view.search = "alpha".into();
        frame(&ctx, &mut app, vec![]);
        assert_eq!(shown(&app), [1, 7]);

        frame(&ctx, &mut app, key(egui::Key::ArrowDown));
        assert_eq!(app.interactor_sel, Some(1), "Down with nothing selected takes the first row");
        frame(&ctx, &mut app, key(egui::Key::ArrowDown));
        assert_eq!(app.interactor_sel, Some(7), "straight past the rows the search is hiding");
        frame(&ctx, &mut app, key(egui::Key::ArrowDown));
        assert_eq!(app.interactor_sel, Some(7), "and stops at the bottom rather than wrapping");
        frame(&ctx, &mut app, key(egui::Key::ArrowUp));
        assert_eq!(app.interactor_sel, Some(1));
        frame(&ctx, &mut app, key(egui::Key::ArrowUp));
        assert_eq!(app.interactor_sel, Some(1), "and at the top");

        // sorted the other way, Down goes to what is now the next row down
        app.interactor_view.sort_ascending = false;
        frame(&ctx, &mut app, vec![]);
        assert_eq!(shown(&app), [7, 1]);
        app.interactor_sel = Some(7);
        frame(&ctx, &mut app, key(egui::Key::ArrowDown));
        assert_eq!(app.interactor_sel, Some(1), "the row under it on screen, not the next one stored");

        // and with a protocol pill on as well, only what passes both is walked
        app.interactor_view.search.clear();
        app.interactor_view.protocol = Some("DNS".into());
        app.interactor_view.sort_ascending = true;
        app.interactor_sel = None;
        frame(&ctx, &mut app, vec![]);
        assert_eq!(shown(&app), [1, 7]);
        frame(&ctx, &mut app, key(egui::Key::ArrowDown));
        assert!(shown(&app).contains(&app.interactor_sel.expect("a row")), "the selection is one of the rows shown");
    }

    /// Clicking a row opens that interaction below the table, and clicking it again closes it.
    /// What the pane shows follows the selection by id, so re-sorting cannot move it.
    #[test]
    fn clicking_a_row_opens_that_interaction_and_the_selection_survives_a_re_sort() {
        let (ctx, mut app) = interactor_app();
        let at = row_rect(&ctx, &mut app, 4).center();
        click_at(&ctx, &mut app, at, false);
        assert_eq!(app.interactor_sel, Some(4), "the row that was clicked");

        // the same row again lets it go
        let at = row_rect(&ctx, &mut app, 4).center();
        click_at(&ctx, &mut app, at, false);
        assert_eq!(app.interactor_sel, None);

        // a selection follows its interaction through a re-sort rather than staying on a row
        app.interactor_sel = Some(4);
        app.interactor_view.sort_column = Some(crate::interactor::InteractorSortColumn::Payload);
        app.interactor_view.sort_ascending = false;
        frame(&ctx, &mut app, vec![]);
        // r6 down to r2, then the two lookups that share r1: equal values keep the order they
        // arrived in whichever way the column is sorted, so #1 still comes before #7
        assert_eq!(shown(&app), [6, 5, 4, 3, 2, 1, 7], "sorted by payload, descending");
        assert_eq!(app.interactor_sel, Some(4), "and the open interaction is still #4");
    }

    /// An interaction that carried a message shows it, with the Raw / Pretty / Hex switch over
    /// it; one that carried none shows its callback details instead of two empty editors.
    #[test]
    fn the_detail_pane_shows_a_transcript_or_callback_details_matrix() {
        struct Case {
            name: &'static str,
            id: usize,
            present: &'static [&'static str],
            absent: &'static [&'static str],
        }
        let cases = [
            Case {
                name: "a request and what was answered",
                id: 2,
                present: &["Request", "Response", "Details", "Raw", "Pretty", "Hex"],
                absent: &["Callback details"],
            },
            Case {
                name: "a conversation with nothing answered",
                id: 4,
                // not an HTTP request, so the pane calls it a transcript
                present: &["Transcript", "Details", "Raw"],
                absent: &["Callback details", "Response"],
            },
            Case {
                name: "a lookup, which carried no message at all",
                id: 1,
                present: &["Callback details"],
                absent: &["Request", "Transcript", "Response"],
            },
            Case {
                name: "a connection on a protocol the app has never heard of, and no message",
                id: 6,
                present: &["Callback details"],
                absent: &["Request", "Transcript", "Response"],
            },
        ];
        assert_table!(cases, |idx, case| {
            let (ctx, mut app) = interactor_app();
            let at = row_rect(&ctx, &mut app, case.id).center();
            click_at(&ctx, &mut app, at, false);
            let update = frame(&ctx, &mut app, vec![]);
            assert_eq!(app.interactor_sel, Some(case.id), "case #{idx} ({})", case.name);
            for want in case.present {
                assert!(!find_all(&update, want).is_empty(), "case #{idx} ({}): {want:?} is shown", case.name);
            }
            for gone in case.absent {
                assert!(find_all(&update, gone).is_empty(), "case #{idx} ({}): {gone:?} is not", case.name);
            }
        });
    }

    /// A row's own menu hands that interaction to the tool it names, carrying its message.
    #[test]
    fn the_row_menu_sends_the_row_it_was_opened_on_onward_matrix() {
        struct Case {
            name: &'static str,
            item: &'static str,
            tab: Tab,
            check: fn(&App) -> bool,
        }
        let cases = [
            Case {
                name: "to the Repeater",
                item: "Send to Repeater",
                tab: Tab::Repeater,
                check: |a| a.repeater_tabs.iter().any(|t| t.request.contains("/hook?x=1")),
            },
            Case {
                name: "to the Organizer",
                item: "Send to Organizer",
                tab: Tab::Organizer,
                check: |a| a.organizer.iter().any(|it| it.path.contains("/hook")),
            },
            Case {
                name: "to the Decoder",
                item: "Send to Decoder",
                tab: Tab::Decoder,
                check: |a| a.dec_blocks.iter().any(|b| b.text.contains("/hook?x=1")),
            },
        ];
        assert_table!(cases, |idx, case| {
            let (ctx, mut app) = interactor_app();
            // interaction #2 is the one with a request on it
            let at = row_rect(&ctx, &mut app, 2).center();
            click_at(&ctx, &mut app, at, true);
            let update = frame(&ctx, &mut app, vec![]);
            assert!(!find_all(&update, case.item).is_empty(), "case #{idx} ({}): the row menu is open", case.name);
            let item = find(&update, case.item).center();
            click_at(&ctx, &mut app, item, false);
            assert_eq!(app.global.tab, case.tab, "case #{idx} ({}): it opened the tool", case.name);
            assert!((case.check)(&app), "case #{idx} ({}): carrying the row's own message", case.name);
        });
    }

    /// "Remove" throws away the interaction the menu was opened on and nothing else, and a
    /// protocol filter left pointing at a protocol that has gone with it comes off.
    #[test]
    fn the_row_menu_removes_the_row_it_was_opened_on() {
        let (ctx, mut app) = interactor_app();
        app.interactor_view.protocol = Some("LDAP".into());
        app.interactor_sel = Some(3);
        frame(&ctx, &mut app, vec![]);
        assert_eq!(shown(&app), [3]);

        let at = row_rect(&ctx, &mut app, 3).center();
        click_at(&ctx, &mut app, at, true);
        let update = frame(&ctx, &mut app, vec![]);
        assert!(!find_all(&update, "Remove").is_empty(), "the row menu is open");
        let remove = find(&update, "Remove").center();
        click_at(&ctx, &mut app, remove, false);

        assert_eq!(
            app.interactor_interactions.iter().map(|h| h.id).collect::<Vec<_>>(),
            [1, 2, 4, 5, 6, 7],
            "that interaction and no other was removed"
        );
        assert_eq!(app.interactor_sel, None, "and nothing is left selected");
        assert_eq!(app.interactor_view.protocol, None, "the pill it was the last of took the filter with it");
        assert_eq!(shown(&app), [1, 2, 4, 5, 6, 7], "so the table is not left showing nothing");
    }

    /// "Clear" forgets the interactions and leaves the session and its payloads alone, so the
    /// payloads already out in the world go on being collected for.
    #[test]
    fn clear_forgets_the_interactions_and_keeps_the_session() {
        let (ctx, mut app) = interactor_app();
        app.interactor_sel = Some(2);
        app.interactor_view.protocol = Some("DNS".into());
        let payloads = app.interactor_session.as_ref().expect("a session").payloads.clone();

        click(&ctx, &mut app, "Clear");
        assert!(app.interactor_interactions.is_empty(), "the interactions are gone");
        assert_eq!(app.interactor_sel, None, "nothing is selected any more");
        assert_eq!(app.interactor_view.protocol, None, "and no filter is left pointing at a protocol that is gone");
        let session = app.interactor_session.as_ref().expect("the session stays");
        assert_eq!(session.payloads, payloads, "with every payload it handed out");
    }

    /// The poll timer runs on its own tab only, and says so rather than polling a relay that
    /// has not been named.
    #[test]
    fn the_auto_poll_toggle_needs_a_relay_to_poll() {
        let (ctx, mut app) = interactor_app();
        app.interactor_server.clear();
        click(&ctx, &mut app, "Auto-poll");
        assert!(!app.interactor_auto_poll, "nothing to poll, so the timer does not start");
        assert_eq!(app.interactor_msg, "Enter an Interactor server address first.");
        assert!(!app.interactor_polling, "and no request went out");

        // with a relay named it turns on, and turning it off again stops it
        app.interactor_server = "relay.example.com".into();
        click(&ctx, &mut app, "Auto-poll");
        assert!(app.interactor_auto_poll, "the timer is on");
        app.interactor_polling = false;
        click(&ctx, &mut app, "Auto-poll");
        assert!(!app.interactor_auto_poll, "and off again");
        assert_eq!(app.interactor_last_poll, None);
    }

    /// The Time column shows the date, the time and milliseconds, whatever precision the relay
    /// reported in -- and leaves anything that is not an ISO-8601 timestamp alone.
    #[test]
    fn the_time_cell_is_cut_down_to_milliseconds_matrix() {
        let cases: [(&str, &str, &str); 12] = [
            ("nanoseconds, as a relay usually reports", "2026-11-14T11:06:18.237456789Z", "2026-11-14 11:06:18.237"),
            ("exactly milliseconds", "2026-11-14T11:06:18.237Z", "2026-11-14 11:06:18.237"),
            ("whole seconds", "2026-11-14T09:30:00Z", "2026-11-14 09:30:00.000"),
            ("a tenth of a second is 100ms, not 1ms", "2026-11-14T09:30:00.5Z", "2026-11-14 09:30:00.500"),
            ("two places", "2026-11-14T09:30:00.25Z", "2026-11-14 09:30:00.250"),
            ("an offset instead of a zone letter", "2026-11-14T09:30:00+02:00", "2026-11-14 09:30:00.000"),
            ("no zone at all", "2026-11-14T09:30:00", "2026-11-14 09:30:00.000"),
            ("a space where the T should be", "2026-11-14 09:30:00.237Z", "2026-11-14 09:30:00.237"),
            ("a lower-case separator", "2026-11-14t09:30:00Z", "2026-11-14 09:30:00.000"),
            // not ISO-8601: passed through rather than reshaped into something that looks like it
            ("words", "just now", "just now"),
            ("another order entirely", "14/11/2026 11:06", "14/11/2026 11:06"),
            ("nothing at all", "", ""),
        ];
        assert_table!(cases, |idx, (what, raw, want)| {
            assert_eq!(interactor_time_text(raw), want, "case #{idx} ({what})");
        });

        // a trailing dot with no digits after it, and text that is not even ASCII: neither is
        // allowed to panic on a byte index
        assert_eq!(interactor_time_text("2026-11-14T09:30:00."), "2026-11-14 09:30:00.000");
        assert_eq!(interactor_time_text("2026-11-14T09:30:00.\u{00e9}Z"), "2026-11-14 09:30:00.000");
        assert_eq!(interactor_time_text("\u{00e9}\u{00e9}\u{00e9}"), "\u{00e9}\u{00e9}\u{00e9}");
        assert_eq!(interactor_time_text("  2026-11-14T09:30:00Z  "), "2026-11-14 09:30:00.000", "surrounding space is trimmed");
    }

    /// Shortening the cell is a matter of drawing only: the interaction keeps the timestamp the
    /// relay sent, which is what the table sorts by and what the Details pane shows.
    #[test]
    fn the_full_timestamp_is_kept_for_sorting_and_for_the_details_pane() {
        let (ctx, mut app) = interactor_app();
        // two interactions a third of a second apart: the same cell text, a different order
        app.interactor_interactions[0].timestamp = "2026-11-14T11:06:18.237456789Z".into();
        app.interactor_interactions[1].timestamp = "2026-11-14T11:06:18.237111111Z".into();
        assert_eq!(
            interactor_time_text(&app.interactor_interactions[0].timestamp),
            interactor_time_text(&app.interactor_interactions[1].timestamp),
            "the cells read the same to a millisecond"
        );

        app.interactor_view.sort_column = Some(crate::interactor::InteractorSortColumn::Time);
        app.interactor_view.sort_ascending = true;
        frame(&ctx, &mut app, vec![]);
        let order = shown(&app);
        let (first, second) = (order.iter().position(|&id| id == 2), order.iter().position(|&id| id == 1));
        assert!(first < second, "but the finer digits still decide the order: {order:?}");

        // and the Details pane shows the timestamp whole, not the shortened cell
        let at = row_rect(&ctx, &mut app, 1).center();
        click_at(&ctx, &mut app, at, false);
        let update = frame(&ctx, &mut app, vec![]);
        assert_eq!(app.interactor_sel, Some(1));
        assert!(!find_all(&update, "2026-11-14T11:06:18.237456789Z").is_empty(), "the full timestamp is there to read");
    }

    /// The detail pane's rect as egui last laid it out.
    fn detail_rect(ctx: &egui::Context) -> egui::Rect {
        egui::containers::panel::PanelState::load(ctx, egui::Id::new("interactor_detail"))
            .map(|s| s.rect)
            .expect("the detail pane is on screen")
    }

    /// The table's height: from the top of its header down to the splitter above the pane.
    fn table_height(ctx: &egui::Context, app: &mut App) -> f32 {
        let update = frame(ctx, app, vec![]);
        let header_top = find(&update, "#").top();
        detail_rect(ctx).top() - header_top
    }

    /// Drag the splitter by `dy` (negative is upward), a frame at a time as a hand would, and
    /// give back the detail pane's height afterwards.
    fn drag_splitter(ctx: &egui::Context, app: &mut App, dy: f32) -> f32 {
        frame(ctx, app, vec![]);
        let grip = egui::pos2(detail_rect(ctx).center().x, detail_rect(ctx).top());
        frame(ctx, app, vec![egui::Event::PointerMoved(grip)]);
        frame(ctx, app, vec![button(grip, true, false)]);
        let to = egui::pos2(grip.x, grip.y + dy);
        // egui reads the resize drag from the frame before, so the move is held for two
        frame(ctx, app, vec![egui::Event::PointerMoved(to)]);
        frame(ctx, app, vec![]);
        frame(ctx, app, vec![button(to, false, false)]);
        frame(ctx, app, vec![]);
        detail_rect(ctx).height()
    }

    /// Dragging the splitter upward gives the detail pane the room and takes it from the table;
    /// dragging it back down returns it. The pane has to follow the pointer in both directions:
    /// contents allowed to insist on their own height would stop it shrinking.
    #[test]
    fn dragging_the_splitter_trades_height_between_the_table_and_the_detail_pane() {
        let (ctx, mut app) = interactor_app();
        // interaction #2 carries a request and a response, so the pane is at its fullest
        app.interactor_sel = Some(2);
        frame(&ctx, &mut app, vec![]);

        let (h0, t0) = (detail_rect(&ctx).height(), table_height(&ctx, &mut app));
        let grown = drag_splitter(&ctx, &mut app, -90.0);
        let t1 = table_height(&ctx, &mut app);
        assert!(grown > h0 + 60.0, "dragging up grew the pane: {h0} -> {grown}");
        assert!(t1 < t0 - 60.0, "and took it from the table: {t0} -> {t1}");

        // and back down again, which is the direction contents can fight
        let shrunk = drag_splitter(&ctx, &mut app, 70.0);
        let t2 = table_height(&ctx, &mut app);
        assert!(shrunk < grown - 50.0, "dragging down shrank the pane: {grown} -> {shrunk}");
        assert!(t2 > t1 + 50.0, "and gave it back to the table: {t1} -> {t2}");
    }

    /// Where the splitter was let go is where it stays. The pane holds the height it was
    /// dragged to over idle frames instead of drifting a little on each one, which is what a
    /// pane whose height is decided by its contents rather than by the drag does.
    #[test]
    fn the_pane_holds_the_height_it_was_dragged_to_matrix() {
        let cases: [(&str, usize, f32); 4] = [
            ("a transcript dragged taller", 2, -120.0),
            ("a transcript dragged shorter", 2, 90.0),
            ("a transcript squeezed to the floor", 2, 400.0),
            ("callback details, which have no editors in them", 1, -120.0),
        ];
        assert_table!(cases, |idx, (what, id, dy)| {
            let (ctx, mut app) = interactor_app();
            app.interactor_sel = Some(id);
            let settled = drag_splitter(&ctx, &mut app, dy);
            for n in 0..5 {
                let now = detail_rect(&ctx).height();
                assert!(
                    (now - settled).abs() < 0.5,
                    "case #{idx} ({what}): idle frame {n} moved it from {settled} to {now}"
                );
                frame(&ctx, &mut app, vec![]);
            }
            // and never past the floor it is clamped to
            assert!(settled >= 119.5, "case #{idx} ({what}): {settled} is under the minimum");
        });
    }

    /// However far the splitter is dragged upward, a table's worth of room is kept above it.
    /// The pane is registered after the bars for exactly this reason: a clamp measured against
    /// the whole tab would reserve height the bars have already spent, and the table would be
    /// left with nothing.
    #[test]
    fn dragging_the_splitter_to_the_top_still_leaves_a_table() {
        let (ctx, mut app) = interactor_app();
        app.interactor_sel = Some(2);
        frame(&ctx, &mut app, vec![]);
        drag_splitter(&ctx, &mut app, -2000.0);
        let table = table_height(&ctx, &mut app);
        assert!(table > 100.0, "the table keeps its own room: {table}");

        // the rows are still there to be read and clicked, not squeezed out of sight
        let update = frame(&ctx, &mut app, vec![]);
        assert!(!find_all(&update, "#").is_empty(), "the header is on screen");
        assert!(!find_all(&update, &row_label(&app, 1)).is_empty(), "and so is a row");
    }

    /// With no row open there is no pane and no splitter: the table has the whole tab, so a
    /// table with only a few rows in it is not left sitting above an empty strip.
    #[test]
    fn nothing_selected_leaves_no_pane_and_no_gap_under_the_table() {
        let (ctx, mut app) = interactor_app();
        app.interactor_sel = None;
        let update = frame(&ctx, &mut app, vec![]);
        for pane in ["Request", "Response", "Transcript", "Details", "Callback details"] {
            assert!(find_all(&update, pane).is_empty(), "nothing is open, so {pane:?} is not drawn");
        }
        let header_top = find(&update, "#").top();
        let whole = table_height_to(&ctx, &mut app, header_top);

        // opening a row takes that room for the pane, and closing it gives it all back
        app.interactor_sel = Some(2);
        frame(&ctx, &mut app, vec![]);
        let shared = table_height(&ctx, &mut app);
        assert!(shared < whole - 100.0, "the open pane takes its room from the table: {whole} -> {shared}");

        app.interactor_sel = None;
        let update = frame(&ctx, &mut app, vec![]);
        assert!(find_all(&update, "Request").is_empty(), "closing it puts the pane away again");
        let back = table_height_to(&ctx, &mut app, find(&update, "#").top());
        assert!((back - whole).abs() < 1.0, "and the table has the whole tab once more: {whole} -> {back}");
    }

    /// The table's height when there is no pane below it: from its header down to the bottom
    /// of the tab, since nothing else is competing for the room.
    fn table_height_to(ctx: &egui::Context, app: &mut App, header_top: f32) -> f32 {
        let _ = frame(ctx, app, vec![]);
        ctx.screen_rect().bottom() - header_top
    }

    #[test]
    fn registering_and_polling_put_nothing_in_the_shared_traffic_store() {
        let mocks = crate::test_utils::OastMocks::start();
        let (ctx, mut app) = MockAppBuilder::new().with_tab(crate::state::Tab::Interactor).build_with_ctx();
        let mut session = crate::interactor::OastSession::begin(&mocks.relay);
        session.prepare().unwrap();
        let payload = session.new_payload("login", true);
        app.interactor_server = mocks.relay.clone();
        app.interactor_payloads.push(payload);
        app.interactor_session = Some(session);

        crate::actions::register_interactor(&mut app);
        for _ in 0..400 {
            let _ = ctx.run(egui::RawInput::default(), |ctx| {
                eframe::App::update(&mut app, ctx, &mut eframe::Frame::_new_kittest())
            });
            if !app.interactor_registering {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }

        crate::actions::poll_interactor(&mut app);
        for _ in 0..400 {
            let _ = ctx.run(egui::RawInput::default(), |ctx| {
                eframe::App::update(&mut app, ctx, &mut eframe::Frame::_new_kittest())
            });
            if !app.interactor_polling {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }

        assert!(app.global.history.entries().is_empty(), "relay traffic must not enter the shared traffic store");
        assert_eq!(*app.global.next_id.lock().unwrap_or_else(|e| e.into_inner()), 0);
    }

    #[test]
    fn repeater_view_recovers_from_empty_repeater_tabs() {
        let (ctx, mut app) = crate::test_utils::MockAppBuilder::new().with_tab(Tab::Repeater).build_with_ctx();
        app.repeater_tabs.clear();
        app.active_repeater_tab = 0;
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            eframe::App::update(&mut app, ctx, &mut eframe::Frame::_new_kittest())
        });
        assert_eq!(app.repeater_tabs.len(), 1);
    }
}
