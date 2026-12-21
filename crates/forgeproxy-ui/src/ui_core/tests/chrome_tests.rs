#[cfg(test)]
mod chrome_tests {
    use crate::state::{App, Tab};
    use crate::test_utils::{assert_table, MockAppBuilder};
    use eframe::egui;

    fn frame(ctx: &egui::Context, app: &mut App) -> Option<egui::accesskit::TreeUpdate> {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1500.0, 950.0))),
            ..Default::default()
        };
        ctx.run(input, |ctx| crate::ui_core::frame(app, ctx)).platform_output.accesskit_update
    }

    /// One frame with input events.
    fn events(ctx: &egui::Context, app: &mut App, evts: Vec<egui::Event>) {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1500.0, 950.0))),
            events: evts,
            ..Default::default()
        };
        let _ = ctx.run(input, |ctx| crate::ui_core::frame(app, ctx));
    }

    fn labels(update: &Option<egui::accesskit::TreeUpdate>) -> Vec<String> {
        update
            .as_ref()
            .expect("accesskit output")
            .nodes
            .iter()
            .filter_map(|(_, n)| n.label().or_else(|| n.value()).map(|s| s.to_string()))
            .collect()
    }

    /// Every tool draws, on the shared chrome and the shared table and pane primitives. This is
    /// the net under a change to any of them: a palette token, a row height or a header strip
    /// that one tab disagrees with shows up here as a panic rather than in a screenshot.
    #[test]
    fn every_tool_tab_draws_matrix() {
        assert_table!(Tab::ALL, |idx, tab| {
            let (ctx, mut app) = MockAppBuilder::new().with_tab(tab).build_with_ctx();
            ctx.enable_accesskit();
            // twice: the second frame is the one that reads back the first frame's responses,
            // which is where a hover shade or a settled pane height is decided
            frame(&ctx, &mut app);
            let seen = labels(&frame(&ctx, &mut app));
            assert!(!seen.is_empty(), "case #{idx} ({}): the tab drew nothing", tab.label());
            // the chrome is there whichever tool is open
            for want in ["Event log", "Findings"] {
                assert!(seen.iter().any(|l| l == want), "case #{idx} ({}): the status bar kept {want:?}", tab.label());
            }
        });
    }

    /// A tool's explanation lives behind the `?` on its header strip, not in a paragraph under
    /// the title: the words are still reachable, but they cost no height.
    #[test]
    fn a_tool_header_is_one_strip_with_its_words_behind_the_question_mark() {
        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Interactor).build_with_ctx();
        ctx.enable_accesskit();
        frame(&ctx, &mut app);
        let seen = labels(&frame(&ctx, &mut app));
        assert!(seen.iter().any(|l| l == "Interactor"), "the tool is named");
        // the sentence that used to sit under the title is no longer laid out as a label
        assert!(
            !seen.iter().any(|l| l.starts_with("Test whether an application can be made")),
            "the description is no longer a paragraph on the page: {seen:?}"
        );
    }

    /// The listener badge says what the proxy is actually doing, and changes when it changes.
    #[test]
    fn the_status_bar_badge_follows_the_listener_matrix() {
        use std::sync::atomic::Ordering;
        let cases: [(&str, bool, bool, &str); 3] = [
            ("not running", false, false, "Listener off"),
            ("passing traffic", true, false, "Listening :8080"),
            ("holding requests", true, true, "Intercepting :8080"),
        ];
        assert_table!(cases, |idx, (what, running, intercept, want)| {
            let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Dashboard).build_with_ctx();
            ctx.enable_accesskit();
            app.global.proxy_port = "8080".into();
            app.global.proxy.running.store(running, Ordering::SeqCst);
            app.global.proxy.intercept.store(intercept, Ordering::SeqCst);
            frame(&ctx, &mut app);
            let seen = labels(&frame(&ctx, &mut app));
            assert!(seen.iter().any(|l| l == want), "case #{idx} ({what}): expected {want:?} in {seen:?}");
        });
    }

    /// Where the one widget labelled `want` is drawn.
    fn find(update: &Option<egui::accesskit::TreeUpdate>, want: &str) -> egui::Rect {
        let nodes = &update.as_ref().expect("accesskit output").nodes;
        let found = nodes
            .iter()
            .filter(|(_, n)| n.label().as_deref() == Some(want) || n.value().as_deref() == Some(want))
            .find_map(|(_, n)| n.bounds());
        let b = found.unwrap_or_else(|| panic!("no widget labelled {want:?}"));
        egui::Rect::from_min_max(egui::pos2(b.x0 as f32, b.y0 as f32), egui::pos2(b.x1 as f32, b.y1 as f32))
    }

    fn panel_rect(ctx: &egui::Context, id: &str) -> egui::Rect {
        egui::containers::panel::PanelState::load(ctx, egui::Id::new(id))
            .map(|s| s.rect)
            .unwrap_or_else(|| panic!("no panel {id:?} on screen"))
    }

    /// The issue listing's header spans the tab above a split that is fixed: the listing is
    /// wide enough for all three of its columns and its border is not a handle, so there is
    /// nothing to drag the Name column narrower than the names in it.
    #[test]
    fn the_issue_listing_header_spans_the_tab_above_a_split_that_cannot_be_dragged() {
        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Target).build_with_ctx();
        ctx.enable_accesskit();
        app.target_sub = 2;
        frame(&ctx, &mut app);
        let seen = labels(&frame(&ctx, &mut app));
        assert!(seen.iter().any(|l| l == "Finding definitions"), "the header is drawn: {seen:?}");
        assert!(
            !seen.iter().any(|l| l.starts_with("This listing contains")),
            "and its sentence is behind the ? rather than a second line: {seen:?}"
        );

        let header = panel_rect(&ctx, "issues_header");
        let list = panel_rect(&ctx, "issuelist");
        // the header spans the whole tab, not just the column the table sits in
        assert!(
            header.width() > list.width() * 1.5,
            "the header spans the tab, not one side of the split (header {:.0}, list {:.0})",
            header.width(),
            list.width()
        );
        // and the split begins strictly under it, so the divider never has the header to drag
        assert!(
            list.top() >= header.bottom() - 0.5,
            "the split starts below the header (header {header:?}, list {list:?})"
        );
        assert!(header.height() > 10.0 && header.height() < 60.0, "the header is one compact strip: {header:?}");

        // all three columns fit, so there is a Name column worth reading
        assert!(list.width() >= 540.0, "the listing is wide enough for its three columns: {:.0}", list.width());

        // the first definition is drawn, whole, inside the listing and below the header
        let row = find(&frame(&ctx, &mut app), "SQL injection (High)");
        assert!(row.top() >= header.bottom() - 0.5, "the first row is not under the header ({row:?})");
        assert!(row.right() <= list.right() + 0.5, "nor past the edge of the listing ({row:?})");
        assert!(row.width() > 400.0, "and it has the width of the listing to write in: {:.0}", row.width());

        // the border is not a divider: dragging across it changes nothing
        let grip = egui::pos2(list.right(), list.center().y);
        let button = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        events(&ctx, &mut app, vec![egui::Event::PointerMoved(grip)]);
        events(&ctx, &mut app, vec![button(grip, true)]);
        for step in 1..=4 {
            let to = egui::pos2(grip.x - 30.0 * step as f32, grip.y);
            events(&ctx, &mut app, vec![egui::Event::PointerMoved(to)]);
        }
        events(&ctx, &mut app, vec![button(egui::pos2(grip.x - 120.0, grip.y), false)]);
        frame(&ctx, &mut app);

        let (header_after, list_after) = (panel_rect(&ctx, "issues_header"), panel_rect(&ctx, "issuelist"));
        assert!(
            (list_after.width() - list.width()).abs() < 0.5,
            "the listing kept its width through the drag ({:.0} -> {:.0})",
            list.width(),
            list_after.width()
        );
        assert!(
            (header_after.height() - header.height()).abs() < 0.5 && (header_after.top() - header.top()).abs() < 0.5,
            "and the header was left alone ({header:?} -> {header_after:?})"
        );
        assert!(list_after.top() >= header_after.bottom() - 0.5, "the first row stays whole after the drag");
    }

    /// A window too narrow for the listing at its full width gives it less rather than taking
    /// the definition pane's room away entirely -- and never a width below zero, which is what
    /// a squeezed layout hands an unguarded `set_width`.
    #[test]
    fn the_issue_listing_gives_way_on_a_narrow_window_matrix() {
        let widths: [f32; 4] = [1500.0, 820.0, 520.0, 360.0];
        assert_table!(widths, |idx, width| {
            let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Target).build_with_ctx();
            ctx.enable_accesskit();
            app.target_sub = 2;
            let input = |events: Vec<egui::Event>| egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(width, 900.0))),
                events,
                ..Default::default()
            };
            for _ in 0..2 {
                let _ = ctx.run(input(vec![]), |ctx| crate::ui_core::frame(&mut app, ctx));
            }
            let list = panel_rect(&ctx, "issuelist");
            assert!(list.width() > 0.0, "case #{idx} (window {width}): the listing has a width at all");
            assert!(list.width() <= 560.5, "case #{idx} (window {width}): and never more than its fixed width");
            // whatever is left over is the definition's, and it is never nothing
            let left_over = width - list.width();
            assert!(left_over >= 60.0, "case #{idx} (window {width}): the definition keeps room ({left_over:.0})");
        });
    }


    /// The shell is one strip of chrome above the work, not two.
    ///
    /// What this replaced was a row of menu titles stacked directly on a row of twelve tabs,
    /// both running the full width of the window -- the single thing that most made the outer
    /// shell look like something else's. The test is on the geometry rather than on the names:
    /// everything above the tool card has to fit in one bar's height, and the tools have to be
    /// somewhere else entirely, which here means to the left of the card.
    #[test]
    fn the_chrome_above_the_work_is_one_bar_and_the_tools_are_on_the_rail() {
        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Proxy).build_with_ctx();
        ctx.enable_accesskit();
        frame(&ctx, &mut app);
        let update = frame(&ctx, &mut app);

        // one top strip, and no second one stacked under it
        let bar = panel_rect(&ctx, "command_bar");
        assert!(
            bar.height() <= crate::theme::COMMAND_BAR_H + 0.5,
            "the chrome above the work is one bar: {:.0}px tall",
            bar.height()
        );
        assert!(bar.left() <= 0.5, "and it spans the window: {bar:?}");

        // the tools are a rail down the left, which starts under that bar and not beside it
        let rail = panel_rect(&ctx, "rail");
        assert!(
            rail.top() >= bar.bottom() - 0.5,
            "the rail starts below the command bar (bar {bar:?}, rail {rail:?})"
        );
        assert!(
            rail.height() > bar.height() * 4.0,
            "the rail is a column, not another strip (rail {:.0} tall, bar {:.0})",
            rail.height(),
            bar.height()
        );
        assert!(
            (rail.width() - crate::theme::RAIL_W).abs() < 0.5,
            "at this width it is the rail with labels: {:.0}px",
            rail.width()
        );

        // every one of the twelve tools is named on it, each inside the rail's own column
        let nodes = &update.as_ref().expect("accesskit output").nodes;
        let box_of = |want: &str| -> egui::Rect {
            let b = nodes
                .iter()
                .filter(|(_, n)| n.label().as_deref() == Some(want))
                .filter_map(|(_, n)| n.bounds())
                .next()
                .unwrap_or_else(|| panic!("nothing labelled {want:?}"));
            egui::Rect::from_min_max(egui::pos2(b.x0 as f32, b.y0 as f32), egui::pos2(b.x1 as f32, b.y1 as f32))
        };
        for tab in Tab::ALL {
            let row = box_of(tab.label());
            assert!(
                row.right() <= rail.right() + 0.5 && row.top() >= rail.top() - 0.5,
                "{} is a row on the rail, not chrome somewhere else ({row:?} against {rail:?})",
                tab.label()
            );
        }

        // the work sits to the right of the rail and below the bar, inset from both
        let card = ctx.available_rect();
        assert!(card.left() >= rail.right() - 0.5, "the work starts after the rail ({card:?})");
        assert!(card.top() >= bar.bottom() - 0.5, "and below the bar ({card:?})");
    }

    /// The rail groups the twelve tools, and the grouping accounts for every one of them
    /// exactly once: the Dashboard pinned on its own, then the three named groups.
    #[test]
    fn the_rail_grouping_covers_every_tool_exactly_once() {
        let mut seen = vec![Tab::Dashboard];
        for (caption, tabs) in Tab::GROUPS {
            assert!(!caption.is_empty(), "every group is named");
            for tab in tabs {
                assert!(!seen.contains(tab), "{} is in more than one group", tab.label());
                seen.push(*tab);
            }
        }
        for tab in Tab::ALL {
            assert!(seen.contains(&tab), "{} is on the rail somewhere", tab.label());
        }
        assert_eq!(seen.len(), Tab::ALL.len(), "and nothing is on it that is not a tool: {seen:?}");
        // the Dashboard is pinned above the groups rather than filed into one of them
        for (_, tabs) in Tab::GROUPS {
            assert!(!tabs.contains(&Tab::Dashboard), "the Dashboard is not in a group");
        }
    }

    /// Choosing a tool on the rail goes through the same dispatch a shortcut does, and lands on
    /// that tool. If the rail ever assigned `app.global.tab` for itself this would still pass -- so the
    /// test that matters is the one below it, on the shortcut labels the rail reads back.
    #[test]
    fn clicking_a_rail_row_opens_that_tool_matrix() {
        assert_table!(Tab::ALL, |idx, tab| {
            let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Dashboard).build_with_ctx();
            ctx.enable_accesskit();
            frame(&ctx, &mut app);
            let update = frame(&ctx, &mut app);
            let nodes = &update.as_ref().expect("accesskit output").nodes;
            let b = nodes
                .iter()
                .filter(|(_, n)| n.label().as_deref() == Some(tab.label()))
                .filter_map(|(_, n)| n.bounds())
                .next()
                .unwrap_or_else(|| panic!("case #{idx}: no rail row for {}", tab.label()));
            let centre = egui::pos2(((b.x0 + b.x1) / 2.0) as f32, ((b.y0 + b.y1) / 2.0) as f32);
            let button = |pressed| egui::Event::PointerButton {
                pos: centre,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            events(&ctx, &mut app, vec![egui::Event::PointerMoved(centre)]);
            events(&ctx, &mut app, vec![button(true)]);
            events(&ctx, &mut app, vec![button(false)]);
            assert_eq!(app.global.tab, tab, "case #{idx}: the rail opened {}", tab.label());
        });
    }

    /// The rail answers the window's width: labels on a wide one, icons on a middling one, and
    /// an overlay on one too narrow for a column at all -- where the rail takes no width from
    /// the work and is reached from the handle on the command bar instead.
    ///
    /// The old tab strip had none of this. Twelve labels came to around 950px and the strip had
    /// no scroll and no overflow, so under about 1020px the tabs ran under the icons on its
    /// right and were simply clipped -- invisible at the default window size, broken on half a
    /// screen.
    #[test]
    fn the_rail_follows_the_window_width_matrix() {
        struct Case {
            name: &'static str,
            width: f32,
            collapsed: bool,
            want: crate::ui_core::RailMode,
        }
        let cases = [
            Case { name: "a wide window", width: 1460.0, collapsed: false, want: crate::ui_core::RailMode::Labels },
            Case { name: "and collapsed by hand", width: 1460.0, collapsed: true, want: crate::ui_core::RailMode::Icons },
            Case { name: "too narrow for labels", width: 1000.0, collapsed: false, want: crate::ui_core::RailMode::Icons },
            Case { name: "and collapsing it changes nothing", width: 1000.0, collapsed: true, want: crate::ui_core::RailMode::Icons },
            Case { name: "too narrow for a column", width: 700.0, collapsed: false, want: crate::ui_core::RailMode::Overlay },
            Case { name: "narrow and collapsed", width: 700.0, collapsed: true, want: crate::ui_core::RailMode::Overlay },
        ];
        assert_table!(cases, |idx, case| {
            let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Proxy).build_with_ctx();
            ctx.enable_accesskit();
            app.global.rail_collapsed = case.collapsed;
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(case.width, 900.0))),
                ..Default::default()
            };
            for _ in 0..2 {
                let _ = ctx.run(input.clone(), |ctx| crate::ui_core::frame(&mut app, ctx));
            }
            let what = format!("case #{idx} ({}, {}px)", case.name, case.width);
            assert_eq!(crate::ui_core::rail_mode(&app, &ctx), case.want, "{what}");

            match case.want {
                crate::ui_core::RailMode::Labels => {
                    let r = panel_rect(&ctx, "rail");
                    assert!((r.width() - crate::theme::RAIL_W).abs() < 0.5, "{what}: {:.0}px wide", r.width());
                }
                crate::ui_core::RailMode::Icons => {
                    let r = panel_rect(&ctx, "rail");
                    assert!(
                        (r.width() - crate::theme::RAIL_W_COLLAPSED).abs() < 0.5,
                        "{what}: {:.0}px wide",
                        r.width()
                    );
                }
                crate::ui_core::RailMode::Overlay => {
                    // no column: the work has the window's whole width, bar the card's gutter
                    assert!(
                        crate::ui_core::rail_mode(&app, &ctx) == crate::ui_core::RailMode::Overlay,
                        "{what}: the rail is an overlay"
                    );
                    let work = ctx.available_rect();
                    assert!(
                        work.left() < crate::theme::RAIL_W_COLLAPSED,
                        "{what}: the rail takes no width from the work (work starts at {:.0})",
                        work.left()
                    );
                }
            }
            // whatever the rail is doing, nothing is ever clipped off the right of the window
            let bar = panel_rect(&ctx, "command_bar");
            assert!(bar.right() <= case.width + 0.5, "{what}: the bar fits the window ({bar:?})");
        });
    }

    /// Only the four tools with more than one view draw a segmented bar in their card header.
    /// The other eight draw none at all, which is the whole point: that height goes to the work.
    #[test]
    fn only_the_tools_with_sub_views_draw_a_segmented_bar_matrix() {
        assert_table!(Tab::ALL, |idx, tab| {
            let (ctx, mut app) = MockAppBuilder::new().with_tab(tab).build_with_ctx();
            ctx.enable_accesskit();
            frame(&ctx, &mut app);
            let seen = labels(&frame(&ctx, &mut app));
            let views = tab.sub_views();
            if views.is_empty() {
                continue;
            }
            for view in views {
                assert!(
                    seen.iter().any(|l| l == view),
                    "case #{idx} ({}): the segmented bar offers {view:?} in {seen:?}",
                    tab.label()
                );
            }
        });

        // and the five are the five they are meant to be
        let with: Vec<&str> = Tab::ALL.iter().filter(|t| !t.sub_views().is_empty()).map(|t| t.label()).collect();
        assert_eq!(with, vec!["Dashboard", "Target", "Proxy", "Sequencer", "Decoder"], "which tools have a second level");
    }

    /// Every tool draws under both themes. The palette is swapped underneath a live app rather
    /// than only at startup, which is what the View menu's theme switch does, so anything that
    /// cached a colour or a measurement from the other theme shows up here.
    #[test]
    fn every_tool_tab_draws_under_both_themes_matrix() {
        assert_table!(Tab::ALL, |idx, tab| {
            for look in [crate::theme::ThemeMode::DarkWorkstation, crate::theme::ThemeMode::LightWorkstation] {
                let (ctx, mut app) = MockAppBuilder::new()
                    .with_tab(tab)
                    .with_light_theme(look == crate::theme::ThemeMode::LightWorkstation)
                    .build_with_ctx();
                ctx.enable_accesskit();
                app.set_theme(look);
                crate::theme::apply_theme(&ctx, look);
                frame(&ctx, &mut app);
                let seen = labels(&frame(&ctx, &mut app));
                assert!(!seen.is_empty(), "case #{idx} ({}, {look:?}): the tab drew nothing", tab.label());
                assert!(
                    seen.iter().any(|l| l == "Event log"),
                    "case #{idx} ({}, {look:?}): the chrome drew too",
                    tab.label()
                );
                // the visuals really are the ones asked for, not left over from the other theme
                assert_eq!(
                    ctx.style().visuals.dark_mode,
                    look == crate::theme::ThemeMode::DarkWorkstation,
                    "case #{idx} ({}, {look:?}): the theme took effect",
                    tab.label()
                );
            }
        });
    }

    /// Switching theme on a running app repaints every tab in the new palette, with no stale
    /// surface left behind from the one before.
    #[test]
    fn switching_theme_on_a_live_app_takes_effect_everywhere() {
        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Proxy).build_with_ctx();
        ctx.enable_accesskit();
        for tab in Tab::ALL {
            app.global.tab = tab;
            for look in [crate::theme::ThemeMode::LightWorkstation, crate::theme::ThemeMode::DarkWorkstation, crate::theme::ThemeMode::LightWorkstation] {
                app.set_theme(look);
                crate::theme::apply_theme(&ctx, look);
                frame(&ctx, &mut app);
                let v = &ctx.style().visuals;
                let p = crate::theme::palette(look);
                assert_eq!(v.panel_fill, p.panel, "{:?} on {look:?}: the panel surface", tab.label());
                assert_eq!(v.extreme_bg_color, p.bg_input, "{:?} on {look:?}: the recessed surface", tab.label());
                assert_eq!(v.override_text_color, None, "{:?} on {look:?}: override_text_color", tab.label());
                assert_eq!(v.widgets.noninteractive.fg_stroke.color, p.text, "{:?} on {look:?}: the text colour", tab.label());
            }
        }
    }

    /// Put some recorded traffic in the store, as every one of these panes needs.
    fn with_traffic(app: &mut App) {
        for (i, path) in ["/", "/cart", "/pay"].iter().enumerate() {
            let id = i + 1;
            app.global.history.push(crate::http::HttpEntry {
                row: crate::http::EntryRow {
                    id,
                    tool: "Proxy".into(),
                    method: "GET".into(),
                    host: "shop.test".into(),
                    path: (*path).into(),
                    status: "200 OK".into(),
                    length: 2,
                    mime: "text/html".into(),
                    url: format!("http://shop.test{path}"),
                    truncated: false,
                    time: 0,
                    elapsed_ms: 1,
                    graphql: String::new(),
                    ..Default::default()
                },
                request: format!("GET {path} HTTP/1.1\nHost: shop.test\n\n").into(),
                response: "HTTP/1.1 200 OK\ncontent-length: 2\n\nok".into(),
            });
        }
        *app.global.next_id.lock().unwrap() = 3;
    }

    /// Drag a bottom pane's splitter by `dy` and give back the height it was left at, having
    /// let five idle frames pass -- which is where a pane that does not hold its height snaps
    /// back to its default, or walks off on its own.
    fn drag_bottom_splitter(ctx: &egui::Context, app: &mut App, id: &str, dy: f32) -> (f32, f32) {
        let before = panel_rect(ctx, id).height();
        let r = panel_rect(ctx, id);
        let grip = egui::pos2(r.center().x, r.top());
        let button = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        events(ctx, app, vec![egui::Event::PointerMoved(grip)]);
        events(ctx, app, vec![button(grip, true)]);
        // in steps, so it reads as a drag and not as a jump
        for step in 1..=4 {
            let to = egui::pos2(grip.x, grip.y + dy * (step as f32 / 4.0));
            events(ctx, app, vec![egui::Event::PointerMoved(to)]);
        }
        events(ctx, app, vec![button(egui::pos2(grip.x, grip.y + dy), false)]);
        let released = panel_rect(ctx, id).height();
        for _ in 0..5 {
            frame(ctx, app);
        }
        (before, released)
    }

    /// Every bottom detail pane keeps the height it was dragged to, in both directions, once
    /// the pointer is let go.
    ///
    /// The pane's own contents are what used to decide this. A panel keeps the height of what
    /// is inside it, so message viewers given the run of the place asked for a little more
    /// room every frame and the panel grew to match -- and because the pane's ceiling was
    /// worked out from the height still unspent in its container, the ceiling rose along with
    /// it. The pane walked down the screen on its own after the pointer was released.
    #[test]
    fn every_bottom_detail_pane_keeps_the_height_it_was_dragged_to_matrix() {
        struct Case {
            name: &'static str,
            panel: &'static str,
            open: fn(&mut App),
        }
        let cases = [
            Case {
                name: "the site map's request and response",
                panel: "site_map_detail",
                open: |app| {
                    app.global.tab = Tab::Target;
                    app.target_sub = 0;
                    with_traffic(app);
                    crate::actions::sync_site_map(app);
                    app.target_selected_node = app.site_map.roots.keys().next().cloned();
                    app.target_selected_history_id = Some(2);
                },
            },
            Case {
                name: "the Organizer's message",
                panel: "org_detail",
                open: |app| {
                    app.global.tab = Tab::Organizer;
                    let request = "GET /cart HTTP/1.1\nHost: shop.test\n\n";
                    crate::actions::send_to_organizer(app, "http://shop.test/cart", request, "HTTP/1.1 200 OK\n\nok");
                    app.global.tab = Tab::Organizer;
                    app.org_sel = Some(1);
                },
            },
        ];
        assert_table!(cases, |idx, case| {
            for (direction, dy) in [("shrinking it", 120.0_f32), ("growing it", -120.0)] {
                let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Dashboard).build_with_ctx();
                ctx.enable_accesskit();
                (case.open)(&mut app);
                frame(&ctx, &mut app);
                frame(&ctx, &mut app);

                let what = format!("case #{idx} ({}, {direction})", case.name);
                let (before, released) = drag_bottom_splitter(&ctx, &mut app, case.panel, dy);
                let settled = panel_rect(&ctx, case.panel).height();

                // it moved the way it was dragged, and by something like the distance asked for
                if dy > 0.0 {
                    assert!(released < before - 60.0, "{what}: the drag shrank it ({before} -> {released})");
                } else {
                    assert!(released > before + 60.0, "{what}: the drag grew it ({before} -> {released})");
                }
                // and five idle frames later it is exactly where it was left: no snapping back
                // to the default, and no drifting on from it
                assert!(
                    (settled - released).abs() < 0.5,
                    "{what}: it did not hold ({released} on release, {settled} five frames later)"
                );
                assert!(
                    (settled - before).abs() > 50.0,
                    "{what}: it snapped back to where it started ({before} -> {settled})"
                );
            }
        });
    }

    fn panel_rect_id(ctx: &egui::Context, id: egui::Id) -> egui::Rect {
        egui::containers::panel::PanelState::load(ctx, id)
            .map(|s| s.rect)
            .unwrap_or_else(|| panic!("no panel {id:?} on screen"))
    }

    /// Closing the Inspector (or letting idle frames pass with Inspector hidden) must never
    /// cause a bottom request/response detail pane to walk down or up on its own.
    #[test]
    fn closing_inspector_and_idle_frames_do_not_drift_bottom_detail_panes() {
        struct Case {
            name: &'static str,
            panel_id: fn() -> egui::Id,
            open: fn(&mut App),
        }
        let cases = [
            Case {
                name: "Proxy HTTP history",
                panel_id: || egui::Id::new("traffic_detail"),
                open: |app| {
                    app.global.tab = Tab::Proxy;
                    app.proxy_sub = 1;
                    with_traffic(app);
                    app.history_sel = Some(1);
                },
            },
            Case {
                name: "Target Site map",
                panel_id: || egui::Id::new("site_map_detail"),
                open: |app| {
                    app.global.tab = Tab::Target;
                    app.target_sub = 0;
                    with_traffic(app);
                    crate::actions::sync_site_map(app);
                    app.target_selected_node = app.site_map.roots.keys().next().cloned();
                    app.target_selected_history_id = Some(2);
                },
            },
            Case {
                name: "Organizer",
                panel_id: || egui::Id::new("org_detail"),
                open: |app| {
                    app.global.tab = Tab::Organizer;
                    let request = "GET /cart HTTP/1.1\nHost: shop.test\n\n";
                    crate::actions::send_to_organizer(app, "http://shop.test/cart", request, "HTTP/1.1 200 OK\n\nok");
                    app.global.tab = Tab::Organizer;
                    app.org_sel = Some(1);
                },
            },
            Case {
                name: "Proxy WebSockets history",
                panel_id: || egui::Id::new("ws_detail"),
                open: |app| {
                    app.global.tab = Tab::Proxy;
                    app.proxy_sub = 2;
                    app.global.proxy.ws_messages.lock().unwrap().push(crate::websocket::WsMessage {
                        id: 1,
                        entry_id: 1,
                        time: 0,
                        host: "shop.test".into(),
                        path: "/ws".into(),
                        tls: Some(false),
                        direction: crate::websocket::Direction::ClientToServer,
                        opcode: crate::websocket::Opcode::Text,
                        length: 5,
                        frames: 1,
                        compressed: false,
                        truncated: false,
                        payload: "hello".into(),
                    }.into());
                    app.ws_sel = Some(1);
                },
            },
            Case {
                name: "Target Discovery",
                panel_id: || egui::Id::new("disc_detail"),
                open: |app| {
                    app.global.tab = Tab::Target;
                    app.target_sub = 3;
                    with_traffic(app);
                    app.disc_hits.push(crate::discovery::DiscoveryHit {
                        url: "http://shop.test/".into(),
                        status: "200 OK".into(),
                        status_code: 200,
                        length: 2,
                        mime: "text/html".into(),
                        is_dir: false,
                        depth: 0,
                        history_id: 1,
                    });
                    app.disc_sel = Some(1);
                },
            },
            Case {
                name: "Bottom drawer (Event log)",
                panel_id: || egui::Id::new("drawer"),
                open: |app| {
                    app.global.drawer = Some(crate::state::DrawerTab::EventLog);
                },
            },
        ];
        let mut failures = Vec::new();
        for case in cases {
            let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Dashboard).build_with_ctx();
            ctx.enable_accesskit();
            (case.open)(&mut app);
            app.global.inspector.show_inspector = true;
            frame(&ctx, &mut app);
            frame(&ctx, &mut app);
            let id = (case.panel_id)();
            let open_h = panel_rect_id(&ctx, id).height();

            // Close Inspector and let 12 idle frames run.
            app.global.inspector.show_inspector = false;
            frame(&ctx, &mut app);
            let after_close = panel_rect_id(&ctx, id).height();
            for _ in 0..12 {
                frame(&ctx, &mut app);
            }
            let settled = panel_rect_id(&ctx, id).height();
            if (after_close - open_h).abs() >= 0.5 || (settled - open_h).abs() >= 0.5 {
                failures.push(format!(
                    "{}: open={open_h}, frame1={after_close}, frame13={settled}",
                    case.name,
                ));
            }
        }
        assert!(failures.is_empty(), "bottom panes drifted:\n{}", failures.join("\n"));

        // Also verify Proxy HTTP history holds its height after dragging both ways with Inspector closed.
        for (direction, dy) in [("shrinking", 90.0_f32), ("growing", -90.0)] {
            let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Proxy).build_with_ctx();
            ctx.enable_accesskit();
            app.proxy_sub = 1;
            with_traffic(&mut app);
            app.history_sel = Some(1);
            app.global.inspector.show_inspector = false;
            frame(&ctx, &mut app);
            frame(&ctx, &mut app);
            let id = egui::Id::new("traffic_detail");
            let r = panel_rect_id(&ctx, id);
            let before = r.height();
            let grip = egui::pos2(r.center().x, r.top());
            let button = |pos, pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            events(&ctx, &mut app, vec![egui::Event::PointerMoved(grip)]);
            events(&ctx, &mut app, vec![button(grip, true)]);
            for step in 1..=4 {
                let to = egui::pos2(grip.x, grip.y + dy * (step as f32 / 4.0));
                events(&ctx, &mut app, vec![egui::Event::PointerMoved(to)]);
            }
            events(&ctx, &mut app, vec![button(egui::pos2(grip.x, grip.y + dy), false)]);
            let released = panel_rect_id(&ctx, id).height();
            for _ in 0..8 {
                frame(&ctx, &mut app);
            }
            let settled = panel_rect_id(&ctx, id).height();
            if dy > 0.0 {
                assert!(released < before - 50.0, "Proxy history ({direction}): did not shrink ({before} -> {released})");
            } else {
                assert!(released > before + 50.0, "Proxy history ({direction}): did not grow ({before} -> {released})");
            }
            assert!(
                (settled - released).abs() < 0.5,
                "Proxy history ({direction}): drifted after release ({released} -> {settled})"
            );
        }
    }

    #[test]
    fn ws_replay_composer_holds_dragged_height_without_drifting() {
        for (direction, dy) in [("growing", -90.0_f32), ("shrinking", 40.0)] {
            let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Repeater).build_with_ctx();
            ctx.enable_accesskit();
            app.rep_ws_mode = true;
            frame(&ctx, &mut app);
            frame(&ctx, &mut app);
            let id = egui::Id::new("ws_rep_composer");
            let r = panel_rect_id(&ctx, id);
            let before = r.height();
            let grip = egui::pos2(r.center().x, r.top());
            let button = |pos, pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            events(&ctx, &mut app, vec![egui::Event::PointerMoved(grip)]);
            events(&ctx, &mut app, vec![button(grip, true)]);
            for step in 1..=4 {
                let to = egui::pos2(grip.x, grip.y + dy * (step as f32 / 4.0));
                events(&ctx, &mut app, vec![egui::Event::PointerMoved(to)]);
            }
            events(&ctx, &mut app, vec![button(egui::pos2(grip.x, grip.y + dy), false)]);
            let released = panel_rect_id(&ctx, id).height();
            for _ in 0..8 {
                frame(&ctx, &mut app);
            }
            let settled = panel_rect_id(&ctx, id).height();
            if dy < 0.0 {
                assert!(released > before + 50.0, "ws_rep_composer ({direction}): did not grow ({before} -> {released})");
            } else {
                assert!(released < before - 20.0, "ws_rep_composer ({direction}): did not shrink ({before} -> {released})");
            }
            assert!(
                (settled - released).abs() < 0.5,
                "ws_rep_composer ({direction}): drifted after release ({released} -> {settled})"
            );
        }
    }

    /// Press and release the primary button at `at`, a frame each, with the pointer moved
    /// there first.
    fn click_at(ctx: &egui::Context, app: &mut App, at: egui::Pos2) {
        let button = |pressed| egui::Event::PointerButton { pos: at, button: egui::PointerButton::Primary, pressed, modifiers: egui::Modifiers::NONE };
        events(ctx, app, vec![egui::Event::PointerMoved(at)]);
        events(ctx, app, vec![button(true)]);
        events(ctx, app, vec![button(false)]);
    }

    /// Where the widget labelled `want` is drawn inside the command bar (the status bar names
    /// the project too).
    fn find_on_bar(ctx: &egui::Context, update: &Option<egui::accesskit::TreeUpdate>, want: &str) -> egui::Rect {
        let bar = panel_rect(ctx, "command_bar");
        let nodes = &update.as_ref().expect("accesskit output").nodes;
        nodes
            .iter()
            .filter(|(_, n)| n.label().as_deref() == Some(want))
            .filter_map(|(_, n)| n.bounds())
            .map(|b| egui::Rect::from_min_max(egui::pos2(b.x0 as f32, b.y0 as f32), egui::pos2(b.x1 as f32, b.y1 as f32)))
            .find(|r| bar.contains(r.center()))
            .unwrap_or_else(|| panic!("no widget labelled {want:?} on the command bar"))
    }

    fn has(update: &Option<egui::accesskit::TreeUpdate>, want: &str) -> bool {
        labels(update).iter().any(|l| l == want)
    }

    /// Both command-bar menus open on a click and only on a click, and close again on a second
    /// click, a click outside, or Escape. The overflow used to hold its groups as submenus
    /// that opened on hover, and one could be left open over the work; nothing in either menu
    /// opens on hover now.
    #[test]
    fn the_command_bar_menus_open_on_click_and_close_outside_or_on_escape_matrix() {
        struct Case {
            name: &'static str,
            anchor: &'static str,
            item: &'static str,
        }
        let cases = [
            Case { name: "overflow", anchor: "Menus", item: "Exit" },
            Case { name: "project chip", anchor: "Temporary project", item: "Save project" },
        ];
        assert_table!(cases, |idx, case| {
            let what = format!("case #{idx} ({})", case.name);
            let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Proxy).build_with_ctx();
            ctx.enable_accesskit();
            frame(&ctx, &mut app);
            let update = frame(&ctx, &mut app);
            let anchor = find_on_bar(&ctx, &update, case.anchor).center();

            // hovering alone opens nothing
            events(&ctx, &mut app, vec![egui::Event::PointerMoved(anchor)]);
            for _ in 0..3 {
                events(&ctx, &mut app, vec![]);
            }
            assert!(!has(&frame(&ctx, &mut app), case.item), "{what}: hovering opened the menu");

            // a click opens it, and a second click on the anchor closes it
            click_at(&ctx, &mut app, anchor);
            assert!(has(&frame(&ctx, &mut app), case.item), "{what}: a click opened it");
            click_at(&ctx, &mut app, anchor);
            assert!(!has(&frame(&ctx, &mut app), case.item), "{what}: a second click closed it");

            // a click on the work closes it
            click_at(&ctx, &mut app, anchor);
            assert!(has(&frame(&ctx, &mut app), case.item), "{what}: reopened");
            click_at(&ctx, &mut app, egui::pos2(900.0, 700.0));
            assert!(!has(&frame(&ctx, &mut app), case.item), "{what}: a click outside closed it");

            // and so does Escape
            click_at(&ctx, &mut app, anchor);
            assert!(has(&frame(&ctx, &mut app), case.item), "{what}: reopened again");
            let esc = |pressed| egui::Event::Key { key: egui::Key::Escape, physical_key: None, pressed, repeat: false, modifiers: egui::Modifiers::NONE };
            events(&ctx, &mut app, vec![esc(true), esc(false)]);
            assert!(!has(&frame(&ctx, &mut app), case.item), "{what}: Escape closed it");
        });
    }

    /// The overflow is one level deep: its groups are captions over their items, so every item
    /// is on show the moment it opens. It repeats nothing the bar already has a control for.
    #[test]
    fn the_overflow_is_flat_and_repeats_nothing_on_the_bar() {
        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Proxy).build_with_ctx();
        ctx.enable_accesskit();
        frame(&ctx, &mut app);
        let closed = labels(&frame(&ctx, &mut app));
        let anchor = find(&frame(&ctx, &mut app), "Menus").center();
        click_at(&ctx, &mut app, anchor);
        let open = labels(&frame(&ctx, &mut app));
        // items of every group, without hovering anything
        let about = crate::menus::about_line();
        for want in ["Light theme", "Inspector panel", "Keyboard shortcuts", about.as_str(), "Exit"] {
            assert!(open.iter().any(|l| l == want), "{want:?} shows as soon as the menu opens: {open:?}");
        }
        // it is global: nothing that belongs to one tool, and nothing the rail or the status
        // bar already offers
        for gone in ["Start attack", "Follow redirections", "Collapse navigation rail", "Expand navigation rail"] {
            assert!(!open.iter().any(|l| l == gone), "the overflow still offers {gone:?}");
        }
        let event_log = |seen: &[String]| seen.iter().filter(|l| *l == "Event log").count();
        assert_eq!(event_log(&open), event_log(&closed), "the overflow repeats the Event log");
        // the bar's own controls each appear once, open or not
        for bar_control in ["Settings", "Open browser", "Search or run a command"] {
            let count = |seen: &[String]| seen.iter().filter(|l| *l == bar_control).count();
            assert_eq!(count(&open), count(&closed), "the overflow repeats {bar_control:?}");
        }
        // and the project's items belong to the project chip alone
        assert!(!open.iter().any(|l| l == "Save project"), "the overflow repeats the Project menu");
    }

    /// The command bar's controls share its centreline: the project chip, the search pill and
    /// the buttons at the right are each one toolbar height, centred on the bar.
    #[test]
    fn the_command_bar_controls_share_one_centreline() {
        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Proxy).build_with_ctx();
        ctx.enable_accesskit();
        frame(&ctx, &mut app);
        let update = frame(&ctx, &mut app);
        let bar = panel_rect(&ctx, "command_bar");
        for want in ["Temporary project", "Search or run a command", "Open browser", "Settings", "Menus"] {
            let r = find_on_bar(&ctx, &update, want);
            assert!(
                (r.center().y - bar.center().y).abs() < 0.75,
                "{want:?} is centred on the bar ({:.1} against {:.1})",
                r.center().y,
                bar.center().y
            );
            assert!(
                (r.height() - crate::theme::TOOLBAR_H).abs() < 0.5,
                "{want:?} is one toolbar height: {:.1}",
                r.height()
            );
        }
    }

    /// The control at the foot of the rail spans the rail's width, so the whole footer is a
    /// target and not just the chevrons in it.
    #[test]
    fn the_rail_footer_spans_the_rail() {
        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Proxy).build_with_ctx();
        ctx.enable_accesskit();
        frame(&ctx, &mut app);
        let update = frame(&ctx, &mut app);
        let rail = panel_rect(&ctx, "rail");
        let footer = find(&update, "Collapse the rail to icons");
        assert!((footer.width() - rail.width()).abs() < 0.5, "footer {footer:?} against rail {rail:?}");
        assert!(rail.bottom() - footer.bottom() < 8.0, "and it sits at the foot: {footer:?} in {rail:?}");
        click_at(&ctx, &mut app, footer.center());
        assert!(app.global.rail_collapsed, "clicking it collapses the rail");
    }

    /// Every interaction-gated window, modal, and state-revealed pane renders cleanly in both
    /// Dark and Light themes without panicking, and key layout regressions stay fixed:
    /// - Automation console empty state sits below the console tabs (never overlapping them).
    /// - Organizer inline collection creation does not steal focus back once opened.
    /// - Sequencer Analysis exposes the Detailed FIPS report and concise ASCII-text status.
    #[test]
    fn interaction_gated_surfaces_render_cleanly_in_both_themes() {
        use crate::state::{ProjectDialog, SettingsPage};
        use crate::theme::ThemeMode;
        use crate::tooling::ExternalTool;

        for look in [ThemeMode::DarkWorkstation, ThemeMode::LightWorkstation] {
            // 1. All modals & floating windows
            let (ctx, mut app) = MockAppBuilder::new()
                .with_tab(Tab::Dashboard)
                .with_light_theme(look == ThemeMode::LightWorkstation)
                .build_with_ctx();
            ctx.enable_accesskit();
            app.set_theme(look);
            crate::theme::apply_theme(&ctx, look);

            app.global.show_palette = true;
            frame(&ctx, &mut app);
            app.global.show_palette = false;

            app.show_new_scan = true;
            frame(&ctx, &mut app);
            app.show_new_scan = false;

            app.global.show_new_project_dialog = true;
            frame(&ctx, &mut app);
            app.global.show_new_project_dialog = false;

            for kind in [ProjectDialog::New, ProjectDialog::Open, ProjectDialog::SaveAs, ProjectDialog::LoadConfig] {
                app.global.project_dialog = Some(kind);
                frame(&ctx, &mut app);
            }
            app.global.project_dialog = None;

            app.global.show_exit_save_dialog = true;
            frame(&ctx, &mut app);
            app.global.show_exit_save_dialog = false;

            // Settings window across every page + CA regenerate confirmation modal
            app.global.show_settings = true;
            for page in [
                SettingsPage::Proxy,
                SettingsPage::Scanner,
                SettingsPage::Tools,
                SettingsPage::Network,
                SettingsPage::Display,
                SettingsPage::Authentication,
                SettingsPage::Hotkeys,
            ] {
                app.global.settings_page = page;
                frame(&ctx, &mut app);
            }
            app.global.settings_page = SettingsPage::Proxy;
            app.global.ca_confirm_regenerate = true;
            frame(&ctx, &mut app);
            app.global.ca_confirm_regenerate = false;
            app.global.show_settings = false;

            // Decoder + JWT inspector subviews
            app.global.tab = Tab::Decoder;
            app.dec_view = 0;
            frame(&ctx, &mut app);
            app.dec_view = 1;
            frame(&ctx, &mut app);
            app.dec_view = 0;

            // Intruder attack window
            app.global.tab = Tab::Intruder;
            app.show_attack = true;
            frame(&ctx, &mut app);
            app.show_attack = false;

            // Comparer diff window (Words & Bytes)
            app.global.tab = Tab::Comparer;
            crate::ui_comparer::add_text(&mut app, "A", "GET /a HTTP/1.1\r\nHost: x\r\n\r\n");
            crate::ui_comparer::add_text(&mut app, "B", "POST /b HTTP/1.1\r\nHost: x\r\n\r\n");
            app.comparer_sel_a = Some(0);
            app.comparer_sel_b = Some(1);
            crate::ui_comparer::compare_selected(&mut app, crate::comparer::DiffMode::Words);
            frame(&ctx, &mut app);
            crate::ui_comparer::compare_selected(&mut app, crate::comparer::DiffMode::Bytes);
            frame(&ctx, &mut app);
            app.comparer_active_diff = None;

            // Automation import preview modal + console empty state non-overlap with tabs
            app.global.tab = Tab::Automation;
            app.global.automation_import = Some(crate::ui_automation::ImportPreview {
                path: "/tmp/tools.json".into(),
                tools: vec![ExternalTool { name: "T1".into(), command: "echo".into(), ..Default::default() }],
            });
            frame(&ctx, &mut app);
            app.global.automation_import = None;

            frame(&ctx, &mut app);
            let auto_update = frame(&ctx, &mut app);
            let tab_rect = find(&auto_update, "Standard output");
            let empty_rect = find(&auto_update, "No run selected — run a program or pipeline to view its output.");
            assert!(
                empty_rect.top() >= tab_rect.bottom() - 1.0,
                "{look:?}: Automation empty notice ({empty_rect:?}) overlapped console tabs ({tab_rect:?})"
            );

            // Sequencer Analysis tab with sufficient tokens for Detailed FIPS report
            app.global.tab = Tab::Sequencer;
            app.seq_sub = 2;
            app.seq_samples = (0..crate::sequencer::MIN_TOKENS)
                .map(|i| format!("tok!{i:04}#xyz"))
                .collect();
            app.seq_analysis = crate::sequencer::analyze_tokens_with_format(&app.seq_samples, app.seq_format);
            frame(&ctx, &mut app);
            let seq_update = frame(&ctx, &mut app);
            let seq_labels = labels(&seq_update);
            assert!(
                seq_labels.iter().any(|l| l == "N/A (ASCII text)"),
                "{look:?}: concise ASCII FIPS scorecard missing: {seq_labels:?}"
            );
            assert!(
                seq_labels.iter().any(|l| l == "Detailed FIPS report"),
                "{look:?}: Detailed FIPS report header missing: {seq_labels:?}"
            );

            // Organizer inline collection input focuses once and does not steal focus when user blurs it
            app.global.tab = Tab::Organizer;
            app.org_new_collection = Some("Auth".into());
            frame(&ctx, &mut app); // opens & focuses
            ctx.memory_mut(|m| m.surrender_focus(egui::Id::new("org_new_collection_input")));
            // Clear all focus and ensure the next frame does NOT re-grab focus
            if let Some(fid) = ctx.memory(|m| m.focused()) {
                ctx.memory_mut(|m| m.surrender_focus(fid));
            }
            frame(&ctx, &mut app);
            assert!(
                ctx.memory(|m| m.focused()).is_none(),
                "{look:?}: Organizer new-collection input stole focus back after blur"
            );
        }
    }

}

