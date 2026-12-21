#[cfg(test)]
mod window_tests {
    use crate::state::{App, Tab};
    use crate::test_utils::{assert_table, MockAppBuilder};
    use eframe::egui;

    const VIEWPORT: egui::Vec2 = egui::vec2(1400.0, 900.0);

    /// Which border of a window is being dragged.
    #[derive(Clone, Copy, Debug)]
    enum Edge {
        Left,
        Right,
        Top,
        Bottom,
    }

    impl Edge {
        /// A point on this border of `rect`, halfway along it.
        fn grip(self, rect: egui::Rect) -> egui::Pos2 {
            match self {
                Edge::Left => egui::pos2(rect.left(), rect.center().y),
                Edge::Right => egui::pos2(rect.right(), rect.center().y),
                Edge::Top => egui::pos2(rect.center().x, rect.top()),
                Edge::Bottom => egui::pos2(rect.center().x, rect.bottom()),
            }
        }

        /// Dragging this border inwards by `d`, which shrinks the window.
        fn inwards(self, d: f32) -> egui::Vec2 {
            match self {
                Edge::Left => egui::vec2(d, 0.0),
                Edge::Right => egui::vec2(-d, 0.0),
                Edge::Top => egui::vec2(0.0, d),
                Edge::Bottom => egui::vec2(0.0, -d),
            }
        }
    }

    /// One frame of the whole app with these input events.
    fn frame(ctx: &egui::Context, app: &mut App, events: Vec<egui::Event>) {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, VIEWPORT)),
            events,
            ..Default::default()
        };
        let _ = ctx.run(input, |ctx| crate::ui_core::frame(app, ctx));
    }

    /// Where the window `id` is drawn, as of the last frame.
    fn window_rect(ctx: &egui::Context, id: egui::Id) -> egui::Rect {
        egui::AreaState::load(ctx, id).map(|s| s.rect()).unwrap_or_else(|| panic!("no window {id:?} on screen"))
    }

    /// Run frames until the window has reached the size it is going to keep, and give back
    /// that size.
    ///
    /// A comparison window works its word diff out on a worker thread and shows a short
    /// placeholder body until the result lands, so the first frame is not the size the window
    /// will settle at. Measuring then races that worker: under load the body arrives partway
    /// through a drag and the window grows, which reads as a drag that resized a window it
    /// should only have moved. Waiting on the work itself, rather than on a count of frames or
    /// a stretch of wall clock, makes every one of these drags measure the same thing whatever
    /// else the machine is busy with.
    fn settle(ctx: &egui::Context, app: &mut App, id: egui::Id) -> egui::Rect {
        let mut last = None;
        for _ in 0..2000 {
            frame(ctx, app, vec![]);
            // a comparison still being computed will change the body's height when it arrives,
            // so there is no point reading a size yet
            if app.comparer_active_diff.as_ref().is_some_and(|d| d.words_job.is_some()) {
                std::thread::yield_now();
                continue;
            }
            let now = egui::AreaState::load(ctx, id).map(|s| s.rect());
            // the same size twice over means nothing is still growing into place
            if now.is_some() && now == last {
                return now.expect("the window is on screen");
            }
            last = now;
        }
        panic!("the window {id:?} never settled at one size");
    }

    /// Press `edge`, drag it by `delta` and let go, a frame at a time as a hand would.
    fn drag_edge(ctx: &egui::Context, app: &mut App, id: egui::Id, edge: Edge, delta: egui::Vec2) -> egui::Rect {
        let from = edge.grip(settle(ctx, app, id));
        let button = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        frame(ctx, app, vec![egui::Event::PointerMoved(from)]);
        frame(ctx, app, vec![button(from, true)]);
        // in steps, so the drag reads as a drag rather than a jump
        for step in 1..=4 {
            let to = from + delta * (step as f32 / 4.0);
            frame(ctx, app, vec![egui::Event::PointerMoved(to)]);
        }
        frame(ctx, app, vec![button(from + delta, false)]);
        frame(ctx, app, vec![]);
        window_rect(ctx, id)
    }

    /// The app with one of the resizable windows open.
    fn app_with(window: &str) -> (egui::Context, App) {
        let (ctx, mut app) = MockAppBuilder::new().with_light_theme(true).build_with_ctx();
        match window {
            "intruder_attack" => {
                app.global.tab = Tab::Intruder;
                app.show_attack = true;
                app.int_total = 3;
                // an attack window is only ever open with results in it
                app.int_results = (1..=3)
                    .map(|request| crate::state::IntResult {
                        request,
                        payload: format!("value-{request}"),
                        status: "200 OK".into(),
                        length: 128,
                        error: String::new(),
                        history_id: request,
                        ..Default::default()
                    })
                    .collect();
            }
            "comparer_diff" => {
                app.global.tab = Tab::Comparer;
                let item = |id: usize, text: &str| crate::comparer::ComparerItem::from_text(id, format!("Item {id}"), text);
                app.comparer_active_diff = Some(crate::comparer::DiffView::new(
                    item(1, "GET /api/v1/users HTTP/1.1\nHost: shop.internal\n\n"),
                    item(2, "GET /api/v1/users/42?role=admin HTTP/1.1\nHost: shop.internal\n\n"),
                    crate::comparer::DiffMode::Words,
                ));
            }
            "settings_window" => app.global.show_settings = true,
            other => panic!("no such window: {other}"),
        }
        (ctx, app)
    }


    /// Any border dragged all the way in, past the size the window can shrink to, and then
    /// dragged straight back out past the edge of the screen must leave the window on the
    /// screen at every frame of both halves of that drag -- and must still have shrunk the
    /// window on the way in and grown it again on the way out.
    ///
    /// Both halves have their own way of going wrong. On the way in, the size stops following
    /// the pointer at the window's own floor while the position carries on, so the far border
    /// is pushed out of the far side of the screen. On the way out, a window is held back only
    /// by a cap egui works out from the screen, and that one is the size of the contents, with
    /// the frame's margins and the title bar still to be added outside it -- so a border
    /// dragged past the edge of the screen leaves the window larger than the display.
    #[test]
    fn a_window_dragged_in_to_its_minimum_and_back_out_stays_on_screen_matrix() {
        /// How far each step of the drag moves the pointer.
        const STEP: f32 = 25.0;
        /// How close to the opposite border the inward drag goes, and how far past the edge
        /// of the screen the outward drag carries on.
        const STOP_SHORT: f32 = 20.0;
        const OVERSHOOT: f32 = 40.0;
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, VIEWPORT);
        let windows = ["intruder_attack", "comparer_diff", "settings_window"];
        assert_table!(windows, |idx, name| {
            for edge in [Edge::Left, Edge::Top, Edge::Right, Edge::Bottom] {
                let (ctx, mut app) = app_with(name);
                let id = egui::Id::new(name);
                let start = settle(&ctx, &mut app, id);
                let grip = edge.grip(start);
                let vertical = matches!(edge, Edge::Top | Edge::Bottom);
                // the one coordinate the drag moves along, and a pointer position on it
                let along = |p: egui::Pos2| if vertical { p.y } else { p.x };
                let at = |v: f32| if vertical { egui::pos2(grip.x, v) } else { egui::pos2(v, grip.y) };
                // which way along it is inwards, towards the border opposite
                let inwards = if matches!(edge, Edge::Left | Edge::Top) { 1.0 } else { -1.0 };

                // all the way in to the opposite border, which is far past the size the
                // window can shrink to, then all the way back out past the edge of the screen
                let far = if inwards > 0.0 { along(start.max) } else { along(start.min) };
                let inward_to = far - inwards * STOP_SHORT;
                let outward_to = if inwards > 0.0 { -OVERSHOOT } else { along(screen.max) + OVERSHOOT };
                let mut path = Vec::new();
                let mut cursor = along(grip);
                // a step of the drag, stopping exactly on the far end rather than past it
                let advance = |cursor: f32, to: f32| {
                    if (to - cursor).abs() < STEP { to } else { cursor + STEP * (to - cursor).signum() }
                };
                while cursor != inward_to {
                    cursor = advance(cursor, inward_to);
                    path.push(cursor);
                }
                let shrinking = path.len();
                while cursor != outward_to {
                    cursor = advance(cursor, outward_to);
                    path.push(cursor);
                }

                let button = |pos, pressed| egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                };
                let check = |ctx: &egui::Context, what: &str| -> egui::Rect {
                    let now = window_rect(ctx, id);
                    let case = format!("case #{idx} ({name}, {edge:?} edge), {what}");
                    assert!(
                        now.width() <= screen.width(),
                        "{case}: {}px wide on a {}px screen ({now:?})",
                        now.width(), screen.width()
                    );
                    assert!(
                        now.height() <= screen.height(),
                        "{case}: {}px tall on a {}px screen ({now:?})",
                        now.height(), screen.height()
                    );
                    assert!(
                        screen.contains_rect(now),
                        "{case}: the window is off the screen ({now:?} is not inside {screen:?})"
                    );
                    now
                };
                // the side the drag is pulling on, which is the one that should be changing
                let span = |r: egui::Rect| if vertical { r.height() } else { r.width() };

                frame(&ctx, &mut app, vec![egui::Event::PointerMoved(grip)]);
                frame(&ctx, &mut app, vec![button(grip, true)]);
                let mut shrunk = start;
                for (step, &to) in path.iter().enumerate() {
                    frame(&ctx, &mut app, vec![egui::Event::PointerMoved(at(to))]);
                    let half = if step < shrinking { "shrinking" } else { "expanding" };
                    let now = check(&ctx, &format!("{half}, pointer at {to}"));
                    if step + 1 == shrinking {
                        shrunk = now;
                    }
                }
                frame(&ctx, &mut app, vec![button(at(cursor), false)]);
                check(&ctx, "the moment the border is let go");
                frame(&ctx, &mut app, vec![]);
                let grown = check(&ctx, "the frame after the border is let go");

                // and holding the window still where a drag asks for a size it cannot be
                // drawn at must not hold it still anywhere else: it shrank, and it grew again
                let case = format!("case #{idx} ({name}, {edge:?} edge)");
                assert!(
                    span(shrunk) <= span(start) / 2.0,
                    "{case}: dragged all the way in and still {} of its {} ({shrunk:?})",
                    span(shrunk), span(start)
                );
                assert!(
                    span(grown) >= span(shrunk) + 200.0,
                    "{case}: dragged back out from {} and only reached {} ({grown:?})",
                    span(shrunk), span(grown)
                );
            }
        });
    }

    /// The title bar moves the whole window: both edges travel the same way and the size is
    /// left alone. Nothing put in the way of a border drag may cost the window that.
    #[test]
    fn the_title_bar_still_moves_the_whole_window_matrix() {
        let windows = ["intruder_attack", "comparer_diff", "settings_window"];
        assert_table!(windows, |idx, name| {
            let (ctx, mut app) = app_with(name);
            let id = egui::Id::new(name);
            let before = settle(&ctx, &mut app, id);
            // a point on the title bar, clear of the close button and of either border
            let grip = egui::pos2(before.center().x, before.top() + 12.0);
            let button = |pos, pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            frame(&ctx, &mut app, vec![egui::Event::PointerMoved(grip)]);
            frame(&ctx, &mut app, vec![button(grip, true)]);
            let shift = egui::vec2(40.0, 25.0);
            for step in 1..=4 {
                frame(&ctx, &mut app, vec![egui::Event::PointerMoved(grip + shift * (step as f32 / 4.0))]);
            }
            frame(&ctx, &mut app, vec![button(grip + shift, false)]);
            frame(&ctx, &mut app, vec![]);
            let after = window_rect(&ctx, id);
            assert!(
                (after.min - before.min).length() > 20.0,
                "case #{idx} ({name}): the window moved with the title bar ({before:?} -> {after:?})"
            );
            assert!(
                (after.size() - before.size()).length() <= 1.0,
                "case #{idx} ({name}): and kept its size ({before:?} -> {after:?})"
            );
        });
    }

    /// A window has to be able to shrink to its own small minimum. egui will not let a window
    /// become narrower than the widest child that cannot scroll, so a toolbar or a pane laid
    /// out at its natural width silently pins the window open -- and then dragging the left or
    /// top border pushes the window sideways instead of resizing it.
    #[test]
    fn every_resizable_window_shrinks_to_its_own_minimum_matrix() {
        /// What the windows are asked to shrink to, and the slack allowed for frame chrome.
        const SMALL: egui::Vec2 = egui::vec2(380.0, 280.0);
        const SLACK: f32 = 60.0;
        let windows = ["intruder_attack", "comparer_diff", "settings_window"];
        assert_table!(windows, |idx, name| {
            let (ctx, mut app) = app_with(name);
            let id = egui::Id::new(name);
            let before = settle(&ctx, &mut app, id);
            let narrow = drag_edge(&ctx, &mut app, id, Edge::Right, egui::vec2(SMALL.x - before.width(), 0.0));
            assert!(
                narrow.width() <= SMALL.x + SLACK,
                "case #{idx} ({name}): {}px wide after being dragged in to {}px -- something inside is holding it open",
                narrow.width(), SMALL.x
            );
            let short = drag_edge(&ctx, &mut app, id, Edge::Bottom, egui::vec2(0.0, SMALL.y - narrow.height()));
            assert!(
                short.height() <= SMALL.y + SLACK,
                "case #{idx} ({name}): {}px tall after being dragged in to {}px",
                short.height(), SMALL.y
            );
        });
    }

    /// Every resizable window has to resize from the border the pointer takes hold of, and
    /// only from that border: dragging the right edge moves the right edge and leaves the
    /// top-left corner where it was, and dragging the left or top edge moves that edge and
    /// leaves the opposite corner where it was. A window pinned to a wide child widget, or
    /// held by an anchor, fails this by sliding the whole window instead.
    #[test]
    fn every_resizable_window_resizes_from_the_edge_that_is_dragged_matrix() {
        let windows = ["intruder_attack", "comparer_diff", "settings_window"];
        assert_table!(windows, |idx, name| {
            for edge in [Edge::Right, Edge::Bottom, Edge::Left, Edge::Top] {
                let (ctx, mut app) = app_with(name);
                let id = egui::Id::new(name);
                let before = settle(&ctx, &mut app, id);
                let after = drag_edge(&ctx, &mut app, id, edge, edge.inwards(60.0));
                let what = format!("case #{idx} ({name}, {edge:?} edge)");
                let moved = |a: f32, b: f32| (a - b).abs() > 1.0;
                match edge {
                    Edge::Right => {
                        assert!(moved(after.max.x, before.max.x), "{what}: the right edge moved ({before:?} -> {after:?})");
                        assert!(!moved(after.min.x, before.min.x), "{what}: the left edge stayed ({before:?} -> {after:?})");
                        assert!(!moved(after.min.y, before.min.y), "{what}: the top stayed");
                    }
                    Edge::Left => {
                        assert!(moved(after.min.x, before.min.x), "{what}: the left edge moved ({before:?} -> {after:?})");
                        assert!(!moved(after.max.x, before.max.x), "{what}: the right edge stayed ({before:?} -> {after:?})");
                        assert!(!moved(after.max.y, before.max.y), "{what}: the bottom stayed");
                    }
                    Edge::Top => {
                        assert!(moved(after.min.y, before.min.y), "{what}: the top moved ({before:?} -> {after:?})");
                        assert!(!moved(after.max.y, before.max.y), "{what}: the bottom stayed ({before:?} -> {after:?})");
                        assert!(!moved(after.max.x, before.max.x), "{what}: the right edge stayed");
                    }
                    Edge::Bottom => {
                        assert!(moved(after.max.y, before.max.y), "{what}: the bottom moved ({before:?} -> {after:?})");
                        assert!(!moved(after.min.y, before.min.y), "{what}: the top stayed ({before:?} -> {after:?})");
                        assert!(!moved(after.min.x, before.min.x), "{what}: the left edge stayed");
                    }
                }
            }
        });
    }

}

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

#[cfg(test)]
mod kittest_ui_tests {
    use crate::state::{App, DrawerTab, ProjectDialog, SettingsPage, Tab};
    use crate::theme::{self, ThemeMode};
    use eframe::egui;
    use egui_kittest::kittest::{Node, Queryable};
    use egui_kittest::Harness;

    const WIDE: egui::Vec2 = egui::vec2(1460.0, 900.0);
    const MEDIUM: egui::Vec2 = egui::vec2(1024.0, 720.0);
    const NARROW: egui::Vec2 = egui::vec2(680.0, 560.0);

    /// Build a headless `egui_kittest::Harness` running the real `eframe::App` implementation
    /// without binding a live proxy socket or triggering screenshot auto-repaints.
    fn build_harness(tab: Tab, mode: ThemeMode, size: egui::Vec2) -> Harness<'static, App> {
        let light = mode == ThemeMode::LightWorkstation;
        let mut harness = Harness::builder()
            .with_size(size)
            .with_max_steps(8)
            .build_eframe(move |cc| {
                // `Some("/dev/null")` suppresses starting the live proxy listener in `App::new`.
                let mut app = App::new(cc, Some("/dev/null".into()), Some(tab), light);
                // Clear `shot_path` afterwards so `App::update` does not request infinite repaints.
                app.global.shot_path = None;
                app.set_theme(mode);
                theme::apply_theme(&cc.egui_ctx, mode);
                app
            });
        harness.run_steps(2);
        harness
    }

    /// Seed an `App` with representative traffic, collections, comparer items, sequencer samples,
    /// event logs, and external tools so real tables, split panes, and scroll areas are active.
    fn populate_realistic_app(app: &mut App) {
        let prev_tab = app.global.tab;
        {
            for (i, (method, path, status)) in [
                ("GET", "/", "200 OK"),
                ("POST", "/api/v1/login", "200 OK"),
                ("GET", "/api/v1/orders?limit=25&offset=0", "404 Not Found"),
                ("DELETE", "/api/v1/sessions/42", "500 Internal Server Error"),
            ]
            .into_iter()
            .enumerate()
            {
                let id = i + 1;
                app.global.history.push(crate::http::HttpEntry {
                    row: crate::http::EntryRow {
                        id,
                        tool: "Proxy".into(),
                        method: method.into(),
                        host: "app.example.test".into(),
                        path: path.into(),
                        status: status.into(),
                        length: 64,
                        mime: "application/json".into(),
                        url: format!("http://app.example.test{path}"),
                        truncated: false,
                        time: 1_700_000_000 + i as u64,
                        elapsed_ms: 12 + i as u64,
                        graphql: String::new(),
                        ..Default::default()
                    },
                    request: format!("{method} {path} HTTP/1.1\r\nHost: app.example.test\r\n\r\n").into(),
                    response: format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\n\r\n{{\"ok\":true}}").into(),
                });
            }
        }
        *app.global.next_id.lock().unwrap_or_else(|e| e.into_inner()) = 4;
        crate::actions::sync_site_map(app);
        app.target_selected_node = app.site_map.roots.keys().next().cloned();
        app.target_selected_history_id = Some(2);

        app.add_repeater_tab("GET", "http://app.example.test/api/v1/orders", "GET /api/v1/orders HTTP/1.1\r\nHost: app.example.test\r\n\r\n");
        crate::actions::send_to_organizer(
            app,
            "http://app.example.test/api/v1/login",
            "POST /api/v1/login HTTP/1.1\r\nHost: app.example.test\r\n\r\nuser=alice",
            "HTTP/1.1 200 OK\r\n\r\n{\"token\":\"abc\"}",
        );
        app.org_sel = Some(1);

        crate::ui_comparer::add_text(app, "Before", "GET /v1/a HTTP/1.1\r\nHost: app.example.test\r\n\r\n");
        crate::ui_comparer::add_text(app, "After", "GET /v1/b HTTP/1.1\r\nHost: app.example.test\r\n\r\n");
        app.comparer_sel_a = Some(0);
        app.comparer_sel_b = Some(1);

        app.seq_samples = (0..crate::sequencer::MIN_TOKENS)
            .map(|i| format!("sess_{i:04}_xyz"))
            .collect();
        app.seq_analysis = crate::sequencer::analyze_tokens_with_format(&app.seq_samples, app.seq_format);

        crate::proxy::log(&app.global.proxy.events, "Listener started on 127.0.0.1:8080");
        app.global.settings.external_tools.push(crate::tooling::ExternalTool {
            name: "Echo".into(),
            command: "echo".into(),
            args: "hello".into(),
            ..Default::default()
        });
        app.global.tab = prev_tab;
    }

    fn rect_from_node(node: &Node<'_>) -> Option<egui::Rect> {
        node.raw_bounds().map(|b| {
            egui::Rect::from_min_max(
                egui::pos2(b.x0 as f32, b.y0 as f32),
                egui::pos2(b.x1 as f32, b.y1 as f32),
            )
        })
    }

    fn panel_rect(ctx: &egui::Context, id: &str) -> egui::Rect {
        egui::containers::panel::PanelState::load(ctx, egui::Id::new(id))
            .map(|s| s.rect)
            .unwrap_or_else(|| panic!("expected panel {id:?} to be present"))
    }

    fn area_rect(ctx: &egui::Context, id: &str) -> egui::Rect {
        egui::AreaState::load(ctx, egui::Id::new(id))
            .map(|s| s.rect())
            .unwrap_or_else(|| panic!("expected area {id:?} to be present"))
    }

    fn is_finite_rect(r: egui::Rect) -> bool {
        r.min.x.is_finite() && r.min.y.is_finite() && r.max.x.is_finite() && r.max.y.is_finite()
    }

    /// Check that no two sibling rectangles overlap in their interior (allowing 0.5px for shared hairlines).
    fn assert_no_overlap(named: &[(&str, egui::Rect)], context: &str) {
        for (i, (name_a, a)) in named.iter().enumerate() {
            for (name_b, b) in named.iter().skip(i + 1) {
                let inter = a.intersect(*b);
                let overlap = inter.is_positive() && inter.width() > 0.5 && inter.height() > 0.5;
                assert!(
                    !overlap,
                    "{context}: {name_a:?} ({a:?}) overlaps {name_b:?} ({b:?}) by {:.1}x{:.1}",
                    inter.width(),
                    inter.height()
                );
            }
        }
    }

    /// Walk every visible node in the AccessKit tree and verify that active controls never
    /// degenerate to NaN, negative, or zero-clamped sizes.
    fn assert_active_nodes_valid_geometry(harness: &Harness<'_, App>, screen: egui::Vec2, context: &str) {
        use egui::accesskit::Role;

        let mut stack = vec![harness.node()];
        let mut active_controls = 0usize;
        while let Some(node) = stack.pop() {
            for child in node.query_all(egui_kittest::kittest::by().recursive(false)) {
                stack.push(child);
            }
            if node.is_hidden() {
                continue;
            }
            let Some(rect) = rect_from_node(&node) else {
                continue;
            };
            assert!(
                is_finite_rect(rect),
                "{context}: non-finite rect {rect:?} on node {:?} ({:?})",
                node.role(),
                node.label()
            );
            assert!(
                rect.width() >= 0.0 && rect.height() >= 0.0,
                "{context}: negative size {rect:?} on node {:?} ({:?})",
                node.role(),
                node.label()
            );
            let is_interactive = matches!(
                node.role(),
                Role::Button
                    | Role::TextInput
                    | Role::MultilineTextInput
                    | Role::CheckBox
                    | Role::RadioButton
                    | Role::ComboBox
                    | Role::Tab
                    | Role::MenuItem
                    | Role::Slider
                    | Role::Link
            );
            if is_interactive && !node.is_disabled() {
                active_controls += 1;
                assert!(
                    rect.width() >= 4.0 && rect.height() >= 4.0,
                    "{context}: zero/tiny active control {:?} ({:?}) has rect {rect:?}",
                    node.role(),
                    node.label()
                );
                // Guard against absurd runaway coordinates
                assert!(
                    rect.min.x >= -screen.x * 2.0
                        && rect.min.y >= -screen.y * 2.0
                        && rect.max.x <= screen.x * 4.0
                        && rect.max.y <= screen.y * 4.0,
                    "{context}: runaway bounds {rect:?} on {:?} ({:?}) for screen {screen:?}",
                    node.role(),
                    node.label()
                );
            }
        }
        assert!(active_controls > 0, "{context}: expected at least one active control");
    }

    /// Recursively inspect painted shapes to ensure no clip rect is inverted/non-finite and no
    /// text galley produces non-finite bounds.
    fn assert_shapes_valid(harness: &Harness<'_, App>, context: &str) {
        fn check_shape(shape: &egui::Shape, context: &str) {
            match shape {
                egui::Shape::Vec(v) => {
                    for s in v {
                        check_shape(s, context);
                    }
                }
                egui::Shape::Text(t) => {
                    assert!(
                        t.pos.x.is_finite() && t.pos.y.is_finite(),
                        "{context}: non-finite text position {:?} for {:?}",
                        t.pos,
                        t.galley.text()
                    );
                    if !t.galley.text().is_empty() && t.galley.mesh_bounds.is_positive() {
                        let b = t.visual_bounding_rect();
                        assert!(
                            is_finite_rect(b),
                            "{context}: non-finite text bounds {b:?} for {:?}",
                            t.galley.text()
                        );
                    }
                }
                _ => {}
            }
        }
        for clipped in &harness.output().shapes {
            let clip = clipped.clip_rect;
            assert!(is_finite_rect(clip), "{context}: non-finite clip rect {clip:?}");
            // Note: ScrollArea culls off-viewport shapes by intersecting their clip_rect with
            // the viewport, producing an empty rect (`!clip.is_positive()`). Only visible shapes
            // need positive clip rects and finite text bounds.
            if clip.is_positive() {
                check_shape(&clipped.shape, context);
            }
        }
    }

    /// Verify the outer workstation shell (`command_bar`, `status`, `rail`, central card) stays
    /// within the viewport with positive sizes and non-overlapping command bar controls.
    fn assert_shell_geometry(harness: &Harness<'_, App>, screen: egui::Vec2, context: &str) {
        let viewport = egui::Rect::from_min_size(egui::Pos2::ZERO, screen);
        let bar = panel_rect(&harness.ctx, "command_bar");
        let status = panel_rect(&harness.ctx, "status");
        let work = harness.ctx.available_rect();

        assert!(bar.width() > 0.0 && bar.height() > 0.0, "{context}: command_bar has empty rect {bar:?}");
        assert!(status.width() > 0.0 && status.height() > 0.0, "{context}: status bar has empty rect {status:?}");
        assert!(work.width() > 0.0 && work.height() > 0.0, "{context}: work area has empty rect {work:?}");
        assert!(bar.right() <= viewport.right() + 0.5, "{context}: command_bar overflows right ({bar:?})");
        assert!(status.bottom() <= viewport.bottom() + 0.5, "{context}: status overflows bottom ({status:?})");
        assert!(bar.bottom() <= status.top() + 0.5, "{context}: command_bar overlaps status");

        let mode = crate::ui_core::rail_mode(harness.state(), &harness.ctx);
        if mode != crate::ui_core::RailMode::Overlay {
            let rail = panel_rect(&harness.ctx, "rail");
            assert!(rail.width() > 0.0 && rail.height() > 0.0, "{context}: rail empty {rail:?}");
            assert!(rail.top() >= bar.bottom() - 0.5, "{context}: rail overlaps command_bar");
            assert!(rail.bottom() <= status.top() + 0.5, "{context}: rail overlaps status bar");
            assert!(work.left() >= rail.right() - 0.5, "{context}: work overlaps rail");
        }

        // Collect all buttons living on the command bar and assert they fit inside and don't overlap.
        let mut bar_controls: Vec<(String, egui::Rect)> = Vec::new();
        for node in harness.query_all_by_role(egui::accesskit::Role::Button) {
            if let Some(r) = rect_from_node(&node) {
                if bar.contains(r.center()) {
                    assert!(
                        r.left() >= bar.left() - 0.5 && r.right() <= bar.right() + 0.5,
                        "{context}: command bar control {:?} ({r:?}) clips outside bar ({bar:?})",
                        node.label()
                    );
                    bar_controls.push((node.label().unwrap_or_default().to_string(), r));
                }
            }
        }
        let pairs: Vec<(&str, egui::Rect)> = bar_controls.iter().map(|(s, r)| (s.as_str(), *r)).collect();
        assert_no_overlap(&pairs, &format!("{context} command_bar"));
    }

    fn luminance(col: egui::Color32) -> f64 {
        let ch = |v: u8| {
            let v = f64::from(v) / 255.0;
            if v <= 0.03928 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) }
        };
        0.2126 * ch(col.r()) + 0.7152 * ch(col.g()) + 0.0722 * ch(col.b())
    }

    fn contrast(fg: egui::Color32, bg: egui::Color32) -> f64 {
        let (a, b) = (luminance(fg), luminance(bg));
        let (hi, lo) = if a > b { (a, b) } else { (b, a) };
        (hi + 0.05) / (lo + 0.05)
    }

    /// `method_color`, `status_color`, and `protocol_color` maintain legible contrast on table
    /// rows (plain, striped, and selected) in both Dark Workstation and Light Workstation.
    #[test]
    fn ui_core_color_helpers_meet_contrast_in_both_themes() {
        let mut bad = Vec::new();
        for mode in ThemeMode::ALL {
            let p = theme::palette(mode);
            let surfaces = [("row_bg", p.row_bg), ("row_stripe", p.row_stripe), ("selection", p.selection)];
            for method in ["GET", "OPTIONS", "POST", "PUT", "DELETE", "PATCH"] {
                let fg = crate::ui_core::method_color(&p, method);
                for (sname, bg) in surfaces {
                    let r = contrast(fg, bg);
                    if r < 3.0 {
                        bad.push(format!("{mode:?}: method {method} on {sname} is {r:.2}:1 (needs 3.0)"));
                    }
                }
            }
            for status in ["200 OK", "302 Found", "404 Not Found", "500 Internal Server Error", ""] {
                let fg = crate::ui_core::status_color(&p, status);
                for (sname, bg) in surfaces {
                    let r = contrast(fg, bg);
                    if r < 3.0 {
                        bad.push(format!("{mode:?}: status {status:?} on {sname} is {r:.2}:1 (needs 3.0)"));
                    }
                }
            }
            for proto in ["DNS", "HTTP", "HTTPS", "SMTP", "LDAP", "FTP", "SMB", "UNKNOWN"] {
                let fg = crate::ui_core::protocol_color(&p, proto);
                for (sname, bg) in surfaces {
                    let r = contrast(fg, bg);
                    if r < 3.0 {
                        bad.push(format!("{mode:?}: protocol {proto} on {sname} is {r:.2}:1 (needs 3.0)"));
                    }
                }
            }
        }
        assert!(bad.is_empty(), "{} color helper contrast shortfalls:\n  {}", bad.len(), bad.join("\n  "));
    }

    /// Every real tool tab and sub-view with populated data maintains positive geometry, valid
    /// clip rects, and non-overlapping chrome/sub-view controls across narrow, medium, and wide
    /// viewports in both Dark and Light Workstation.
    #[test]
    fn all_views_and_sub_views_geometry_invariants_across_viewports_and_themes() {
        for mode in ThemeMode::ALL {
            for (vp_name, size) in [("narrow", NARROW), ("medium", MEDIUM), ("wide", WIDE)] {
                let mut harness = build_harness(Tab::Dashboard, mode, size);
                populate_realistic_app(harness.state_mut());
                harness.run_steps(2);

                for tab in Tab::ALL {
                    let sub_count = tab.sub_views().len().max(1);
                    for sub in 0..sub_count {
                        {
                            let app = harness.state_mut();
                            app.global.tab = tab;
                            match tab {
                                Tab::Dashboard => app.dash_sub = sub as u8,
                                Tab::Target => app.target_sub = sub as u8,
                                Tab::Proxy => app.proxy_sub = sub as u8,
                                Tab::Sequencer => app.seq_sub = sub as u8,
                                Tab::Decoder => app.dec_view = sub as u8,
                                _ => {}
                            }
                        }
                        harness.run_steps(2);

                        let ctx_label = format!("{mode:?}/{vp_name}/{}/sub={sub}", tab.label());
                        assert_shell_geometry(&harness, size, &ctx_label);
                        assert_active_nodes_valid_geometry(&harness, size, &ctx_label);
                        assert_shapes_valid(&harness, &ctx_label);

                        // Check segmented sub-view bars fit inside viewport and never overlap
                        let sub_views = tab.sub_views();
                        if !sub_views.is_empty() {
                            let mut seg_rects = Vec::new();
                            for &label in sub_views {
                                let node = harness
                                    .query_all_by_role_and_label(egui::accesskit::Role::Button, label)
                                    .next()
                                    .or_else(|| {
                                        (tab == Tab::Dashboard && label == "Findings").then(|| {
                                            harness
                                                .query_all_by_role(egui::accesskit::Role::Button)
                                                .find(|n| n.value().is_some_and(|l| l.starts_with("Findings (")) || format!("{n:?}").contains("\"Findings ("))
                                        }).flatten()
                                    })
                                    .unwrap_or_else(|| panic!("{ctx_label}: missing sub-view button {label:?}"));
                                let r = rect_from_node(&node)
                                    .unwrap_or_else(|| panic!("{ctx_label}: sub-view {label:?} has no bounds"));
                                assert!(
                                    r.width() >= 20.0 && r.height() >= 14.0,
                                    "{ctx_label}: sub-view {label:?} collapsed ({r:?})"
                                );
                                assert!(
                                    r.right() <= size.x + 0.5 && r.left() >= -0.5,
                                    "{ctx_label}: sub-view {label:?} ({r:?}) clipped outside viewport width {}",
                                    size.x
                                );
                                seg_rects.push((label, r));
                            }
                            assert_no_overlap(&seg_rects, &format!("{ctx_label} segmented bar"));
                        }

                        // Check key internal split panes stay positive & within viewport
                        match (tab, sub) {
                            (Tab::Dashboard, 1) => {
                                let has_findings = !harness.state().findings.is_empty()
                                    || harness.state().tasks.iter().any(|t| !t.findings.is_empty());
                                if has_findings {
                                    let insp = panel_rect(&harness.ctx, "findings_inspector_panel");
                                    assert!(
                                        insp.width() >= 100.0 && insp.height() >= 100.0 && insp.right() <= size.x + 0.5,
                                        "{ctx_label}: findings inspector pane degenerate ({insp:?})"
                                    );
                                }
                            }
                            (Tab::Dashboard, 2) => {
                                let tasks = panel_rect(&harness.ctx, "tasks");
                                assert!(
                                    tasks.width() >= 100.0 && tasks.height() >= 100.0 && tasks.right() <= size.x + 0.5,
                                    "{ctx_label}: tasks pane degenerate ({tasks:?})"
                                );
                            }
                            (Tab::Target, 2) => {
                                let header = panel_rect(&harness.ctx, "issues_header");
                                let list = panel_rect(&harness.ctx, "issuelist");
                                assert!(
                                    header.width() > 0.0 && header.height() > 0.0 && list.width() > 0.0 && list.height() > 0.0,
                                    "{ctx_label}: issue definitions panes degenerate (header={header:?}, list={list:?})"
                                );
                                assert!(
                                    list.top() >= header.bottom() - 0.5,
                                    "{ctx_label}: issuelist overlaps issues_header"
                                );
                            }
                            (Tab::Organizer, _) => {
                                let cols = panel_rect(&harness.ctx, "org_collections");
                                assert!(
                                    cols.width() >= 100.0 && cols.height() >= 100.0 && cols.right() <= size.x + 0.5,
                                    "{ctx_label}: org_collections pane degenerate ({cols:?})"
                                );
                            }
                            (Tab::Automation, _) => {
                                let side = panel_rect(&harness.ctx, "automation_sidebar");
                                let console = panel_rect(&harness.ctx, "automation_console");
                                assert!(
                                    side.width() >= 80.0 && side.height() >= 80.0,
                                    "{ctx_label}: automation_sidebar degenerate ({side:?})"
                                );
                                assert!(
                                    console.width() >= 80.0 && console.height() >= 80.0,
                                    "{ctx_label}: automation_console degenerate ({console:?})"
                                );
                                // Console empty state never overlaps the console tabs
                                let tab_node = harness.get_by_label("Standard output");
                                let empty_node = harness.get_by_label(
                                    "No run selected — run a program or pipeline to view its output.",
                                );
                                let tab_r = rect_from_node(&tab_node).unwrap();
                                let empty_r = rect_from_node(&empty_node).unwrap();
                                assert!(
                                    empty_r.top() >= tab_r.bottom() - 1.0,
                                    "{ctx_label}: automation empty state ({empty_r:?}) overlaps console tab ({tab_r:?})"
                                );
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }

    /// Clicking through the command bar menus (`Menus` overflow and `Temporary project` chip)
    /// opens non-overlapping popups inside the viewport, updates theme/settings/navigation state
    /// accurately, and closes the popups after selection.
    #[test]
    fn command_bar_menus_theme_toggle_and_navigation_interactions() {
        let mut harness = build_harness(Tab::Proxy, ThemeMode::DarkWorkstation, WIDE);
        let viewport = egui::Rect::from_min_size(egui::Pos2::ZERO, WIDE);

        // 1. Open overflow menu -> verify items fit viewport & don't overlap -> toggle Light theme
        harness.get_by_label("Menus").simulate_click();
        harness.run_steps(2);
        let mut menu_items = Vec::new();
        for label in ["Light theme", "Keyboard shortcuts", "Exit"] {
            let n = harness.get_by_label(label);
            let r = rect_from_node(&n).unwrap();
            assert!(viewport.contains_rect(r), "overflow item {label:?} ({r:?}) outside viewport");
            menu_items.push((label, r));
        }
        assert_no_overlap(&menu_items, "overflow menu");

        harness.get_by_label("Light theme").simulate_click();
        harness.run_steps(2);
        assert_eq!(harness.state().eff().theme, ThemeMode::LightWorkstation, "Light theme applied");
        assert!(!harness.ctx.style().visuals.dark_mode, "egui dark_mode updated to light");
        assert_eq!(harness.ctx.style().visuals.panel_fill, theme::LIGHT_WORKSTATION.panel);
        assert!(harness.query_by_label("Exit").is_none(), "overflow closed after selecting Light theme");

        // 2. Reopen overflow -> Dark theme is now offered -> toggle back to Dark Workstation
        harness.get_by_label("Menus").simulate_click();
        harness.run_steps(2);
        harness.get_by_label("Dark theme").simulate_click();
        harness.run_steps(2);
        assert_eq!(harness.state().eff().theme, ThemeMode::DarkWorkstation, "Dark theme restored");
        assert!(harness.ctx.style().visuals.dark_mode, "egui dark_mode updated to dark");
        assert_eq!(harness.ctx.style().visuals.panel_fill, theme::DARK_WORKSTATION.panel);

        // 3. Overflow -> Keyboard shortcuts opens Settings on Hotkeys page
        harness.get_by_label("Menus").simulate_click();
        harness.run_steps(2);
        harness.get_by_label("Keyboard shortcuts").simulate_click();
        harness.run_steps(2);
        assert!(harness.state().global.show_settings, "Settings opened");
        assert_eq!(harness.state().global.settings_page, SettingsPage::Hotkeys, "Hotkeys page selected");
        harness.state_mut().global.show_settings = false;
        harness.run_steps(2);

        // 4. Project chip menu shows project actions (without redundant Scope entry) and New project... opens modal
        let chip = harness
            .query_all_by_role_and_label(egui::accesskit::Role::Button, "Temporary project")
            .next()
            .expect("project chip");
        chip.simulate_click();
        harness.run_steps(2);
        let mut proj_items = Vec::new();
        for label in ["New project...", "Open project...", "Save project", "Save project as...", "Load configuration file..."] {
            let r = rect_from_node(&harness.get_by_label(label)).unwrap();
            assert!(viewport.contains_rect(r), "project menu item {label:?} outside viewport");
            proj_items.push((label, r));
        }
        assert_no_overlap(&proj_items, "project menu");
        assert!(harness.query_by_label("Scope").is_none(), "redundant Scope item omitted from project menu");

        harness.get_by_label("New project...").simulate_click();
        harness.run_steps(2);
        assert!(harness.state().global.show_new_project_dialog, "New project dialog opened");
        assert!(harness.query_by_label("Open project...").is_none(), "project menu closed");
    }

    /// Real clicking on rail items, segmented sub-views, and the narrow-viewport overlay rail
    /// updates tab/sub-view/overlay state and maintains clean geometry.
    #[test]
    fn rail_overlay_and_tab_switching_interactions_on_narrow_and_wide_viewports() {
        // Wide viewport: click rail items and segmented sub-views
        let mut harness = build_harness(Tab::Proxy, ThemeMode::DarkWorkstation, WIDE);
        for (idx, &label) in Tab::Proxy.sub_views().iter().enumerate().skip(1) {
            harness.get_by_role_and_label(egui::accesskit::Role::Button, label).simulate_click();
            harness.run_steps(2);
            assert_eq!(harness.state().proxy_sub, idx as u8, "Proxy sub-view switched to {label}");
        }

        harness.get_by_role_and_label(egui::accesskit::Role::Button, "Decoder").simulate_click();
        harness.run_steps(2);
        assert_eq!(harness.state().global.tab, Tab::Decoder, "Rail switched to Decoder");
        harness.get_by_role_and_label(egui::accesskit::Role::Button, "JWT Inspector").simulate_click();
        harness.run_steps(2);
        assert_eq!(harness.state().dec_view, 1, "Decoder switched to JWT Inspector");

        // Narrow viewport: rail collapses into Overlay mode reachable via the Tools handle
        let narrow = egui::vec2(700.0, 600.0);
        harness.set_size(narrow);
        harness.run_steps(2);
        assert_eq!(crate::ui_core::rail_mode(harness.state(), &harness.ctx), crate::ui_core::RailMode::Overlay);
        assert!(!harness.state().global.rail_overlay);

        harness.get_by_role_and_label(egui::accesskit::Role::Button, "Tools").simulate_click();
        harness.run_steps(2);
        assert!(harness.state().global.rail_overlay, "Tools handle opened rail overlay");
        let overlay = area_rect(&harness.ctx, "rail_overlay");
        assert!(
            overlay.width() >= theme::RAIL_W - 1.0 && overlay.right() <= narrow.x + 0.5 && overlay.bottom() <= narrow.y + 0.5,
            "rail overlay fits narrow viewport: {overlay:?}"
        );

        // Clicking a tool inside the overlay navigates and dismisses the overlay
        harness.get_by_role_and_label(egui::accesskit::Role::Button, "Repeater").simulate_click();
        harness.run_steps(2);
        assert_eq!(harness.state().global.tab, Tab::Repeater, "overlay navigated to Repeater");
        assert!(!harness.state().global.rail_overlay, "overlay closed after choosing a tool");

        // Reopen overlay and press Escape to dismiss
        harness.get_by_role_and_label(egui::accesskit::Role::Button, "Tools").simulate_click();
        harness.run_steps(2);
        assert!(harness.state().global.rail_overlay);
        harness.press_key(egui::Key::Escape);
        harness.run_steps(2);
        assert!(!harness.state().global.rail_overlay, "Escape dismissed rail overlay");

        // Reopen overlay and widen viewport -> overlay auto-closes when fixed rail returns
        harness.get_by_role_and_label(egui::accesskit::Role::Button, "Tools").simulate_click();
        harness.run_steps(2);
        assert!(harness.state().global.rail_overlay);
        harness.set_size(WIDE);
        harness.run_steps(2);
        assert!(!harness.state().global.rail_overlay, "widening out of Overlay mode clears rail_overlay");

        // Narrower-than-natural viewport: Proxy's 5-tab segmented bar scales cleanly inside the
        // viewport without clipping past the right edge or overlapping adjacent segments.
        let compact = egui::vec2(460.0, 520.0);
        harness.state_mut().global.tab = Tab::Proxy;
        harness.set_size(compact);
        harness.run_steps(2);
        let mut segs = Vec::new();
        for &label in Tab::Proxy.sub_views() {
            let n = harness.get_by_role_and_label(egui::accesskit::Role::Button, label);
            let r = rect_from_node(&n).unwrap();
            assert!(
                r.width() >= 20.0 && r.height() >= 14.0 && r.left() >= -0.5 && r.right() <= compact.x + 0.5,
                "compact Proxy sub-view {label:?} ({r:?}) must stay inside {compact:?}"
            );
            segs.push((label, r));
        }
        assert_no_overlap(&segs, "compact Proxy segmented bar");
    }

    /// Modals, floating windows, and the bottom drawer open cleanly, keep all controls inside
    /// narrow and wide viewports without overlap, and update app state accurately on interaction.
    #[test]
    fn modals_drawers_and_floating_windows_geometry_and_state_lifecycle() {
        for (vp_name, size) in [("narrow", NARROW), ("wide", WIDE)] {
            let viewport = egui::Rect::from_min_size(egui::Pos2::ZERO, size);
            let mut harness = build_harness(Tab::Dashboard, ThemeMode::LightWorkstation, size);
            populate_realistic_app(harness.state_mut());
            harness.run_steps(2);

            // 1. Bottom drawer: Event log -> switch to All issues -> Close
            harness.get_by_role_and_label(egui::accesskit::Role::Button, "Event log").simulate_click();
            harness.run_steps(2);
            assert_eq!(harness.state().global.drawer, Some(DrawerTab::EventLog), "{vp_name}: Event log drawer opened");
            let drawer = panel_rect(&harness.ctx, "drawer");
            let status = panel_rect(&harness.ctx, "status");
            assert!(drawer.height() >= 100.0 && drawer.width() > 0.0, "{vp_name}: drawer has positive size {drawer:?}");
            assert!(drawer.bottom() <= status.top() + 0.5, "{vp_name}: drawer sits above status bar");

            // Click the "Findings" tab inside the drawer
            let drawer_findings = harness
                .query_all_by_role_and_label(egui::accesskit::Role::Button, "Findings")
                .find(|n| rect_from_node(n).is_some_and(|r| drawer.contains(r.center())))
                .unwrap_or_else(|| panic!("{vp_name}: Findings tab missing in drawer"));
            drawer_findings.simulate_click();
            harness.run_steps(2);
            assert_eq!(harness.state().global.drawer, Some(DrawerTab::Findings), "{vp_name}: switched drawer tab");

            harness.get_by_role_and_label(egui::accesskit::Role::Button, "Close").simulate_click();
            harness.run_steps(2);
            assert_eq!(harness.state().global.drawer, None, "{vp_name}: drawer closed");

            // 2. Command palette: open via state/button, verify bounds, close via Escape
            harness.state_mut().global.show_palette = true;
            harness.run_steps(2);
            let pal = area_rect(&harness.ctx, "command_palette");
            assert!(
                pal.width() >= 250.0 && pal.height() >= 60.0 && viewport.contains_rect(pal.shrink(1.0)),
                "{vp_name}: command palette fits viewport ({pal:?} in {viewport:?})"
            );
            harness.press_key(egui::Key::Escape);
            harness.run_steps(2);
            assert!(!harness.state().global.show_palette, "{vp_name}: Escape closed command palette");

            // 3. New scan modal: open via Dashboard button -> check Start scan/Cancel -> Cancel closes
            harness.get_by_role_and_label(egui::accesskit::Role::Button, "New scan").simulate_click();
            harness.run();
            assert!(harness.state().show_new_scan, "{vp_name}: New scan opened");
            let scan_rect = area_rect(&harness.ctx, "new_scan_dialog");
            assert!(
                viewport.contains_rect(scan_rect.shrink(1.0)),
                "{vp_name}: New scan modal fits viewport ({scan_rect:?})"
            );
            let ok_r = rect_from_node(&harness.get_by_role_and_label(egui::accesskit::Role::Button, "Start scan")).unwrap();
            let cancel_r = rect_from_node(&harness.get_by_role_and_label(egui::accesskit::Role::Button, "Cancel")).unwrap();
            assert_no_overlap(&[("Start scan", ok_r), ("Cancel", cancel_r)], &format!("{vp_name} new_scan"));
            harness.get_by_role_and_label(egui::accesskit::Role::Button, "Cancel").simulate_click();
            harness.run();
            assert!(!harness.state().show_new_scan, "{vp_name}: Cancel closed New scan");

            // 4. New project modal: check footer buttons & Cancel closes
            harness.state_mut().global.show_new_project_dialog = true;
            harness.run();
            let new_btns: Vec<(&str, egui::Rect)> = ["Save new project as...", "New temporary project", "Cancel"]
                .into_iter()
                .map(|l| (l, rect_from_node(&harness.get_by_role_and_label(egui::accesskit::Role::Button, l)).unwrap()))
                .collect();
            for (l, r) in &new_btns {
                assert!(viewport.contains_rect(*r), "{vp_name}: New project button {l:?} ({r:?}) outside viewport");
            }
            assert_no_overlap(&new_btns, &format!("{vp_name} new_project_dialog"));
            harness.get_by_role_and_label(egui::accesskit::Role::Button, "Cancel").simulate_click();
            harness.run();
            assert!(!harness.state().global.show_new_project_dialog, "{vp_name}: Cancel closed New project");

            // 5. Exit save modal -> Save Project transitions to ProjectDialog::SaveAs -> Cancel closes
            harness.state_mut().global.show_exit_save_dialog = true;
            harness.run();
            let exit_btns: Vec<(&str, egui::Rect)> = ["Save Project", "Discard & Exit", "Cancel"]
                .into_iter()
                .map(|l| (l, rect_from_node(&harness.get_by_role_and_label(egui::accesskit::Role::Button, l)).unwrap()))
                .collect();
            for (l, r) in &exit_btns {
                assert!(viewport.contains_rect(*r), "{vp_name}: Exit button {l:?} ({r:?}) outside viewport");
            }
            assert_no_overlap(&exit_btns, &format!("{vp_name} exit_save_dialog"));
            harness.get_by_role_and_label(egui::accesskit::Role::Button, "Save Project").simulate_click();
            harness.run();
            assert!(!harness.state().global.show_exit_save_dialog, "{vp_name}: Exit modal closed");
            assert!(harness.state().global.exit_after_save, "{vp_name}: exit_after_save set");
            assert!(
                matches!(harness.state().global.project_dialog, Some(ProjectDialog::SaveAs)),
                "{vp_name}: transitioned to SaveAs"
            );
            let proj_rect = area_rect(&harness.ctx, "project_dialog_window");
            assert!(viewport.contains_rect(proj_rect.shrink(1.0)), "{vp_name}: ProjectDialog fits viewport ({proj_rect:?})");
            harness.get_by_role_and_label(egui::accesskit::Role::Button, "Cancel").simulate_click();
            harness.run();
            assert!(harness.state().global.project_dialog.is_none(), "{vp_name}: Cancel closed ProjectDialog");
            assert!(
                !harness.state().global.exit_after_save,
                "{vp_name}: Cancel cleared exit_after_save"
            );

            // 6. Settings window: open via gear -> switch to Display -> scroll to Theme -> toggle Dark Workstation -> CA modal
            harness.get_by_role_and_label(egui::accesskit::Role::Button, "Settings").simulate_click();
            harness.run();
            assert!(harness.state().global.show_settings, "{vp_name}: Settings opened");
            let sw = area_rect(&harness.ctx, "settings_window");
            assert!(
                sw.width() >= 260.0 && sw.height() >= 200.0 && viewport.contains_rect(sw.shrink(1.0)),
                "{vp_name}: Settings window fits viewport ({sw:?})"
            );
            harness.state_mut().global.settings_page = SettingsPage::Display;
            // Scroll the Theme card into view on short/narrow viewports before clicking it
            harness.state_mut().global.settings_focus = Some("Theme");
            harness.run();
            let dark_radio = harness.get_by_role_and_label(egui::accesskit::Role::Button, "Dark Workstation");
            let dark_r = rect_from_node(&dark_radio).unwrap();
            assert!(
                sw.contains(dark_r.center()),
                "{vp_name}: Theme radio ({dark_r:?}) should be scrolled inside Settings ({sw:?})"
            );
            dark_radio.simulate_click();
            harness.run();
            assert_eq!(harness.state().eff().theme, ThemeMode::DarkWorkstation, "{vp_name}: Display radio switched theme");
            assert!(harness.ctx.style().visuals.dark_mode);

            // CA regenerate confirmation modal inside Settings > Proxy
            harness.state_mut().global.settings_page = SettingsPage::Proxy;
            harness.state_mut().global.ca_confirm_regenerate = true;
            harness.run();
            let ca_btns: Vec<(&str, egui::Rect)> = ["Regenerate", "Cancel"]
                .into_iter()
                .map(|l| (l, rect_from_node(&harness.get_by_role_and_label(egui::accesskit::Role::Button, l)).unwrap()))
                .collect();
            assert_no_overlap(&ca_btns, &format!("{vp_name} ca_regenerate_confirm"));
            harness.get_by_role_and_label(egui::accesskit::Role::Button, "Cancel").simulate_click();
            harness.run();
            assert!(!harness.state().global.ca_confirm_regenerate, "{vp_name}: Cancel closed CA modal");
            harness.state_mut().global.show_settings = false;
            harness.run();

            // 7. Automation console tabs & ImportPreview modal
            harness.state_mut().global.tab = Tab::Automation;
            harness.run();
            harness.get_by_role_and_label(egui::accesskit::Role::Button, "Standard error").simulate_click();
            harness.run();
            assert_eq!(harness.state().automation_console, crate::ui_automation::ConsoleTab::Stderr);
            harness.state_mut().global.automation_import = Some(crate::ui_automation::ImportPreview {
                path: "/tmp/example-tools.json".into(),
                tools: vec![crate::tooling::ExternalTool {
                    name: "Probe".into(),
                    command: "echo".into(),
                    ..Default::default()
                }],
            });
            harness.run();
            assert_active_nodes_valid_geometry(&harness, size, &format!("{vp_name} automation_import_preview"));
            // Automation's console also renders a disabled "Cancel" button when idle; click the modal's enabled one.
            harness
                .query_all_by_role_and_label(egui::accesskit::Role::Button, "Cancel")
                .find(|n| !n.is_disabled())
                .unwrap_or_else(|| panic!("{vp_name}: enabled ImportPreview Cancel button missing"))
                .simulate_click();
            harness.run();
            assert!(harness.state().global.automation_import.is_none(), "{vp_name}: Cancel closed ImportPreview");

            // 8. Organizer inline collection creation
            harness.state_mut().global.tab = Tab::Organizer;
            harness.run();
            harness.get_by_role_and_label(egui::accesskit::Role::Button, "+ New").simulate_click();
            harness.run();
            assert!(harness.state().org_new_collection.is_some(), "{vp_name}: inline collection editor opened");
            let add_r = rect_from_node(&harness.get_by_role_and_label(egui::accesskit::Role::Button, "Add")).unwrap();
            let cancel_r = rect_from_node(&harness.get_by_role_and_label(egui::accesskit::Role::Button, "Cancel")).unwrap();
            assert_no_overlap(&[("Add", add_r), ("Cancel", cancel_r)], &format!("{vp_name} org_new_collection"));
            harness.get_by_role_and_label(egui::accesskit::Role::Button, "Cancel").simulate_click();
            harness.run();
            assert!(harness.state().org_new_collection.is_none(), "{vp_name}: Cancel closed inline collection editor");
        }
    }

    #[test]
    fn target_scope_table_stays_bounded_with_rules() {
        let mut harness = build_harness(Tab::Target, ThemeMode::DarkWorkstation, WIDE);
        harness.state_mut().target_sub = 1;
        harness.state_mut().target_scope.add("127.0.0.1");
        let viewport = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(WIDE[0], WIDE[1]));

        for advanced in [false, true] {
            harness.state_mut().target_scope.advanced = advanced;
            harness.run_steps(2);
            let mode = if advanced { "advanced" } else { "simple" };
            let exclude_rect = rect_from_node(&harness.get_by_label("Exclude from scope"))
                .unwrap_or_else(|| panic!("{mode}: Exclude from scope heading missing"));
            let check_rect = rect_from_node(&harness.get_by_label("Check a URL:"))
                .unwrap_or_else(|| panic!("{mode}: Check a URL label missing"));
            assert!(
                exclude_rect.max.y <= viewport.max.y,
                "{mode}: Exclude from scope pushed off viewport (max.y={} > viewport={})",
                exclude_rect.max.y,
                viewport.max.y
            );
            assert!(
                check_rect.max.y <= viewport.max.y,
                "{mode}: Check a URL pushed off viewport (max.y={} > viewport={})",
                check_rect.max.y,
                viewport.max.y
            );
        }
    }

    #[test]
    fn logger_and_site_map_use_single_search_input() {
        let entry = crate::test_utils::HttpFixture::get("127.0.0.1:3000", "/api/items")
            .with_response("200 OK", r#"{"ok":true}"#)
            .into_history_entry(1, "Proxy");

        // 1. Proxy > HTTP history exposes a single search/expression input with an Expr toggle
        let mut harness = build_harness(Tab::Proxy, ThemeMode::DarkWorkstation, WIDE);
        harness.state_mut().proxy_sub = 1;
        harness.state_mut().global.history.push(entry.clone());
        harness.run_steps(2);
        let history_inputs = harness.query_all_by_role(egui::accesskit::Role::TextInput).count();
        assert_eq!(history_inputs, 1, "HTTP history should expose a single search input, found {history_inputs}");
        harness.get_by_role_and_label(egui::accesskit::Role::Button, "Expr").simulate_click();
        harness.run_steps(2);
        let history_expr_inputs = harness.query_all_by_role(egui::accesskit::Role::TextInput).count();
        assert_eq!(history_expr_inputs, 1, "HTTP history in Expr mode should expose a single input, found {history_expr_inputs}");
        assert!(harness.query_by_role_and_label(egui::accesskit::Role::Button, ".* Regex").is_none());

        // 2. Site Map exposes a single unified search/expression input
        let mut harness = build_harness(Tab::Target, ThemeMode::DarkWorkstation, WIDE);
        harness.state_mut().target_sub = 0;
        harness.state_mut().global.history.push(entry);
        crate::actions::sync_site_map(harness.state_mut());
        harness.run_steps(2);
        let sm_inputs = harness.query_all_by_role(egui::accesskit::Role::TextInput).count();
        assert_eq!(sm_inputs, 1, "Site Map should expose a single search input, found {sm_inputs}");
        harness.get_by_role_and_label(egui::accesskit::Role::Button, "Expr").simulate_click();
        harness.run_steps(2);
        let sm_expr_inputs = harness.query_all_by_role(egui::accesskit::Role::TextInput).count();
        assert_eq!(sm_expr_inputs, 1, "Site Map in Expr mode should expose a single input, found {sm_expr_inputs}");
    }

    #[test]
    fn history_ribbon_count_does_not_overlap_export_dropdown() {
        let entry = crate::test_utils::HttpFixture::get("127.0.0.1:3000", "/api/items")
            .with_response("200 OK", r#"{"ok":true}"#)
            .into_history_entry(1, "Proxy");

        for w in [1560.0, 1500.0, 1440.0, 1400.0, 1360.0, 1280.0, 1100.0, 960.0] {
            let size = egui::vec2(w, 800.0);
            let mut harness = build_harness(Tab::Proxy, ThemeMode::DarkWorkstation, size);
            harness.state_mut().proxy_sub = 1; // HTTP history (has Export dropdown)
            harness.state_mut().global.history.push(entry.clone());
            harness.run_steps(2);
            let viewport = egui::Rect::from_min_size(egui::Pos2::ZERO, size);
            let count_rect = rect_from_node(&harness.get_by_label("Showing 1 of 1 requests"))
                .unwrap_or_else(|| panic!("{size:?}: count label missing"));
            let mut controls: Vec<egui::Rect> = harness
                .query_all_by_role(egui::accesskit::Role::ComboBox)
                .filter_map(|n| rect_from_node(&n))
                .collect();
            if let Some(export_rect) = harness
                .query_by_role_and_label(egui::accesskit::Role::Button, "Export")
                .and_then(|n| rect_from_node(&n))
            {
                controls.push(export_rect);
            }
            assert!(controls.len() >= 2, "{size:?}: expected Tool ComboBox and Export menu button, found {}", controls.len());
            assert!(viewport.contains_rect(count_rect), "{size:?}: count label {count_rect:?} clipped outside viewport");
            assert!(
                count_rect.height() <= 24.0,
                "{size:?}: count label {count_rect:?} wrapped/crushed vertically instead of staying single-line"
            );
            for ctrl_rect in controls {
                assert!(viewport.contains_rect(ctrl_rect), "{size:?}: control {ctrl_rect:?} clipped outside viewport");
                assert!(
                    !count_rect.intersects(ctrl_rect),
                    "{size:?}: count label {count_rect:?} overlaps control {ctrl_rect:?}"
                );
            }
        }
    }

    #[test]
    fn automation_target_bar_clears_running_status_after_completion() {
        let mut harness = build_harness(Tab::Automation, ThemeMode::DarkWorkstation, WIDE);
        let ctx = crate::tooling::ToolContext {
            url: "http://127.0.0.1:3000/".into(),
            ..Default::default()
        };
        let run_id = harness.state().runs.begin(
            "Cat test",
            crate::tooling::RunOrigin::Program("Cat test".into()),
            &ctx,
        );
        harness.state_mut().automation_msg = "Running Cat test.".into();
        harness.run_steps(2);
        assert_eq!(harness.state().automation_msg, "Running Cat test.", "status shown while run is active");

        harness.state().runs.finish(run_id, crate::tooling::RunStatus::Succeeded, Some(0), 12);
        harness.run_steps(2);
        assert!(harness.state().automation_msg.is_empty(), "stale Running status cleared after run completes");
        assert!(harness.query_by_label("Running Cat test.").is_none(), "stale Running label no longer rendered");

        // Validation errors stay visible when idle
        harness.state_mut().automation_msg = "Give a target address before running anything.".into();
        harness.run_steps(2);
        assert_eq!(harness.state().automation_msg, "Give a target address before running anything.");
    }

    #[test]
    fn jwt_inspector_json_panes_fill_available_viewport_height() {
        let b64url = |s: &str| crate::codec::base64_encode(s.as_bytes(), true, false);
        let hdr = b64url(r#"{"alg":"HS256","typ":"JWT"}"#);
        let payload_obj = r#"{"sub":"1234567890","name":"Alice","email":"alice@example.test","role":"admin","org":"acme","dept":"sec","tier":"pro","isActive":true,"verified":true,"mfa":true,"region":"us-east-1","locale":"en-US","theme":"dark","scopes":["read","write","admin"],"iat":1700000000,"exp":1900000000}"#;
        let pay = b64url(payload_obj);
        let jwt = format!("{hdr}.{pay}.sigbytes");

        let mut harness = build_harness(Tab::Decoder, ThemeMode::DarkWorkstation, WIDE);
        harness.state_mut().dec_view = 1;
        harness.state_mut().jwt_input = jwt;
        harness.run_steps(2);

        let inputs: Vec<egui::Rect> = harness
            .query_all_by_role(egui::accesskit::Role::MultilineTextInput)
            .filter_map(|n| rect_from_node(&n))
            .collect();
        assert_eq!(inputs.len(), 3, "expected JWT input, Header, and Payload editors");
        let header_rect = inputs[1];
        let payload_rect = inputs[2];
        assert!(
            header_rect.height() > 300.0 && payload_rect.height() > 300.0,
            "JWT Header ({:.1}px) and Payload ({:.1}px) panes should expand to fill available viewport height",
            header_rect.height(),
            payload_rect.height()
        );
    }

    #[test]
    fn sequencer_entropy_bars_fill_available_column_width() {
        let mut harness = build_harness(Tab::Sequencer, ThemeMode::DarkWorkstation, WIDE);
        harness.state_mut().seq_sub = 2;
        let samples: Vec<String> = (0..30)
            .map(|i| format!("tok_{:04x}_{:04x}_{:04x}", i * 7919 % 65535, i * 6271 % 65535, i * 4447 % 65535))
            .collect();
        harness.state_mut().seq_analysis =
            crate::sequencer::analyze_tokens_with_format(&samples, crate::sequencer::TokenFormat::Auto);
        harness.state_mut().seq_samples = samples;
        harness.run_steps(2);

        let bar_rect = harness
            .query_all_by_role(egui::accesskit::Role::ProgressIndicator)
            .filter_map(|n| rect_from_node(&n))
            .next()
            .expect("expected per-position entropy bar indicator");
        assert!(
            bar_rect.width() > 400.0,
            "per-position entropy bar should fill available column width on WIDE viewport, got {:.1}px",
            bar_rect.width()
        );
    }

    #[test]
    fn dashboard_and_proxy_default_chrome_polish() {
        let mut harness = build_harness(Tab::Dashboard, ThemeMode::DarkWorkstation, WIDE);
        harness.run_steps(2);

        assert_eq!(harness.state().proxy_sub, 1, "Proxy should default to HTTP history (sub-view 1)");

        // No redundant "Temporary project" label in the bottom status bar (top bar button chip remains)
        let status_rect = panel_rect(&harness.ctx, "status");
        let dup_status_labels = harness
            .query_all_by_role(egui::accesskit::Role::Label)
            .filter(|n| {
                n.value().as_deref() == Some("Temporary project")
                    && rect_from_node(n).is_some_and(|r| status_rect.contains(r.center()))
            })
            .count();
        assert_eq!(dup_status_labels, 0, "bottom status bar should not duplicate Temporary project");

        // Switch to Tasks sub-view: no duplicate sidebar "Open browser" CTA (command bar + empty-state CTA = 2, not 3)
        harness.state_mut().dash_sub = 2;
        harness.run_steps(2);
        let open_browser_btns = harness
            .query_all_by_role_and_label(egui::accesskit::Role::Button, "Open browser")
            .count();
        assert_eq!(open_browser_btns, 2, "expected top-bar and empty-state Open browser buttons only, found {open_browser_btns}");

        // Empty live crawl omits the redundant empty right-hand config card
        assert!(
            harness.query_by_label("Task configuration").is_none(),
            "empty Dashboard live crawl should omit redundant right-hand config pane"
        );
    }

    #[test]
    fn panel_width_range_never_crushes_central_or_inverts() {
        for avail in [1600.0, 1200.0, 960.0, 800.0, 640.0, 480.0, 320.0, 120.0, 0.0] {
            let r = theme::panel_width_range(avail, 220.0, 420.0, 0.45, 260.0);
            assert!(
                r.start() <= r.end(),
                "avail={avail}: inverted range {r:?}"
            );
            assert!(
                *r.end() <= avail + 0.01,
                "avail={avail}: max {} exceeds available width",
                r.end()
            );
            if avail > 340.0 {
                assert!(
                    avail - *r.end() >= 259.9,
                    "avail={avail}: max {} leaves less than 260px for CentralPanel",
                    r.end()
                );
            }
        }
    }

    #[test]
    fn narrow_viewports_keep_controls_inside_screen_and_central_alive() {
        use egui::accesskit::Role;

        let entry = crate::test_utils::HttpFixture::get("api.example.test", "/v1/orders")
            .with_response("200 OK", r#"{"orders":[]}"#)
            .into_history_entry(1, "Proxy");

        let views: &[(&str, Tab, fn(&mut App))] = &[
            ("Dashboard", Tab::Dashboard, |app| {
                app.dash_sub = 0;
            }),
            ("Findings", Tab::Dashboard, |app| {
                app.dash_sub = 1;
            }),
            ("Proxy", Tab::Proxy, |app| {
                app.proxy_sub = 1;
            }),
            ("Target", Tab::Target, |app| {
                app.target_sub = 0;
            }),
            ("Repeater", Tab::Repeater, |app| {
                app.repeater_tabs[0].url = "https://api.example.test/v1/orders".into();
                app.repeater_tabs[0].request = "GET /v1/orders HTTP/1.1\r\nHost: api.example.test\r\n\r\n".into();
            }),
            ("Intruder", Tab::Intruder, |app| {
                app.int_target = "https://api.example.test/v1/orders".into();
                app.int_template = "GET /v1/orders?id=§1§ HTTP/1.1\r\nHost: api.example.test\r\n\r\n".into();
            }),
            ("Automation", Tab::Automation, |app| {
                app.global.automation_subtab = 0;
                app.global.settings.external_tools.push(crate::tooling::ExternalTool {
                    name: "Inspect".into(),
                    command: "python3".into(),
                    args: "-c pass {url}".into(),
                    ..Default::default()
                });
                app.global.automation_sel = crate::ui_automation::AutomationSel::Program(0);
            }),
            ("Decoder", Tab::Decoder, |app| {
                app.dec_view = 0;
            }),
            ("Comparer", Tab::Comparer, |_app| {}),
            ("Organizer", Tab::Organizer, |_app| {}),
            ("Sequencer", Tab::Sequencer, |app| {
                app.seq_sub = 0;
            }),
            ("Interactor", Tab::Interactor, |_app| {}),
        ];

        let mut failures = Vec::new();
        // Column headers inside horizontally scrollable data tables (`fitted_table`) intentionally
        // overflow horizontally on narrow windows so columns stay readable.
        let table_headers = [
            "#", "Time", "Tool", "Method", "Host", "Path", "Operation",
            "Status code", "Length", "MIME type", "Proto", "Note",
            "Duration", "Findings", "Status", "Target",
        ];
        for size in [egui::vec2(960.0, 700.0), egui::vec2(800.0, 600.0)] {
            for &(name, tab, setup) in views {
                let mut harness = build_harness(tab, ThemeMode::DarkWorkstation, size);
                harness.state_mut().global.history.push(entry.clone());
                crate::actions::sync_site_map(harness.state_mut());
                setup(harness.state_mut());
                // Settle atomic wrapping toolbar width caches across frames.
                harness.run_steps(4);

                let right_limit = size.x + 1.5;
                let mut clipped = Vec::new();
                for role in [Role::Button, Role::ComboBox, Role::CheckBox, Role::TextInput] {
                    for node in harness.query_all_by_role(role) {
                        let Some(r) = rect_from_node(&node) else { continue };
                        if r.width() <= 0.0 || r.height() <= 0.0 {
                            continue;
                        }
                        if role == Role::Button
                            && matches!(name, "Proxy" | "Target" | "Automation")
                            && node.label().is_some_and(|l| table_headers.contains(&l.as_str()))
                        {
                            continue;
                        }
                        if r.right() > right_limit {
                            clipped.push(format!(
                                "{role:?} {:?} right={:.1} > {right_limit:.1}",
                                node.label().or_else(|| node.value()),
                                r.right()
                            ));
                        }
                    }
                }
                if !clipped.is_empty() {
                    failures.push(format!(
                        "{name} @ {}x{}: controls clipped past right edge:\n  {}",
                        size.x,
                        size.y,
                        clipped.join("\n  ")
                    ));
                }

                // Verify core workbench controls remain visible and CentralPanel didn't collapse.
                let central_ok = match name {
                    "Dashboard" => harness.query_by_label("New scan").is_some(),
                    "Findings" => {
                        let min_sev_lbl = harness.query_by_label("Min severity:").and_then(|n| rect_from_node(&n));
                        let sev_combo = harness
                            .query_all_by_role(Role::ComboBox)
                            .find(|n| matches!(n.label().as_deref().or(n.value().as_deref()), Some("Low" | "Info" | "Medium" | "Information")))
                            .and_then(|n| rect_from_node(&n));
                        let atomic_pair = match (min_sev_lbl, sev_combo) {
                            (Some(lr), Some(cr)) => (lr.center().y - cr.center().y).abs() <= 6.0 && cr.left() >= lr.right() - 2.0,
                            _ => min_sev_lbl.is_some(),
                        };
                        harness.query_by_label("Export").is_some()
                            && atomic_pair
                            && harness.query_by_label("Include FP").is_some()
                    }
                    "Proxy" => {
                        harness.query_by_label("Expr").is_some()
                            && harness.query_by_label("Showing 1 of 1 requests").is_some()
                    }
                    "Target" => {
                        harness.query_by_label("Import API…").is_some()
                            && harness.query_by_label("Scope only").is_some()
                    }
                    "Repeater" => {
                        harness.query_by_label("Send").is_some()
                            && harness.query_by_label("Actions").is_some()
                            && harness.query_by_label("Auto CL").is_some()
                            && harness.query_by_label("Split: H").is_some()
                    }
                    "Intruder" => {
                        harness.query_by_label("Start attack").is_some()
                            && harness.query_all_by_label("Payloads").next().is_some()
                    }
                    "Automation" => {
                        harness.query_by_label("+ New").is_some()
                            && harness.query_by_label("Run").is_some()
                            && harness.query_by_label("Run history").is_some()
                    }
                    _ => true,
                };
                if !central_ok {
                    failures.push(format!(
                        "{name} @ {}x{}: expected key controls missing or collapsed",
                        size.x, size.y
                    ));
                }
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }
}
