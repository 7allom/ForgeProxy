#[cfg(test)]
#[allow(clippy::module_inception)]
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

        // 1. Proxy > HTTP history exposes a single unified query input with Presets and `?` help
        let mut harness = build_harness(Tab::Proxy, ThemeMode::DarkWorkstation, WIDE);
        harness.state_mut().proxy_sub = 1;
        harness.state_mut().global.history.push(entry.clone());
        harness.run_steps(2);
        let history_inputs = harness.query_all_by_role(egui::accesskit::Role::TextInput).count();
        assert_eq!(history_inputs, 1, "HTTP history should expose a single search input, found {history_inputs}");
        assert!(harness.query_by_label("Presets").is_some(), "HTTP history should show Presets dropdown");
        assert!(harness.query_by_label("?").is_some(), "HTTP history should show ? cheat-sheet button");
        assert!(harness.query_by_role_and_label(egui::accesskit::Role::Button, "Expr").is_none());
        assert!(harness.query_by_role_and_label(egui::accesskit::Role::Button, ".* Regex").is_none());
        assert!(harness.query_by_role_and_label(egui::accesskit::Role::Button, "In messages").is_none());

        // 2. Site Map exposes the same single unified query input
        let mut harness = build_harness(Tab::Target, ThemeMode::DarkWorkstation, WIDE);
        harness.state_mut().target_sub = 0;
        harness.state_mut().global.history.push(entry);
        crate::actions::sync_site_map(harness.state_mut());
        harness.run_steps(2);
        let sm_inputs = harness.query_all_by_role(egui::accesskit::Role::TextInput).count();
        assert_eq!(sm_inputs, 1, "Site Map should expose a single search input, found {sm_inputs}");
        assert!(harness.query_by_label("Presets").is_some(), "Site Map should show Presets dropdown");
        assert!(harness.query_by_label("?").is_some(), "Site Map should show ? cheat-sheet button");
        assert!(harness.query_by_role_and_label(egui::accesskit::Role::Button, "Expr").is_none());
        assert!(harness.query_by_role_and_label(egui::accesskit::Role::Button, "In messages").is_none());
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

        type ViewCase = (&'static str, Tab, fn(&mut App));
        let views: &[ViewCase] = &[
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
                        harness.query_by_label("Presets").is_some()
                            && harness.query_by_label("?").is_some()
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
