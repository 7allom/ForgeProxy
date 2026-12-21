use super::*;

#[cfg(test)]
#[allow(clippy::module_inception)]
mod tests {
    use super::*;
    use crate::test_utils::assert_table;

    /// Draw `add` in a ui `width` wide, however little that is.
    fn in_a_ui_of(width: f32, add: impl FnOnce(&mut Ui)) {
        let ctx = egui::Context::default();
        // the bold family the titles are set in is bound by the app's own font setup
        install_fonts(&ctx);
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(width, 200.0));
        // `run` wants an FnMut, and this closure draws exactly once
        let mut add = Some(add);
        let _ = ctx.run(egui::RawInput { screen_rect: Some(screen), ..Default::default() }, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                // margins wider than the window itself: what is left inside the frame is less
                // than nothing, which is how a squeezed window comes by a negative width
                egui::Frame::new().inner_margin(egui::Margin::same(40)).show(ui, |ui| {
                    if let Some(add) = add.take() {
                        add(ui);
                    }
                });
            });
        });
    }

    /// egui asserts on a negative width or height, and a window dragged narrower than the
    /// margins inside it leaves exactly that. These are the helpers every screen lays out
    /// through, so each one has to cope with being handed nothing at all -- including the
    /// column layout, whose egui original divides the space left without checking there is any.
    #[test]
    fn the_layout_helpers_cope_with_no_room_at_all() {
        let p = &DARK_WORKSTATION;
        let widths: [f32; 5] = [800.0, 100.0, 10.0, 1.0, 0.0];
        assert_table!(widths, |idx, width| {
            // the width a table well subtracts its border from, and the width the columns
            // divide, are both worked out from this
            in_a_ui_of(width, |ui| {
                assert!(width > 80.0 || ui.available_width() < 2.0, "case #{idx} ({width}px): nothing to lay out in");
            });
            in_a_ui_of(width, |ui| table_well(ui, p, 40.0, |ui| { ui.label("row"); }));
            in_a_ui_of(width, |ui| table_well_sized(ui, p, ui.available_width(), 40.0, |ui| { ui.label("row"); }));
            in_a_ui_of(width, |ui| {
                fitted_table(ui, p, ("t", idx), 40.0, &[(120.0, 1.0), (80.0, 0.0)], |ui, w| {
                    table_header(ui, p, &[("A", w[0]), ("B", w[1])]);
                });
            });
            in_a_ui_of(width, |ui| columns(ui, 4, |cols| for c in cols.iter_mut() { c.label("x"); }));
        });
    }

    /// Every empty state draws its badge and its words, at any width, and the one that has an
    /// action hands the caller something to act on.
    #[test]
    fn every_empty_state_icon_draws_matrix() {
        let icons = ["sitemap", "history", "intercept", "logger", "organizer", "radar", "repeater"];
        assert_table!(icons, |idx, name| {
            for width in [1200.0_f32, 420.0, 90.0] {
                in_a_ui_of(width, |ui| {
                    let r = empty_state_card(ui, Some(name), "Nothing here yet", "A short line about what would fill this.", None);
                    assert!(r.is_none(), "case #{idx} ({name}): no action was asked for, so none came back");
                });
            }
            in_a_ui_of(900.0, |ui| {
                let r = empty_state_card(ui, Some(name), "Nothing here yet", "A short line.", Some("Do the thing"));
                assert!(r.is_some(), "case #{idx} ({name}): the action is there to click");
            });
        });
        // a name no icon answers to falls back to drawing the name, rather than drawing nothing
        in_a_ui_of(900.0, |ui| {
            let _ = empty_state_card(ui, Some("no-such-icon"), "Title", "Text", None);
        });
    }

    /// The WCAG relative luminance of a colour, on the 0..1 scale the contrast formula wants.
    fn luminance(col: Color32) -> f64 {
        let channel = |v: u8| {
            let v = f64::from(v) / 255.0;
            if v <= 0.03928 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) }
        };
        0.2126 * channel(col.r()) + 0.7152 * channel(col.g()) + 0.0722 * channel(col.b())
    }

    /// The WCAG contrast ratio between two colours, 1.0 (identical) to 21.0 (black on white).
    fn contrast(fg: Color32, bg: Color32) -> f64 {
        let (a, b) = (luminance(fg), luminance(bg));
        let (hi, lo) = if a > b { (a, b) } else { (b, a) };
        (hi + 0.05) / (lo + 0.05)
    }

    /// A selected row keeps the colour its cells were given.
    ///
    /// Selecting a row used to repaint every cell in the selection's own text colour, so the
    /// severity column -- the one column whose colour *is* its meaning -- went plain the moment
    /// you clicked the row to read it.
    #[test]
    fn a_selected_rows_cells_keep_the_colour_they_were_given() {
        let p = &DARK_WORKSTATION;
        assert_eq!(cell_color(p, Some(p.high), true), p.high, "a severity keeps its colour when selected");
        assert_eq!(cell_color(p, Some(p.high), false), p.high, "and when it is not");
        assert_eq!(cell_color(p, Some(p.disabled), true), p.selection_text, "muted metadata stays legible when selected");
        assert_eq!(cell_color(p, Some(p.disabled), false), p.disabled, "and stays muted otherwise");
        assert_eq!(cell_color(p, None, true), p.selection_text, "a plain cell reads as selected");
        assert_eq!(cell_color(p, None, false), p.text, "and as ordinary text otherwise");
    }

    /// The severities stay readable on the selection fill, which is what lets a selected row
    /// keep them rather than flattening them to the selection's text colour.
    #[test]
    fn severities_are_legible_on_a_selected_row_in_both_themes() {
        let mut bad: Vec<String> = Vec::new();
        for (theme, p) in [("dark", &DARK_WORKSTATION), ("light", &LIGHT_WORKSTATION)] {
            for (what, fg) in [("critical", p.critical), ("high", p.high), ("medium", p.medium), ("low", p.low), ("info", p.info)] {
                let r = contrast(fg, p.selection);
                if r < 3.0 {
                    bad.push(format!("{theme}: {what} on a selected row is {r:.2}:1 (needs 3.0)"));
                }
            }
        }
        assert!(bad.is_empty(), "{} shortfalls:\n  {}", bad.len(), bad.join("\n  "));
    }

    /// Every colour the app writes text or a badge in, against the surface it is drawn on, in
    /// both themes.
    ///
    /// Body text is held to the WCAG AA ratio of 4.5. Deliberately quiet text and the coloured
    /// badges, methods and syntax tones are held to 3.0, the ratio AA asks of large text and of
    /// user interface components: these carry a word or two at a time, and pushing them to 4.5
    /// would flatten the hues they exist to tell apart.
    #[test]
    fn every_foreground_is_legible_on_its_surface_in_both_themes() {
        let mut bad: Vec<String> = Vec::new();
        for (theme, p) in [("dark", &DARK_WORKSTATION), ("light", &LIGHT_WORKSTATION)] {
            // the surfaces text is read on
            let body: [(&str, Color32, &str, Color32); 11] = [
                ("text on the canvas", p.text, "deep", p.deep),
                ("text on a panel", p.text, "panel", p.panel),
                ("text on raised chrome", p.text, "header", p.header),
                ("text in an input", p.text, "bg_input", p.bg_input),
                ("text under the pointer", p.text, "hover", p.hover),
                ("text on a selected row", p.selection_text, "selection", p.selection),
                ("emphasis on a panel", p.strong, "panel", p.panel),
                ("emphasis on the canvas", p.strong, "deep", p.deep),
                ("a banner's text", p.text, "banner", p.banner),
                // the menu titles, which are drawn straight onto the menu strip
                ("the top menu's titles", p.text, "the menu strip", p.panel),
                // the label on the primary action, which is the one place accent is a fill
                ("the primary action's label", p.accent_text, "accent", p.accent),
            ];
            for (what, fg, surface, bg) in body {
                let r = contrast(fg, bg);
                if r < 4.5 { bad.push(format!("{theme}: {what} on {surface} is {r:.2}:1 (needs 4.5)")); }
            }

            // the primary action also has a hover and a pressed shade to stay readable on
            for (name, fill) in [("hovered", p.accent_hover), ("pressed", p.accent_active)] {
                let r = contrast(p.accent_text, fill);
                if r < 4.5 { bad.push(format!("{theme}: primary label on accent_{name} is {r:.2}:1 (needs 4.5)")); }
            }

            // badges, methods, severities and syntax: a word at a time, on panel and canvas
            let accents: [(&str, Color32); 17] = [
                ("badge_info", p.badge_info),
                ("success", p.success),
                ("warning", p.warning),
                ("error", p.error),
                ("critical severity", p.critical),
                ("high severity", p.high),
                ("medium severity", p.medium),
                ("low severity", p.low),
                ("link", p.link),
                ("GET", p.get),
                ("POST", p.post),
                ("other methods", p.other_method),
                ("quiet text", p.disabled),
                ("syntax keys", p.syn_key),
                ("syntax strings", p.syn_string),
                ("syntax numbers", p.syn_number),
                ("syntax literals", p.syn_literal),
            ];
            for (what, fg) in accents {
                for (surface, bg) in [("panel", p.panel), ("deep", p.deep), ("header", p.header)] {
                    let r = contrast(fg, bg);
                    if r < 3.0 { bad.push(format!("{theme}: {what} on {surface} is {r:.2}:1 (needs 3.0)")); }
                }
            }

            // the message editors draw their own text on the recessed input surface
            let editor: [(&str, Color32); 6] = [
                ("message text", p.ed_text),
                ("header names", p.ed_header_name),
                ("header values", p.ed_header_value),
                ("first lines", p.ed_first_line),
                ("parameter names", p.ed_param_name),
                ("parameter values", p.ed_param_value),
            ];
            for (what, fg) in editor {
                for (surface, bg) in [("bg_input", p.bg_input), ("deep", p.deep), ("find_match", p.find_match), ("find_current", p.find_current)] {
                    let r = contrast(fg, bg);
                    if r < 3.0 { bad.push(format!("{theme}: {what} on {surface} is {r:.2}:1 (needs 3.0)")); }
                }
            }
            // the gutter's line numbers are read against the gutter itself
            let r = contrast(p.ed_line_numbers, p.ed_gutter);
            if r < 3.0 { bad.push(format!("{theme}: line numbers on the gutter are {r:.2}:1 (needs 3.0)")); }

            // Comparer diff highlights and JWT colour tokens must stay legible in both themes
            for (name, bg) in [("diff_add", p.diff_add), ("diff_del", p.diff_del), ("diff_mod", p.diff_mod)] {
                let r = contrast(p.diff_text, bg);
                if r < 4.5 { bad.push(format!("{theme}: diff_text on {name} is {r:.2}:1 (needs 4.5)")); }
            }
            for (name, fg) in [("jwt_header", p.jwt_header), ("jwt_payload", p.jwt_payload), ("jwt_sig", p.jwt_sig)] {
                for (surface, bg) in [("bg_input", p.bg_input), ("panel", p.panel)] {
                    let r = contrast(fg, bg);
                    if r < 3.0 { bad.push(format!("{theme}: {name} on {surface} is {r:.2}:1 (needs 3.0)")); }
                }
            }
            assert_eq!(CONTROL_H, TOOLBAR_H, "buttons and toolbar controls share one height");
            assert_eq!(p.corner, CORNER, "{theme}: palette corner matches theme::CORNER");

            // and the surfaces have to be told apart from one another at all
            for (a_name, a, b_name, b) in [
                ("deep", p.deep, "panel", p.panel),
                ("panel", p.panel, "header", p.header),
                ("header", p.header, "hover", p.hover),
            ] {
                let step = (luminance(a) - luminance(b)).abs();
                if step <= 0.0008 { bad.push(format!("{theme}: {a_name} and {b_name} are the same surface ({step:.5})")); }
            }
        }
        assert!(bad.is_empty(), "{} contrast shortfalls:\n  {}", bad.len(), bad.join("\n  "));
    }

    /// The dark theme is the default, both readings share one geometry, and the mode
    /// round-trips through its settings form -- including the name the light slot used to be
    /// saved under, which older settings files still hold.
    #[test]
    fn the_theme_mode_defaults_geometry_and_serde() {
        assert_eq!(ThemeMode::default(), ThemeMode::DarkWorkstation, "the dark theme is the default");
        assert!(ThemeMode::DarkWorkstation.is_dark());
        assert!(!ThemeMode::LightWorkstation.is_dark());

        assert_eq!(palette(ThemeMode::LightWorkstation).corner, palette(ThemeMode::DarkWorkstation).corner,
            "one geometry, read twice: the themes differ in colour alone");

        for m in ThemeMode::ALL {
            let json = serde_json::to_string(&m).unwrap();
            assert_eq!(serde_json::from_str::<ThemeMode>(&json).unwrap(), m, "{m:?} round-trips as {json}");
            assert!(!m.label().is_empty());
        }
        assert_eq!(serde_json::to_string(&ThemeMode::LightWorkstation).unwrap(), "\"light_workstation\"");
        assert_eq!(serde_json::to_string(&ThemeMode::DarkWorkstation).unwrap(), "\"dark_workstation\"");
        // a settings file written before the light theme was reworked still loads
        assert_eq!(serde_json::from_str::<ThemeMode>("\"classic98\"").unwrap(), ThemeMode::LightWorkstation);
    }

    /// `apply_theme` installs each theme's surfaces and geometry onto a live context: the panel
    /// fill, the widget corner radius and egui's own dark-mode flag all follow the mode.
    #[test]
    fn apply_theme_installs_the_palette_and_geometry() {
        let ctx = egui::Context::default();
        for mode in ThemeMode::ALL {
            apply_theme(&ctx, mode);
            let v = ctx.style().visuals.clone();
            let p = palette(mode);
            assert_eq!(v.panel_fill, p.panel, "{mode:?}: the panel fill is the palette's");
            assert_eq!(v.extreme_bg_color, p.bg_input, "{mode:?}: the editor well is the palette's input");
            assert_eq!(v.dark_mode, mode.is_dark(), "{mode:?}: egui's dark-mode flag follows the theme");
            assert_eq!(v.widgets.inactive.corner_radius, egui::CornerRadius::same(p.corner), "{mode:?}: widgets round to the palette corner");
        }
    }

    /// Every rail glyph draws something, and all of it inside its 16x16 box, whatever
    /// fraction of a pixel the centre it is handed falls on.
    #[test]
    fn every_tool_icon_draws_inside_its_box_matrix() {
        assert_table!(ToolIcon::ALL, |idx, icon| {
            for centre in [egui::pos2(40.0, 40.0), egui::pos2(40.3, 39.6), egui::pos2(40.5, 40.5)] {
                let ctx = egui::Context::default();
                let out = ctx.run(egui::RawInput::default(), |ctx| {
                    let painter = ctx.layer_painter(egui::LayerId::background());
                    paint_tool_icon(&painter, centre, icon, Color32::WHITE);
                });
                let shapes: Vec<egui::Shape> = out.shapes.into_iter().map(|c| c.shape).collect();
                assert!(!shapes.is_empty(), "case #{idx} ({icon:?}): drew nothing");
                let origin = (centre - egui::vec2(TOOL_ICON / 2.0, TOOL_ICON / 2.0)).round();
                // a stroke's antialiased fringe may reach half a pixel past the grid
                let room = egui::Rect::from_min_size(origin, egui::vec2(TOOL_ICON, TOOL_ICON)).expand(0.8);
                for shape in &shapes {
                    let b = shape.visual_bounding_rect();
                    assert!(room.contains_rect(b), "case #{idx} ({icon:?} at {centre:?}): {b:?} leaves {room:?}");
                }
            }
        });
    }

    /// No two tools share a glyph: once the rail is collapsed, the glyph is all there is.
    #[test]
    fn every_tool_has_a_glyph_of_its_own() {
        let glyphs: Vec<ToolIcon> = crate::state::Tab::ALL.iter().map(|t| t.icon()).collect();
        for (i, g) in glyphs.iter().enumerate() {
            assert!(!glyphs[i + 1..].contains(g), "{g:?} is used twice");
        }
        assert_eq!(glyphs.len(), ToolIcon::ALL.len(), "every glyph belongs to a tool");
    }

    /// Both palettes preserve a clear, monotonic surface ladder and foreground polarity:
    /// Dark Workstation rises from recessed inputs through deep/panel/header to hover with light
    /// text above all surfaces; Light Workstation rises through cool slate chrome to bright
    /// reading wells with dark text below all surfaces.
    #[test]
    fn surface_ladder_monotonicity_and_polarity_in_both_themes() {
        // Dark Workstation: recessed well < canvas < panel < header < hover < body text <= strong
        let d = &DARK_WORKSTATION;
        let dark_ladder = [
            ("bg_input", d.bg_input),
            ("deep", d.deep),
            ("panel", d.panel),
            ("header", d.header),
            ("hover", d.hover),
            ("text", d.text),
            ("strong", d.strong),
        ];
        for pair in dark_ladder.windows(2) {
            let (a_name, a) = pair[0];
            let (b_name, b) = pair[1];
            assert!(
                luminance(a) < luminance(b),
                "dark ladder out of order: {a_name} ({:.4}) must be darker than {b_name} ({:.4})",
                luminance(a),
                luminance(b)
            );
        }

        // Light Workstation: neutral gray chrome below crisp white raised controls and reading wells:
        // strong < text < hover < deep < panel < header == bg_input
        let l = &LIGHT_WORKSTATION;
        let light_ladder = [
            ("strong", l.strong),
            ("text", l.text),
            ("hover", l.hover),
            ("deep", l.deep),
            ("panel", l.panel),
            ("header", l.header),
        ];
        for pair in light_ladder.windows(2) {
            let (a_name, a) = pair[0];
            let (b_name, b) = pair[1];
            assert!(
                luminance(a) < luminance(b),
                "light ladder out of order: {a_name} ({:.4}) must be darker than {b_name} ({:.4})",
                luminance(a),
                luminance(b)
            );
        }
        assert_eq!(l.header, l.bg_input);

        // Focus ring is visibly legible on both inputs and panels in both themes
        for (name, p) in [("dark", d), ("light", l)] {
            for (surface, bg) in [("bg_input", p.bg_input), ("panel", p.panel)] {
                let r = contrast(p.border_focus, bg);
                assert!(r >= 3.0, "{name}: border_focus on {surface} is {r:.2}:1 (needs 3.0)");
            }
            for (surface, bg) in [("deep", p.deep), ("panel", p.panel), ("header", p.header)] {
                assert_ne!(p.border_subtle, bg, "{name}: border_subtle collapses into {surface}");
            }
        }
    }

    /// Table rows, striped rows, highlight-tinted rows, soft text selection, Organizer status
    /// tokens, and `text_on` auto-contrast all remain legible in both Dark and Light Workstation.
    #[test]
    fn table_rows_highlight_tints_and_status_tokens_are_legible_in_both_themes() {
        let mut bad: Vec<String> = Vec::new();
        for (theme_name, p) in [("dark", &DARK_WORKSTATION), ("light", &LIGHT_WORKSTATION)] {
            // Body & strong text on row surfaces and selection surfaces
            for (what, fg, surface, bg) in [
                ("text", p.text, "row_bg", p.row_bg),
                ("text", p.text, "row_stripe", p.row_stripe),
                ("strong", p.strong, "row_bg", p.row_bg),
                ("strong", p.strong, "row_stripe", p.row_stripe),
                ("text", p.text, "selection_soft", p.selection_soft),
                ("strong (selected pill)", p.strong, "selection", p.selection),
            ] {
                let r = contrast(fg, bg);
                if r < 4.5 {
                    bad.push(format!("{theme_name}: {what} on {surface} is {r:.2}:1 (needs 4.5)"));
                }
            }

            // Semantic tokens on table row surfaces (plain & striped)
            let row_tokens = [
                ("disabled", p.disabled),
                ("badge_info", p.badge_info),
                ("success", p.success),
                ("warning", p.warning),
                ("error", p.error),
                ("get", p.get),
                ("post", p.post),
                ("other_method", p.other_method),
                ("critical", p.critical),
                ("high", p.high),
                ("medium", p.medium),
                ("low", p.low),
                ("info", p.info),
                ("st_new", p.st_new),
                ("st_progress", p.st_progress),
                ("st_postponed", p.st_postponed),
                ("st_done", p.st_done),
                ("st_ignored", p.st_ignored),
            ];
            for (what, fg) in row_tokens {
                for (surface, bg) in [("row_bg", p.row_bg), ("row_stripe", p.row_stripe)] {
                    let r = contrast(fg, bg);
                    if r < 3.0 {
                        bad.push(format!("{theme_name}: {what} on {surface} is {r:.2}:1 (needs 3.0)"));
                    }
                }
            }

            // Organizer status tokens stay legible on panels and selected rows too
            for (what, fg) in [
                ("st_new", p.st_new),
                ("st_progress", p.st_progress),
                ("st_postponed", p.st_postponed),
                ("st_done", p.st_done),
                ("st_ignored", p.st_ignored),
            ] {
                for (surface, bg) in [("panel", p.panel), ("selection", p.selection)] {
                    let r = contrast(fg, bg);
                    if r < 3.0 {
                        bad.push(format!("{theme_name}: {what} on {surface} is {r:.2}:1 (needs 3.0)"));
                    }
                }
            }

            // Highlight-tinted rows (all 9 highlight colours on both plain and striped rows)
            for (hl_name, hl) in HIGHLIGHTS {
                for (surface, base) in [("row_bg", p.row_bg), ("row_stripe", p.row_stripe)] {
                    let tinted = row_tint(base, hl);
                    let r = contrast(p.text, tinted);
                    if r < 4.5 {
                        bad.push(format!(
                            "{theme_name}: text on {hl_name}-tinted {surface} is {r:.2}:1 (needs 4.5)"
                        ));
                    }
                }
            }

            // `text_on` must choose high-contrast foreground on every swatch & status fill
            for (what, fill) in [
                ("accent", p.accent),
                ("accent_hover", p.accent_hover),
                ("accent_active", p.accent_active),
                ("hover", p.hover),
                ("error", p.error),
                ("warning", p.warning),
                ("success", p.success),
            ] {
                let fg = text_on(fill);
                let r = contrast(fg, fill);
                if r < 4.5 {
                    bad.push(format!("{theme_name}: text_on({what}) is {r:.2}:1 (needs 4.5)"));
                }
            }
        }
        for (hl_name, hl) in HIGHLIGHTS {
            let fg = text_on(hl);
            let other = if fg == DARK_WORKSTATION.bg_input {
                LIGHT_WORKSTATION.bg_input
            } else {
                DARK_WORKSTATION.bg_input
            };
            let r = contrast(fg, hl);
            let alt = contrast(other, hl);
            if r + 1e-6 < alt {
                bad.push(format!("highlight {hl_name}: text_on picked {r:.2}:1 over {alt:.2}:1"));
            }
            if r < 4.25 {
                bad.push(format!("highlight {hl_name}: text_on is {r:.2}:1 (needs >= 4.25)"));
            }
        }
        assert!(bad.is_empty(), "{} contrast shortfalls:\n  {}", bad.len(), bad.join("\n  "));
    }

    /// `apply_theme` installs every expected visual token, corner radius, and control height on
    /// the egui context in both Dark and Light Workstation.
    #[test]
    fn apply_theme_visuals_and_spacing_invariants_in_both_themes() {
        let ctx = egui::Context::default();
        for mode in ThemeMode::ALL {
            apply_theme(&ctx, mode);
            let style = ctx.style();
            let v = &style.visuals;
            let p = palette(mode);
            let corner = egui::CornerRadius::same(p.corner);

            assert_eq!(v.dark_mode, mode.is_dark(), "{mode:?}: dark_mode");
            assert_eq!(v.panel_fill, p.panel, "{mode:?}: panel_fill");
            assert_eq!(v.window_fill, p.panel, "{mode:?}: window_fill");
            assert_eq!(v.extreme_bg_color, p.bg_input, "{mode:?}: extreme_bg_color");
            assert_eq!(v.faint_bg_color, p.row_stripe, "{mode:?}: faint_bg_color");
            assert_eq!(v.override_text_color, None, "{mode:?}: override_text_color");
            assert_ne!(v.weak_text_color(), p.text, "{mode:?}: weak_text_color must be dimmer than text");
            assert_eq!(v.hyperlink_color, p.link, "{mode:?}: hyperlink_color");
            assert_eq!(v.selection.bg_fill, p.selection_soft, "{mode:?}: selection.bg_fill");
            assert_eq!(v.selection.stroke.color, p.border_focus, "{mode:?}: selection.stroke");
            assert_eq!(v.window_stroke.color, p.border_subtle, "{mode:?}: window_stroke");
            assert_eq!(v.menu_corner_radius, corner, "{mode:?}: menu_corner_radius");
            assert_eq!(v.window_corner_radius, corner, "{mode:?}: window_corner_radius");
            assert_eq!(style.spacing.interact_size.y, CONTROL_H, "{mode:?}: uniform control height");
            assert_eq!(v.widgets.hovered.expansion, 0.0, "{mode:?}: hovered.expansion");
            assert_eq!(v.widgets.active.expansion, 0.0, "{mode:?}: active.expansion");
            assert_ne!(v.widgets.hovered.bg_stroke.color, p.border_subtle, "{mode:?}: hovered.bg_stroke");
            for (name, w) in [
                ("noninteractive", &v.widgets.noninteractive),
                ("inactive", &v.widgets.inactive),
                ("hovered", &v.widgets.hovered),
                ("active", &v.widgets.active),
                ("open", &v.widgets.open),
            ] {
                assert_eq!(w.fg_stroke.color, p.text, "{mode:?}: {name}.fg_stroke");
                assert_eq!(w.corner_radius, corner, "{mode:?}: {name}.corner_radius");
            }
            assert_eq!(v.widgets.active.bg_stroke.color, p.border_focus, "{mode:?}: active focus stroke");
        }
    }

    #[test]
    fn rail_badges_status_banner_and_toasts_render_cleanly() {
        let p = &DARK_WORKSTATION;
        in_a_ui_of(260.0, |ui| {
            let badges = [
                None,
                Some(RailBadge::Dot(p.accent)),
                Some(RailBadge::Count(0, p.warning)),
                Some(RailBadge::Count(7, p.warning)),
                Some(RailBadge::Count(142, p.high)),
            ];
            for (idx, badge) in badges.into_iter().enumerate() {
                for collapsed in [false, true] {
                    let _ = rail_item_badged(
                        ui,
                        p,
                        RailRow {
                            icon: ToolIcon::Proxy,
                            label: "Proxy",
                            shortcut: "Ctrl+Shift+P",
                            selected: idx == 1,
                            collapsed,
                            badge,
                        },
                    );
                }
            }
            assert!(!status_banner(ui, p, NoticeKind::Info, "Listening on 127.0.0.1:8080"));
            assert!(!status_banner(ui, p, NoticeKind::Error, "Couldn't bind port"));
            let cell = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(60.0, ROW_HEIGHT));
            cell_text_right(ui, cell, "4096", p.text);
        });

        assert_eq!(infer_notice_kind("Couldn't save: disk full"), NoticeKind::Error);
        assert_eq!(infer_notice_kind("Saved to /tmp/demo.forge"), NoticeKind::Success);
        assert_eq!(infer_notice_kind("Listening on :8080"), NoticeKind::Info);

        let ctx = egui::Context::default();
        install_fonts(&ctx);
        let id = egui::Id::new("copy_test");
        assert!(!copy_feedback_active(&ctx, id));
        mark_copied(&ctx, id);
        assert!(copy_feedback_active(&ctx, id));

        let mut pending = vec![
            (NoticeKind::Info, "One".to_string()),
            (NoticeKind::Info, "One".to_string()),
            (NoticeKind::Success, "Two".to_string()),
            (NoticeKind::Warning, "Three".to_string()),
            (NoticeKind::Error, "Four".to_string()),
        ];
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1000.0, 700.0));
        let _ = ctx.run(egui::RawInput { screen_rect: Some(screen), ..Default::default() }, |ctx| {
            render_toasts(ctx, p, &mut pending);
        });
        assert!(pending.is_empty());
        let queued: Vec<ToastEntry> = ctx.data(|d| d.get_temp(toast_store_id())).unwrap_or_default();
        assert_eq!(queued.len(), MAX_TOASTS);
        assert_eq!(queued.last().map(|t| t.text.as_str()), Some("Four"));
    }

    #[test]
    fn sev_color_maps_critical_distinct_from_info() {
        use crate::scan::Severity;
        for p in [&DARK_WORKSTATION, &LIGHT_WORKSTATION] {
            assert_eq!(sev_color(p, Severity::Critical), p.critical);
            assert_ne!(sev_color(p, Severity::Critical), p.info);
            assert_eq!(sev_color(p, Severity::High), p.high);
            assert_eq!(sev_color(p, Severity::Medium), p.medium);
            assert_eq!(sev_color(p, Severity::Low), p.low);
            assert_eq!(sev_color(p, Severity::Info), p.info);
            assert_eq!(sev_color(p, Severity::FalsePositive), p.disabled);
        }
    }

    #[test]
    fn bundled_logo_icon_decodes_cleanly() {
        let (rgba, w, h) = decode_logo_rgba().expect("assets/logo-icon.png should decode");
        assert_eq!((w, h), (64, 64));
        assert_eq!(rgba.len(), (w * h * 4) as usize);
    }
}

