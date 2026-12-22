use super::*;

// ---- Target (picture-9, 10, 11) -----------------------------------------
pub fn target(app: &mut App, ui: &mut Ui, p: &Palette) {
    sub_tabs(ui, p, Tab::Target.sub_views(), &mut app.target_sub);
    match app.target_sub {
        1 => target_scope(app, ui, p),
        2 => target_issues(app, ui, p),
        3 => target_discovery(app, ui, p),
        _ => {
            if app.global.history.is_empty() {
                let (_, open) = theme::empty_state(ui, p, EmptyIcon::SiteMap, "Site map URL view is empty",
                    "The site map shows the contents of your target applications and any issues found. \
                     Run a scan from the Dashboard or send requests from Repeater to populate it.", Some("New scan"));
                if open { app.global.tab = Tab::Dashboard; app.show_new_scan = true; }
            } else {
                crate::ui_target::site_map(app, ui, p);
            }
        }
    }
}

fn target_scope(app: &mut App, ui: &mut Ui, p: &Palette) {
    let scope_before = app.target_scope.clone();
    let mut open_target_docs = false;
    egui::ScrollArea::vertical().id_salt("scope_page").auto_shrink([false, false]).show(ui, |ui| {
        ui.set_max_width(ui.available_width());
        ui.add_space(6.0);
        if theme::section_title(
            ui,
            p,
            "Target scope",
            "Define which hosts and URLs count as in scope across HTTP history, Site map, and active tools. Click to open Target documentation.",
        ) {
            open_target_docs = true;
        }
        ui.add_space(6.0);
        ui.checkbox(&mut app.target_scope.advanced, "Use advanced scope control")
            .on_hover_text("Match on protocol, host, port, and file using regular expressions");
        ui.add_space(2.0);
        ui.add(egui::Label::new(RichText::new(if app.target_scope.advanced {
            "Host, port, and file are regular expressions; blank matches anything."
        } else {
            "Entries accept URL prefixes (https://host:port/path), hostnames, or domains (*.example.com)."
        }).size(theme::FONT_CAPTION).color(p.disabled)).wrap());
        for exclude in [false, true] {
            let (title, desc) = if exclude {
                ("Exclude from scope", "Excluded items stay out of scope even if an include rule matches.")
            } else {
                ("Include in scope", "With no include rules, everything is in scope.")
            };
            let advanced = app.target_scope.advanced;
            crate::ui_settings::setting_card(ui, title, desc, None, |ui| {
                if advanced { advanced_scope_list(app, ui, p, exclude) } else { scope_list(app, ui, p, exclude) }
            });
        }
        // quick check of the rules above
        let test_id = egui::Id::new("scope_test_url");
        let mut test: String = ui.data(|d| d.get_temp(test_id)).unwrap_or_default();
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Check a URL:").color(p.text));
            let w = (ui.available_width() - 120.0).clamp(140.0, 360.0);
            ui.add(egui::TextEdit::singleline(&mut test).desired_width(w).hint_text("https://example.com/path"));
            if !test.trim().is_empty() {
                let (txt, col) = if app.target_scope.is_in_scope(test.trim()) { ("In scope", p.success) } else { ("Out of scope", p.error) };
                ui.label(RichText::new(txt).color(col));
            }
        });
        ui.add_space(8.0);
        ui.data_mut(|d| d.insert_temp(test_id, test));
    });
    if app.target_scope != scope_before {
        app.mark_config_dirty();
    }
    if open_target_docs {
        crate::actions::open_docs_page(app, "target");
    }
}

/// Inline editor for adding (index None) or editing an advanced scope rule.
#[derive(Clone, Default)]
struct AdvancedScopeEdit {
    index: Option<usize>,
    protocol: crate::scope::ScopeProtocol,
    host: String,
    port: String,
    file: String,
    error: String,
}

/// One advanced scope list: Add/Edit/Remove strip, the four-part rule table, and the editor.
/// Each of Host, Port and File is a regular expression, and an empty one matches anything.
fn advanced_scope_list(app: &mut App, ui: &mut Ui, p: &Palette, exclude: bool) {
    use crate::scope::{ScopeProtocol, ScopeRule};
    let edit_id = egui::Id::new(("scope_edit_advanced", exclude));
    let mut edit: Option<AdvancedScopeEdit> = ui.data(|d| d.get_temp(edit_id));
    let len = if exclude { app.target_scope.exclude.len() } else { app.target_scope.include.len() };
    let sel = app.scope_sel.filter(|s| s.0 == exclude && s.1 < len).map(|s| s.1);
    let mut remove = None;
    let of = |r: &ScopeRule| AdvancedScopeEdit {
        index: None,
        protocol: r.protocol,
        host: r.host.clone(),
        port: r.port.clone(),
        file: r.file.clone(),
        error: String::new(),
    };
    ui.horizontal_top(|ui| {
        ui.vertical(|ui| {
            if theme::side_button(ui, p, "Add", true).clicked() {
                edit = Some(AdvancedScopeEdit::default());
            }
            if theme::side_button(ui, p, "Edit", sel.is_some()).clicked() {
                if let Some(i) = sel {
                    let list = if exclude { &app.target_scope.exclude } else { &app.target_scope.include };
                    edit = Some(AdvancedScopeEdit { index: Some(i), ..of(&list[i]) });
                }
            }
            if theme::side_button(ui, p, "Remove", sel.is_some()).clicked() { remove = sel; }
        });
        // Enabled, Protocol, Host, Port, File
        const COLS: [(f32, f32); 5] = [(70.0, 0.0), (80.0, 0.0), (180.0, 0.4), (70.0, 0.0), (180.0, 0.6)];
        let rows_h = theme::WIDGET_ROW_HEIGHT * 5.0;
        let table_h = 22.0 + rows_h + 2.0;
        theme::fitted_table(ui, p, ("scope_table_advanced", exclude), table_h, &COLS, |ui, w| {
            theme::table_header(ui, p, &[("Enabled", w[0]), ("Protocol", w[1]), ("Host", w[2]), ("Port", w[3]), ("File", w[4])]);
            let list = if exclude { &mut app.project.target_scope.exclude } else { &mut app.project.target_scope.include };
            if list.is_empty() {
                egui::Frame::new().inner_margin(egui::Margin::symmetric(8, 6)).show(ui, |ui| {
                    ui.label(RichText::new(if exclude { "No exclusions." } else { "No include rules: everything is in scope." }).size(theme::FONT_UI).color(p.disabled));
                });
            } else {
                egui::ScrollArea::vertical().id_salt(("scope_adv_rows", exclude)).max_height(rows_h).auto_shrink([false, false]).show(ui, |ui| {
                    for (i, rule) in list.iter_mut().enumerate() {
                        let (resp, cells) = theme::table_row_cells(ui, p, ("scope_adv", exclude, i), w, theme::WIDGET_ROW_HEIGHT, sel == Some(i), i % 2 == 1, None);
                        let mut en = rule.enabled;
                        if ui.put(cells[0], egui::Checkbox::without_text(&mut en)).changed() {
                            rule.enabled = en;
                        }
                        let bad = rule.bad_patterns();
                        let fallback = (!rule.has_parts()).then(|| rule.prefix.clone());
                        let values: [(String, Option<&str>); 4] = match &fallback {
                            Some(prefix) => [(format!("whole URL: {prefix}"), None), (String::new(), None), (String::new(), None), (String::new(), None)],
                            None => [
                                (rule.protocol.label().to_string(), None),
                                (rule.host.clone(), Some("Host")),
                                (rule.port.clone(), Some("Port")),
                                (rule.file.clone(), Some("File")),
                            ],
                        };
                        let base_fg = if sel == Some(i) { p.selection_text } else { p.text };
                        for (idx, (text, field)) in values.iter().enumerate() {
                            let clip = if fallback.is_some() && idx == 0 {
                                egui::Rect::from_min_max(cells[1].min, cells[4].max)
                            } else {
                                cells[idx + 1]
                            };
                            let shown = if text.is_empty() && fallback.is_none() && idx > 0 { "any" } else { text.as_str() };
                            let colour = match field {
                                Some(name) if bad.contains(name) => p.error,
                                _ if shown == "any" => if sel == Some(i) { p.selection_text } else { p.disabled },
                                _ => base_fg,
                            };
                            let clip = clip.intersect(ui.clip_rect());
                            if clip.is_positive() {
                                ui.painter().with_clip_rect(clip).text(
                                    egui::pos2(clip.left(), clip.center().y),
                                    egui::Align2::LEFT_CENTER,
                                    shown,
                                    egui::FontId::monospace(theme::FONT_UI),
                                    colour,
                                );
                            }
                        }
                        if resp.clicked() { app.project.scope_sel = Some((exclude, i)); }
                        if resp.double_clicked() { edit = Some(AdvancedScopeEdit { index: Some(i), ..of(rule) }); }
                    }
                });
            }
        });
    });
    let list = if exclude { &app.target_scope.exclude } else { &app.target_scope.include };
    let broken: Vec<String> = list
        .iter()
        .enumerate()
        .filter_map(|(i, r)| {
            let bad = r.bad_patterns();
            (!bad.is_empty()).then(|| format!("rule {} ({})", i + 1, bad.join(", ")))
        })
        .collect();
    if !broken.is_empty() {
        ui.label(RichText::new(format!("Invalid regex in {} — non-compiling patterns match nothing.", broken.join("; ")))
            .size(theme::FONT_CAPTION).color(p.error));
    }
    if let Some(i) = remove {
        if exclude { app.target_scope.exclude.remove(i); } else { app.target_scope.include.remove(i); }
        app.scope_sel = None;
        edit = edit.filter(|e| e.index.is_none());
    }
    let mut close = false;
    if let Some(e) = edit.as_mut() {
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(if e.index.is_some() { "Edit rule:" } else { "New rule:" }).color(p.text));
            egui::ComboBox::from_id_salt(("scope_protocol", exclude)).width(90.0).selected_text(e.protocol.label()).show_ui(ui, |ui| {
                for t in ScopeProtocol::ALL { ui.selectable_value(&mut e.protocol, t, t.label()); }
            });
            let field = |ui: &mut Ui, label: &str, text: &mut String, width: f32, hint: &str| {
                ui.label(RichText::new(label).size(theme::FONT_UI).color(p.text));
                ui.add(egui::TextEdit::singleline(text).desired_width(width).font(egui::FontId::monospace(theme::FONT_CODE)).hint_text(hint))
            };
            let h = field(ui, "Host:", &mut e.host, 180.0, "^example\\.com$");
            let pt = field(ui, "Port:", &mut e.port, 70.0, "^8443$");
            let f = field(ui, "File:", &mut e.file, 180.0, "^/api/");
            if h.changed() || pt.changed() || f.changed() {
                e.error.clear();
            }
            let submit = theme::primary_button(ui, p, "OK").clicked();
            if theme::plain_button(ui, p, "Cancel", true).clicked() { close = true; }
            if submit {
                let candidate = ScopeRule {
                    protocol: e.protocol,
                    host: e.host.trim().to_string(),
                    port: e.port.trim().to_string(),
                    file: e.file.trim().to_string(),
                    ..ScopeRule::new("")
                };
                let bad = candidate.bad_patterns();
                if !bad.is_empty() {
                    e.error = format!("Not a valid regular expression: {}.", bad.join(", "));
                } else if !candidate.has_parts() {
                    e.error = "Set a protocol, host, port or file; a rule matching every part would match everything.".into();
                } else {
                    let list = if exclude { &mut app.target_scope.exclude } else { &mut app.target_scope.include };
                    match e.index.filter(|&i| i < list.len()) {
                        Some(i) => {
                            let kept = list[i].prefix.clone();
                            list[i] = ScopeRule { prefix: kept, ..candidate };
                        }
                        None => {
                            list.push(candidate);
                            app.scope_sel = Some((exclude, list.len() - 1));
                        }
                    }
                    close = true;
                }
            }
        });
        if !e.error.is_empty() {
            ui.label(RichText::new(&e.error).size(theme::FONT_CAPTION).color(p.error));
        }
    }
    if close { edit = None; }
    // removed, not stored as a default: a stored default would reopen the editor every frame
    ui.data_mut(|d| match edit {
        Some(e) => d.insert_temp(edit_id, e),
        None => d.remove::<AdvancedScopeEdit>(edit_id),
    });
}

/// Inline editor for adding (index None) or editing a scope rule.
#[derive(Clone, Default)]
struct ScopeEdit {
    index: Option<usize>,
    text: String,
    subdomains: bool,
    error: String,
}

/// One scope list: Add/Edit/Remove strip, the rule table, and the inline editor.
fn scope_list(app: &mut App, ui: &mut Ui, p: &Palette, exclude: bool) {
    let edit_id = egui::Id::new(("scope_edit", exclude));
    let mut edit: Option<ScopeEdit> = ui.data(|d| d.get_temp(edit_id));
    let len = if exclude { app.target_scope.exclude.len() } else { app.target_scope.include.len() };
    let sel = app.scope_sel.filter(|s| s.0 == exclude && s.1 < len).map(|s| s.1);
    let mut remove = None;
    ui.horizontal_top(|ui| {
        ui.vertical(|ui| {
            if theme::side_button(ui, p, "Add", true).clicked() {
                edit = Some(ScopeEdit::default());
            }
            if theme::side_button(ui, p, "Edit", sel.is_some()).clicked() {
                if let Some(i) = sel {
                    let list = if exclude { &app.target_scope.exclude } else { &app.target_scope.include };
                    edit = Some(ScopeEdit { index: Some(i), text: list[i].prefix.clone(), subdomains: list[i].subdomains, error: String::new() });
                }
            }
            if theme::side_button(ui, p, "Remove", sel.is_some()).clicked() { remove = sel; }
        });
        const COLS: [(f32, f32); 3] = [(70.0, 0.0), (220.0, 1.0), (100.0, 0.0)];
        let rows_h = theme::WIDGET_ROW_HEIGHT * 5.0;
        let table_h = 22.0 + rows_h + 2.0;
        theme::fitted_table(ui, p, ("scope_table", exclude), table_h, &COLS, |ui, w| {
            theme::table_header(ui, p, &[("Enabled", w[0]), ("Prefix / Host / URL", w[1]), ("Subdomains", w[2])]);
            let list = if exclude { &mut app.project.target_scope.exclude } else { &mut app.project.target_scope.include };
            if list.is_empty() {
                egui::Frame::new().inner_margin(egui::Margin::symmetric(8, 6)).show(ui, |ui| {
                    ui.label(RichText::new(if exclude { "No exclusions." } else { "No include rules: everything is in scope." }).size(theme::FONT_UI).color(p.disabled));
                });
            } else {
                egui::ScrollArea::vertical().id_salt(("scope_rows", exclude)).max_height(rows_h).auto_shrink([false, false]).show(ui, |ui| {
                    for (i, rule) in list.iter_mut().enumerate() {
                        let (resp, cells) = theme::table_row_cells(ui, p, ("scope_row", exclude, i), w, theme::WIDGET_ROW_HEIGHT, sel == Some(i), i % 2 == 1, None);
                        let mut en = rule.enabled;
                        if ui.put(cells[0], egui::Checkbox::without_text(&mut en)).changed() { rule.enabled = en; }
                        let fg = if sel == Some(i) { p.selection_text } else { p.text };
                        let clip = cells[1].intersect(ui.clip_rect());
                        if clip.is_positive() {
                            ui.painter().with_clip_rect(clip).text(
                                egui::pos2(cells[1].left(), cells[1].center().y),
                                egui::Align2::LEFT_CENTER,
                                &rule.prefix,
                                egui::FontId::monospace(theme::FONT_UI),
                                fg,
                            );
                        }
                        let mut sub = rule.subdomains;
                        if ui.put(cells[2], egui::Checkbox::without_text(&mut sub)).changed() { rule.subdomains = sub; }
                        if resp.clicked() { app.project.scope_sel = Some((exclude, i)); }
                        if resp.double_clicked() {
                            edit = Some(ScopeEdit { index: Some(i), text: rule.prefix.clone(), subdomains: rule.subdomains, error: String::new() });
                        }
                    }
                });
            }
        });
    });
    if let Some(i) = remove {
        if exclude { app.target_scope.exclude.remove(i); } else { app.target_scope.include.remove(i); }
        app.scope_sel = None;
        edit = edit.filter(|e| e.index.is_none());
    }
    let mut close = false;
    if let Some(e) = edit.as_mut() {
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(if e.index.is_some() { "Edit rule:" } else { "New rule:" }).color(p.text));
            let field_w = ui.available_width().clamp(140.0, 320.0);
            let field = ui.add(egui::TextEdit::singleline(&mut e.text).desired_width(field_w).font(egui::FontId::monospace(theme::FONT_CODE))
                .hint_text("https://example.com/  or  *.example.com"));
            if field.changed() { e.error.clear(); }
            ui.checkbox(&mut e.subdomains, "Include subdomains");
            let submit = theme::primary_button(ui, p, "OK").clicked() || (field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)));
            if theme::plain_button(ui, p, "Cancel", true).clicked() { close = true; }
            if submit {
                let text = e.text.trim().to_string();
                if text.is_empty() {
                    e.error = "Enter a prefix, host or URL.".into();
                } else {
                    let list = if exclude { &mut app.target_scope.exclude } else { &mut app.target_scope.include };
                    match e.index.filter(|&i| i < list.len()) {
                        Some(i) => { list[i].prefix = text; list[i].subdomains = e.subdomains; }
                        None => {
                            list.push(crate::scope::ScopeRule { subdomains: e.subdomains, ..crate::scope::ScopeRule::new(text) });
                            app.scope_sel = Some((exclude, list.len() - 1));
                        }
                    }
                    close = true;
                }
            }
        });
        if !e.error.is_empty() {
            ui.label(RichText::new(&e.error).size(theme::FONT_CAPTION).color(p.error));
        }
    }
    if close { edit = None; }
    ui.data_mut(|d| match edit {
        Some(e) => d.insert_temp(edit_id, e),
        None => d.remove::<ScopeEdit>(edit_id),
    });
}

fn target_issues(app: &mut App, ui: &mut Ui, p: &Palette) {
    // The header is registered first, before either panel, so it spans the whole tab and the
    // split starts strictly under it: the divider and its resize handle then have only the
    // table and the detail pane between them, and never the header.
    let mut open_target_docs = false;
    egui::TopBottomPanel::top("issues_header")
        .resizable(false)
        .frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin { left: 2, right: 2, top: 8, bottom: 6 }))
        .show_separator_line(false)
        .show_inside(ui, |ui| {
            if theme::section_title(
                ui,
                p,
                "Finding definitions",
                "This listing contains the definitions of all findings that can be detected by the scanner. Click to open Target documentation.",
            ) {
                open_target_docs = true;
            }
        });
    if open_target_docs {
        crate::actions::open_docs_page(app, "target");
    }
    let defs = issue_defs::ISSUE_DEFS;
    // The three columns need 480px between them, plus the well's own padding. The listing is
    // fixed at a width that shows all of them, with nothing to drag: there is no reading of
    // this table that wants a narrower Name column. It gives way only on a window too narrow
    // to hold that and a definition beside it, and never below 300px.
    let list_range = theme::panel_width_range(ui.max_rect().width(), 220.0, 560.0, 0.58, 220.0);
    let list_w = *list_range.end();
    egui::SidePanel::left("issuelist").resizable(false).exact_width(list_w)
        .frame(egui::Frame::NONE)
        .show_separator_line(false)
        .show_inside(ui, |ui| {
            const ISSUE_COLS: [(f32, f32); 3] = [(290.0, 1.0), (110.0, 0.0), (90.0, 0.0)];
            let table_h = ui.available_height().max(0.0);
            theme::fitted_table(ui, p, "issue_defs_table", table_h, &ISSUE_COLS, |ui, w| {
                theme::table_header(ui, p, &[("Name", w[0]), ("Typical severity", w[1]), ("CWE", w[2])]);
                egui::ScrollArea::vertical().id_salt("issue_defs_rows").auto_shrink([false, false])
                    .show_rows(ui, theme::ROW_HEIGHT, defs.len(), |ui, range| {
                        for (i, (cwe, name, sev)) in defs.iter().enumerate().skip(range.start).take(range.len()) {
                            let sel = app.global.issue_sel == i;
                            let sev_col = theme::sev_color(p, *sev);
                            let sev = sev.label();
                            let r = theme::table_row(ui, p, &[
                                ((*name).into(), w[0], None),
                                (sev.into(), w[1], Some(sev_col)),
                                (scan::cwe_label(*cwe), w[2], None),
                            ], sel, i % 2 == 1);
                            r.widget_info(|| {
                                egui::WidgetInfo::selected(egui::WidgetType::Button, true, sel, format!("{name} ({sev})"))
                            });
                            if r.clicked() {
                                app.global.issue_sel = i;
                            }
                        }
                    });
            });
        });
    egui::CentralPanel::default().frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin { left: 14, right: 6, top: 4, bottom: 4 })).show_inside(ui, |ui| {
        let (cwe, name, sev) = defs[app.global.issue_sel.min(defs.len() - 1)];
        let sev_col = theme::sev_color(p, sev);
        let sev = sev.label();
        let weakness = cwe_catalog::lookup(cwe);
        egui::ScrollArea::vertical().id_salt("issue_def_detail").auto_shrink([false, false]).show(ui, |ui| {
            ui.label(bold(name, theme::FONT_TITLE).color(p.strong));
            ui.add_space(8.0);
            ui.label(bold("Typical severity", theme::FONT_UI).color(p.strong));
            ui.colored_label(sev_col, sev);
            ui.add_space(10.0);
            ui.label(bold("Weakness class", theme::FONT_UI).color(p.strong));
            match issue_defs::cwe_url(cwe) {
                Some(url) => { ui.hyperlink_to(cwe_catalog::title(cwe), url); }
                None => { ui.label(RichText::new(scan::cwe_label(cwe)).color(p.text)); }
            }
            if let Some(w) = weakness {
                ui.add_space(10.0);
                ui.label(bold("Description", theme::FONT_UI).color(p.strong));
                ui.add(egui::Label::new(RichText::new(&w.description).color(p.text)).wrap());
                if !w.mitigations.is_empty() {
                    ui.add_space(10.0);
                    ui.label(bold("Remediation", theme::FONT_UI).color(p.strong));
                    for m in &w.mitigations {
                        ui.add(egui::Label::new(RichText::new(format!("- {m}")).color(p.text)).wrap());
                        ui.add_space(4.0);
                    }
                }
                ui.add_space(10.0);
                ui.label(RichText::new(format!("From MITRE CWE {}. CWE is a trademark of The MITRE Corporation.", cwe_catalog::version()))
                    .size(theme::FONT_CAPTION).color(p.disabled));
            }
        });
    });
}

/// Target > Discovery: route inventory discovery using user-supplied input iteration sets and
/// names observed in the site map, with recursion and soft-404 baseline filtering (C7).
fn target_discovery(app: &mut App, ui: &mut Ui, p: &Palette) {
    ui.add_space(4.0);
    let avail_w = ui.available_width().max(0.0);
    let cfg_range = theme::panel_width_range(avail_w, 220.0, 420.0, 0.45, 260.0);
    egui::SidePanel::left("disc_config_panel")
        .resizable(true)
        .default_width(330.0_f32.clamp(*cfg_range.start(), *cfg_range.end()))
        .width_range(cfg_range)
        .frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin::same(10)))
        .show_separator_line(true)
        .show_inside(ui, |ui| {
            egui::ScrollArea::vertical().id_salt("disc_cfg_scroll").auto_shrink([false, false]).show(ui, |ui| {
                ui.label(bold("Route Discovery", theme::FONT_TITLE).color(p.strong));
                ui.label(RichText::new("Enumerate routes under a base URL using an input iteration set and site-map names, filtering soft-404 responses.").size(theme::FONT_CAPTION).color(p.disabled));
                ui.add_space(6.0);
                ui.label(RichText::new("Base URL").size(theme::FONT_CAPTION).color(p.disabled));
                ui.add(egui::TextEdit::singleline(&mut app.disc_base_url).id_salt("disc_base_url").desired_width(ui.available_width()).hint_text("https://target.example/"));
                ui.add_space(6.0);
                if input_source_picker(ui, p, &mut app.project.disc_source, &app.global.settings.scripts, "disc") {
                    theme::input_frame(p).inner_margin(egui::Margin::same(6)).show(ui, |ui| {
                        egui::ScrollArea::vertical().id_salt("disc_list_scroll").max_height(110.0).auto_shrink([false, true]).show(ui, |ui| {
                            ui.add(
                                egui::TextEdit::multiline(&mut app.project.disc_list)
                                    .id_salt("disc_list")
                                    .desired_rows(5)
                                    .desired_width(f32::INFINITY)
                                    .font(FontId::monospace(theme::FONT_CODE))
                                    .frame(false)
                                    .hint_text("One route segment per line"),
                            );
                        });
                    });
                    ui.add_space(4.0);
                    payload_controls(ui, p, &mut app.project.disc_list, &mut app.project.disc_msg, "disc");
                }
                ui.add_space(6.0);
                let sm_cache_id = egui::Id::new("disc_sitemap_name_count");
                let sm_key = (app.global.project_epoch, app.site_map_cursor, app.site_map.roots.len());
                let sm_count: usize = if let Some((k, n)) = ui.ctx().data(|d| d.get_temp::<((u64, usize, usize), usize)>(sm_cache_id)) {
                    if k == sm_key {
                        n
                    } else {
                        let n = crate::discovery::site_map_names(&app.site_map).len();
                        ui.ctx().data_mut(|d| d.insert_temp(sm_cache_id, (sm_key, n)));
                        n
                    }
                } else {
                    let n = crate::discovery::site_map_names(&app.site_map).len();
                    ui.ctx().data_mut(|d| d.insert_temp(sm_cache_id, (sm_key, n)));
                    n
                };
                ui.checkbox(&mut app.disc_include_sitemap, format!("Include site-map segment names ({sm_count})"));
                ui.checkbox(&mut app.disc_respect_scope, "Restrict to Target > Scope");
                ui.add_space(6.0);
                egui::Grid::new("disc_opts_grid").num_columns(2).spacing([10.0, 4.0]).show(ui, |ui| {
                    theme::grid_label(ui, p, "Extensions");
                    let ext_w = (ui.available_width() - 4.0).clamp(100.0, 170.0);
                    ui.add(egui::TextEdit::singleline(&mut app.disc_extensions).desired_width(ext_w).hint_text(", .json, .txt"));
                    ui.end_row();
                    theme::grid_label(ui, p, "Recursion depth");
                    ui.add(egui::DragValue::new(&mut app.disc_max_depth).range(0..=6));
                    ui.end_row();
                    theme::grid_label(ui, p, "Max requests");
                    ui.add(egui::DragValue::new(&mut app.disc_max_requests).range(10..=50_000));
                    ui.end_row();
                    theme::grid_label(ui, p, "Threads");
                    ui.add(egui::DragValue::new(&mut app.disc_concurrency).range(1..=32));
                    ui.end_row();
                    theme::grid_label(ui, p, "Delay");
                    ui.add(egui::DragValue::new(&mut app.disc_delay_ms).range(0..=10_000).suffix(" ms"));
                    ui.end_row();
                });
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if app.disc_running {
                        if theme::plain_button(ui, p, "Stop", true).clicked() {
                            actions::stop_discovery(app);
                        }
                    } else if theme::action_button(ui, p, "Start discovery", true, egui::vec2(124.0, theme::CONTROL_H)).clicked() {
                        actions::start_discovery(app);
                    }
                    if theme::plain_button(ui, p, "Clear", !app.disc_running && !app.disc_hits.is_empty()).clicked() {
                        app.disc_hits.clear();
                        app.disc_sel = None;
                        app.disc_msg.clear();
                    }
                });
                if !app.disc_msg.is_empty() {
                    ui.add_space(4.0);
                    ui.label(RichText::new(&app.disc_msg).size(theme::FONT_CAPTION).color(p.warning));
                }
            });
        });

    egui::CentralPanel::default()
        .frame(egui::Frame::new().inner_margin(egui::Margin { left: 8, ..Default::default() }))
        .show_inside(ui, |ui| {
            if app.disc_running || app.disc_sent > 0 {
                let frac = if app.disc_max_shown == 0 { 0.0 } else { (app.disc_sent as f32 / app.disc_max_shown as f32).min(1.0) };
                let bar_txt = if app.disc_running {
                    format!("{} requests · {} discovered · {}", app.disc_sent, app.disc_hits.len(), app.disc_last_url)
                } else {
                    format!("{} requests · {} discovered", app.disc_sent, app.disc_hits.len())
                };
                ui.add(egui::ProgressBar::new(frac).text(bar_txt).animate(app.disc_running));
                ui.add_space(4.0);
            }
            let detail = app.disc_sel.and_then(|id| (id != 0).then(|| app.global.history.load(id)).flatten());
            if let Some(e) = detail {
                let avail_h = ui.available_height().max(0.0);
                let max_h = (avail_h * 0.65).max(80.0);
                egui::TopBottomPanel::bottom("disc_detail")
                    .resizable(true)
                    .default_height(220.0)
                    .height_range(80.0_f32.min(max_h)..=max_h)
                    .frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin { top: 6, ..Default::default() }))
                    .show_inside(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(bold(format!("#{}", e.id), theme::FONT_UI).color(p.strong));
                            if theme::plain_button(ui, p, "Repeater", true).on_hover_text("Send to Repeater").clicked() {
                                actions::send_to(app, &e, actions::SendTo::Repeater);
                            }
                            if theme::plain_button(ui, p, "Copy cURL", true).clicked() {
                                ui.ctx().copy_text(actions::entry_as_curl(&e));
                            }
                        });
                        ui.add_space(4.0);
                        let (req_t, resp_t) = (e.request.text(), e.response.text());
                        egui::ScrollArea::vertical()
                            .id_salt("disc_detail_scroll")
                            .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::VisibleWhenNeeded)
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                let h = (ui.available_height() - 22.0).max(40.0);
                                let (out_req, out_resp) = theme::columns(ui, 2, |cols| {
                                    cols[0].label(bold("Request", theme::FONT_UI).color(p.strong));
                                    let req_v = editor::message_view_bytes(&mut cols[0], p, "disc_req", &req_t, e.request.bytes(), h);
                                    cols[1].label(bold("Response", theme::FONT_UI).color(p.strong));
                                    let resp_v = editor::message_view_bytes(&mut cols[1], p, "disc_resp", &resp_t, e.response.bytes(), h);
                                    (req_v, resp_v)
                                });
                                let e_url = actions::entry_url(&e);
                                let e_req = actions::raw_request(&e);
                                attach_view_context_menu(&out_req, &req_t, app, Tab::Target, &e_url, &e_req, Some(&resp_t), &format!("Discovery #{} request", e.id));
                                attach_view_context_menu(&out_resp, &resp_t, app, Tab::Target, &e_url, &e_req, Some(&resp_t), &format!("Discovery #{} response", e.id));
                            });
                    });
            }
            const DISC_COLS: [(f32, f32); 6] = [(168.0, 0.0), (70.0, 0.0), (58.0, 0.0), (54.0, 0.0), (110.0, 0.0), (200.0, 1.0)];
            let table_h = ui.available_height().max(60.0);
            let mut row_pick = None;
            let mut send_pick: Option<(usize, actions::SendTo)> = None;
            theme::fitted_table(ui, p, "disc_table", table_h, &DISC_COLS, |ui, w| {
                theme::table_header(ui, p, &[("Status", w[0]), ("Length", w[1]), ("Type", w[2]), ("Depth", w[3]), ("MIME", w[4]), ("URL", w[5])]);
                if app.disc_hits.is_empty() {
                    egui::Frame::new().inner_margin(egui::Margin::symmetric(10, 8)).show(ui, |ui| {
                        ui.label(RichText::new("No routes discovered yet. Configure a base URL and input set on the left, then click Start discovery.").size(theme::FONT_UI).color(p.disabled));
                    });
                    return;
                }
                let sel = app.disc_sel;
                egui::ScrollArea::vertical().id_salt("disc_rows").auto_shrink([false, false]).show_rows(ui, theme::ROW_HEIGHT, app.disc_hits.len(), |ui, range| {
                    for (i, h) in app.disc_hits.iter().enumerate().skip(range.start).take(range.len()) {
                        let id = h.history_id;
                        let is_sel = id != 0 && sel == Some(id);
                        let muted = if is_sel { None } else { Some(p.disabled) };
                        let cells = [
                            (h.status.clone(), w[0], Some(crate::ui_core::status_color(p, &h.status))),
                            (h.length.to_string(), w[1], None),
                            (if h.is_dir { "Dir".into() } else { "File".into() }, w[2], if h.is_dir { Some(p.badge_info) } else { muted }),
                            (h.depth.to_string(), w[3], muted),
                            (h.mime.clone(), w[4], muted),
                            (h.url.clone(), w[5], None),
                        ];
                        let row = theme::table_row(ui, p, &cells, is_sel, i % 2 == 1);
                        if row.clicked() && id != 0 {
                            row_pick = Some(id);
                        }
                        row.context_menu(|ui| {
                            if theme::context_menu_item(ui, p, "Copy URL", None, true).clicked() {
                                ui.ctx().copy_text(h.url.clone());
                                ui.close_menu();
                            }
                            if id != 0 {
                                ui.separator();
                                if theme::context_menu_item(ui, p, "Send to Repeater", None, true).clicked() {
                                    send_pick = Some((id, actions::SendTo::Repeater));
                                    ui.close_menu();
                                }
                                if theme::context_menu_item(ui, p, "Send to Intruder", None, true).clicked() {
                                    send_pick = Some((id, actions::SendTo::Intruder));
                                    ui.close_menu();
                                }
                                if theme::context_menu_item(ui, p, "Scan this request", None, true).clicked() {
                                    send_pick = Some((id, actions::SendTo::Scanner));
                                    ui.close_menu();
                                }
                            }
                        });
                    }
                });
            });
            if let Some(id) = row_pick {
                app.disc_sel = (app.disc_sel != Some(id)).then_some(id);
            }
            if let Some((id, to)) = send_pick {
                if let Some(e) = app.global.history.load(id) {
                    actions::send_to(app, &e, to);
                }
            }
        });
}

