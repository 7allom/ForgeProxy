//! The thirteen tool screens, each matching its reference screenshot's default state.

use crate::actions;
use crate::decoder_ops;
use crate::editor;
use crate::intruder::{self, AttackType};
use crate::cwe_catalog;
use crate::issue_defs;
use crate::scan;
use crate::state::{App, DecBlock, Tab};
use crate::theme::{self, bold, EmptyIcon, Palette};
use crate::ui_core::{method_color, sub_tabs};
use eframe::egui;
use egui::{Color32, FontId, RichText, Stroke, Ui};

fn sev_color(p: &Palette, s: &str) -> Color32 {
    match s { "High" => p.high, "Medium" => p.medium, "Low" => p.low, _ => p.info }
}

// ---- Target (picture-9, 10, 11) -----------------------------------------
pub fn target(app: &mut App, ui: &mut Ui, p: &Palette) {
    sub_tabs(ui, p, Tab::Target.sub_views(), &mut app.target_sub);
    match app.target_sub {
        1 => target_scope(app, ui, p),
        2 => target_issues(app, ui, p),
        3 => target_discovery(app, ui, p),
        _ => {
            if app.history.is_empty() {
                let (_, open) = theme::empty_state(ui, p, EmptyIcon::SiteMap, "Site map URL view is empty",
                    "The site map shows the contents of your target applications and any issues found. \
                     Run a scan from the Dashboard or send requests from Repeater to populate it.", Some("New scan"));
                if open { app.tab = Tab::Dashboard; app.show_new_scan = true; }
            } else {
                crate::ui_target::site_map(app, ui, p);
            }
        }
    }
}

fn target_scope(app: &mut App, ui: &mut Ui, p: &Palette) {
    egui::ScrollArea::vertical().id_salt("scope_page").auto_shrink([false, false]).show(ui, |ui| {
        ui.set_max_width(ui.available_width());
        ui.add_space(6.0);
        theme::section_title(ui, p, "Target scope", "Define which hosts and URLs count as in scope across HTTP history, Site map, and Logger.");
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
        let table_h = 22.0 + theme::WIDGET_ROW_HEIGHT * 5.0 + 2.0;
        theme::fitted_table(ui, p, ("scope_table_advanced", exclude), table_h, &COLS, |ui, w| {
            theme::table_header(ui, p, &[("Enabled", w[0]), ("Protocol", w[1]), ("Host", w[2]), ("Port", w[3]), ("File", w[4])]);
            let list = if exclude { &mut app.target_scope.exclude } else { &mut app.target_scope.include };
            if list.is_empty() {
                egui::Frame::new().inner_margin(egui::Margin::symmetric(8, 6)).show(ui, |ui| {
                    ui.label(RichText::new(if exclude { "No exclusions." } else { "No include rules: everything is in scope." }).size(theme::FONT_UI).color(p.disabled));
                });
            } else {
                egui::ScrollArea::vertical().id_salt(("scope_adv_rows", exclude)).auto_shrink([false, false]).show(ui, |ui| {
                    for i in 0..list.len() {
                        let (resp, cells) = theme::table_row_cells(ui, p, ("scope_adv", exclude, i), w, theme::WIDGET_ROW_HEIGHT, sel == Some(i), i % 2 == 1, None);
                        let mut en = list[i].enabled;
                        if ui.put(cells[0], egui::Checkbox::without_text(&mut en)).changed() {
                            list[i].enabled = en;
                        }
                        let bad = list[i].bad_patterns();
                        let fallback = (!list[i].has_parts()).then(|| list[i].prefix.clone());
                        let values: [(String, Option<&str>); 4] = match &fallback {
                            Some(prefix) => [(format!("whole URL: {prefix}"), None), (String::new(), None), (String::new(), None), (String::new(), None)],
                            None => [
                                (list[i].protocol.label().to_string(), None),
                                (list[i].host.clone(), Some("Host")),
                                (list[i].port.clone(), Some("Port")),
                                (list[i].file.clone(), Some("File")),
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
                        if resp.clicked() { app.scope_sel = Some((exclude, i)); }
                        if resp.double_clicked() { edit = Some(AdvancedScopeEdit { index: Some(i), ..of(&list[i]) }); }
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
        let table_h = 22.0 + theme::WIDGET_ROW_HEIGHT * 5.0 + 2.0;
        theme::fitted_table(ui, p, ("scope_table", exclude), table_h, &COLS, |ui, w| {
            theme::table_header(ui, p, &[("Enabled", w[0]), ("Prefix / Host / URL", w[1]), ("Subdomains", w[2])]);
            let list = if exclude { &mut app.target_scope.exclude } else { &mut app.target_scope.include };
            if list.is_empty() {
                egui::Frame::new().inner_margin(egui::Margin::symmetric(8, 6)).show(ui, |ui| {
                    ui.label(RichText::new(if exclude { "No exclusions." } else { "No include rules: everything is in scope." }).size(theme::FONT_UI).color(p.disabled));
                });
            } else {
                egui::ScrollArea::vertical().id_salt(("scope_rows", exclude)).auto_shrink([false, false]).show(ui, |ui| {
                    for i in 0..list.len() {
                        let (resp, cells) = theme::table_row_cells(ui, p, ("scope_row", exclude, i), w, theme::WIDGET_ROW_HEIGHT, sel == Some(i), i % 2 == 1, None);
                        let mut en = list[i].enabled;
                        if ui.put(cells[0], egui::Checkbox::without_text(&mut en)).changed() { list[i].enabled = en; }
                        let fg = if sel == Some(i) { p.selection_text } else { p.text };
                        let clip = cells[1].intersect(ui.clip_rect());
                        if clip.is_positive() {
                            ui.painter().with_clip_rect(clip).text(
                                egui::pos2(cells[1].left(), cells[1].center().y),
                                egui::Align2::LEFT_CENTER,
                                &list[i].prefix,
                                egui::FontId::monospace(theme::FONT_UI),
                                fg,
                            );
                        }
                        let mut sub = list[i].subdomains;
                        if ui.put(cells[2], egui::Checkbox::without_text(&mut sub)).changed() { list[i].subdomains = sub; }
                        if resp.clicked() { app.scope_sel = Some((exclude, i)); }
                        if resp.double_clicked() {
                            edit = Some(ScopeEdit { index: Some(i), text: list[i].prefix.clone(), subdomains: list[i].subdomains, error: String::new() });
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
            let field_w = ui.available_width().min(320.0).max(140.0);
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
    egui::TopBottomPanel::top("issues_header")
        .resizable(false)
        .frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin { left: 2, right: 2, top: 8, bottom: 6 }))
        .show_separator_line(false)
        .show_inside(ui, |ui| {
            theme::section_title(ui, p, "Issue definitions",
                "This listing contains the definitions of all issues that can be detected by the scanner.");
        });
    let defs = issue_defs::ISSUE_DEFS;
    // The three columns need 480px between them, plus the well's own padding. The listing is
    // fixed at a width that shows all of them, with nothing to drag: there is no reading of
    // this table that wants a narrower Name column. It gives way only on a window too narrow
    // to hold that and a definition beside it, and never below 300px.
    let list_w = 560.0_f32.min((ui.max_rect().width() - 220.0).max((ui.max_rect().width() * 0.58).min(300.0)).max(60.0));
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
                            let sel = app.issue_sel == i;
                            let sev = sev.label();
                            let r = theme::table_row(ui, p, &[
                                ((*name).into(), w[0], None),
                                (sev.into(), w[1], Some(sev_color(p, sev))),
                                (scan::cwe_label(*cwe), w[2], None),
                            ], sel, i % 2 == 1);
                            r.widget_info(|| {
                                egui::WidgetInfo::selected(egui::WidgetType::Button, true, sel, format!("{name} ({sev})"))
                            });
                            if r.clicked() {
                                app.issue_sel = i;
                            }
                        }
                    });
            });
        });
    egui::CentralPanel::default().frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin { left: 14, right: 6, top: 4, bottom: 4 })).show_inside(ui, |ui| {
        let (cwe, name, sev) = defs[app.issue_sel.min(defs.len() - 1)];
        let sev = sev.label();
        let weakness = cwe_catalog::lookup(cwe);
        egui::ScrollArea::vertical().id_salt("issue_def_detail").auto_shrink([false, false]).show(ui, |ui| {
            ui.label(bold(name, theme::FONT_TITLE).color(p.strong));
            ui.add_space(8.0);
            ui.label(bold("Typical severity", theme::FONT_UI).color(p.strong));
            ui.colored_label(sev_color(p, sev), sev);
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
                        ui.add(egui::Label::new(RichText::new(format!("• {m}")).color(p.text)).wrap());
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
    let max_cfg = (avail_w * 0.45).min(420.0).max(0.0);
    let min_cfg = 280.0_f32.min(max_cfg);
    egui::SidePanel::left("disc_config_panel")
        .resizable(true)
        .default_width(330.0_f32.clamp(min_cfg, max_cfg.max(min_cfg)))
        .width_range(min_cfg..=max_cfg.max(min_cfg))
        .frame(egui::Frame::new().fill(p.deep).stroke(Stroke::new(1.0_f32, p.border_subtle)).corner_radius(egui::CornerRadius::same(p.corner)).inner_margin(egui::Margin::same(10)))
        .show_separator_line(false)
        .show_inside(ui, |ui| {
            egui::ScrollArea::vertical().id_salt("disc_cfg_scroll").auto_shrink([false, false]).show(ui, |ui| {
                ui.label(bold("Route Discovery", theme::FONT_TITLE).color(p.strong));
                ui.label(RichText::new("Enumerate routes under a base URL using an input iteration set and site-map names, filtering soft-404 responses.").size(theme::FONT_CAPTION).color(p.disabled));
                ui.add_space(6.0);
                ui.label(RichText::new("Base URL").size(theme::FONT_CAPTION).color(p.disabled));
                ui.add(egui::TextEdit::singleline(&mut app.disc_base_url).id_salt("disc_base_url").desired_width(ui.available_width()).hint_text("https://target.example/"));
                ui.add_space(6.0);
                if input_source_picker(ui, p, &mut app.disc_source, &app.settings.scripts, "disc") {
                    theme::input_frame(p).inner_margin(egui::Margin::same(6)).show(ui, |ui| {
                        egui::ScrollArea::vertical().id_salt("disc_list_scroll").max_height(110.0).auto_shrink([false, true]).show(ui, |ui| {
                            ui.add(
                                egui::TextEdit::multiline(&mut app.disc_list)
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
                    payload_controls(ui, p, &mut app.disc_list, &mut app.disc_msg, "disc");
                }
                ui.add_space(6.0);
                let sm_count = crate::discovery::site_map_names(&app.site_map).len();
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
            let detail = app.disc_sel.and_then(|id| (id != 0).then(|| app.history.load(id)).flatten());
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
                            if ui.button("Copy URL").clicked() {
                                ui.ctx().copy_text(h.url.clone());
                                ui.close_menu();
                            }
                            if id != 0 {
                                ui.separator();
                                if ui.button("Send to Repeater").clicked() {
                                    send_pick = Some((id, actions::SendTo::Repeater));
                                    ui.close_menu();
                                }
                                if ui.button("Send to Intruder").clicked() {
                                    send_pick = Some((id, actions::SendTo::Intruder));
                                    ui.close_menu();
                                }
                                if ui.button("Scan this request").clicked() {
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
                if let Some(e) = app.history.load(id) {
                    actions::send_to(app, &e, to);
                }
            }
        });
}

// ---- Intruder (picture-16) ----------------------------------------------
pub fn intruder(app: &mut App, ui: &mut Ui, p: &Palette) {
    // the two sides of the target/Host sync as they stood before this frame's edits
    let (target_before, template_before) = (app.int_target.clone(), app.int_template.clone());
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        let combo_w = ui.available_width().min(220.0).max(130.0);
        egui::ComboBox::from_id_salt("attack").width(combo_w)
            .selected_text(format!("{} attack", app.int_attack.label()))
            .show_ui(ui, |ui| { for t in AttackType::ALL { ui.selectable_value(&mut app.int_attack, t, format!("{} attack", t.label())); } });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let running = app.int_running;
            let problem = actions::attack_problem(app);
            let start = theme::action_button(ui, p, "Start attack", !running && problem.is_none(), egui::vec2(110.0, theme::CONTROL_H));
            if start.clicked() {
                actions::start_attack(app);
            }
            if running || !app.int_results.is_empty() {
                let label = if running { "Show attack".to_string() } else { format!("Show results ({})", app.int_results.len()) };
                if theme::plain_button(ui, p, &label, true).clicked() { app.show_attack = true; }
            }
            if theme::plain_button(ui, p, "Load…", !running).on_hover_text("Load saved attack configuration (JSON)").clicked() {
                if let Some(path) = rfd::FileDialog::new().add_filter("Attack config", &["json"]).add_filter("All files", &["*"]).pick_file() {
                    match std::fs::read_to_string(&path).and_then(|s| serde_json::from_str::<intruder::AttackConfig>(&s).map_err(std::io::Error::other)) {
                        Ok(cfg) => {
                            actions::intruder_apply_config(app, cfg);
                            app.int_msg = format!("Loaded attack config from {}", path.display());
                        }
                        Err(e) => app.int_msg = format!("Couldn't load config: {e}"),
                    }
                }
            }
            if theme::plain_button(ui, p, "Save…", true).on_hover_text("Save attack configuration (JSON)").clicked() {
                if let Some(path) = rfd::FileDialog::new().set_file_name("attack.json").add_filter("Attack config", &["json"]).save_file() {
                    let cfg = actions::intruder_export_config(app);
                    match serde_json::to_string_pretty(&cfg).map_err(std::io::Error::other).and_then(|s| crate::paths::write_private(&path, s.as_bytes()).map_err(std::io::Error::other)) {
                        Ok(()) => app.int_msg = format!("Saved attack config to {}", path.display()),
                        Err(e) => app.int_msg = format!("Couldn't save config: {e}"),
                    }
                }
            }
            let note = if running { None } else { problem.or_else(|| (!app.int_msg.is_empty()).then(|| app.int_msg.clone())) };
            if let Some(note) = note {
                let room = (ui.available_width() - 8.0).max(0.0);
                if room > 40.0 {
                    ui.allocate_ui_with_layout(egui::vec2(room, theme::CONTROL_H), egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.add(egui::Label::new(RichText::new(&note).size(theme::FONT_CAPTION).color(p.warning)).truncate())
                            .on_hover_text(&note);
                    });
                }
            }
        });
    });
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new("Target").color(p.text));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.checkbox(&mut app.int_update_host, "Update Host header to match target")
                .on_hover_text("Off sends the Host header written below verbatim");
            let room = (ui.available_width() - ui.spacing().item_spacing.x).max(80.0);
            ui.add(egui::TextEdit::singleline(&mut app.int_target).desired_width(room));
        });
    });
    if intruder::host_marked(&app.int_template) {
        ui.add(egui::Label::new(RichText::new("Host header contains payload positions; editing Target leaves it unchanged.")
            .size(theme::FONT_CAPTION).color(p.warning)).wrap());
    }
    ui.add_space(6.0);
    let avail_w = ui.available_width().max(0.0);
    let max_pay = (avail_w * 0.55).min(640.0).max(0.0);
    let min_pay = 310.0_f32.min(max_pay);
    egui::SidePanel::right("payloads").resizable(true).default_width(360.0_f32.clamp(min_pay, max_pay.max(min_pay))).width_range(min_pay..=max_pay.max(min_pay))
        .frame(egui::Frame::new().fill(p.deep).stroke(Stroke::new(1.0_f32, p.border_subtle)).corner_radius(egui::CornerRadius::same(p.corner)).inner_margin(egui::Margin::same(10)))
        .show_separator_line(false)
        .show_inside(ui, |ui| {
            egui::ScrollArea::vertical().id_salt("int_payloads_panel").auto_shrink([false, false]).show(ui, |ui| {
                ui.label(bold("Payloads", theme::FONT_TITLE).color(p.strong));
                ui.add_space(6.0);
                let set_count = actions::intruder_set_count(app);
                actions::ensure_intruder_sets(app, set_count);
                if app.int_active_set >= set_count {
                    app.int_active_set = 0;
                }
                let positions = intruder::count_positions(&app.int_template);
                let mut counts = Vec::with_capacity(set_count);
                counts.push(input_set_len(ui.ctx(), &app.int_source_a, &app.int_payloads, &app.settings.scripts).unwrap_or(0));
                if set_count >= 2 {
                    counts.push(input_set_len(ui.ctx(), &app.int_source_b, &app.int_payloads_b, &app.settings.scripts).unwrap_or(0));
                }
                for k in 2..set_count {
                    let cfg = &app.int_extra_sets[k - 2];
                    counts.push(input_set_len(ui.ctx(), &cfg.source, &cfg.list, &app.settings.scripts).unwrap_or(0));
                }
                let active_count = counts.get(app.int_active_set).copied().unwrap_or(0);
                let total = intruder::request_count_sets(app.int_attack, positions, &counts);
                egui::Grid::new("int_payload_meta").num_columns(2).spacing([14.0, 4.0]).show(ui, |ui| {
                    ui.label(RichText::new("Payload set").size(theme::FONT_CAPTION).color(p.disabled));
                    if set_count > 1 {
                        let sel_text = format!("Set {} ({})", app.int_active_set + 1, count_label(active_count));
                        egui::ComboBox::from_id_salt("int_set_picker").width(150.0).selected_text(sel_text).show_ui(ui, |ui| {
                            for (k, &c) in counts.iter().enumerate() {
                                ui.selectable_value(&mut app.int_active_set, k, format!("Set {} ({})", k + 1, count_label(c)));
                            }
                        });
                    } else {
                        ui.label(RichText::new("All positions").size(theme::FONT_UI).color(p.text));
                    }
                    ui.end_row();
                    ui.label(RichText::new("Payloads").size(theme::FONT_CAPTION).color(p.disabled));
                    ui.label(RichText::new(count_label(active_count)).size(theme::FONT_UI).monospace().color(p.text));
                    ui.end_row();
                    ui.label(RichText::new("Requests").size(theme::FONT_CAPTION).color(p.disabled));
                    ui.label(RichText::new(count_label(total)).size(theme::FONT_UI).monospace().color(p.strong));
                    ui.end_row();
                });
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Encoding").size(theme::FONT_CAPTION).color(p.disabled));
                    let enc_w = (ui.available_width() - 4.0).clamp(140.0, 260.0);
                    egui::ComboBox::from_id_salt("int_payload_encoding")
                        .width(enc_w)
                        .selected_text(app.int_payload_encoding.label())
                        .show_ui(ui, |ui| {
                            for enc in intruder::PayloadEncoding::ALL {
                                ui.selectable_value(&mut app.int_payload_encoding, enc, enc.label());
                            }
                        });
                });
                ui.add_space(6.0);
                let payload_box = |ui: &mut Ui, text: &mut String, rows: usize, salt: &str| {
                    theme::input_frame(p).inner_margin(egui::Margin::same(6)).show(ui, |ui| {
                        egui::ScrollArea::vertical().id_salt(salt).max_height(rows as f32 * 18.0).auto_shrink([false, true]).show(ui, |ui| {
                            ui.add(egui::TextEdit::multiline(text).id_salt(salt).desired_rows(rows).desired_width(f32::INFINITY)
                                .font(FontId::monospace(theme::FONT_CODE)).frame(false).hint_text("One payload per line"));
                        });
                    });
                };
                let set_idx = app.int_active_set;
                let salt = format!("set_{set_idx}");
                let scripts_ref = &app.settings.scripts;
                let msg = &mut app.int_msg;
                let (source, list, rules): (&mut intruder::InputSource, &mut String, &mut Vec<intruder::ProcessingRule>) = match set_idx {
                    0 => (&mut app.int_source_a, &mut app.int_payloads, &mut app.int_rules_a),
                    1 => (&mut app.int_source_b, &mut app.int_payloads_b, &mut app.int_rules_b),
                    k => {
                        let cfg = &mut app.int_extra_sets[k - 2];
                        (&mut cfg.source, &mut cfg.list, &mut cfg.rules)
                    }
                };
                if input_source_picker(ui, p, source, scripts_ref, &salt) {
                    payload_box(ui, list, 6, &format!("int_payloads_{salt}"));
                    ui.add_space(4.0);
                    payload_controls(ui, p, list, msg, &salt);
                }
                ui.add_space(8.0);
                // Per-value processing rules for the active set (A12)
                egui::CollapsingHeader::new(
                    RichText::new(format!("Processing rules ({})", rules.len())).size(theme::FONT_UI).color(p.strong),
                )
                .id_salt(("int_proc_rules", set_idx))
                .default_open(!rules.is_empty())
                .show(ui, |ui| {
                    let mut remove_idx = None;
                    let mut swap_up = None;
                    for (idx, rule) in rules.iter().enumerate() {
                        let summary = format!("{}. {}", idx + 1, rule.summary());
                        ui.horizontal(|ui| {
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if theme::compact_button(ui, p, "×", true).on_hover_text("Remove rule").clicked() {
                                    remove_idx = Some(idx);
                                }
                                if idx > 0 && theme::compact_button(ui, p, "Up", true).on_hover_text("Move up").clicked() {
                                    swap_up = Some(idx);
                                }
                                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                                    ui.add(egui::Label::new(RichText::new(&summary).size(theme::FONT_CAPTION).monospace().color(p.text)).truncate())
                                        .on_hover_text(&summary);
                                });
                            });
                        });
                    }
                    if let Some(i) = remove_idx {
                        rules.remove(i);
                    } else if let Some(i) = swap_up {
                        rules.swap(i - 1, i);
                    }
                    ui.add_space(4.0);
                    let kinds = intruder::ProcessingRule::KINDS;
                    app.int_new_rule_kind = app.int_new_rule_kind.min(kinds.len() - 1);
                    ui.horizontal(|ui| {
                        egui::ComboBox::from_id_salt("int_new_rule_kind").width(135.0)
                            .selected_text(kinds[app.int_new_rule_kind])
                            .show_ui(ui, |ui| {
                                for (k, label) in kinds.iter().enumerate() {
                                    ui.selectable_value(&mut app.int_new_rule_kind, k, *label);
                                }
                            });
                        if theme::plain_button(ui, p, "Add", true).clicked() {
                            let mut rule = intruder::ProcessingRule::of_kind(app.int_new_rule_kind);
                            match &mut rule {
                                intruder::ProcessingRule::Prefix { value } | intruder::ProcessingRule::Suffix { value } => {
                                    *value = app.int_new_rule_arg1.clone();
                                }
                                intruder::ProcessingRule::RegexReplace { pattern, replacement } => {
                                    *pattern = app.int_new_rule_arg1.clone();
                                    *replacement = app.int_new_rule_arg2.clone();
                                }
                                _ => {}
                            }
                            rules.push(rule);
                            app.int_new_rule_arg1.clear();
                            app.int_new_rule_arg2.clear();
                        }
                    });
                    if matches!(app.int_new_rule_kind, 0 | 1) {
                        ui.add(egui::TextEdit::singleline(&mut app.int_new_rule_arg1).desired_width(ui.available_width()).hint_text("Text to prepend or append"));
                    } else if app.int_new_rule_kind == 14 {
                        ui.add(egui::TextEdit::singleline(&mut app.int_new_rule_arg1).desired_width(ui.available_width()).hint_text("Regex pattern"));
                        ui.add(egui::TextEdit::singleline(&mut app.int_new_rule_arg2).desired_width(ui.available_width()).hint_text("Replacement"));
                    }
                });
                ui.add_space(8.0);
                // Baseline & Grep-Match / Regex Extract rules (A11)
                egui::CollapsingHeader::new(
                    RichText::new(format!("Analysis & grep ({})", app.int_grep_match.len() + app.int_grep_extract.len())).size(theme::FONT_UI).color(p.strong),
                )
                .id_salt("int_analysis_grep")
                .default_open(!app.int_grep_match.is_empty() || !app.int_grep_extract.is_empty())
                .show(ui, |ui| {
                    ui.checkbox(&mut app.int_compare_baseline, "Compare against baseline response")
                        .on_hover_text("Sends one baseline request (template defaults) first and flags rows whose status, length, or body differs");
                    ui.add_space(4.0);
                    ui.label(bold("Grep match", theme::FONT_CAPTION).color(p.strong));
                    let mut del_m = None;
                    for (idx, r) in app.int_grep_match.iter().enumerate() {
                        let tag = if r.regex { "re" } else { "str" };
                        let text = format!("[{tag}] {}: {}", r.display_label(), r.pattern);
                        ui.horizontal(|ui| {
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if theme::compact_button(ui, p, "×", true).on_hover_text("Remove match rule").clicked() { del_m = Some(idx); }
                                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                                    ui.add(egui::Label::new(RichText::new(&text).size(theme::FONT_CAPTION).monospace().color(p.text)).truncate())
                                        .on_hover_text(&text);
                                });
                            });
                        });
                    }
                    if let Some(i) = del_m { app.int_grep_match.remove(i); }
                    ui.horizontal(|ui| {
                        ui.add(egui::TextEdit::singleline(&mut app.int_new_grep_label).desired_width(68.0).hint_text("Label"));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if theme::plain_button(ui, p, "Add", !app.int_new_grep_pattern.trim().is_empty()).clicked() {
                                app.int_grep_match.push(intruder::GrepMatchRule {
                                    label: app.int_new_grep_label.trim().to_string(),
                                    pattern: app.int_new_grep_pattern.clone(),
                                    regex: app.int_new_grep_regex,
                                    case_sensitive: app.int_new_grep_case,
                                });
                                app.int_new_grep_label.clear();
                                app.int_new_grep_pattern.clear();
                            }
                            let pat_w = (ui.available_width() - 4.0).max(50.0);
                            ui.add(egui::TextEdit::singleline(&mut app.int_new_grep_pattern).desired_width(pat_w).hint_text("Match text or regex"));
                        });
                    });
                    ui.horizontal(|ui| {
                        ui.checkbox(&mut app.int_new_grep_regex, "Regex");
                        ui.checkbox(&mut app.int_new_grep_case, "Case-sensitive");
                    });
                    ui.add_space(6.0);
                    ui.label(bold("Regex extract columns", theme::FONT_CAPTION).color(p.strong));
                    let mut del_e = None;
                    for (idx, r) in app.int_grep_extract.iter().enumerate() {
                        let text = format!("{}: {}", r.display_name(), r.pattern);
                        ui.horizontal(|ui| {
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if theme::compact_button(ui, p, "×", true).on_hover_text("Remove extract column").clicked() { del_e = Some(idx); }
                                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                                    ui.add(egui::Label::new(RichText::new(&text).size(theme::FONT_CAPTION).monospace().color(p.text)).truncate())
                                        .on_hover_text(&text);
                                });
                            });
                        });
                    }
                    if let Some(i) = del_e { app.int_grep_extract.remove(i); }
                    ui.horizontal(|ui| {
                        ui.add(egui::TextEdit::singleline(&mut app.int_new_extract_name).desired_width(68.0).hint_text("Column"));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if theme::plain_button(ui, p, "Add", !app.int_new_extract_pattern.trim().is_empty()).clicked() {
                                app.int_grep_extract.push(intruder::GrepExtractRule {
                                    name: app.int_new_extract_name.trim().to_string(),
                                    pattern: app.int_new_extract_pattern.clone(),
                                });
                                app.int_new_extract_name.clear();
                                app.int_new_extract_pattern.clear();
                            }
                            let pat_w = (ui.available_width() - 4.0).max(50.0);
                            ui.add(egui::TextEdit::singleline(&mut app.int_new_extract_pattern).desired_width(pat_w).hint_text("Regex (group 1)"));
                        });
                    });
                });
            });
        });
    egui::CentralPanel::default().frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin { right: 8, ..Default::default() })).show_inside(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(bold("Positions", theme::FONT_UI).color(p.strong));
            if theme::plain_button(ui, p, "Add §", app.int_sel.is_some()).on_hover_text("Mark selected text as a payload position").clicked() {
                if let Some((a, b)) = app.int_sel {
                    let chars: Vec<char> = app.int_template.chars().collect();
                    let (a, b) = (a.min(chars.len()), b.min(chars.len()));
                    let mut out: String = chars[..a].iter().collect();
                    out.push('§');
                    out.extend(&chars[a..b]);
                    out.push('§');
                    out.extend(&chars[b..]);
                    app.int_template = out;
                    app.int_sel = None;
                }
            }
            if theme::plain_button(ui, p, "Clear §", true).clicked() { app.int_template = app.int_template.replace('§', ""); }
            if theme::plain_button(ui, p, "Auto §", true).clicked() { app.int_template = crate::intruder::auto_positions(&app.int_template); }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(RichText::new(intruder::positions_label(intruder::count_positions(&app.int_template))).size(theme::FONT_CAPTION).color(p.disabled));
            });
        });
        ui.add_space(4.0);
        let ed_h = (ui.available_height() - 2.0).max(80.0);
        let out = editor::message_editor(ui, p, "int_pos", &mut app.int_template, true, true, ed_h);
        if let Some(r) = out.cursor_range {
            let (a, b) = (r.primary.ccursor.index, r.secondary.ccursor.index);
            app.int_sel = if a != b { Some((a.min(b), a.max(b))) } else { app.int_sel.filter(|_| !out.response.has_focus()) };
        }
        let int_url = app.int_target.clone();
        let int_req = app.int_template.clone();
        if let Some(c) = attach_editable_context_menu(&out, &int_req, app, Tab::Intruder, &int_url, None, "Intruder request") {
            c.apply_to(&mut app.int_template);
        }
    });
    sync_intruder_target(app, &target_before, &template_before);
}

/// Keep the Intruder target and the request template pointing at the same host. Editing the
/// target writes the Host header; editing the template's Host header (or putting an absolute
/// URL on the request line) rewrites the target. Only one side changes per frame, so they
/// can't fight, and the target never touches a Host header carrying payload positions.
fn sync_intruder_target(app: &mut App, target_before: &str, template_before: &str) {
    if app.int_target != target_before {
        let (scheme, authority, _) = actions::url_parts(&app.int_target);
        if authority.is_empty() || intruder::host_marked(&app.int_template) {
            return;
        }
        let want = actions::host_header_value(&scheme, &authority);
        // only write when the header really says something else: rewriting it every frame
        // would fight the editor and move the caret
        if actions::host_header(&app.int_template).as_deref() != Some(want.as_str()) {
            app.int_template = actions::set_host_header(&app.int_template, &want);
        }
    } else if app.int_template != template_before {
        let clean = app.int_template.replace('§', "");
        if actions::host_header(&clean).is_some()
            || actions::request_target(&clean)
                .is_some_and(|t| t.starts_with("http://") || t.starts_with("https://"))
        {
            app.int_target = actions::resolve_target_origin(app, "", &app.int_template);
        }
    }
}

/// Append `lines` to a payload list (one per line), keeping a newline between what's there
/// and what's added.
fn append_payloads(target: &mut String, lines: &str) {
    let add = lines.trim_end_matches('\n');
    if add.is_empty() {
        return;
    }
    if !target.is_empty() && !target.ends_with('\n') {
        target.push('\n');
    }
    target.push_str(add);
}

/// How many values an input iteration set holds, or why it can't be read. A file is counted once
/// per path and modification time, not every frame.
fn input_set_len(
    ctx: &egui::Context,
    source: &intruder::InputSource,
    list: &str,
    scripts: &[crate::script::UserScript],
) -> Result<usize, String> {
    match source {
        intruder::InputSource::List => Ok(actions::payload_lines(list).len()),
        intruder::InputSource::File { path } => {
            if path.trim().is_empty() {
                return Ok(0);
            }
            let modified = std::fs::metadata(path).and_then(|m| m.modified()).ok();
            let key = egui::Id::new(("int_file_len", path.as_str()));
            if let Some((when, n)) = ctx.data(|d| d.get_temp::<(Option<std::time::SystemTime>, Result<usize, String>)>(key)) {
                if when == modified {
                    return n;
                }
            }
            let n = source.build_with_scripts("", scripts).map(|s| s.len());
            ctx.data_mut(|d| d.insert_temp(key, (modified, n.clone())));
            n
        }
        _ => source.build_with_scripts(list, scripts).map(|s| s.len()),
    }
}

/// A count for the panel: "too many to count" for a set whose size doesn't fit.
fn count_label(n: usize) -> String {
    if n == usize::MAX { "too many to count".to_string() } else { n.to_string() }
}

/// An input iteration set's source: a choice of kind, and the settings of a generated one or a
/// file. Returns true for a list, whose text box the caller draws.
fn input_source_picker(
    ui: &mut Ui,
    p: &Palette,
    source: &mut intruder::InputSource,
    scripts: &[crate::script::UserScript],
    salt: &str,
) -> bool {
    use intruder::InputSource as S;
    let mut kind = source.kind_index();
    ui.horizontal(|ui| {
        ui.label(RichText::new("Source").size(theme::FONT_CAPTION).color(p.disabled));
        egui::ComboBox::from_id_salt(("int_source", salt)).selected_text(S::KINDS[kind]).width(130.0).show_ui(ui, |ui| {
            for (i, name) in S::KINDS.iter().enumerate() {
                ui.selectable_value(&mut kind, i, *name);
            }
        });
    });
    if kind != source.kind_index() {
        *source = S::of_kind(kind);
    }
    let caption = |ui: &mut Ui, text: &str| {
        ui.label(RichText::new(text).size(theme::FONT_CAPTION).color(p.disabled));
    };
    ui.add_space(4.0);
    match source {
        S::List => return true,
        S::Numbers { from, to, step, pad, prefix } => {
            egui::Grid::new(("int_numbers", salt)).num_columns(2).spacing([10.0, 4.0]).show(ui, |ui| {
                theme::grid_label(ui, p, "From");
                ui.add(egui::DragValue::new(from));
                ui.end_row();
                theme::grid_label(ui, p, "To");
                ui.add(egui::DragValue::new(to));
                ui.end_row();
                theme::grid_label(ui, p, "Step");
                ui.add(egui::DragValue::new(step));
                ui.end_row();
                theme::grid_label(ui, p, "Zero-pad to");
                ui.add(egui::DragValue::new(pad).range(0..=20).suffix(" digits"));
                ui.end_row();
                theme::grid_label(ui, p, "Prefix");
                let pw = (ui.available_width() - 4.0).clamp(90.0, 160.0);
                ui.add(egui::TextEdit::singleline(prefix).desired_width(pw).font(FontId::monospace(theme::FONT_CODE)));
                ui.end_row();
            });
        }
        S::Characters { charset, min_len, max_len, prefix } => {
            egui::Grid::new(("int_chars", salt)).num_columns(2).spacing([10.0, 4.0]).show(ui, |ui| {
                theme::grid_label(ui, p, "Characters");
                let cw = (ui.available_width() - 4.0).clamp(100.0, 200.0);
                ui.add(egui::TextEdit::singleline(charset).desired_width(cw).font(FontId::monospace(theme::FONT_CODE)));
                ui.end_row();
                theme::grid_label(ui, p, "Length");
                ui.horizontal(|ui| {
                    ui.add(egui::DragValue::new(min_len).range(1..=16));
                    caption(ui, "to");
                    ui.add(egui::DragValue::new(max_len).range(1..=16));
                });
                ui.end_row();
                theme::grid_label(ui, p, "Prefix");
                let pw = (ui.available_width() - 4.0).clamp(90.0, 160.0);
                ui.add(egui::TextEdit::singleline(prefix).desired_width(pw).font(FontId::monospace(theme::FONT_CODE)));
                ui.end_row();
            });
            if *max_len < *min_len {
                *max_len = *min_len;
            }
        }
        S::Combinations { slots, separator } => {
            caption(ui, "One slot per line, its values separated by |. Every combination is sent, the last slot changing fastest.");
            theme::input_frame(p).inner_margin(egui::Margin::same(6)).show(ui, |ui| {
                egui::ScrollArea::vertical().id_salt(("int_slots_scroll", salt)).max_height(110.0).auto_shrink([false, true]).show(ui, |ui| {
                    ui.add(egui::TextEdit::multiline(slots).id_salt(("int_slots", salt)).desired_rows(4).desired_width(f32::INFINITY)
                        .font(FontId::monospace(theme::FONT_CODE)).frame(false).hint_text("admin|root|test\n2024|2025"));
                });
            });
            ui.horizontal(|ui| {
                caption(ui, "Joined by");
                ui.add(egui::TextEdit::singleline(separator).desired_width(80.0).font(FontId::monospace(theme::FONT_CODE)));
            });
        }
        S::File { path } => {
            ui.horizontal_wrapped(|ui| {
                let shown = if path.is_empty() { "No file chosen".to_string() } else { path.clone() };
                ui.add(egui::Label::new(RichText::new(shown).size(theme::FONT_CAPTION).monospace().color(p.text)).truncate());
                if theme::plain_button(ui, p, "Choose file…", true).clicked() {
                    if let Some(chosen) = rfd::FileDialog::new().add_filter("Wordlist", &["txt", "lst", "csv"]).add_filter("All files", &["*"]).pick_file() {
                        *path = chosen.display().to_string();
                    }
                }
            });
            caption(ui, "Read a line at a time while the attack runs, so a large list is never loaded whole.");
            if let Err(e) = input_set_len(ui.ctx(), source, "", scripts) {
                ui.label(RichText::new(e).size(theme::FONT_CAPTION).color(p.error));
            }
        }
        S::Script { script_name, count } => {
            let generators: Vec<&crate::script::UserScript> = scripts
                .iter()
                .filter(|s| s.kind == crate::script::ScriptKind::InputGenerator)
                .collect();
            egui::Grid::new(("int_script", salt)).num_columns(2).spacing([10.0, 4.0]).show(ui, |ui| {
                theme::grid_label(ui, p, "Generator script");
                let sel = if script_name.trim().is_empty() { "(select script)" } else { script_name.as_str() };
                let sw = (ui.available_width() - 4.0).clamp(100.0, 190.0);
                egui::ComboBox::from_id_salt(("int_script_pick", salt)).selected_text(sel).width(sw).show_ui(ui, |ui| {
                    if generators.is_empty() {
                        ui.label(RichText::new("No Input generator scripts in Automation > Scripts").size(theme::FONT_CAPTION).color(p.disabled));
                    }
                    for g in &generators {
                        let label = if g.enabled { g.name.clone() } else { format!("{} (disabled)", g.name) };
                        ui.selectable_value(script_name, g.name.clone(), label);
                    }
                });
                ui.end_row();
                theme::grid_label(ui, p, "Count");
                ui.add(egui::DragValue::new(count).range(1..=1_000_000));
                ui.end_row();
            });
            caption(ui, "Evaluates fn item_at(index) lazily on demand from Automation > Scripts.");
            if let Err(e) = input_set_len(ui.ctx(), source, "", scripts) {
                ui.label(RichText::new(e).size(theme::FONT_CAPTION).color(p.error));
            }
        }
    }
    false
}

/// A payload list's controls: a presets dropdown, a native "Load file..." picker and Clear.
/// `salt` keeps the two lists' widgets apart.
fn payload_controls(ui: &mut Ui, p: &Palette, list: &mut String, msg: &mut String, salt: &str) {
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        egui::ComboBox::from_id_salt(("int_preset", salt)).selected_text("Presets").width(105.0)
            .show_ui(ui, |ui| {
                for (name, _) in intruder::PRESETS {
                    if ui.selectable_label(false, *name).clicked() {
                        if let Some(lines) = intruder::preset_lines(name) {
                            *list = lines;
                            *msg = format!("Loaded the {name} preset");
                        }
                    }
                }
            });
        if theme::plain_button(ui, p, "Load file…", true).on_hover_text("Append lines from a text file").clicked() {
            if let Some(path) = rfd::FileDialog::new().add_filter("Wordlist", &["txt", "lst", "csv"]).add_filter("All files", &["*"]).pick_file() {
                *msg = match std::fs::read_to_string(&path) {
                    Ok(text) => {
                        let n = actions::payload_lines(&text).len();
                        append_payloads(list, &text);
                        format!("Loaded {n} payloads from {}", path.display())
                    }
                    Err(e) => format!("Couldn't read {}: {e}", path.display()),
                };
            }
        }
        if theme::plain_button(ui, p, "Clear", !list.is_empty()).clicked() {
            list.clear();
        }
    });
}

/// "Intruder attack" window: progress and one row per request as results come in.
pub fn attack_window(app: &mut App, ctx: &egui::Context, p: &Palette) {
    if !app.show_attack {
        return;
    }
    let mut open = true;
    let done = app.int_results.len();
    let total = app.int_total.max(done);
    let mut attack_pick: Option<(usize, actions::SendTo)> = None;
    let menu_tools = menu_external_tools(&app.settings);
    theme::show_resizable_window(ctx, egui::Id::new("intruder_attack"), bold(format!("Intruder attack — {}", app.int_target.trim()), theme::FONT_TITLE).color(p.strong), &mut open, |ui| {
            let window_area = ui.available_rect_before_wrap();
            ui.horizontal(|ui| {
                let state = if app.int_running { "Running" } else if done < total { "Stopped" } else { "Finished" };
                ui.label(bold(format!("{} attack: {state}", app.int_attack.label()), theme::FONT_UI).color(p.strong));
                let errors = app.int_results.iter().filter(|r| !r.error.is_empty()).count();
                if errors > 0 {
                    ui.label(RichText::new(format!("{errors} errors")).size(theme::FONT_CAPTION).color(p.error));
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if theme::plain_button(ui, p, "Stop", app.int_running).clicked() {
                        app.int_stop.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                });
            });
            let frac = if total == 0 { 0.0 } else { done as f32 / total as f32 };
            ui.add(egui::ProgressBar::new(frac).text(format!("{done} of {total} requests")).animate(app.int_running));
            ui.add_space(4.0);
            // Filter bar for attack results (A11)
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                ui.add(egui::TextEdit::singleline(&mut app.int_filter.search).id_salt("int_res_search").desired_width(180.0).hint_text("Filter payload, match, extract…"));
                ui.add(egui::TextEdit::singleline(&mut app.int_filter.status_filter).id_salt("int_res_status").desired_width(110.0).hint_text("Status (2xx, !404)"));
                if theme::pill(ui, p, "Differs from baseline", app.int_filter.differs_only).clicked() {
                    app.int_filter.differs_only = !app.int_filter.differs_only;
                }
                if theme::pill(ui, p, "Grep matched", app.int_filter.matched_only).clicked() {
                    app.int_filter.matched_only = !app.int_filter.matched_only;
                }
                if !app.int_filter.is_empty() && theme::plain_button(ui, p, "Clear", true).clicked() {
                    app.int_filter = Default::default();
                }
            });
            ui.add_space(4.0);
            use crate::intruder::IntruderSortColumn as C;
            let extract_names = app.int_result_extract_names.clone();
            let mut col_specs: Vec<(f32, f32)> = vec![
                (56.0, 0.0),  // Request
                (150.0, 0.35), // Payload
                (168.0, 0.0), // Status code
                (70.0, 0.0),  // Length
                (68.0, 0.0),  // Time (ms)
                (68.0, 0.0),  // Baseline
                (110.0, 0.25), // Match
            ];
            for _ in &extract_names {
                col_specs.push((120.0, 0.2));
            }
            col_specs.push((140.0, 0.2)); // Error
            let mut row_click = None;
            let mut sort_click = None;
            let detail = app.int_result_sel.map(|id| {
                (id, app.history.load(id))
            });
            let avail_after_header = ui.available_height().max(0.0);
            if let Some((_id, entry)) = detail {
                let int_tallest = (avail_after_header - 110.0).max(90.0);
                egui::TopBottomPanel::bottom("int_detail").resizable(true).default_height(240.0).min_height(90.0_f32.min(int_tallest))
                    .max_height(int_tallest)
                    .frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin { top: 6, ..Default::default() }))
                    .show_inside(ui, |ui| match entry {
                        Some(e) => {
                            ui.horizontal(|ui| {
                                ui.label(bold(format!("#{}", e.id), theme::FONT_UI).color(p.strong));
                                if theme::plain_button(ui, p, "Copy as cURL", true).on_hover_text("Copy request as a curl command").clicked() {
                                    ui.ctx().copy_text(actions::entry_as_curl(&e));
                                }
                            });
                            ui.add_space(4.0);
                            let (req_t, resp_t) = (e.request.text(), e.response.text());
                            egui::ScrollArea::vertical()
                                .id_salt("int_detail_scroll")
                                .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::VisibleWhenNeeded)
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    let h = (ui.available_height() - 24.0).max(40.0);
                                    let (out_req, out_resp) = theme::columns(ui, 2, |cols| {
                                        cols[0].label(bold("Request", theme::FONT_UI).color(p.strong));
                                        let req_v = editor::message_view_bytes(&mut cols[0], p, "int_req", &req_t, e.request.bytes(), h);
                                        cols[1].label(bold("Response", theme::FONT_UI).color(p.strong));
                                        let resp_v = editor::message_view_bytes(&mut cols[1], p, "int_resp", &resp_t, e.response.bytes(), h);
                                        (req_v, resp_v)
                                    });
                                    let e_url = actions::entry_url(&e);
                                    let e_req = actions::raw_request(&e);
                                    attach_view_context_menu(&out_req, &req_t, app, Tab::Intruder, &e_url, &e_req, Some(&resp_t), &format!("Intruder #{} request", e.id));
                                    attach_view_context_menu(&out_resp, &resp_t, app, Tab::Intruder, &e_url, &e_req, Some(&resp_t), &format!("Intruder #{} response", e.id));
                                });
                        }
                        None => {
                            ui.set_min_height(ui.max_rect().height());
                            ui.label(RichText::new("This request is no longer in history.").size(theme::FONT_UI).color(p.disabled));
                        }
                    });
            }
            egui::CentralPanel::default().frame(egui::Frame::NONE).show_inside(ui, |ui| {
                let order = app.int_sort.filtered_order(&app.int_results, &app.int_filter);
                let table_h = (ui.available_height() - 4.0).max(60.0);
                theme::fitted_table(ui, p, "int_results_table", table_h, &col_specs, |ui, w| {
                    let mut cols: Vec<(&str, f32, C)> = vec![
                        ("Request", w[0], C::Request),
                        ("Payload", w[1], C::Payload),
                        ("Status code", w[2], C::StatusCode),
                        ("Length", w[3], C::Length),
                        ("Time (ms)", w[4], C::ElapsedMs),
                        ("Baseline", w[5], C::DiffersBaseline),
                        ("Match", w[6], C::GrepMatches),
                    ];
                    for (k, name) in extract_names.iter().enumerate() {
                        cols.push((name.as_str(), w[7 + k], C::Extract(k)));
                    }
                    cols.push(("Error", w[7 + extract_names.len()], C::Error));
                    sort_click = theme::sort_header(ui, p, &cols, app.int_sort.sort_column, !app.int_sort.sort_desc);
                    if app.int_results.is_empty() {
                        egui::Frame::new().inner_margin(egui::Margin::symmetric(10, 8)).show(ui, |ui| {
                            let empty_msg = if app.int_running { "Waiting for the first response…" } else { "No responses recorded." };
                            ui.label(RichText::new(empty_msg).size(theme::FONT_UI).color(p.disabled));
                        });
                        return;
                    }
                    if order.is_empty() {
                        egui::Frame::new().inner_margin(egui::Margin::symmetric(10, 8)).show(ui, |ui| {
                            ui.label(RichText::new("No rows match the active filter.").size(theme::FONT_UI).color(p.disabled));
                        });
                        return;
                    }
                    egui::ScrollArea::vertical().id_salt("int_results").auto_shrink([false, false]).show_rows(ui, theme::ROW_HEIGHT, order.len(), |ui, range| {
                        for (i, &k) in order.iter().enumerate().skip(range.start).take(range.len()) {
                            let r = &app.int_results[k];
                            let id = r.history_id;
                            let is_sel = id != 0 && app.int_result_sel == Some(id);
                            let mut cells: Vec<(String, f32, Option<egui::Color32>)> = Vec::with_capacity(w.len());
                            cells.push((r.request.to_string(), w[0], None));
                            cells.push((r.payload.clone(), w[1], None));
                            cells.push((r.status.clone(), w[2], Some(crate::ui_core::status_color(p, &r.status))));
                            cells.push((r.length.to_string(), w[3], None));
                            cells.push((r.elapsed_ms.to_string(), w[4], if is_sel { None } else { Some(p.disabled) }));
                            cells.push((
                                if r.differs_from_baseline { "Diff".to_string() } else { String::new() },
                                w[5],
                                r.differs_from_baseline.then_some(p.warning),
                            ));
                            cells.push((
                                r.grep_matches.join(", "),
                                w[6],
                                (!r.grep_matches.is_empty()).then_some(p.accent),
                            ));
                            for ex_idx in 0..extract_names.len() {
                                let val = r.extracts.get(ex_idx).cloned().unwrap_or_default();
                                cells.push((val, w[7 + ex_idx], None));
                            }
                            cells.push((r.error.clone(), w[7 + extract_names.len()], Some(p.error)));
                            let mut row = theme::table_row(ui, p, &cells, is_sel, i % 2 == 1);
                            if !r.error.is_empty() {
                                row = row.on_hover_text(&r.error);
                            }
                            if row.clicked() && id != 0 {
                                row_click = Some(id);
                            }
                            if id != 0 {
                                row.context_menu(|ui| {
                                    for (label, to) in traffic_context_menu_targets(Tab::Intruder) {
                                        if to == actions::SendTo::Comparer {
                                            if ui.button("Send request to Comparer").clicked() {
                                                attack_pick = Some((id, actions::SendTo::ComparerRequest));
                                                ui.close_menu();
                                            }
                                            if ui.button("Send response to Comparer").clicked() {
                                                attack_pick = Some((id, actions::SendTo::Comparer));
                                                ui.close_menu();
                                            }
                                        } else if ui.button(label).clicked() {
                                            attack_pick = Some((id, to));
                                            ui.close_menu();
                                        }
                                    }
                                    if let Some(t) = external_tools_menu_pick(ui, &menu_tools) {
                                        attack_pick = Some((id, actions::SendTo::External(t)));
                                    }
                                });
                            }
                        }
                    });
                });
            });
            if let Some(id) = row_click {
                app.int_result_sel = (app.int_result_sel != Some(id)).then_some(id);
            }
            if let Some(col) = sort_click {
                app.int_sort.click_column(col);
            }
            ui.allocate_rect(window_area, egui::Sense::hover());
        });
    if let Some((id, to)) = attack_pick {
        if let Some(e) = app.history.load(id) {
            actions::send_to(app, &e, to);
        }
    }
    if !open {
        app.show_attack = false;
    }
}

// ---- Repeater (picture-17) ----------------------------------------------
pub fn repeater(app: &mut App, ui: &mut Ui, p: &Palette) {
    let mut send = false;
    let mut cancel_active = false;
    let mut send_group: Option<(String, crate::repeater::GroupSendMode)> = None;
    let mut to_sequencer: Option<(String, String)> = None;
    if app.rep_ws_mode {
        ui.horizontal(|ui| {
            ui.label(bold("WebSocket Replay", theme::FONT_TITLE).color(p.strong));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let mut mode_idx = u8::from(app.rep_ws_mode);
                theme::segmented(ui, p, &["HTTP", "WebSocket"], &mut mode_idx);
                app.rep_ws_mode = mode_idx == 1;
            });
        });
        ui.add_space(6.0);
        ws_repeater(app, ui, p);
        return;
    }
    repeater_tab_strip(app, ui, p, &mut send_group);
    ui.add_space(6.0);
    let i = app.active_repeater_tab.min(app.repeater_tabs.len() - 1);
    app.active_repeater_tab = i;
    let tab_id = app.repeater_tabs[i].id;
    let url_before = app.repeater_tabs[i].url.clone();
    let request_before = app.repeater_tabs[i].request.clone();
    let active_group = app.repeater_tabs[i].group.clone();
    ui.horizontal(|ui| {
        let tab = &mut app.repeater_tabs[i];
        // Per-tab history navigation (Back / Forward / History jump) (A13)
        if theme::plain_button(ui, p, "<", tab.can_go_back()).on_hover_text("Previous exchange in tab history").clicked() {
            tab.go_back();
        }
        if theme::plain_button(ui, p, ">", tab.can_go_forward()).on_hover_text("Next exchange in tab history").clicked() {
            tab.go_forward();
        }
        if !tab.history.is_empty() {
            let cur = tab.history_pos.map_or(tab.history.len(), |p| p + 1);
            let hist_label = format!("{cur}/{}", tab.history.len());
            theme::menu_button(ui, p, ("rep_hist", tab_id), &hist_label, |ui| {
                let mut jump = None;
                egui::ScrollArea::vertical().id_salt(("rep_hist_scroll", tab_id)).max_height(280.0).auto_shrink([false, true]).show(ui, |ui| {
                    for (hidx, ex) in tab.history.iter().enumerate().rev() {
                        let time = crate::history::time_of_day(ex.time_ms);
                        let timing = ex.response_time_ms.map(|ms| format!(" ({ms} ms)")).unwrap_or_default();
                        let entry_lbl = format!("#{} {time} {} {}{timing}", hidx + 1, ex.method, ex.status_text);
                        if ui.selectable_label(tab.history_pos == Some(hidx), entry_lbl).clicked() {
                            jump = Some(hidx);
                            theme::close_bar_popup(ui);
                        }
                    }
                });
                if let Some(hidx) = jump {
                    tab.select_history(hidx);
                }
            }).on_hover_text("Tab send history");
        }
        if let Some(m) = actions::request_method(&tab.request) { tab.method = m; }
        let shown = tab.method.clone();
        egui::ComboBox::from_id_salt(("rep_m", tab_id)).width(86.0).selected_text(&shown)
            .show_ui(ui, |ui| { for m in ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"] { ui.selectable_value(&mut tab.method, m.to_string(), m); } });
        if tab.method != shown {
            tab.request = actions::set_request_method(&tab.request, &tab.method);
        }
        egui::ComboBox::from_id_salt(("rep_hver", tab_id))
            .width(78.0)
            .selected_text(tab.http_version.label())
            .show_ui(ui, |ui| {
                for v in crate::repeater::HttpVersion::ALL {
                    ui.selectable_value(&mut tab.http_version, v, v.label());
                }
            })
            .response
            .on_hover_text("HTTP protocol version: Auto negotiates HTTP/2 over ALPN on HTTPS when enabled, or choose HTTP/1.1 / HTTP/2 explicitly");
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            crate::ui_inspector::toggle_button(ui, &mut app.inspector);
            if theme::plain_button(ui, p, "Sequencer", tab.can_send()).on_hover_text("Send to Sequencer").clicked() {
                to_sequencer = Some((tab.url.clone(), tab.request.clone()));
            }
            if theme::plain_button(ui, p, "Copy cURL", tab.can_send()).on_hover_text("Copy request as curl").clicked() {
                ui.ctx().copy_text(crate::export::to_curl(&tab.request, &actions::origin_of(&tab.url)));
            }
            if let Some(grp) = &active_group {
                theme::menu_button_aligned(ui, p, ("rep_send_grp", tab_id), "Send group", theme::PopupEdge::Right, |ui| {
                    if ui.button("Send sequentially (in order)").clicked() {
                        send_group = Some((grp.clone(), crate::repeater::GroupSendMode::Sequential));
                        theme::close_bar_popup(ui);
                    }
                    if ui.button("Send in parallel (race burst)").clicked() {
                        send_group = Some((grp.clone(), crate::repeater::GroupSendMode::Parallel));
                        theme::close_bar_popup(ui);
                    }
                }).on_hover_text(format!("Send all tabs in group \"{grp}\""));
            }
            if tab.waiting {
                if theme::plain_button(ui, p, "Cancel", true).on_hover_text("Cancel waiting for this response").clicked() {
                    cancel_active = true;
                }
            } else {
                let can_send = tab.can_send();
                if theme::action_button(ui, p, "Send", can_send, egui::vec2(72.0, theme::CONTROL_H))
                    .on_disabled_hover_text("Write a request first").clicked() {
                    send = true;
                }
            }
            let room = (ui.available_width() - ui.spacing().item_spacing.x).max(0.0);
            if room >= 24.0 {
                let url_resp = ui.add(egui::TextEdit::singleline(&mut tab.url).id_salt(("rep_url", tab_id)).hint_text("https://target.example/").desired_width(room));
                if !tab.url.is_empty() {
                    url_resp.on_hover_text(&tab.url);
                }
            }
        });
    });
    ui.add_space(6.0);
    {
        let tab = &app.repeater_tabs[i];
        crate::ui_inspector::inspector_panel(ui, p, &mut app.inspector, "repeater", &tab_id.to_string(), &tab.request, tab.response.as_deref());
    }
    let width = ui.available_width().max(0.0);
    const GAP: i8 = 6;
    let header = |ui: &mut Ui, title: &str, status: &str, badges: &[String]| {
        ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), 20.0), egui::Layout::left_to_right(egui::Align::Center), |ui| {
            ui.label(bold(title, theme::FONT_UI).color(p.strong));
            if status.is_empty() {
                return;
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                for b in badges.iter().rev() {
                    ui.label(egui::RichText::new(b).size(theme::FONT_CAPTION).monospace().color(p.disabled));
                }
                let room = (ui.available_width() - 6.0).max(0.0);
                if room > 24.0 {
                    ui.allocate_ui_with_layout(egui::vec2(room, 20.0), egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        let scol = crate::ui_core::status_color(p, status);
                        ui.add(egui::Label::new(bold(status, theme::FONT_UI).color(scol)).truncate())
                            .on_hover_text(status);
                    });
                }
            });
        });
        ui.add_space(4.0);
    };
    if app.repeater_tabs.get(i).is_some_and(|t| t.id == tab_id) && app.repeater_tabs[i].url != url_before {
        sync_repeater_target(&mut app.repeater_tabs[i], &url_before, &request_before);
    }
    let url_after_bar = app.repeater_tabs[i].url.clone();
    let req_after_bar = app.repeater_tabs[i].request.clone();
    let tab_url = url_after_bar.clone();
    let tab_req = req_after_bar.clone();
    let tab_resp = app.repeater_tabs[i].response.clone();
    let tab_title = app.repeater_tabs[i].title.clone();
    let min_w = (width * 0.25).max(0.0);
    let max_w = (width * 0.75).max(min_w);
    egui::SidePanel::right("rep_response_pane").resizable(true).default_width((width / 2.0).clamp(min_w, max_w))
        .width_range(min_w..=max_w)
        .frame(egui::Frame::new().inner_margin(egui::Margin { left: GAP, ..Default::default() }))
        .show_inside(ui, |ui| {
            let (status, badges) = response_summary(&app.repeater_tabs[i]);
            header(ui, "Response", &status, &badges);
            let h = (ui.available_height() - 2.0).max(40.0);
            let view_id = format!("rep_resp:{tab_id}");
            editor::set_view_mode(ui.ctx(), &view_id, app.repeater_tabs[i].view_mode);
            let text = tab_resp.as_deref().unwrap_or("");
            let out = editor::message_view(ui, p, &view_id, text, h);
            app.repeater_tabs[i].view_mode = editor::view_mode(ui.ctx(), &view_id);
            let what = format!("Repeater tab {tab_title} response");
            attach_view_context_menu(&out, text, app, Tab::Repeater, &tab_url, &tab_req, tab_resp.as_deref(), &what);
        });
    egui::CentralPanel::default().frame(egui::Frame::new().inner_margin(egui::Margin { right: GAP, ..Default::default() }))
        .show_inside(ui, |ui| {
            header(ui, "Request", "", &[]);
            let h = (ui.available_height() - 2.0).max(40.0);
            let out = editor::message_editor(ui, p, &format!("rep_req:{tab_id}"), &mut app.repeater_tabs[i].request, true, false, h);
            if app.repeater_tabs.get(i).is_some_and(|t| t.id == tab_id) {
                sync_repeater_target(&mut app.repeater_tabs[i], &url_after_bar, &req_after_bar);
            }
            let cur_url = app.repeater_tabs[i].url.clone();
            let cur_req = app.repeater_tabs[i].request.clone();
            let what = format!("Repeater tab {tab_title} request");
            if let Some(c) = attach_editable_context_menu(&out, &cur_req, app, Tab::Repeater, &cur_url, tab_resp.as_deref(), &what) {
                if let Some(t) = app.repeater_tabs.get_mut(i).filter(|t| t.id == tab_id) {
                    c.apply_to(&mut t.request);
                }
            }
        });
    if let Some((url, template)) = to_sequencer {
        actions::send_to_sequencer(app, &url, &template);
        return;
    }
    if cancel_active {
        app.rep_mut().cancel_send();
    } else if let Some((grp, mode)) = send_group {
        actions::send_repeater_group(app, &grp, mode);
    } else if send {
        actions::send_repeater(app);
    }
}

/// What goes next to "Response": the status line ("200 OK", "Sending...", or a transport
/// error, which can run to several hundred characters) and the badges after it ("143 ms",
/// "1.2 KiB"). They are returned apart because the header strip truncates the first and
/// keeps the others against the right edge.
fn response_summary(tab: &crate::repeater::RepeaterTab) -> (String, Vec<String>) {
    if tab.status_text.is_empty() {
        return (String::new(), Vec::new());
    }
    let mut badges = Vec::new();
    if !tab.waiting {
        if let Some(ms) = tab.response_time_ms {
            badges.push(format!("· {ms} ms"));
        }
        if let Some(b) = tab.response_bytes {
            badges.push(format!("· {}", editor::human_size(b)));
        }
    }
    (tab.status_text.clone(), badges)
}

/// What a click in the tab strip asks for (applied after drawing it).
enum TabAction {
    Select(usize),
    New,
    Close(usize),
    CloseOthers(usize),
    Duplicate(usize),
    Rename(usize),
    SetGroup(usize, Option<String>),
    Compare(usize, usize),
}

/// The tab strip: one button per tab (active highlighted, "…" while sending, optional group tag),
/// scrolling sideways when they don't fit, and "+" for a new tab. Middle-click closes a tab;
/// right-click has Rename, Duplicate, Group, Send group, Compare response with..., Close and Close others.
fn repeater_tab_strip(app: &mut App, ui: &mut Ui, p: &Palette, send_group: &mut Option<(String, crate::repeater::GroupSendMode)>) {
    let mut action = None;
    let active = app.active_repeater_tab;
    let existing_groups = app.repeater_groups();
    let prev_active_id = egui::Id::new("rep_prev_active_tab");
    let prev_active: Option<usize> = ui.ctx().data(|d| d.get_temp(prev_active_id));
    let active_changed = prev_active != Some(active);
    ui.ctx().data_mut(|d| d.insert_temp(prev_active_id, active));
    ui.horizontal(|ui| {
        let room = (ui.available_width() - 208.0).max(60.0);
        egui::ScrollArea::horizontal().id_salt("rep_tab_strip").max_width(room).auto_shrink([true, true]).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                for (i, t) in app.repeater_tabs.iter().enumerate() {
                    // renaming: an inline field in the tab's place
                    if let Some((id, name)) = app.rep_renaming.as_mut().filter(|(id, _)| *id == t.id) {
                        let r = ui.add(egui::TextEdit::singleline(name).id_salt(("rep_rename", *id)).desired_width(90.0));
                        if !r.has_focus() && !r.lost_focus() {
                            r.request_focus();
                        }
                        if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                            app.rep_renaming = None;
                        } else if r.lost_focus() {
                            action = Some(TabAction::Rename(i));
                        }
                        continue;
                    }
                    // assigning a new group inline
                    if let Some((id, grp)) = app.rep_grouping.as_mut().filter(|(id, _)| *id == t.id) {
                        let r = ui.add(egui::TextEdit::singleline(grp).id_salt(("rep_group", *id)).hint_text("Group name").desired_width(100.0));
                        if !r.has_focus() && !r.lost_focus() {
                            r.request_focus();
                        }
                        if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                            app.rep_grouping = None;
                        } else if r.lost_focus() {
                            let chosen = grp.clone();
                            app.rep_grouping = None;
                            action = Some(TabAction::SetGroup(i, Some(chosen)));
                        }
                        continue;
                    }
                    let base_label = match &t.group {
                        Some(g) => format!("[{g}] {}", t.title),
                        None => t.title.clone(),
                    };
                    let label = if t.waiting { format!("{base_label} …") } else { base_label };
                    let is_act = i == active;
                    let group_col = t.group.as_ref().map(|g| {
                        let raw = theme::HIGHLIGHTS[App::repeater_group_color_idx(g)].1;
                        // Darken bright neon tints on Light theme so tab accents stay clearly visible.
                        if p.panel.r() > 128 {
                            egui::Color32::from_rgb(
                                (raw.r() as f32 * 0.65) as u8,
                                (raw.g() as f32 * 0.65) as u8,
                                (raw.b() as f32 * 0.65) as u8,
                            )
                        } else {
                            raw
                        }
                    });
                    let border_col = if is_act {
                        p.accent
                    } else if let Some(gc) = group_col {
                        gc
                    } else {
                        p.border_subtle
                    };
                    let hover = match (&t.group, t.url.is_empty()) {
                        (Some(g), true) => format!("Group: {g} (empty tab)"),
                        (Some(g), false) => format!("Group: {g} · {} {}", t.method, t.url),
                        (None, true) => "Empty tab".to_string(),
                        (None, false) => format!("{} {}", t.method, t.url),
                    };
                    let r = ui.add(
                        egui::Button::new(RichText::new(label).size(theme::FONT_UI).color(if is_act { p.selection_text } else { p.text }))
                            .fill(if is_act { p.selection } else { p.header })
                            .stroke(Stroke::new(if t.group.is_some() && !is_act { 1.5_f32 } else { 1.0_f32 }, border_col))
                            .corner_radius(egui::CornerRadius::same(p.corner))
                            .min_size(egui::vec2(34.0, theme::TOOLBAR_H)),
                    )
                    .on_hover_text(hover);
                    if is_act && active_changed {
                        r.scroll_to_me(None);
                    }
                    if r.clicked() {
                        action = Some(TabAction::Select(i));
                    }
                    if r.middle_clicked() {
                        action = Some(TabAction::Close(i));
                    }
                    r.context_menu(|ui| {
                        if ui.button("Rename").clicked() {
                            app.rep_renaming = Some((t.id, t.title.clone()));
                            ui.close_menu();
                        }
                        if ui.button("Duplicate").clicked() {
                            action = Some(TabAction::Duplicate(i));
                            ui.close_menu();
                        }
                        ui.menu_button("Group", |ui| {
                            for g in &existing_groups {
                                let checked = t.group.as_deref() == Some(g.as_str());
                                if ui.selectable_label(checked, g).clicked() {
                                    action = Some(TabAction::SetGroup(i, Some(g.clone())));
                                    ui.close_menu();
                                }
                            }
                            if !existing_groups.is_empty() {
                                ui.separator();
                            }
                            if ui.button("New group…").clicked() {
                                app.rep_grouping = Some((t.id, t.group.clone().unwrap_or_default()));
                                ui.close_menu();
                            }
                            if t.group.is_some() && ui.button("Remove from group").clicked() {
                                action = Some(TabAction::SetGroup(i, None));
                                ui.close_menu();
                            }
                        });
                        if let Some(g) = &t.group {
                            if ui.button(format!("Send group \"{g}\" sequentially")).clicked() {
                                *send_group = Some((g.clone(), crate::repeater::GroupSendMode::Sequential));
                                ui.close_menu();
                            }
                            if ui.button(format!("Send group \"{g}\" in parallel")).clicked() {
                                *send_group = Some((g.clone(), crate::repeater::GroupSendMode::Parallel));
                                ui.close_menu();
                            }
                        }
                        let others: Vec<(usize, &str)> = app.repeater_tabs.iter().enumerate()
                            .filter(|(j, o)| *j != i && o.response.is_some()).map(|(j, o)| (j, o.title.as_str())).collect();
                        let can = t.response.is_some() && !others.is_empty();
                        ui.add_enabled_ui(can, |ui| {
                            ui.menu_button("Compare response with…", |ui| {
                                for (j, title) in &others {
                                    if ui.button(format!("Tab {title}")).clicked() {
                                        action = Some(TabAction::Compare(i, *j));
                                        ui.close_menu();
                                    }
                                }
                            });
                        }).response.on_disabled_hover_text("Both tabs need a response: send their requests first");
                        ui.separator();
                        if ui.button("Close").clicked() {
                            action = Some(TabAction::Close(i));
                            ui.close_menu();
                        }
                        if ui.add_enabled(app.repeater_tabs.len() > 1, egui::Button::new("Close others")).clicked() {
                            action = Some(TabAction::CloseOthers(i));
                            ui.close_menu();
                        }
                    });
                }
            });
        });
        if ui.add(
            egui::Button::new(RichText::new("+").size(theme::FONT_TITLE).color(p.strong))
                .fill(p.header)
                .stroke(Stroke::new(1.0_f32, p.border_subtle))
                .corner_radius(egui::CornerRadius::same(p.corner))
                .min_size(egui::vec2(26.0, theme::TOOLBAR_H)),
        ).on_hover_text("New tab").clicked() {
            action = Some(TabAction::New);
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let mut mode_idx = u8::from(app.rep_ws_mode);
            theme::segmented(ui, p, &["HTTP", "WebSocket"], &mut mode_idx);
            app.rep_ws_mode = mode_idx == 1;
        });
    });
    match action {
        Some(TabAction::Select(i)) => app.active_repeater_tab = i,
        Some(TabAction::New) => { app.add_blank_repeater_tab(); }
        Some(TabAction::Close(i)) => app.close_repeater_tab(i),
        Some(TabAction::CloseOthers(i)) => app.close_other_repeater_tabs(i),
        Some(TabAction::Duplicate(i)) => app.duplicate_repeater_tab(i),
        Some(TabAction::Rename(i)) => {
            if let Some((_, name)) = app.rep_renaming.take() {
                app.rename_repeater_tab(i, &name);
            }
        }
        Some(TabAction::SetGroup(i, g)) => app.set_repeater_tab_group(i, g),
        Some(TabAction::Compare(a, b)) => { app.compare_repeater_responses(a, b); }
        None => {}
    }
}

/// Keep the address bar and the raw request pointing at the same place. Editing the URL
/// rewrites the Host header and request-line path; editing the request line rewrites the URL's
/// path. Editing the Host header moves the URL only while the bar names no real host (empty,
/// or the untouched example): once it does, the bar is where the connection goes and the
/// Host header is free to say something else. Only one side changes per frame, so they can't
/// fight.
fn sync_repeater_target(tab: &mut crate::repeater::RepeaterTab, url_before: &str, request_before: &str) {
    if tab.url != url_before {
        let (scheme, authority, path) = actions::url_parts(&tab.url);
        if !authority.is_empty() {
            let host = actions::host_header_value(&scheme, &authority);
            let request = actions::set_host_header(&tab.request, &host);
            tab.request = actions::set_request_target(&request, &path);
        }
    } else if tab.request != request_before {
        // the bar keeps its host when it names one; `repeater_target` falls back to the Host
        // header when it does not
        tab.url = actions::repeater_target(&tab.request, &tab.url);
    }
}

/// WebSocket Replay & WebSocket Iterator screen inside Repeater (C12).
fn ws_repeater(app: &mut App, ui: &mut Ui, p: &Palette) {
    // Connection bar
    ui.horizontal(|ui| {
        ui.label(RichText::new("URL").color(p.text));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let status_col = if app.ws_rep_connected {
                p.success
            } else if app.ws_rep_connecting {
                p.warning
            } else {
                p.disabled
            };
            let short_status = if app.ws_rep_status.chars().count() > 34 {
                format!("{}…", app.ws_rep_status.chars().take(33).collect::<String>())
            } else {
                app.ws_rep_status.clone()
            };
            theme::status_badge(ui, p, &short_status, status_col).on_hover_text(&app.ws_rep_status);
            if app.ws_rep_connected || app.ws_rep_connecting {
                if theme::plain_button(ui, p, "Disconnect", true).clicked() {
                    actions::ws_replay_disconnect(app);
                }
            } else if theme::action_button(ui, p, "Connect", !app.ws_rep_url.trim().is_empty(), egui::vec2(86.0, theme::CONTROL_H)).clicked() {
                actions::ws_replay_connect(app);
            }
            let room = (ui.available_width() - 8.0).max(100.0);
            ui.add(
                egui::TextEdit::singleline(&mut app.ws_rep_url)
                    .id_salt("ws_rep_url")
                    .hint_text("ws://127.0.0.1:8080/ws or wss://target.example/ws")
                    .desired_width(room),
            );
        });
    });
    ui.add_space(4.0);
    egui::CollapsingHeader::new(RichText::new("Handshake headers (Origin, Cookie, Authorization…)").size(theme::FONT_CAPTION).color(p.disabled))
        .id_salt("ws_rep_headers_hdr")
        .default_open(false)
        .show(ui, |ui| {
            theme::input_frame(p).inner_margin(egui::Margin::same(6)).show(ui, |ui| {
                egui::ScrollArea::vertical().id_salt("ws_rep_headers_scroll").max_height(84.0).auto_shrink([false, true]).show(ui, |ui| {
                    ui.add(
                        egui::TextEdit::multiline(&mut app.ws_rep_headers)
                            .id_salt("ws_rep_headers")
                            .desired_rows(3)
                            .desired_width(f32::INFINITY)
                            .font(FontId::monospace(theme::FONT_CODE))
                            .frame(false)
                            .hint_text("Origin: https://target.example\nCookie: session=abc"),
                    );
                });
            });
        });
    ui.add_space(6.0);

    // Right panel: WebSocket Iterator (run input iteration sets over §...§ in the message draft)
    let avail_w = ui.available_width().max(0.0);
    let max_iter = (avail_w * 0.45).min(420.0).max(0.0);
    let min_iter = 260.0_f32.min(max_iter);
    egui::SidePanel::right("ws_iterator_panel")
        .resizable(true)
        .default_width(300.0_f32.clamp(min_iter, max_iter.max(min_iter)))
        .width_range(min_iter..=max_iter.max(min_iter))
        .frame(egui::Frame::new().fill(p.deep).stroke(Stroke::new(1.0_f32, p.border_subtle)).corner_radius(egui::CornerRadius::same(p.corner)).inner_margin(egui::Margin::same(10)))
        .show_separator_line(false)
        .show_inside(ui, |ui| {
            egui::ScrollArea::vertical().id_salt("ws_iter_scroll").auto_shrink([false, false]).show(ui, |ui| {
                ui.label(bold("WebSocket Iterator", theme::FONT_TITLE).color(p.strong));
                ui.label(RichText::new("Wrap values in §...§ in the message composer below, then iterate over the live connection.").size(theme::FONT_CAPTION).color(p.disabled));
                ui.add_space(6.0);
                let pos = intruder::count_positions(&app.ws_rep_draft);
                ui.label(RichText::new(intruder::positions_label(pos)).size(theme::FONT_CAPTION).monospace().color(p.text));
                ui.add_space(4.0);
                if input_source_picker(ui, p, &mut app.ws_iter_source, &app.settings.scripts, "ws_iter") {
                    theme::input_frame(p).inner_margin(egui::Margin::same(6)).show(ui, |ui| {
                        egui::ScrollArea::vertical().id_salt("ws_iter_list_scroll").max_height(110.0).auto_shrink([false, true]).show(ui, |ui| {
                            ui.add(
                                egui::TextEdit::multiline(&mut app.ws_iter_list)
                                    .id_salt("ws_iter_list")
                                    .desired_rows(5)
                                    .desired_width(f32::INFINITY)
                                    .font(FontId::monospace(theme::FONT_CODE))
                                    .frame(false)
                                    .hint_text("One value per line"),
                            );
                        });
                    });
                    ui.add_space(4.0);
                    payload_controls(ui, p, &mut app.ws_iter_list, &mut app.ws_iter_msg, "ws_iter");
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Delay").size(theme::FONT_CAPTION).color(p.disabled));
                    ui.add(egui::DragValue::new(&mut app.ws_iter_delay_ms).range(0..=10_000).suffix(" ms"));
                });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    let can_run = app.ws_rep_connected && !app.ws_iter_running && pos > 0;
                    if theme::action_button(ui, p, "Run over WS", can_run, egui::vec2(104.0, theme::CONTROL_H)).clicked() {
                        actions::ws_iterator_start(app);
                    }
                    if app.ws_iter_running && theme::plain_button(ui, p, "Stop", true).clicked() {
                        app.ws_iter_stop.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                });
                if app.ws_iter_running || app.ws_iter_total > 0 {
                    ui.add_space(4.0);
                    let frac = if app.ws_iter_total == 0 { 0.0 } else { app.ws_iter_sent as f32 / app.ws_iter_total as f32 };
                    ui.add(egui::ProgressBar::new(frac).text(format!("{} / {}", app.ws_iter_sent, app.ws_iter_total)).animate(app.ws_iter_running));
                }
                if !app.ws_iter_msg.is_empty() {
                    ui.add_space(4.0);
                    ui.label(RichText::new(&app.ws_iter_msg).size(theme::FONT_CAPTION).color(p.warning));
                }
            });
        });

    // Bottom composer panel
    let avail_h = ui.available_height().max(0.0);
    let max_comp = (avail_h - 100.0).max(90.0);
    egui::TopBottomPanel::bottom("ws_rep_composer")
        .resizable(true)
        .default_height(150.0)
        .height_range(90.0_f32.min(max_comp)..=max_comp)
        .frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin { top: 6, right: 6, ..Default::default() }))
        .show_inside(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(bold("Message composer", theme::FONT_UI).color(p.strong));
                let mut bin_idx = u8::from(app.ws_rep_binary);
                theme::segmented(ui, p, &["Text", "Binary (hex)"], &mut bin_idx);
                app.ws_rep_binary = bin_idx == 1;
                if theme::plain_button(ui, p, "Clear §", app.ws_rep_draft.contains('§')).clicked() {
                    app.ws_rep_draft = app.ws_rep_draft.replace('§', "");
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let can_send = app.ws_rep_connected && !app.ws_rep_draft.is_empty();
                    if theme::action_button(ui, p, "Send", can_send, egui::vec2(72.0, theme::CONTROL_H)).clicked() {
                        actions::ws_replay_send_draft(app);
                    }
                });
            });
            ui.add_space(4.0);
            let h = (ui.available_height() - 2.0).max(40.0);
            let _ = editor::message_editor(ui, p, "ws_rep_draft", &mut app.ws_rep_draft, true, true, h);
        });

    // Center: live WebSocket Replay message log
    egui::CentralPanel::default()
        .frame(egui::Frame::new().inner_margin(egui::Margin { right: 6, ..Default::default() }))
        .show_inside(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(bold(format!("Messages ({})", app.ws_rep_messages.len()), theme::FONT_UI).color(p.strong));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if theme::plain_button(ui, p, "Clear log", !app.ws_rep_messages.is_empty()).clicked() {
                        app.ws_rep_messages.clear();
                        app.ws_rep_sel = None;
                    }
                });
            });
            ui.add_space(4.0);
            let mut load_draft: Option<(String, bool)> = None;
            let mut clicked = None;
            let mut clear_sel = false;
            let selected_msg = app.ws_rep_sel.and_then(|id| app.ws_rep_messages.iter().find(|m| m.id == id).cloned());
            if let Some(m) = &selected_msg {
                let avail_c = ui.available_height().max(0.0);
                let max_prev = (avail_c * 0.45).max(80.0);
                egui::TopBottomPanel::bottom("ws_rep_preview")
                    .resizable(true)
                    .default_height(110.0_f32.min(max_prev))
                    .height_range(70.0_f32.min(max_prev)..=max_prev)
                    .frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin { top: 4, ..Default::default() }))
                    .show_inside(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(bold(format!("Frame #{} ({}, {} B)", m.id, m.opcode.label(), m.length), theme::FONT_CAPTION).color(p.strong));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if theme::compact_button(ui, p, "×", true).on_hover_text("Close preview").clicked() {
                                    clear_sel = true;
                                }
                                if theme::compact_button(ui, p, "Copy", true).clicked() {
                                    ui.ctx().copy_text(m.payload.clone());
                                }
                                if theme::compact_button(ui, p, "Load in composer", true).clicked() {
                                    let is_bin = matches!(m.opcode, crate::websocket::Opcode::Binary | crate::websocket::Opcode::Reserved(_));
                                    load_draft = Some((m.payload.clone(), is_bin));
                                }
                            });
                        });
                        ui.add_space(2.0);
                        egui::ScrollArea::vertical()
                            .id_salt("ws_rep_preview_scroll")
                            .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::VisibleWhenNeeded)
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                let ph = (ui.available_height() - 2.0).max(36.0);
                                let _ = editor::message_view(ui, p, "ws_rep_sel_payload", &m.payload, ph);
                            });
                    });
            }
            const WS_REP_COLS: [(f32, f32); 6] = [(48.0, 0.0), (70.0, 0.0), (84.0, 0.0), (74.0, 0.0), (62.0, 0.0), (180.0, 1.0)];
            let table_h = (ui.available_height() - 2.0).max(60.0);
            theme::fitted_table(ui, p, "ws_rep_table", table_h, &WS_REP_COLS, |ui, w| {
                theme::table_header(ui, p, &[("#", w[0]), ("Time", w[1]), ("Direction", w[2]), ("Opcode", w[3]), ("Length", w[4]), ("Payload", w[5])]);
                if app.ws_rep_messages.is_empty() {
                    egui::Frame::new().inner_margin(egui::Margin::symmetric(10, 8)).show(ui, |ui| {
                        ui.label(RichText::new("Connect to a WebSocket endpoint and send messages to see traffic here.").size(theme::FONT_UI).color(p.disabled));
                    });
                    return;
                }
                let sel = app.ws_rep_sel;
                egui::ScrollArea::vertical().id_salt("ws_rep_rows").auto_shrink([false, false]).show_rows(ui, theme::ROW_HEIGHT, app.ws_rep_messages.len(), |ui, range| {
                    for (i, m) in app.ws_rep_messages.iter().enumerate().skip(range.start).take(range.len()) {
                        let is_sel = sel == Some(m.id);
                        let dir_col = match m.direction {
                            crate::websocket::Direction::ClientToServer => p.post,
                            crate::websocket::Direction::ServerToClient => p.get,
                        };
                        let preview: String = if m.note.is_empty() {
                            m.payload.lines().next().unwrap_or("").chars().take(180).collect()
                        } else {
                            format!("[{}] {}", m.note, m.payload.lines().next().unwrap_or("").chars().take(140).collect::<String>())
                        };
                        let cells = [
                            (m.id.to_string(), w[0], None),
                            (crate::history::time_of_day(m.time_ms), w[1], if is_sel { None } else { Some(p.disabled) }),
                            (m.direction.label().to_string(), w[2], Some(dir_col)),
                            (m.opcode.label(), w[3], None),
                            (m.length.to_string(), w[4], None),
                            (preview, w[5], None),
                        ];
                        let row = theme::table_row(ui, p, &cells, is_sel, i % 2 == 1);
                        if row.clicked() {
                            clicked = Some(m.id);
                        }
                        if row.double_clicked() {
                            let is_bin = matches!(m.opcode, crate::websocket::Opcode::Binary | crate::websocket::Opcode::Reserved(_));
                            load_draft = Some((m.payload.clone(), is_bin));
                        }
                        row.context_menu(|ui| {
                            if ui.button("Load into composer").clicked() {
                                let is_bin = matches!(m.opcode, crate::websocket::Opcode::Binary | crate::websocket::Opcode::Reserved(_));
                                load_draft = Some((m.payload.clone(), is_bin));
                                ui.close_menu();
                            }
                            if ui.button("Copy payload").clicked() {
                                ui.ctx().copy_text(m.payload.clone());
                                ui.close_menu();
                            }
                        });
                    }
                });
            });
            if clear_sel {
                app.ws_rep_sel = None;
            } else if let Some(id) = clicked {
                app.ws_rep_sel = if app.ws_rep_sel == Some(id) { None } else { Some(id) };
            }
            if let Some((payload, is_bin)) = load_draft {
                app.ws_rep_draft = payload;
                app.ws_rep_binary = is_bin;
            }
        });
}

// ---- Interactor (picture-18) ------------------------------------------
/// What the interactions table shows about each interaction, and how wide each column is.
/// Payload and Comment take the room left over; the rest hold what they hold.
const INTERACTOR_COLS: [(f32, f32); 7] =
    [(46.0, 0.0), (162.0, 0.0), (78.0, 0.0), (240.0, 1.0), (120.0, 0.0), (128.0, 0.0), (190.0, 1.0)];

/// What a right-click on a row asked for, named by the interaction's stable id and carried
/// out once the table has finished drawing -- a row cannot be removed from inside the loop
/// that is still walking the rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InteractorRowAction {
    Remove(usize),
    Repeater(usize),
    Organizer(usize),
    Decoder(usize),
}

/// The `Time` cell's text: an ISO-8601 timestamp cut down to the date, the time and
/// milliseconds, which is what the column has room for. A relay may send anything from whole
/// seconds to nanoseconds, so the fraction is always written as exactly three digits and the
/// zone is left off -- a relay reports in UTC, and the full string is still there to be read
/// in the Details pane and to sort by.
///
/// Anything that is not shaped like an ISO-8601 timestamp is passed through exactly as it
/// arrived, rather than mangled into something that only looks like one.
fn interactor_time_text(raw: &str) -> String {
    let s = raw.trim();
    let b = s.as_bytes();
    // `YYYY-MM-DD?HH:MM:SS` is the shortest thing worth reformatting, where the separator is
    // the `T` of ISO-8601 or the space some relays write in its place
    let digits = |r: std::ops::Range<usize>| b[r].iter().all(u8::is_ascii_digit);
    let shaped = b.len() >= 19
        && digits(0..4)
        && b[4] == b'-'
        && digits(5..7)
        && b[7] == b'-'
        && digits(8..10)
        && matches!(b[10], b'T' | b't' | b' ')
        && digits(11..13)
        && b[13] == b':'
        && digits(14..16)
        && b[16] == b':'
        && digits(17..19);
    if !shaped {
        return s.to_string();
    }
    // a fraction of a second, however many places the relay gave it: ".5" is 500ms, and
    // anything finer than a millisecond is simply not shown
    let mut millis = *b"000";
    if b.len() > 19 && b[19] == b'.' {
        for (i, place) in millis.iter_mut().enumerate() {
            match b.get(20 + i) {
                Some(d) if d.is_ascii_digit() => *place = *d,
                _ => break,
            }
        }
    }
    // every byte read above was checked, so these are char boundaries
    format!("{} {}.{}", &s[0..10], &s[11..19], String::from_utf8_lossy(&millis))
}

/// How a row announces itself, which is also how a test finds it.
fn interactor_row_label(hit: &crate::interactor::InteractorInteraction) -> String {
    format!("Interaction #{} ({} {})", hit.id, hit.interaction_type, hit.payload)
}

pub fn interactor(app: &mut App, ui: &mut Ui, p: &Palette) {
    // the poll timer belongs to this tab: it runs while the tab is drawing and no longer
    actions::interactor_auto_poll_tick(app, ui.ctx());
    // a protocol filter whose protocol is no longer here would leave the table showing
    // nothing at all, so it is dropped before any of it is measured or drawn
    app.interactor_view.reconcile(&app.interactor_interactions);

    let mut action = None;
    theme::section_title(ui, p, "Interactor",
        "Test whether an application can be made to contact an external service via DNS, HTTP, or SMTP. \
         Put a payload in a request; if the target looks it up, the interaction shows below.");
    ui.add_space(8.0);
    interactor_toolbar(app, ui, p);
    ui.add_space(5.0);
    let rows = crate::interactor::rows(&app.interactor_interactions, app.interactor_session.as_ref(), &app.interactor_view);
    interactor_filter_bar(app, ui, p, rows.len());
    ui.add_space(6.0);
    if app.interactor_interactions.is_empty() {
        let _ = theme::empty_state(ui, p, EmptyIcon::Radar, "No interactions",
            "Generate a payload with \"Copy to clipboard\", use it in a request, then poll for DNS, HTTP, or SMTP interactions.", None);
        return;
    }
    // The pane is registered after the bars above and before the table, so the height
    // it may be dragged to is measured from the room those bars left rather than from
    // the whole tab -- otherwise the clamp meant to keep a table's worth of space
    // above it reserves room the bars have already taken, and dragging up far enough
    // leaves no table at all. The traffic tables place theirs the same way.
    interactor_detail_pane(app, ui, p);
    interactor_table(app, ui, p, &rows, &mut action);
    interactor_keyboard_navigation(app, ui, &rows);
    if let Some(action) = action {
        interactor_apply(app, action);
    }
}

/// Row one: payload generation and polling; row two: relay server, token and session state.
fn interactor_toolbar(app: &mut App, ui: &mut Ui, p: &Palette) {
    ui.horizontal_wrapped(|ui| {
        if theme::primary_button(ui, p, "Copy to clipboard").clicked() {
            if app.interactor_server.trim().is_empty() {
                // nothing to collect against without a relay, and nothing is sent until one is named
                app.interactor_msg = "Enter an Interactor server address first.".into();
            } else {
                let with_server = app.interactor_with_server;
                let custom = app.interactor_custom.clone();
                let payload = actions::interactor_session(app).new_payload(&custom, with_server);
                ui.ctx().copy_text(payload.clone());
                app.interactor_msg = format!("Copied {payload}");
                app.interactor_payloads.push(payload);
                // the relay has to know the session before it can collect anything for it,
                // and the key that makes that possible takes a moment to generate
                actions::register_interactor(app);
            }
        }
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            ui.label(RichText::new("Custom data:").size(theme::FONT_UI).color(p.text));
            ui.add(
                egui::TextEdit::singleline(&mut app.interactor_custom)
                    .desired_width(118.0)
                    .char_limit(crate::interactor::CUSTOM_DATA_MAX)
                    .hint_text("Tag"),
            )
            .on_hover_text("Included in the payload hostname");
        });
        ui.checkbox(&mut app.interactor_with_server, "Include server location");
        if theme::plain_button(ui, p, "Poll now", !app.interactor_polling).clicked() {
            actions::poll_interactor(app);
        }
        if theme::pill(ui, p, "Auto-poll", app.interactor_auto_poll)
            .on_hover_text(format!("Poll every {}s while open", app.settings.interactor_poll_secs.max(1)))
            .clicked()
        {
            if app.interactor_auto_poll {
                app.interactor_auto_poll = false;
                app.interactor_last_poll = None;
            } else if app.interactor_server.trim().is_empty() {
                app.interactor_msg = "Enter an Interactor server address first.".into();
            } else {
                app.interactor_auto_poll = true;
                app.interactor_last_poll = None;
            }
        }
        if theme::plain_button(ui, p, "Clear", !app.interactor_interactions.is_empty())
            .on_hover_text("Clear recorded interactions")
            .clicked()
        {
            app.interactor_interactions.clear();
            app.interactor_sel = None;
            app.interactor_view.reconcile(&app.interactor_interactions);
            app.interactor_msg = "Interactions cleared.".into();
        }
    });
    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            ui.label(RichText::new("Server:").size(theme::FONT_UI).color(p.text));
            let server = ui.add(
                egui::TextEdit::singleline(&mut app.interactor_server)
                    .desired_width(180.0)
                    .hint_text("oast.pro or custom relay"),
            );
            if server.changed() {
                let prev = app.interactor_session.take();
                actions::deregister_interactor_bg(app, prev);
                app.interactor_registering = false;
            }
        });
        theme::menu_button(ui, p, "interactor_relays", "Interactsh", |ui| {
            let mut pick_server: Option<String> = None;
            ui.label(RichText::new("Public Interactsh relays").size(theme::FONT_CAPTION).color(p.disabled));
            if ui.button("Auto-fallback (all public relays)").clicked() {
                pick_server = Some(crate::interactor::PUBLIC_FALLBACK_LIST.to_string());
                theme::close_bar_popup(ui);
            }
            for srv in crate::interactor::PUBLIC_SERVERS {
                if ui.button(srv).clicked() {
                    pick_server = Some(srv.to_string());
                    theme::close_bar_popup(ui);
                }
            }
            ui.separator();
            if ui.button("Self-host interactsh-server…").clicked() {
                if app.interactor_self_host_token.is_empty() {
                    app.interactor_self_host_token = crate::interactor::generate_server_token();
                }
                if app.interactor_self_host_domain.is_empty() && !app.interactor_server.trim().is_empty() {
                    let first = crate::interactor::candidate_servers(&app.interactor_server)
                        .into_iter()
                        .next()
                        .unwrap_or_default();
                    if !crate::interactor::PUBLIC_SERVERS.contains(&crate::interactor::server_host(&first)) {
                        app.interactor_self_host_domain = crate::interactor::server_host(&first).to_string();
                    }
                }
                // Refresh cached binary detection once when opening the modal rather than every frame.
                ui.ctx().data_mut(|d| {
                    d.remove::<Option<std::path::PathBuf>>(egui::Id::new("interactor_detected_bin"));
                    d.remove::<String>(egui::Id::new("interactor_self_host_copied"));
                });
                app.show_interactor_self_host = true;
                theme::close_bar_popup(ui);
            }
            if ui.add_enabled(!app.interactor_server.trim().is_empty(), egui::Button::new("New session (deregister & reconnect)")).clicked() {
                let prev = app.interactor_session.take();
                actions::deregister_interactor_bg(app, prev);
                app.interactor_registering = false;
                actions::register_interactor(app);
                app.interactor_msg = "Starting a fresh Interactsh session…".into();
                theme::close_bar_popup(ui);
            }
            if let Some(srv) = pick_server {
                let prev = app.interactor_session.take();
                actions::deregister_interactor_bg(app, prev);
                app.interactor_server = srv;
                app.interactor_registering = false;
                app.interactor_msg = format!("Selected relay {}.", app.interactor_server);
            }
        })
        .on_hover_text("Choose a public Interactsh relay, configure self-hosting, or rotate the session");
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            ui.label(RichText::new("Token:").size(theme::FONT_UI).color(p.text));
            ui.add(
                egui::TextEdit::singleline(&mut app.interactor_token)
                    .desired_width(120.0)
                    .password(true)
                    .hint_text("Optional token"),
            )
            .on_hover_text("Server token for private Interactsh relays (supports both raw token and Bearer schemes)");
        });
        interactor_session_badge(app, ui, p);
    });
    if app.show_interactor_self_host {
        interactor_self_host_modal(app, ui, p);
    }
    if !app.interactor_msg.is_empty() {
        let is_err = app.interactor_msg.starts_with("Poll failed:")
            || app.interactor_msg.starts_with("Registration failed:")
            || app.interactor_msg.starts_with("Enter a")
            || app.interactor_msg.starts_with("Custom data");
        let col = if is_err { p.error } else { p.disabled };
        ui.add_space(3.0);
        ui.add(egui::Label::new(RichText::new(&app.interactor_msg).size(theme::FONT_CAPTION).color(col)).wrap());
    }
}

/// Self-hosted upstream `interactsh-server` setup helper modal.
fn interactor_self_host_modal(app: &mut App, ui: &mut Ui, p: &Palette) {
    let mut close = false;
    let mut apply = false;
    let bin_cache_id = egui::Id::new("interactor_detected_bin");
    let copied_id = egui::Id::new("interactor_self_host_copied");
    let detected: Option<std::path::PathBuf> = match ui.ctx().data(|d| d.get_temp::<Option<std::path::PathBuf>>(bin_cache_id)) {
        Some(cached) => cached,
        None => {
            let found = crate::interactor::find_interactsh_server();
            ui.ctx().data_mut(|d| d.insert_temp(bin_cache_id, found.clone()));
            found
        }
    };
    let copied_msg: String = ui.ctx().data(|d| d.get_temp(copied_id)).unwrap_or_default();
    let modal = egui::Modal::new(egui::Id::new("interactor_self_host_modal")).show(ui.ctx(), |ui| {
        let modal_w = theme::modal_width(ui.ctx(), 520.0);
        ui.set_width(modal_w);
        ui.label(bold("Self-host Interactsh Server", theme::FONT_TITLE).color(p.strong));
        ui.add_space(4.0);
        let max_body_h = (ui.ctx().screen_rect().height() - 140.0).clamp(180.0, 520.0);
        egui::ScrollArea::vertical().id_salt("interactor_self_host_scroll").max_height(max_body_h).auto_shrink([false, true]).show(ui, |ui| {
            ui.add(
                egui::Label::new(
                    RichText::new(
                        "Run upstream interactsh-server on a host with a domain and ports 53/80/443, then connect ForgeProxy using the same domain and token.",
                    )
                    .size(theme::FONT_CAPTION)
                    .color(p.disabled),
                )
                .wrap(),
            );
            ui.add_space(8.0);
            let field_w = (modal_w - 190.0).clamp(140.0, 280.0);
            egui::Grid::new("interactor_self_host_grid").num_columns(2).spacing([8.0, 6.0]).show(ui, |ui| {
                theme::grid_label(ui, p, "Domain:");
                ui.add(
                    egui::TextEdit::singleline(&mut app.interactor_self_host_domain)
                        .desired_width(field_w)
                        .hint_text("oast.example.com"),
                );
                ui.end_row();
                theme::grid_label(ui, p, "Token:");
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut app.interactor_self_host_token)
                            .desired_width(field_w)
                            .font(FontId::monospace(theme::FONT_CODE))
                            .hint_text("Secret token"),
                    );
                    if theme::plain_button(ui, p, "Regenerate", true).clicked() {
                        app.interactor_self_host_token = crate::interactor::generate_server_token();
                    }
                });
                ui.end_row();
            });
            let (bin_cmd, docker_cmd) =
                crate::interactor::self_host_commands(&app.interactor_self_host_domain, &app.interactor_self_host_token);
            ui.add_space(8.0);
            let status_text = match &detected {
                Some(path) => format!("Local binary detected: {}", path.display()),
                None => "Local binary not found on PATH (install with `go install github.com/projectdiscovery/interactsh/cmd/interactsh-server@latest` or use Docker below).".to_string(),
            };
            ui.add(egui::Label::new(RichText::new(status_text).size(theme::FONT_CAPTION).color(if detected.is_some() { p.success } else { p.disabled })).wrap());
            ui.add_space(6.0);
            for (label, cmd) in [("Binary command", &bin_cmd), ("Docker command", &docker_cmd)] {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("{label}:")).size(theme::FONT_CAPTION).color(p.text));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if theme::plain_button(ui, p, "Copy", true).clicked() {
                            ui.ctx().copy_text(cmd.clone());
                            ui.ctx().data_mut(|d| d.insert_temp(copied_id, format!("Copied {label} to clipboard.")));
                        }
                    });
                });
                let mut ro = cmd.as_str();
                theme::input_frame(p).inner_margin(egui::Margin::same(6)).show(ui, |ui| {
                    ui.add(
                        egui::TextEdit::multiline(&mut ro)
                            .desired_rows(2)
                            .desired_width(f32::INFINITY)
                            .font(FontId::monospace(theme::FONT_CODE))
                            .frame(false),
                    );
                });
                ui.add_space(4.0);
            }
            if !copied_msg.is_empty() {
                ui.label(RichText::new(&copied_msg).size(theme::FONT_CAPTION).color(p.success));
            }
        });
        ui.add_space(6.0);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let can_apply = !app.interactor_self_host_domain.trim().is_empty();
            if theme::action_button(ui, p, "Use in ForgeProxy", can_apply, egui::vec2(140.0, theme::CONTROL_H)).clicked() {
                apply = true;
            }
            if theme::plain_button(ui, p, "Close", true).clicked() {
                close = true;
            }
        });
    });
    if modal.should_close() {
        close = true;
    }
    if apply {
        let prev = app.interactor_session.take();
        actions::deregister_interactor_bg(app, prev);
        app.interactor_server = crate::interactor::server_host(&app.interactor_self_host_domain).to_string();
        app.interactor_token = app.interactor_self_host_token.trim().to_string();
        app.interactor_registering = false;
        app.interactor_msg = format!("Configured self-hosted relay {}.", app.interactor_server);
        app.show_interactor_self_host = false;
    } else if close {
        app.show_interactor_self_host = false;
    }
}

/// Where the session stands, in the few words there is room for at the end of the row.
fn interactor_session_badge(app: &App, ui: &mut Ui, p: &Palette) {
    let (text, colour) = match (&app.interactor_session, app.interactor_registering) {
        (_, true) => ("Registering…".to_string(), p.warning),
        (Some(s), _) if s.registered => {
            let short: String = s.correlation_id.chars().take(8).collect();
            (format!("Session {short} on {}", crate::interactor::server_host(&s.server)), p.success)
        }
        _ => ("Not registered".to_string(), p.disabled),
    };
    theme::status_badge(ui, p, &text, colour);
}

/// Row two: one pill per protocol that actually came in, and the search box.
fn interactor_filter_bar(app: &mut App, ui: &mut Ui, p: &Palette, shown: usize) {
    let total = app.interactor_interactions.len();
    let counts: Vec<(String, usize)> = crate::interactor::protocols(&app.interactor_interactions)
        .into_iter()
        .map(|name| {
            let n = crate::interactor::protocol_count(&app.interactor_interactions, &name);
            (name, n)
        })
        .collect();
    let active = app.interactor_view.protocol.clone();
    let mut pick: Option<Option<String>> = None;
    let mut clear_search = false;
    ui.horizontal_wrapped(|ui| {
        if theme::pill(ui, p, &format!("All ({total})"), active.is_none()).clicked() {
            pick = Some(None);
        }
        for (name, count) in &counts {
            let on = active.as_deref() == Some(name.as_str());
            if theme::pill(ui, p, &format!("{name} ({count})"), on).clicked() {
                pick = Some(if on { None } else { Some(name.clone()) });
            }
        }
        ui.add_space(6.0);
        let search_w = ui.available_width().min(228.0).max(120.0);
        ui.add(
            egui::TextEdit::singleline(&mut app.interactor_view.search)
                .desired_width(search_w)
                .hint_text("Filter payload, label, IP, or comment..."),
        );
        if !app.interactor_view.search.is_empty() && theme::plain_button(ui, p, "\u{00d7}", true).on_hover_text("Clear search").clicked() {
            clear_search = true;
        }
        if app.interactor_view.is_filtering() && total > 0 {
            ui.label(RichText::new(format!("Showing {shown} of {total}")).size(theme::FONT_CAPTION).color(p.accent));
        }
    });
    if let Some(protocol) = pick {
        app.interactor_view.protocol = protocol;
    }
    if clear_search {
        app.interactor_view.search.clear();
    }
}

/// The interactions, sorted and filtered as the bars above ask for.
fn interactor_table(app: &mut App, ui: &mut Ui, p: &Palette, rows: &[usize], action: &mut Option<InteractorRowAction>) {
    use crate::interactor::InteractorSortColumn as C;
    let height = ui.available_height().max(120.0);
    let sel = app.interactor_sel;
    let hits = app.interactor_interactions.clone();
    let session = app.interactor_session.clone();
    let (sort_col, ascending) = (app.interactor_view.sort_column, app.interactor_view.sort_ascending);
    let mut sort_click = None;
    let mut clicked = None;
    theme::fitted_table(ui, p, "interactor_table", height, &INTERACTOR_COLS, |ui, w| {
        let cols: &[(&str, f32, C)] = &[
            ("#", w[0], C::Index),
            ("Time", w[1], C::Time),
            ("Type", w[2], C::Type),
            ("Payload", w[3], C::Payload),
            ("Label", w[4], C::Label),
            ("Source IP", w[5], C::SourceIp),
            ("Comment", w[6], C::Comment),
        ];
        if let Some(col) = theme::sort_header(ui, p, cols, sort_col, ascending) {
            sort_click = Some(col);
        }
        if rows.is_empty() {
            egui::Frame::new().inner_margin(egui::Margin::symmetric(10, 8)).show(ui, |ui| {
                ui.label(RichText::new("No interaction matches the active filter.").size(theme::FONT_UI).color(p.disabled));
            });
            return;
        }
        egui::ScrollArea::vertical().id_salt("interactor_rows").auto_shrink([false, false]).show_rows(ui, theme::ROW_HEIGHT, rows.len(), |ui, range| {
            for (nth, &i) in rows.iter().enumerate().skip(range.start).take(range.len()) {
                let hit = &hits[i];
                let selected = sel == Some(hit.id);
                let (row, cells) =
                    theme::table_row_cells(ui, p, ("interactor_row", hit.id), w, theme::ROW_HEIGHT, selected, nth % 2 == 1, None);
                let fg = if selected { p.selection_text } else { p.text };
                let comment = if hit.comment.trim().is_empty() { hit.summary() } else { hit.comment.clone() };
                theme::cell_text(ui, cells[0], &hit.id.to_string(), fg);
                theme::cell_text(ui, cells[1], &interactor_time_text(&hit.timestamp), fg);
                theme::cell_text(ui, cells[2], &hit.interaction_type,
                    if selected { p.selection_text } else { crate::ui_core::protocol_color(p, &hit.interaction_type) });
                theme::cell_text(ui, cells[3], &hit.payload, fg);
                theme::cell_text(ui, cells[4], &crate::interactor::label_of(session.as_ref(), hit), fg);
                theme::cell_text(ui, cells[5], &hit.client_ip, fg);
                theme::cell_text(ui, cells[6], &comment, fg);
                row.widget_info(|| {
                    egui::WidgetInfo::selected(egui::WidgetType::Button, true, selected, interactor_row_label(hit))
                });
                if row.clicked() {
                    clicked = Some(hit.id);
                }
                let has_req = !hit.raw_request.trim().is_empty();
                row.context_menu(|ui| {
                    if ui.button("Copy payload").clicked() {
                        ui.ctx().copy_text(hit.payload.clone());
                        ui.close_menu();
                    }
                    if ui.add_enabled(has_req, egui::Button::new("Copy raw request")).clicked() {
                        ui.ctx().copy_text(hit.raw_request.clone());
                        ui.close_menu();
                    }
                    ui.separator();
                    // the tools that work on a request need one: a lookup carries none
                    if ui.add_enabled(has_req, egui::Button::new("Send to Repeater")).clicked() {
                        *action = Some(InteractorRowAction::Repeater(hit.id));
                        ui.close_menu();
                    }
                    if ui.add_enabled(has_req, egui::Button::new("Send to Organizer")).clicked() {
                        *action = Some(InteractorRowAction::Organizer(hit.id));
                        ui.close_menu();
                    }
                    // the Decoder takes the transcript when there is one and the payload
                    // otherwise, so it is worth offering either way
                    if ui.button("Send to Decoder").clicked() {
                        *action = Some(InteractorRowAction::Decoder(hit.id));
                        ui.close_menu();
                    }
                    // and the programs the user registered, on the address the interaction
                    // stands for with whatever transcript came with it
                    append_external_tools_menu(ui, app, &actions::interactor_interaction_url(hit), &hit.raw_request, &hit.raw_response);
                    ui.separator();
                    if ui.button("Remove").clicked() {
                        *action = Some(InteractorRowAction::Remove(hit.id));
                        ui.close_menu();
                    }
                });
            }
        });
    });
    if let Some(col) = sort_click {
        app.interactor_view.click_column(col);
    }
    if let Some(id) = clicked {
        // clicking the row that is open closes it again
        app.interactor_sel = (app.interactor_sel != Some(id)).then_some(id);
    }
}

/// Carry out what a row's context menu asked for.
fn interactor_apply(app: &mut App, action: InteractorRowAction) {
    let id = match action {
        InteractorRowAction::Remove(id) | InteractorRowAction::Repeater(id) | InteractorRowAction::Organizer(id) | InteractorRowAction::Decoder(id) => id,
    };
    let Some(hit) = app.interactor_interactions.iter().find(|h| h.id == id).cloned() else {
        return;
    };
    match action {
        InteractorRowAction::Remove(_) => {
            app.interactor_interactions.retain(|h| h.id != id);
            if app.interactor_sel == Some(id) {
                app.interactor_sel = None;
            }
            // that may have been the last interaction of its protocol
            app.interactor_view.reconcile(&app.interactor_interactions);
        }
        InteractorRowAction::Repeater(_) => actions::send_interactor_to_repeater(app, &hit),
        InteractorRowAction::Organizer(_) => actions::send_interactor_to_organizer(app, &hit),
        InteractorRowAction::Decoder(_) => actions::send_interactor_to_decoder(app, &hit),
    }
}

/// Up and Down move the selection through the rows as they are shown -- sorted and filtered
/// as they are, which is the order the eye is following. Held back while something has the
/// keyboard, so an arrow key in the search box moves the cursor and not the row.
fn interactor_keyboard_navigation(app: &mut App, ui: &mut Ui, rows: &[usize]) {
    if rows.is_empty() || ui.memory(|m| m.focused()).is_some() {
        return;
    }
    let (down, up) = ui.input(|i| (i.key_pressed(egui::Key::ArrowDown), i.key_pressed(egui::Key::ArrowUp)));
    if !down && !up {
        return;
    }
    let ids: Vec<usize> = rows.iter().map(|&i| app.interactor_interactions[i].id).collect();
    let at = app.interactor_sel.and_then(|id| ids.iter().position(|&x| x == id));
    let next = match (at, down) {
        // nothing selected yet: Down takes the first row, Up the last
        (None, true) => 0,
        (None, false) => ids.len() - 1,
        (Some(i), true) => (i + 1).min(ids.len() - 1),
        (Some(i), false) => i.saturating_sub(1),
    };
    app.interactor_sel = Some(ids[next]);
}

/// What the selected interaction carried, in a pane that can be dragged taller or shorter.
/// Nothing is registered at all when no row is open, so the table has the whole tab to itself.
fn interactor_detail_pane(app: &mut App, ui: &mut Ui, p: &Palette) {
    let Some(hit) = app.interactor_sel.and_then(|id| app.interactor_interactions.iter().find(|h| h.id == id)).cloned() else {
        return;
    };
    let label = crate::interactor::label_of(app.interactor_session.as_ref(), &hit);
    let avail = ui.available_height();
    egui::TopBottomPanel::bottom("interactor_detail")
        .resizable(true)
        .default_height(280.0)
        .min_height(120.0)
        // as in the traffic tables: the pane can never grow over the table above it
        .max_height((avail - 120.0).max(120.0))
        .frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin { top: 6, ..Default::default() }))
        .show_inside(ui, |ui| {
            if hit.has_message() {
                interactor_transcript(app, ui, p, &hit, &label);
            } else {
                interactor_callback_details(ui, p, &hit, &label);
            }
        });
}

/// One name and its value, selectable so it can be copied out.
fn interactor_field(ui: &mut Ui, p: &Palette, name: &str, value: &str) {
    if value.trim().is_empty() {
        return;
    }
    ui.label(RichText::new(format!("{name}:")).size(theme::FONT_CAPTION).color(p.disabled));
    ui.add(egui::Label::new(RichText::new(value).size(theme::FONT_UI).color(p.text)).selectable(true).wrap());
    ui.end_row();
}

/// An interaction that carried a message: what came in, what was answered, and the rest of
/// what the relay said about it.
fn interactor_transcript(app: &mut App, ui: &mut Ui, p: &Palette, hit: &crate::interactor::InteractorInteraction, label: &str) {
    let has_response = !hit.raw_response.trim().is_empty();
    let request_title = if crate::interactor::normalize_protocol(&hit.interaction_type).starts_with("HTTP") { "Request" } else { "Transcript" };
    let columns = if has_response { 3 } else { 2 };
    // Bound editors in an auto_shrink([false, false]) scroll area so the bottom panel keeps
    // the exact height it was dragged to without content-driven drift.
    egui::ScrollArea::vertical().id_salt("interactor_detail_scroll").auto_shrink([false, false]).show(ui, |ui| {
        let h = (ui.available_height() - 24.0).max(90.0);
        let (out_req, out_resp) = theme::columns(ui, columns, |cols| {
            cols[0].label(bold(request_title, theme::FONT_UI).color(p.strong));
            let req = editor::message_view(&mut cols[0], p, "interactor_req", &hit.raw_request, h);
            let resp = has_response.then(|| {
                cols[1].label(bold("Response", theme::FONT_UI).color(p.strong));
                editor::message_view(&mut cols[1], p, "interactor_resp", &hit.raw_response, h)
            });
            let last = columns - 1;
            cols[last].label(bold("Details", theme::FONT_UI).color(p.strong));
            egui::ScrollArea::vertical().id_salt("interactor_details").max_height(h).auto_shrink([false, false]).show(&mut cols[last], |ui| {
                egui::Grid::new("interactor_detail_grid").num_columns(2).spacing([10.0, 4.0]).show(ui, |ui| {
                    interactor_field(ui, p, "Type", &hit.interaction_type);
                    interactor_field(ui, p, "Query type", &hit.query_type);
                    interactor_field(ui, p, "Full payload", &hit.payload);
                    interactor_field(ui, p, "Label", label);
                    interactor_field(ui, p, "Session ID", &hit.unique_id);
                    interactor_field(ui, p, "Client IP", &hit.client_ip);
                    interactor_field(ui, p, "Timestamp", &hit.timestamp);
                });
                if !hit.comment.trim().is_empty() {
                    ui.add_space(4.0);
                    ui.add(egui::Label::new(RichText::new(&hit.comment).size(theme::FONT_UI).color(p.text)).selectable(true).wrap());
                }
            });
            (req, resp)
        });
        let name = format!("Interaction {}", hit.payload);
        let hit_url = actions::interactor_interaction_url(hit);
        attach_view_context_menu(&out_req, &hit.raw_request, app, Tab::Interactor, &hit_url, &hit.raw_request, Some(&hit.raw_response), &format!("{name} request"));
        if let Some(out_resp) = out_resp {
            attach_view_context_menu(&out_resp, &hit.raw_response, app, Tab::Interactor, &hit_url, &hit.raw_request, Some(&hit.raw_response), &format!("{name} response"));
        }
    });
}

/// An interaction that carried no message of its own -- a name lookup, a connection that was
/// made and nothing more.
fn interactor_callback_details(ui: &mut Ui, p: &Palette, hit: &crate::interactor::InteractorInteraction, label: &str) {
    ui.label(bold("Callback details", theme::FONT_UI).color(p.strong));
    ui.add_space(4.0);
    egui::ScrollArea::vertical().id_salt("interactor_callback").auto_shrink([false, false]).show(ui, |ui| {
        theme::columns(ui, 2, |cols| {
            egui::Grid::new("interactor_cb_left").num_columns(2).spacing([10.0, 4.0]).show(&mut cols[0], |ui| {
                interactor_field(ui, p, "Full payload", &hit.payload);
                interactor_field(ui, p, "Type", &hit.interaction_type);
                interactor_field(ui, p, "Query type", &hit.query_type);
                interactor_field(ui, p, "Event", &hit.summary());
            });
            egui::Grid::new("interactor_cb_right").num_columns(2).spacing([10.0, 4.0]).show(&mut cols[1], |ui| {
                interactor_field(ui, p, "Label", label);
                interactor_field(ui, p, "Client IP", &hit.client_ip);
                interactor_field(ui, p, "Timestamp", &hit.timestamp);
                interactor_field(ui, p, "Session ID", &hit.unique_id);
            });
        });
        if !hit.comment.trim().is_empty() {
            ui.add_space(6.0);
            ui.add(egui::Label::new(RichText::new(&hit.comment).size(theme::FONT_UI).color(p.text)).selectable(true).wrap());
        }
    });
}

// ---- Decoder (picture-20) -----------------------------------------------
/// Raw bytes behind the Decoder blocks. A block's text is a `String`, so binary results
/// (GZIP) don't survive being stored there; the exact bytes are kept here, in egui memory,
/// next to `app.dec_blocks`. A cached entry is only used while its block's text is still
/// the text it produced, so editing a block by hand falls back to the typed text.
#[derive(Clone, Default)]
struct DecRaw {
    bytes: Vec<Option<Vec<u8>>>,
    /// Block index and message of the last action that produced nothing.
    error: Option<(usize, String)>,
}

impl DecRaw {
    fn data(&self, i: usize, block: &DecBlock) -> Vec<u8> {
        match self.bytes.get(i) {
            Some(Some(raw)) if String::from_utf8_lossy(raw) == block.text => raw.clone(),
            _ => block.text.as_bytes().to_vec(),
        }
    }
}

/// A new output block; results that aren't valid UTF-8 open in the Hex view.
fn dec_output(out: Vec<u8>, label: String) -> (DecBlock, Vec<u8>) {
    let binary = std::str::from_utf8(&out).is_err();
    let block = DecBlock { text: String::from_utf8_lossy(&out).into_owned(), hex: binary, label: Some(label) };
    (block, out)
}

fn hex_dump(data: &[u8]) -> String {
    data.chunks(16).enumerate()
        .map(|(n, c)| format!("{:08x}  {}", n * 16, c.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ")))
        .collect::<Vec<_>>().join("\n")
}

/// Format raw bytes as space-separated hex pairs (for Box 1's editable Hex view).
pub fn format_hex_bytes(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ")
}

/// Parse formatted or unformatted hex text (e.g. `"61 64 6d"`, `"61646d"`, or hex dump lines) into bytes.
pub fn parse_hex_input(input: &str) -> Result<Vec<u8>, String> {
    let mut cleaned = String::with_capacity(input.len());
    for line in input.lines() {
        let rest = if line.len() >= 10
            && line.as_bytes()[..8].iter().all(|b| b.is_ascii_hexdigit())
            && line.as_bytes().get(8..10) == Some(b"  ")
        {
            &line[10..]
        } else {
            line
        };
        for ch in rest.chars() {
            if !ch.is_whitespace() {
                cleaned.push(ch);
            }
        }
    }
    if cleaned.is_empty() {
        return Ok(Vec::new());
    }
    if !cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("Invalid hex sequence".into());
    }
    if cleaned.len() % 2 != 0 {
        return Err("Invalid hex sequence (odd number of hex digits)".into());
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    let bytes = cleaned.as_bytes();
    let mut k = 0;
    while k < bytes.len() {
        let pair = std::str::from_utf8(&bytes[k..k + 2]).map_err(|_| "Invalid hex sequence".to_string())?;
        let val = u8::from_str_radix(pair, 16).map_err(|_| "Invalid hex sequence".to_string())?;
        out.push(val);
        k += 2;
    }
    Ok(out)
}

/// Re-run existing downstream Decoder stages (`start..N`) so upstream edits update live
/// and invalid intermediate inputs clear stale downstream output rather than showing old data.
pub fn recompute_decoder_pipeline_from(app: &mut App, start: usize) {
    let n = app.dec_blocks.len();
    if app.dec_raw.len() < n {
        app.dec_raw.resize(n, Vec::new());
    }
    let mut failed = false;
    for j in start.max(1)..n {
        if failed {
            app.dec_blocks[j].hex = false;
            app.dec_blocks[j].text.clear();
            app.dec_raw[j].clear();
            continue;
        }
        let prev = app.dec_raw[j - 1].clone();
        let Some(lbl) = app.dec_blocks[j].label.clone() else { continue };
        let computed = if let Some(name) = lbl.strip_prefix("Decoded as ") {
            decoder_ops::Codec::ALL
                .iter()
                .find(|c| c.label() == name)
                .and_then(|&c| decoder_ops::decode(c, &prev))
        } else if let Some(name) = lbl.strip_prefix("Encoded as ") {
            decoder_ops::Codec::ALL
                .iter()
                .find(|c| c.label() == name)
                .map(|&c| decoder_ops::encode(c, &prev))
        } else if let Some(name) = lbl.strip_suffix(" hash") {
            decoder_ops::Hash::ALL
                .iter()
                .find(|h| h.label() == name)
                .map(|&h| decoder_ops::hash(h, &prev))
        } else if let Some(name) = lbl.strip_prefix("HMAC-") {
            decoder_ops::Hash::ALL
                .iter()
                .find(|h| h.label() == name)
                .map(|&h| decoder_ops::hmac(h, app.dec_hmac_key.as_bytes(), &prev))
        } else if let Some(name) = lbl.strip_prefix("Smart decode: ") {
            decoder_ops::Codec::ALL
                .iter()
                .find(|c| c.label() == name)
                .and_then(|&c| decoder_ops::decode(c, &prev))
        } else {
            None
        };
        if let Some(out) = computed {
            app.dec_blocks[j].hex = std::str::from_utf8(&out).is_err();
            app.dec_blocks[j].text = String::from_utf8_lossy(&out).into_owned();
            app.dec_raw[j] = out;
        } else {
            failed = true;
            app.dec_blocks[j].hex = false;
            app.dec_blocks[j].text.clear();
            app.dec_raw[j].clear();
        }
    }
}

/// Re-run existing downstream Decoder stages (`1..N`) from `app.dec_raw[0]` so edits in Box 1 update live.
pub fn recompute_decoder_pipeline(app: &mut App) {
    recompute_decoder_pipeline_from(app, 1);
}

/// Apply an edit to Box 1's hex input, updating `app.dec_raw[0]` and live downstream stages when valid.
pub fn apply_box1_hex_edit(app: &mut App) {
    match parse_hex_input(&app.dec_hex_input) {
        Ok(bytes) => {
            app.dec_hex_error = None;
            if app.dec_raw.is_empty() {
                app.dec_raw.push(Vec::new());
            }
            app.dec_raw[0] = bytes.clone();
            if !app.dec_blocks.is_empty() {
                app.dec_blocks[0].text = String::from_utf8_lossy(&bytes).into_owned();
            }
            recompute_decoder_pipeline(app);
        }
        Err(err) => {
            app.dec_hex_error = Some(err);
        }
    }
}

/// Confirmation message for deleting Decoder stage `idx` out of `total_stages`.
pub fn decoder_delete_message(idx: usize, total_stages: usize) -> String {
    let count = total_stages.saturating_sub(idx);
    if idx == 0 {
        "Reset Decoder? This will clear all input and remove all transformation stages.".into()
    } else if count > 1 {
        format!(
            "Delete this stage? This will also remove the {} subsequent transformation(s) below it.",
            count - 1
        )
    } else {
        "Remove this transformation stage?".into()
    }
}

pub fn decoder(app: &mut App, ui: &mut Ui, p: &Palette) {
    sub_tabs(ui, p, Tab::Decoder.sub_views(), &mut app.dec_view);
    if app.dec_view == 1 {
        jwt_inspector(app, ui, p);
        return;
    }
    ui.add_space(4.0);
    // a JWT in any block: offer the inspector
    if let Some(token) = app.dec_blocks.iter().map(|b| b.text.trim()).find(|t| crate::codec::is_jwt(t)).map(String::from) {
        theme::banner_frame(p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new("JSON Web Token detected.").color(p.text));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if theme::primary_button(ui, p, "Inspect JWT").clicked() {
                        app.jwt_input = token;
                        app.dec_view = 1;
                    }
                });
            });
        });
        ui.add_space(4.0);
    }
    let raw_id = egui::Id::new("decoder_raw");
    let mut raw: DecRaw = ui.data(|d| d.get_temp(raw_id)).unwrap_or_default();
    if app.dec_raw.len() < app.dec_blocks.len() {
        app.dec_raw.resize(app.dec_blocks.len(), Vec::new());
    }
    ui.horizontal(|ui| {
        ui.label(RichText::new("HMAC key").size(theme::FONT_CAPTION).color(p.disabled));
        if ui
            .add(
                egui::TextEdit::singleline(&mut app.dec_hmac_key)
                    .desired_width(240.0)
                    .font(FontId::monospace(theme::FONT_CODE))
                    .hint_text("Secret key for HMAC stages"),
            )
            .changed()
        {
            recompute_decoder_pipeline(app);
            raw.bytes.resize(app.dec_blocks.len(), None);
            for (idx, b) in app.dec_raw.iter().enumerate().take(app.dec_blocks.len()) {
                raw.bytes[idx] = Some(b.clone());
            }
        }
    });
    ui.add_space(4.0);
    let mut action: Option<(usize, Result<Vec<(DecBlock, Vec<u8>)>, String>)> = None;
    let mut open_jwt: Option<String> = None;
    let n = app.dec_blocks.len();
    egui::ScrollArea::vertical().id_salt("decoder_stages").auto_shrink([false, false]).show(ui, |ui| {
        for i in 0..n {
            let is_last = i + 1 == n;
            let data = if i == 0 && !app.dec_raw[0].is_empty() && (app.dec_blocks[0].hex || String::from_utf8_lossy(&app.dec_raw[0]) == app.dec_blocks[0].text) {
                app.dec_raw[0].clone()
            } else {
                raw.data(i, &app.dec_blocks[i])
            };
            let has_input = !data.is_empty();
            ui.horizontal_top(|ui| {
                let left_w = (ui.available_width() - 210.0).max(160.0);
                ui.vertical(|ui| {
                    ui.set_width(left_w);
                    ui.horizontal(|ui| {
                        if let Some(lbl) = app.dec_blocks[i].label.clone() {
                            // Derive stage label colour from the active palette so Dark<->Light
                            // theme switches never leave stale low-contrast colours behind.
                            let lbl_col = if lbl.starts_with("Encoded") {
                                p.ed_header_name
                            } else if lbl.starts_with("HMAC-") || lbl.ends_with(" hash") {
                                p.ed_param_name
                            } else {
                                p.ed_param_value
                            };
                            ui.label(RichText::new(lbl).size(theme::FONT_CAPTION).color(lbl_col));
                        } else {
                            ui.label(RichText::new("Input").size(theme::FONT_CAPTION).color(p.disabled));
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let hover = if i == 0 { "Reset Decoder pipeline" } else { "Delete transformation stage" };
                            let (xr, xs) = ui.allocate_exact_size(egui::vec2(18.0, 18.0), egui::Sense::click());
                            if xs.hovered() {
                                ui.painter().rect_filled(xr, egui::CornerRadius::same(p.corner), p.hover);
                            }
                            ui.painter().text(xr.center(), egui::Align2::CENTER_CENTER, "×", FontId::proportional(theme::FONT_UI), if xs.hovered() { p.strong } else { p.disabled });
                            if xs.on_hover_text(hover).clicked() {
                                app.decoder_pending_delete = Some(i);
                            }
                        });
                    });
                    theme::input_frame(p).inner_margin(egui::Margin::same(6)).show(ui, |ui| {
                        egui::ScrollArea::vertical().id_salt(("dec_box_scroll", i)).max_height(140.0).auto_shrink([false, true]).show(ui, |ui| {
                            if app.dec_blocks[i].hex {
                                if i == 0 {
                                    if app.dec_hex_input.is_empty() && !data.is_empty() && app.dec_hex_error.is_none() {
                                        app.dec_hex_input = format_hex_bytes(&data);
                                    }
                                    if ui
                                        .add(
                                            egui::TextEdit::multiline(&mut app.dec_hex_input)
                                                .id_salt(("dec_hex", i))
                                                .desired_rows(4)
                                                .desired_width(f32::INFINITY)
                                                .font(FontId::monospace(theme::FONT_CODE))
                                                .frame(false)
                                                .hint_text("61 64 6d 69 6e"),
                                        )
                                        .changed()
                                    {
                                        apply_box1_hex_edit(app);
                                        if app.dec_hex_error.is_none() {
                                            raw.bytes.resize(app.dec_blocks.len(), None);
                                            for (idx, b) in app.dec_raw.iter().enumerate().take(app.dec_blocks.len()) {
                                                raw.bytes[idx] = Some(b.clone());
                                            }
                                        }
                                    }
                                } else {
                                    let shown_len = data.len().min(crate::viewer::HEX_LIMIT);
                                    let mut hex = hex_dump(&data[..shown_len]);
                                    if data.len() > shown_len {
                                        hex.push_str(&format!(
                                            "\n… truncated ({} of {} bytes shown)",
                                            shown_len,
                                            data.len()
                                        ));
                                    }
                                    let mut hex_view: &str = &hex;
                                    ui.add(
                                        egui::TextEdit::multiline(&mut hex_view)
                                            .id_salt(("dec_hex_ro", i))
                                            .desired_rows(4)
                                            .desired_width(f32::INFINITY)
                                            .font(FontId::monospace(theme::FONT_CODE))
                                            .frame(false),
                                    );
                                }
                            } else {
                                let resp = ui.add(
                                    egui::TextEdit::multiline(&mut app.dec_blocks[i].text)
                                        .id_salt(("dec_text", i))
                                        .desired_rows(4)
                                        .desired_width(f32::INFINITY)
                                        .font(FontId::monospace(theme::FONT_CODE))
                                        .frame(false),
                                );
                                if resp.changed() {
                                    let bytes = app.dec_blocks[i].text.as_bytes().to_vec();
                                    app.dec_raw[i] = bytes.clone();
                                    if i == 0 {
                                        app.dec_hex_input = format_hex_bytes(&bytes);
                                        app.dec_hex_error = None;
                                    }
                                    recompute_decoder_pipeline_from(app, i + 1);
                                    raw.bytes.resize(app.dec_blocks.len(), None);
                                    for (idx, b) in app.dec_raw.iter().enumerate().take(app.dec_blocks.len()) {
                                        raw.bytes[idx] = Some(b.clone());
                                    }
                                }
                            }
                        });
                    });
                    if i == 0 && app.dec_blocks[0].hex {
                        if let Some(err) = &app.dec_hex_error {
                            ui.label(RichText::new(err).size(theme::FONT_CAPTION).color(p.error));
                        }
                    }
                });
                ui.vertical(|ui| {
                    ui.set_max_width(196.0);
                    let was_hex = app.dec_blocks[i].hex;
                    ui.horizontal(|ui| {
                        ui.radio_value(&mut app.dec_blocks[i].hex, false, "Text");
                        ui.radio_value(&mut app.dec_blocks[i].hex, true, "Hex");
                    });
                    if i == 0 && !was_hex && app.dec_blocks[0].hex {
                        app.dec_hex_input = format_hex_bytes(&data);
                        app.dec_hex_error = None;
                    } else if i == 0 && was_hex && !app.dec_blocks[0].hex {
                        app.dec_hex_error = None;
                    }
                    ui.add_enabled_ui(has_input, |ui| {
                        egui::ComboBox::from_id_salt(("dec", i)).width(190.0).height(320.0).selected_text("Decode as …").show_ui(ui, |ui| {
                            for cc in decoder_ops::Codec::ALL {
                                if ui.selectable_label(false, cc.label()).clicked() {
                                    let result = match decoder_ops::decode(cc, &data) {
                                        Some(out) => Ok(vec![dec_output(out, format!("Decoded as {}", cc.label()))]),
                                        None if matches!(
                                            cc,
                                            decoder_ops::Codec::Gzip
                                                | decoder_ops::Codec::Deflate
                                                | decoder_ops::Codec::Zlib
                                                | decoder_ops::Codec::Brotli
                                        ) =>
                                        {
                                            Err(format!("Not valid {} input, or it decompresses to more than 32 MiB.", cc.label()))
                                        }
                                        None => Err(format!("Not valid {} input.", cc.label())),
                                    };
                                    action = Some((i, result));
                                }
                            }
                            ui.separator();
                            if ui.selectable_label(false, "JWT").on_hover_text("Open in the JWT Inspector").clicked() {
                                let text = String::from_utf8_lossy(&data).trim().to_string();
                                match crate::codec::parse_jwt_detailed(&text) {
                                    Ok(_) => open_jwt = Some(text),
                                    Err(e) => action = Some((i, Err(format!("Not a JWT: {e}")))),
                                }
                            }
                        });
                        egui::ComboBox::from_id_salt(("enc", i)).width(190.0).height(320.0).selected_text("Encode as …").show_ui(ui, |ui| {
                            for cc in decoder_ops::Codec::ALL {
                                if ui.selectable_label(false, cc.label()).clicked() {
                                    let out = decoder_ops::encode(cc, &data);
                                    action = Some((i, Ok(vec![dec_output(out, format!("Encoded as {}", cc.label()))])));
                                }
                            }
                        });
                        egui::ComboBox::from_id_salt(("hash", i)).width(190.0).height(320.0).selected_text("Hash …").show_ui(ui, |ui| {
                            for h in decoder_ops::Hash::ALL {
                                if ui.selectable_label(false, h.label()).clicked() {
                                    let out = decoder_ops::hash(h, &data);
                                    action = Some((i, Ok(vec![dec_output(out, format!("{} hash", h.label()))])));
                                }
                            }
                        });
                        egui::ComboBox::from_id_salt(("hmac", i)).width(190.0).height(320.0).selected_text("HMAC …").show_ui(ui, |ui| {
                            for h in decoder_ops::Hash::ALL {
                                if ui.selectable_label(false, format!("HMAC-{}", h.label())).clicked() {
                                    let out = decoder_ops::hmac(h, app.dec_hmac_key.as_bytes(), &data);
                                    action = Some((i, Ok(vec![dec_output(out, format!("HMAC-{}", h.label()))])));
                                }
                            }
                        });
                        if is_last && ui.add(
                            egui::Button::new(RichText::new("Smart decode").size(theme::FONT_UI).color(p.text))
                                .fill(p.header)
                                .stroke(Stroke::new(1.0_f32, p.border_subtle))
                                .corner_radius(egui::CornerRadius::same(p.corner))
                                .min_size(egui::vec2(190.0, theme::CONTROL_H)),
                        ).clicked() {
                            let layers: Vec<_> = decoder_ops::smart_decode(&data)
                                .into_iter()
                                .map(|(cc, out)| dec_output(out, format!("Smart decode: {}", cc.label())))
                                .collect();
                            let result = if layers.is_empty() { Err("No encoding recognised.".to_string()) } else { Ok(layers) };
                            action = Some((i, result));
                        }
                    });
                    if let Some((at, msg)) = &raw.error {
                        if *at == i {
                            ui.add(egui::Label::new(RichText::new(msg).size(theme::FONT_CAPTION).color(p.error)).wrap());
                        }
                    }
                });
            });
            ui.add_space(4.0);
        }
    });
    if let Some((i, result)) = action {
        raw.bytes.resize(app.dec_blocks.len(), None);
        app.dec_raw.resize(app.dec_blocks.len(), Vec::new());
        match result {
            Ok(layers) => {
                // keep block i's exact bytes so the next layer works on them, not on lossy text
                let input = if i == 0 && !app.dec_raw[0].is_empty() && (app.dec_blocks[0].hex || String::from_utf8_lossy(&app.dec_raw[0]) == app.dec_blocks[0].text) {
                    app.dec_raw[0].clone()
                } else {
                    raw.data(i, &app.dec_blocks[i])
                };
                raw.bytes[i] = Some(input.clone());
                app.dec_raw[i] = input;
                app.dec_blocks.truncate(i + 1);
                raw.bytes.truncate(i + 1);
                app.dec_raw.truncate(i + 1);
                for (block, bytes) in layers {
                    app.dec_blocks.push(block);
                    raw.bytes.push(Some(bytes.clone()));
                    app.dec_raw.push(bytes);
                }
                raw.error = None;
            }
            Err(msg) => raw.error = Some((i, msg)),
        }
    }
    if let Some(idx) = app.decoder_pending_delete {
        let total_stages = app.dec_blocks.len();
        if idx >= total_stages {
            app.decoder_pending_delete = None;
        } else {
            let title = if idx == 0 { "Reset Decoder" } else { "Delete Transformation Stage" };
            let msg = decoder_delete_message(idx, total_stages);
            let mut do_cancel = false;
            let mut do_delete = false;
            let modal = egui::Modal::new(egui::Id::new("decoder_delete_confirm")).show(ui.ctx(), |ui| {
                ui.set_width(theme::modal_width(ui.ctx(), 380.0));
                ui.label(bold(title, theme::FONT_TITLE).color(p.strong));
                ui.add_space(8.0);
                ui.add(egui::Label::new(RichText::new(msg).color(p.text)).wrap());
                ui.add_space(12.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let del_btn = egui::Button::new(bold("Delete", theme::FONT_UI).color(theme::text_on(p.error)))
                        .fill(p.error)
                        .stroke(Stroke::NONE)
                        .corner_radius(egui::CornerRadius::same(p.corner))
                        .min_size(egui::vec2(72.0, theme::CONTROL_H));
                    if ui.add(del_btn).clicked() {
                        do_delete = true;
                    }
                    if theme::plain_button(ui, p, "Cancel", true).clicked() {
                        do_cancel = true;
                    }
                });
            });
            if modal.should_close() {
                do_cancel = true;
            }
            if do_cancel {
                app.decoder_pending_delete = None;
            } else if do_delete {
                if idx == 0 {
                    raw.bytes.clear();
                    raw.error = None;
                } else {
                    raw.bytes.truncate(idx);
                    if raw.error.as_ref().is_some_and(|(at, _)| *at >= idx) {
                        raw.error = None;
                    }
                }
                app.confirm_decoder_delete(idx);
            }
        }
    }
    ui.data_mut(|d| d.insert_temp(raw_id, raw));
    if let Some(token) = open_jwt {
        app.jwt_input = token;
        app.dec_view = 1;
    }
}

/// Token text coloured by part; the dots stay in the normal text colour.
fn jwt_layout(text: &str, colors: [Color32; 3], dot: Color32, size: f32) -> egui::text::LayoutJob {
    let mut job = egui::text::LayoutJob::default();
    let fmt = |c: Color32| egui::TextFormat { font_id: FontId::monospace(size), color: c, ..Default::default() };
    for (i, part) in text.split('.').enumerate() {
        if i > 0 {
            job.append(".", 0.0, fmt(dot));
        }
        job.append(part, 0.0, fmt(colors[i.min(2)]));
    }
    job
}

/// Read-only, selectable JSON viewer with bounded scroll so Header and Payload share height.
fn json_view(ui: &mut Ui, p: &Palette, id: &str, title: &str, color: Color32, json: &str) {
    ui.label(bold(title, theme::FONT_UI).color(color));
    ui.add_space(2.0);
    theme::input_frame(p).inner_margin(egui::Margin::same(6)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        egui::ScrollArea::vertical().id_salt((id, "scroll")).max_height(220.0).auto_shrink([false, false]).show(ui, |ui| {
            let mut text: &str = json;
            ui.add(egui::TextEdit::multiline(&mut text).id_salt(id).font(FontId::monospace(theme::FONT_CODE)).frame(false)
                .desired_width(f32::INFINITY).desired_rows(8));
        });
    });
}

fn jwt_inspector(app: &mut App, ui: &mut Ui, p: &Palette) {
    let colors = [p.jwt_header, p.jwt_payload, p.jwt_sig];
    egui::ScrollArea::vertical().id_salt("jwt_page").auto_shrink([false, false]).show(ui, |ui| {
        ui.set_max_width(ui.available_width());
        ui.add_space(6.0);
        theme::section_title(ui, p, "JWT Inspector", "Decoded locally without verifying the signature.");
        ui.add_space(6.0);
        theme::input_frame(p).inner_margin(egui::Margin::same(6)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            let dot = p.text;
            let mut layouter = |ui: &Ui, s: &str, wrap: f32| {
                let mut job = jwt_layout(s, colors, dot, theme::FONT_CODE);
                job.wrap.max_width = wrap;
                ui.fonts(|f| f.layout_job(job))
            };
            ui.add(egui::TextEdit::multiline(&mut app.jwt_input).id_salt("jwt_input").frame(false).desired_width(f32::INFINITY)
                .desired_rows(3).hint_text("eyJhbGciOi...").layouter(&mut layouter));
        });
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            for (name, col) in ["Header", "Payload", "Signature"].iter().zip(colors) {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    let (swatch, _) = ui.allocate_exact_size(egui::vec2(8.0, 8.0), egui::Sense::hover());
                    ui.painter().rect_filled(swatch, 1.5, col);
                    ui.label(RichText::new(*name).size(theme::FONT_CAPTION).color(col));
                });
            }
            ui.add_space(8.0);
            let input = app.dec_blocks.first().map(|b| b.text.trim().to_string()).unwrap_or_default();
            if theme::plain_button(ui, p, "Use Transform input", !input.is_empty() && input != app.jwt_input.trim())
                .on_hover_text("Load text from Transform input").clicked() {
                app.jwt_input = input;
            }
            if theme::plain_button(ui, p, "Clear", !app.jwt_input.is_empty()).clicked() { app.jwt_input.clear(); }
        });
        ui.add_space(6.0);
        if app.jwt_input.trim().is_empty() {
            ui.label(RichText::new("Paste a JWT above, or right-click a message and choose \"Send to Decoder\".").color(p.disabled));
            return;
        }
        let j = match crate::codec::parse_jwt_detailed(&app.jwt_input) {
            Ok(j) => j,
            Err(e) => {
                ui.label(RichText::new(format!("Not a JWT: {e}")).color(p.error));
                return;
            }
        };
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
        ui.label(bold("Token summary", theme::FONT_UI).color(p.strong));
        ui.add_space(4.0);
        egui::Grid::new("jwt_summary").num_columns(2).spacing([16.0, 5.0]).show(ui, |ui| {
            let key = |ui: &mut Ui, k: &str| { ui.label(RichText::new(k).size(theme::FONT_CAPTION).color(p.disabled)); };
            key(ui, "Algorithm");
            match j.alg.as_deref() {
                Some(a) if a.eq_ignore_ascii_case("none") => { ui.label(RichText::new(format!("{a} (unsigned)")).color(p.error)); }
                Some(a) => { ui.label(RichText::new(a).monospace().color(p.text)); }
                None => { ui.label(RichText::new("missing").color(p.error)); }
            }
            ui.end_row();
            if let Some(t) = &j.typ { key(ui, "Type"); ui.label(RichText::new(t).color(p.text)); ui.end_row(); }
            if let Some(k) = &j.kid { key(ui, "Key ID"); ui.label(RichText::new(k).monospace().color(p.text)); ui.end_row(); }
            for (k, v) in &j.claims {
                let name = match *k { "iss" => "Issuer (iss)", "sub" => "Subject (sub)", "aud" => "Audience (aud)", _ => "Token ID (jti)" };
                key(ui, name);
                ui.label(RichText::new(v).color(p.text));
                ui.end_row();
            }
            key(ui, "Expires (exp)");
            match j.exp {
                Some(exp) => {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(crate::codec::format_unix_utc(exp)).color(p.text));
                        let col = if exp <= now { p.error } else { p.success };
                        ui.label(RichText::new(crate::codec::expiry_status(exp, now)).color(col));
                    });
                }
                None => { ui.label(RichText::new("no expiry").color(p.disabled)); }
            }
            ui.end_row();
            if let Some(iat) = j.iat {
                key(ui, "Issued at (iat)");
                ui.horizontal(|ui| {
                    ui.label(RichText::new(crate::codec::format_unix_utc(iat)).color(p.text));
                    let diff = crate::codec::duration_words_u64(now.abs_diff(iat));
                    let when = if iat <= now { format!("{diff} ago") } else { format!("in {diff} (future)") };
                    ui.label(RichText::new(when).color(p.disabled));
                });
                ui.end_row();
            }
            if let Some(nbf) = j.nbf {
                key(ui, "Not before (nbf)");
                ui.horizontal(|ui| {
                    ui.label(RichText::new(crate::codec::format_unix_utc(nbf)).color(p.text));
                    if nbf > now {
                        ui.label(RichText::new(format!("Not valid yet (in {})", crate::codec::duration_words_u64(nbf.abs_diff(now)))).color(p.error));
                    }
                });
                ui.end_row();
            }
            key(ui, "Signature");
            let sig = if j.signature_len == 0 { "none".to_string() } else { format!("{} bytes (unverified)", j.signature_len) };
            ui.label(RichText::new(sig).color(colors[2]));
            ui.end_row();
        });
        ui.add_space(10.0);
        theme::columns(ui, 2, |cols| {
            json_view(&mut cols[0], p, "jwt_header", "Header", colors[0], &j.header_json);
            json_view(&mut cols[1], p, "jwt_payload", "Payload", colors[1], &j.payload_json);
        });
    });
}

// ---- Logger (picture-22) ------------------------------------------------
pub fn logger(app: &mut App, ui: &mut Ui, p: &Palette) {
    let paused = app.capture_paused.load(std::sync::atomic::Ordering::Relaxed);
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        if theme::plain_button(ui, p, if paused { "Resume capture" } else { "Pause capture" }, true).clicked() {
            app.capture_paused.store(!paused, std::sync::atomic::Ordering::Relaxed);
        }
        let mib = |n: u64| n >> 20;
        let kept = app.settings.max_entries;
        let (badge, col) = if paused { ("Capture paused", p.warning) } else { ("Capturing", p.success) };
        let limits = format!(
            "Keeps up to {kept} requests ({}). Proxy bodies up to {} MiB ({} MiB buffered); tools read up to {} KiB.",
            if app.settings.pause_when_full { "pauses when full" } else { "rolling buffer" },
            mib(crate::proxy::MAX_REQUEST_BODY),
            mib(crate::proxy::MAX_BUFFERED),
            app.settings.max_body_kib
        );
        theme::status_badge(ui, p, badge, col).on_hover_text(&limits);
        theme::icon_help(ui, p).on_hover_text(limits);
    });
    ui.add_space(4.0);
    if app.history.is_empty() {
        let _ = theme::empty_state(ui, p, EmptyIcon::Logger, "Logger is empty",
            "HTTP requests sent by Proxy, Repeater, Intruder, Scanner, and Sequencer appear here.", None);
    } else {
        traffic_view(app, ui, p, View::Logger);
    }
}

#[derive(Clone, Copy, PartialEq)]
pub enum View { Logger, ProxyHistory }

#[derive(Clone, Copy)]
enum ExportFormat {
    Har,
    Csv,
}

/// Pick a file and write the chosen rows to it, returning a status line to show. `None` when
/// the save dialog is dismissed.
fn run_export(fmt: ExportFormat, rows: &[std::sync::Arc<crate::http::EntryRow>], store: &crate::store::History) -> Option<String> {
    let (ext, name) = match fmt {
        ExportFormat::Har => ("har", "history.har"),
        ExportFormat::Csv => ("csv", "history.csv"),
    };
    let path = rfd::FileDialog::new().add_filter(ext.to_uppercase(), &[ext]).set_file_name(name).save_file()?;
    let written = match fmt {
        // the messages are read from the store one at a time and written straight out
        ExportFormat::Har => (|| -> std::io::Result<()> {
            let ids: std::collections::HashSet<usize> = rows.iter().map(|r| r.id).collect();
            let mut w = crate::export::HarWriter::new(std::io::BufWriter::new(std::fs::File::create(&path)?))?;
            let mut failed = None;
            store.for_each_where(|r| ids.contains(&r.id), |e| {
                if failed.is_none() {
                    failed = w.add(&e).err();
                }
            });
            match failed {
                Some(e) => Err(e),
                None => w.finish().map(|_| ()),
            }
        })(),
        // a CSV holds the table's columns only, which are in memory already
        ExportFormat::Csv => std::fs::write(&path, crate::export::to_csv(rows)),
    };
    Some(match written {
        Ok(()) => format!("Exported {} requests to {}", rows.len(), path.display()),
        Err(e) => format!("Couldn't write {}: {e}", path.display()),
    })
}

/// The HTTP history "Export" dropdown: HAR or CSV, of the filtered rows or of everything.
fn export_bar(ui: &mut Ui, p: &Palette, filtered: &[std::sync::Arc<crate::http::EntryRow>], history: &crate::store::History) {
    let msg_id = egui::Id::new("history_export_msg");
    ui.add_space(2.0);
    ui.horizontal(|ui| {
        egui::ComboBox::from_id_salt("history_export").selected_text("Export").width(90.0).show_ui(ui, |ui| {
            let options = [
                ("HAR — filtered rows...", ExportFormat::Har, false),
                ("HAR — all requests...", ExportFormat::Har, true),
                ("CSV — filtered rows...", ExportFormat::Csv, false),
                ("CSV — all requests...", ExportFormat::Csv, true),
            ];
            for (label, fmt, use_all) in options {
                if ui.selectable_label(false, label).clicked() {
                    // only the rows are copied (no bodies), and only when everything was asked for
                    let all_rows;
                    let src: &[std::sync::Arc<crate::http::EntryRow>] = if use_all {
                        all_rows = history.rows().clone();
                        &all_rows
                    } else {
                        filtered
                    };
                    if let Some(m) = run_export(fmt, src, history) {
                        ui.data_mut(|d| d.insert_temp(msg_id, m));
                    }
                    ui.close_menu();
                }
            }
        });
        let msg: String = ui.data(|d| d.get_temp(msg_id)).unwrap_or_default();
        if !msg.is_empty() {
            ui.add(egui::Label::new(RichText::new(&msg).size(theme::FONT_CAPTION).color(p.disabled)).truncate())
                .on_hover_text(&msg);
            if theme::compact_button(ui, p, "×", true).on_hover_text("Dismiss").clicked() {
                ui.data_mut(|d| d.remove::<String>(msg_id));
            }
        }
    });
}

/// What the filtered, sorted traffic table was last built from. While none of it changes the
/// table is not rebuilt: the window repaints on every mouse move and while traffic arrives,
/// and filtering and sorting tens of thousands of rows each time is what made it lag.
#[derive(Clone, PartialEq)]
struct TrafficKey {
    len: usize,
    first_id: usize,
    last_id: usize,
    revision: u64,
    filter: crate::history::HistoryFilter,
    scope: crate::scope::TargetScope,
    skip: Vec<String>,
    /// The workers' results as of this build (their addresses: a new set each time one finds
    /// more): the message search, and a filter expression that reads the messages.
    hits: (usize, usize),
    /// Invalidates the cache whenever user TrafficFilter scripts change.
    script_revision: u64,
}

#[derive(Clone)]
struct TrafficRows {
    key: TrafficKey,
    rows: std::sync::Arc<Vec<std::sync::Arc<crate::http::EntryRow>>>,
    in_view: usize,
}

/// The rows the table shows, how many entries the view holds before filtering, and whether a
/// search of the messages is still reading: from the cache when nothing it was built from has
/// changed, else rebuilt and cached.
fn traffic_rows(app: &App, ctx: &egui::Context, view: View) -> (std::sync::Arc<Vec<std::sync::Arc<crate::http::EntryRow>>>, usize, bool) {
    let id = egui::Id::new(("traffic_rows", view as u8));
    let (hits, searching) = filter_hits(app, ctx);
    let all = app.history.rows();
    let key = TrafficKey {
        len: all.len(),
        first_id: all.first().map_or(0, |e| e.id),
        last_id: all.last().map_or(0, |e| e.id),
        revision: app.history.revision(),
        filter: app.history_filter.clone(),
        scope: app.target_scope.clone(),
        skip: app.skip_extensions.clone(),
        hits: (
            hits.messages.as_ref().map_or(0, |h| std::sync::Arc::as_ptr(h) as usize),
            hits.expression.as_ref().map_or(0, |h| std::sync::Arc::as_ptr(h) as usize),
        ),
        script_revision: app.script_revision,
    };
    if let Some(c) = ctx.data(|d| d.get_temp::<TrafficRows>(id)).filter(|c| c.key == key) {
        return (c.rows, c.in_view, searching);
    }
    let in_view: Vec<&std::sync::Arc<crate::http::EntryRow>> = all.iter().filter(|e| view != View::ProxyHistory || e.tool == "Proxy").collect();
    let use_script_filters = crate::script::has_active_traffic_filters(&app.settings.scripts);
    let mut rows: Vec<std::sync::Arc<crate::http::EntryRow>> = in_view
        .iter()
        .filter(|e| {
            app.history_filter.matches(e, &app.target_scope, &app.skip_extensions, &hits)
                && (!use_script_filters
                    || crate::script::run_traffic_filters(
                        &app.settings.scripts,
                        e,
                        app.target_scope.is_in_scope(&e.url),
                    ))
        })
        .map(|e| (*e).clone())
        .collect();
    let in_view_len = in_view.len();
    drop(all);
    app.history_filter.sort(&mut rows);
    let rows = std::sync::Arc::new(rows);
    ctx.data_mut(|d| d.insert_temp(id, TrafficRows { key, rows: rows.clone(), in_view: in_view_len }));
    (rows, in_view_len, searching)
}

/// What the workers reading the messages have found for the filter bar's search and
/// expression, starting or continuing them as needed, and whether either is still reading.
pub fn filter_hits(app: &App, ctx: &egui::Context) -> (crate::history::FilterHits, bool) {
    let repaint = ctx.clone();
    let messages = app.message_search.hits(&app.history_filter, &app.history, move || repaint.request_repaint());
    let expression = match app.history_filter.parsed_expression() {
        Some(Ok(expr)) if expr.needs_messages() => {
            let repaint = ctx.clone();
            Some(app.expression_search.expression_hits(&app.history_filter.expression, expr, &app.history, move || repaint.request_repaint()))
        }
        _ => None,
    };
    let searching = messages.as_ref().is_some_and(|h| h.searching) || expression.as_ref().is_some_and(|h| h.searching);
    (crate::history::FilterHits { messages: messages.map(|h| h.hits), expression: expression.map(|h| h.hits) }, searching)
}

/// Recorded traffic: all tools (Logger) or Proxy only (HTTP history), with filter ribbon,
/// sortable table, and resizable request/response inspector pane.
pub fn traffic_view(app: &mut App, ui: &mut Ui, p: &Palette, view: View) {
    let (hist, in_view_len, searching) = traffic_rows(app, ui.ctx(), view);
    let hist: &[std::sync::Arc<crate::http::EntryRow>] = &hist;
    crate::ui_proxy::filter_ribbon(app, ui, p, hist.len(), in_view_len, searching);
    if crate::script::has_active_traffic_filters(&app.settings.scripts) {
        let names: Vec<&str> = app
            .settings
            .scripts
            .iter()
            .filter(|s| s.enabled && s.kind == crate::script::ScriptKind::TrafficFilter)
            .map(|s| s.name.as_str())
            .collect();
        ui.add_space(2.0);
        ui.horizontal(|ui| {
            if theme::status_pill(ui, p, &format!("Script filter active ({})", names.len()), p.badge_info)
                .on_hover_text(format!("Active TrafficFilter scripts: {}\nClick to open Automation > Scripts", names.join(", ")))
                .clicked()
            {
                app.tab = Tab::Automation;
                app.automation_subtab = 1;
            }
        });
    }
    if view == View::ProxyHistory {
        export_bar(ui, p, hist, &app.history);
    }
    ui.add_space(4.0);
    let source_tab = match view {
        View::ProxyHistory => Tab::Proxy,
        View::Logger => Tab::Logger,
    };
    let mut menu_pick: Option<(std::sync::Arc<crate::http::EntryRow>, String, crate::ui_proxy::RowAction)> = None;
    let sel_id = app.history_sel;
    let mut clicked = None;
    let mut close_detail = false;
    // the open entry's request and response are read from the store (its cache, after the
    // first frame); no other row's are
    let selected = app.history_sel.and_then(|id| app.history.load(id));

    let avail = ui.available_height();
    if let Some(e) = selected {
        let view_tag = match view { View::ProxyHistory => "hist", View::Logger => "log" };
        egui::TopBottomPanel::bottom(egui::Id::new(("traffic_detail", view as u8)))
            .resizable(true)
            .default_height(300.0)
            .min_height(140.0)
            .max_height((avail - 120.0).max(140.0))
            .frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin { top: 6, ..Default::default() }))
            .show_inside(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if theme::compact_button(ui, p, "×", true).on_hover_text("Close detail pane").clicked() {
                            close_detail = true;
                        }
                        crate::ui_inspector::toggle_button(ui, &mut app.inspector);
                        ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                            ui.label(bold(format!("#{}", e.id), theme::FONT_UI).color(p.strong));
                            if theme::plain_button(ui, p, "Repeater", true).on_hover_text("Send to Repeater").clicked() { actions::send_to(app, &e, actions::SendTo::Repeater); }
                            if theme::plain_button(ui, p, "Intruder", true).on_hover_text("Send to Intruder").clicked() { actions::send_to(app, &e, actions::SendTo::Intruder); }
                            theme::menu_button(ui, p, ("tv_send_to", view as u8), "Send to", |ui| {
                                if ui.button("Sequencer").clicked() { actions::send_to(app, &e, actions::SendTo::Sequencer); theme::close_bar_popup(ui); }
                                if ui.button("Comparer (request)").clicked() { actions::send_to(app, &e, actions::SendTo::ComparerRequest); theme::close_bar_popup(ui); }
                                if ui.button("Comparer (response)").clicked() { actions::send_to(app, &e, actions::SendTo::Comparer); theme::close_bar_popup(ui); }
                                if ui.button("Decoder").clicked() { actions::send_to(app, &e, actions::SendTo::Decoder); theme::close_bar_popup(ui); }
                                if ui.button("Organizer").clicked() { actions::send_to(app, &e, actions::SendTo::Organizer); theme::close_bar_popup(ui); }
                            });
                            if theme::plain_button(ui, p, "Copy cURL", true).on_hover_text("Copy request as curl").clicked() { ui.ctx().copy_text(actions::entry_as_curl(&e)); }
                            if theme::plain_button(ui, p, "Add to scope", true).on_hover_text("Add host to Target > Scope").clicked() { actions::send_to(app, &e, actions::SendTo::Scope); }
                        });
                    });
                });
                ui.add_space(4.0);
                crate::ui_proxy::annotation_bar(ui, p, &app.history, &e.row, if view == View::ProxyHistory { "traffic_ann_hist" } else { "traffic_ann_log" });
                ui.add_space(4.0);
                let name = format!("{} #{}", actions::history_name(&e), e.id);
                // Inspector sits outside any ScrollArea as a sibling right panel
                let (req_t, resp_t) = (e.request.text(), e.response.text());
                crate::ui_inspector::inspector_panel(ui, p, &mut app.inspector, view_tag, &e.id.to_string(), &req_t, Some(&resp_t));
                // Bound the message columns inside an auto_shrink([false, false]) ScrollArea so
                // closing the Inspector (or dragging the splitter) never drifts the panel height.
                egui::ScrollArea::vertical()
                    .id_salt(("traffic_detail_scroll", view as u8))
                    .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::VisibleWhenNeeded)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let h = (ui.available_height() - 24.0).max(40.0);
                        let (out_req, out_resp) = theme::columns(ui, 2, |cols| {
                            cols[0].label(bold("Request", theme::FONT_UI).color(p.strong));
                            let req_v = editor::message_view_bytes(&mut cols[0], p, &format!("tv_req_{view_tag}"), &req_t, e.request.bytes(), h);
                            cols[1].label(bold("Response", theme::FONT_UI).color(p.strong));
                            let resp_v = editor::message_view_bytes(&mut cols[1], p, &format!("tv_resp_{view_tag}"), &resp_t, e.response.bytes(), h);
                            (req_v, resp_v)
                        });
                        let e_url = actions::entry_url(&e);
                        let e_req = actions::raw_request(&e);
                        attach_view_context_menu(&out_req, &req_t, app, source_tab, &e_url, &e_req, Some(&resp_t), &format!("{name} request"));
                        attach_view_context_menu(&out_resp, &resp_t, app, source_tab, &e_url, &e_req, Some(&resp_t), &format!("{name} response"));
                    });
            });
    }

    egui::CentralPanel::default().frame(egui::Frame::NONE).show_inside(ui, |ui| {
        let table_h = ui.available_height().max(100.0);
        theme::fitted_table(ui, p, ("traffic_table", view as u8), table_h, &HISTORY_COLS, |ui, w| {
            use crate::history::HistorySortColumn as C;
            let cols: &[(&str, f32, C)] = &[("#", w[0], C::Id), ("Time", w[1], C::Time), ("Tool", w[2], C::Tool), ("Method", w[3], C::Method), ("Host", w[4], C::Host),
                ("Path", w[5], C::Path), ("Operation", w[6], C::Operation), ("Status code", w[7], C::Status),
                ("Length", w[8], C::Length), ("MIME type", w[9], C::Mime), ("Proto", w[10], C::Protocol), ("Note", w[11], C::Note)];
            if let Some(col) = theme::sort_header(ui, p, cols, app.history_filter.sort_column, app.history_filter.sort_ascending) {
                app.history_filter.click_column(col);
            }
            if hist.is_empty() {
                egui::Frame::new().inner_margin(egui::Margin::symmetric(10, 8)).show(ui, |ui| {
                    ui.label(RichText::new("No requests match the active filter.").size(theme::FONT_UI).color(p.disabled));
                });
                return;
            }
            egui::ScrollArea::vertical().id_salt(("traffic", view as u8)).auto_shrink([false, false]).show_rows(ui, theme::ROW_HEIGHT, hist.len(), |ui, range| {
                for (i, e) in hist.iter().enumerate().skip(range.start).take(range.len()) {
                    let selected = sel_id == Some(e.id);
                    let tint = e.highlight.and_then(|h| theme::HIGHLIGHTS.get(h)).map(|(_, c)| *c);
                    let (row, cells) = theme::table_row_cells(ui, p, ("tr_row", view as u8, e.id), w, theme::ROW_HEIGHT, selected, i % 2 == 1, tint);
                    let fg = if selected { p.selection_text } else { p.text };
                    theme::cell_text(ui, cells[0], &e.id.to_string(), fg);
                    theme::cell_text(ui, cells[1], &crate::history::time_of_day(e.time), if selected { p.selection_text } else { p.disabled });
                    theme::cell_text(ui, cells[2], &e.tool, fg);
                    theme::cell_text(ui, cells[3], &e.method, method_color(p, &e.method));
                    theme::cell_text(ui, cells[4], &e.host, fg);
                    theme::cell_text(ui, cells[5], &e.path, fg);
                    theme::cell_text(ui, cells[6], &e.graphql, p.badge_info);
                    theme::cell_text(ui, cells[7], &e.status, crate::ui_core::status_color(p, &e.status));
                    theme::cell_text(ui, cells[8], &e.length.to_string(), fg);
                    theme::cell_text(ui, cells[9], &e.mime, fg);
                    let proto_short = e.protocol_short();
                    let proto_col = if selected {
                        p.selection_text
                    } else if proto_short == "H2" {
                        p.badge_info
                    } else {
                        p.disabled
                    };
                    theme::cell_text(ui, cells[10], proto_short, proto_col);
                    theme::cell_text(ui, cells[11], &e.note_summary(), fg);
                    if row.clicked() { clicked = Some((e.id, true)); }
                    if row.secondary_clicked() { clicked = Some((e.id, false)); }
                    let prefix = actions::scope_prefix(e);
                    row.context_menu(|ui| {
                        if let Some(a) = crate::ui_proxy::scope_menu_pick_for(ui, app, e, &prefix, source_tab) { menu_pick = Some((e.clone(), prefix.clone(), a)); }
                    });
                }
            });
        });
    });
    if close_detail {
        app.history_sel = None;
    } else if let Some((id, toggle)) = clicked {
        app.history_sel = if toggle && app.history_sel == Some(id) { None } else { Some(id) };
    }
    if let Some((e, prefix, action)) = menu_pick {
        crate::ui_proxy::scope_menu_apply(app, &e, &prefix, action);
    }
}

/// HTTP history columns: Host, Path, MIME, and Note share spare width cleanly while keeping
/// minimums within the default 1162px budget (Status at [7], MIME at [9], Proto at [10]).
const HISTORY_COLS: [(f32, f32); 12] = [
    (46.0, 0.0), (68.0, 0.0), (66.0, 0.0), (60.0, 0.0), (136.0, 0.15),
    (124.0, 0.50), (92.0, 0.0), (170.0, 0.0), (60.0, 0.0), (150.0, 0.15), (46.0, 0.0), (90.0, 0.20),
];


/// Standard inter-tool routing targets offered in traffic context menus, excluding the calling tool (`source_tab`).
pub fn traffic_context_menu_targets(source_tab: Tab) -> Vec<(&'static str, actions::SendTo)> {
    use actions::SendTo;
    let all = [
        ("Send to Repeater", Tab::Repeater, SendTo::Repeater),
        ("Send to Intruder", Tab::Intruder, SendTo::Intruder),
        ("Send to Sequencer", Tab::Sequencer, SendTo::Sequencer),
        ("Send to Comparer", Tab::Comparer, SendTo::Comparer),
        ("Send to Decoder", Tab::Decoder, SendTo::Decoder),
        ("Send to Organizer", Tab::Organizer, SendTo::Organizer),
        ("Scan this request", Tab::Dashboard, SendTo::Scanner),
    ];
    all.into_iter()
        .filter(|(_, tab, _)| *tab != source_tab)
        .map(|(label, _, to)| (label, to))
        .collect()
}

/// Centralized traffic context menu for HTTP message editors, viewers, and traffic rows.
/// Hides any redundant link to `source_tab` (e.g. hides "Send to Repeater" when inside Repeater).
#[allow(clippy::too_many_arguments)]
pub fn show_traffic_context_menu(
    ui: &mut Ui,
    app: &mut App,
    source_tab: Tab,
    url: &str,
    request: &str,
    response: Option<&str>,
    active_text: &str,
    selection: Option<&str>,
    label: &str,
) {
    let sel = selection.filter(|s| !s.is_empty());
    let has_req = !request.trim().is_empty();
    let payload_text = sel.unwrap_or(if !active_text.is_empty() { active_text } else { request });

    for (btn_label, to) in traffic_context_menu_targets(source_tab) {
        match to {
            actions::SendTo::Repeater => {
                if ui.add_enabled(has_req, egui::Button::new(btn_label)).clicked() {
                    let method = actions::request_method(request).unwrap_or_else(|| "GET".to_string());
                    actions::send_to_repeater(app, &method, url, request);
                    ui.close_menu();
                }
            }
            actions::SendTo::Intruder => {
                if ui.add_enabled(has_req, egui::Button::new(btn_label)).clicked() {
                    actions::send_to_intruder(app, url, request);
                    ui.close_menu();
                }
            }
            actions::SendTo::Sequencer => {
                if ui.add_enabled(has_req, egui::Button::new(btn_label)).clicked() {
                    actions::send_to_sequencer(app, url, request);
                    ui.close_menu();
                }
            }
            actions::SendTo::Comparer => {
                if ui.button(btn_label).clicked() {
                    let item_label = match sel {
                        Some(s) => format!("{label} selection ({} bytes)", s.len()),
                        None => label.to_string(),
                    };
                    crate::ui_comparer::add(app, item_label, payload_text.as_bytes());
                    app.tab = Tab::Comparer;
                    ui.close_menu();
                }
            }
            actions::SendTo::Decoder => {
                if ui.button(btn_label).clicked() {
                    actions::send_text_to_decoder(app, payload_text.to_string());
                    ui.close_menu();
                }
            }
            actions::SendTo::Organizer => {
                if ui.add_enabled(has_req, egui::Button::new(btn_label)).clicked() {
                    actions::send_to_organizer(app, url, request, response.unwrap_or(""));
                    ui.close_menu();
                }
            }
            actions::SendTo::Scanner => {
                if ui
                    .add_enabled(has_req, egui::Button::new(btn_label))
                    .on_hover_text("Actively audit this request as it is (method, headers, body) at the Settings > Scanner intensity")
                    .clicked()
                {
                    actions::scan_request(app, &actions::repeater_target(request, url), request);
                    ui.close_menu();
                }
            }
            _ => {}
        }
    }
    ui.separator();
    if let Some(s) = sel {
        if ui.button("Copy selection").clicked() {
            ui.ctx().copy_text(s.to_string());
            ui.close_menu();
        }
    }
    if !active_text.is_empty() && ui.button("Copy raw message").clicked() {
        ui.ctx().copy_text(active_text.to_string());
        ui.close_menu();
    }
    if has_req && ui.button("Copy as cURL").on_hover_text("Copy request as curl").clicked() {
        let full_url = actions::repeater_target(request, url);
        ui.ctx().copy_text(crate::export::to_curl(request, &actions::origin_of(&full_url)));
        ui.close_menu();
    }
    append_external_tools_menu(ui, app, url, request, response.unwrap_or(""));
}

pub const MENU_TOOLS_INLINE_MAX: usize = 5;
pub const MENU_TOOLS_SUBMENU: &str = "External tools";
const MENU_TOOLS_SUBMENU_HEIGHT: f32 = 220.0;
const MENU_TOOLS_HINT: &str = "Run external tool from Automation";

/// The registered programs a right-click menu offers, as (place in the registry, menu label).
///
/// An entry too unfinished to run is left out, as is one the user has kept off the menus; the
/// index is the one in the registry, so what comes back can be routed with
/// [`actions::SendTo::External`] whatever the filtering left out.
pub fn menu_external_tools(settings: &crate::state::UserSettings) -> Vec<(usize, String)> {
    settings
        .external_tools
        .iter()
        .enumerate()
        .filter(|(_, t)| t.on_menus())
        .map(|(i, t)| (i, t.name.trim().to_string()))
        .collect()
}

/// Draw `tools` at the end of an open context menu, under a line of their own, and report
/// which one was picked. Nothing at all is drawn (not even the separator) for an empty list.
///
/// Up to [`MENU_TOOLS_INLINE_MAX`] of them are listed directly; beyond that they are grouped
/// under a [`MENU_TOOLS_SUBMENU`] submenu holding a scrolling list, so a large registry cannot
/// push a row's menu off the screen.
///
/// The answer is reported rather than acted on, so this can also be called from the tables
/// that hold a borrow of the app while their row menu is up (the Intruder's results, the site
/// map's tree); [`append_external_tools_menu`] is the same thing for callers that can act at
/// once.
pub fn external_tools_menu_pick(ui: &mut Ui, tools: &[(usize, String)]) -> Option<usize> {
    if tools.is_empty() {
        return None;
    }
    let mut pick = None;
    ui.separator();
    if tools.len() <= MENU_TOOLS_INLINE_MAX {
        for (i, name) in tools {
            if ui.button(name).on_hover_text(MENU_TOOLS_HINT).clicked() {
                pick = Some(*i);
                ui.close_menu();
            }
        }
        return pick;
    }
    ui.menu_button(MENU_TOOLS_SUBMENU, |ui| {
        // bounded, and scrolling past the bound: the submenu stays on the screen however many
        // programs are registered
        egui::ScrollArea::vertical()
            .id_salt("external_tools_submenu")
            .max_height(MENU_TOOLS_SUBMENU_HEIGHT)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                for (i, name) in tools {
                    if ui.button(name).on_hover_text(MENU_TOOLS_HINT).clicked() {
                        pick = Some(*i);
                        ui.close_menu();
                    }
                }
            });
    })
    .response
    .on_hover_text(format!("{} registered tools (Automation)", tools.len()));
    pick
}

/// Append the programs the user registered to an open traffic context menu, under a line of
/// their own, and start the one that is picked.
///
/// Called from every traffic menu -- the editors and viewers through
/// [`show_traffic_context_menu`], and each table's rows: HTTP history, Logger, site map,
/// Organizer, the Dashboard's live items and the Interactor. A program set up once is then
/// offered wherever a message is, without each table having to know what is registered.
pub fn append_external_tools_menu(ui: &mut Ui, app: &mut App, url: &str, request: &str, response: &str) {
    let tools = menu_external_tools(&app.settings);
    if let Some(i) = external_tools_menu_pick(ui, &tools) {
        // routed as a destination like any other, so a registered program goes through the
        // same dispatch the built-in tools do
        actions::send_message_to(app, actions::SendTo::External(i), url, request, response);
    }
}

/// Attach [`show_traffic_context_menu`] to an [`editor::message_editor`] output while preserving
/// right-click text selections and feeding the Inspector's Auto-Decoder.
#[allow(clippy::too_many_arguments)]
pub fn attach_editor_context_menu(
    out: &egui::text_edit::TextEditOutput,
    shown: &str,
    raw_active: &str,
    app: &mut App,
    source_tab: Tab,
    url: &str,
    request: &str,
    response: Option<&str>,
    label: &str,
) {
    let _ = message_context_menu(out, shown, raw_active, app, source_tab, url, request, response, label, false);
}

/// [`attach_editor_context_menu`] for a message the user edits: the menu also offers to
/// convert the selection in place (URL, Base64, HTML), which the caller applies to its own
/// buffer with [`editor::Conversion::apply_to`].
#[allow(clippy::too_many_arguments)]
pub fn attach_editable_context_menu(
    out: &egui::text_edit::TextEditOutput,
    text: &str,
    app: &mut App,
    source_tab: Tab,
    url: &str,
    response: Option<&str>,
    label: &str,
) -> Option<editor::Conversion> {
    message_context_menu(out, text, text, app, source_tab, url, text, response, label, true)
}

#[allow(clippy::too_many_arguments)]
fn message_context_menu(
    out: &egui::text_edit::TextEditOutput,
    shown: &str,
    raw_active: &str,
    app: &mut App,
    source_tab: Tab,
    url: &str,
    request: &str,
    response: Option<&str>,
    label: &str,
    editable: bool,
) -> Option<editor::Conversion> {
    let selection = editor::prepare_context_menu(out, shown);
    // the selection by character, kept across the right-click (see `prepare_context_menu`)
    let range = out.state.cursor.char_range().map(|r| r.primary.index.min(r.secondary.index)..r.primary.index.max(r.secondary.index)).filter(|r| !r.is_empty());
    let mut picked = None;
    out.response.context_menu(|ui| {
        show_traffic_context_menu(ui, app, source_tab, url, request, response, raw_active, selection.as_deref(), label);
        if editable {
            ui.separator();
            let sel = selection.as_deref().filter(|_| range.is_some());
            ui.add_enabled_ui(sel.is_some(), |ui| {
                ui.menu_button("Convert selection", |ui| {
                    for convert in editor::Convert::ALL {
                        let can = sel.and_then(|s| convert.apply(s)).is_some();
                        let b = ui.add_enabled(can, egui::Button::new(convert.label()));
                        if b.clicked() {
                            picked = range.clone().map(|range| editor::Conversion { convert, range });
                            ui.close_menu();
                        }
                    }
                });
            })
            .response
            .on_disabled_hover_text("Select some text first");
        }
        ui.separator();
        let keys = crate::hotkeys::label_for(&app.settings.hotkeys, crate::hotkeys::Action::FindInMessage);
        let find = ui.button("Find in message…");
        let find = match keys { Some(k) => find.on_hover_text(k), None => find };
        if find.clicked() {
            editor::request_find(ui.ctx(), out.response.id);
            ui.close_menu();
        }
    });
    picked
}

/// Attach [`show_traffic_context_menu`] to an [`editor::MessageView`] output while preserving
/// right-click text selections in Raw, Pretty, or Hex mode.
#[allow(clippy::too_many_arguments)]
pub fn attach_view_context_menu(
    view: &editor::MessageView,
    raw_active: &str,
    app: &mut App,
    source_tab: Tab,
    url: &str,
    request: &str,
    response: Option<&str>,
    label: &str,
) {
    attach_editor_context_menu(&view.out, view.shown_text(raw_active), raw_active, app, source_tab, url, request, response, label);
}


#[cfg(test)]
mod external_tools_menu_tests {
    use crate::state::UserSettings;
    use crate::test_utils::{assert_table, HttpFixture, MockAppBuilder};
    use crate::tooling::ExternalTool;
    use eframe::egui;

    fn tool(name: &str, command: &str, show_in_menu: bool) -> ExternalTool {
        ExternalTool { name: name.into(), command: command.into(), show_in_menu, ..Default::default() }
    }

    /// What a right-click menu offers: every program that can run and that the user has not
    /// kept off the menus, labelled by its trimmed name and carrying the place in the registry
    /// it is dispatched by.
    #[test]
    fn the_menus_offer_the_runnable_programs_that_are_not_hidden() {
        let settings = UserSettings {
            external_tools: vec![
                tool("  Header survey  ", "/bin/echo", true),
                tool("Unfinished", "", true),
                tool("", "/bin/echo", true),
                tool("Pipeline helper", "/bin/echo", false),
                tool("Token report", "/bin/echo", true),
            ],
            ..Default::default()
        };
        let offered = super::menu_external_tools(&settings);
        assert_eq!(
            offered,
            vec![(0, "Header survey".to_string()), (4, "Token report".to_string())],
            "the index is the place in the registry, whatever the filtering left out"
        );
    }

    /// A program is on the menus until it is taken off them, however it came to be registered.
    #[test]
    fn a_program_is_on_the_menus_by_default() {
        assert!(ExternalTool::default().show_in_menu);
        assert!(tool("Header survey", "/bin/echo", true).on_menus());
        assert!(!tool("Pipeline helper", "/bin/echo", false).on_menus(), "until it is turned off");
        assert!(!tool("Unfinished", "", true).on_menus(), "and one that cannot run is never on them");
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
        app.settings.external_tools = tools;
        (ctx, app)
    }

    /// A result row in the attack window offers the registered programs, the same as any other
    /// traffic row. Its menu cannot run one where it is drawn -- the rows hold a borrow of the
    /// results while it is up -- so this also covers the deferred route.
    #[test]
    fn an_intruder_result_row_offers_the_registered_programs() {
        let cases = [1usize, super::MENU_TOOLS_INLINE_MAX + 1];
        assert_table!(cases, |idx, count| {
            let (ctx, mut app) = attack_app((1..=count).map(|n| tool(&format!("Survey {n}"), "/bin/echo", true)).collect());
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
        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Logger).build_with_ctx();
        ctx.enable_accesskit();
        assert!(!app.capture_paused.load(Ordering::Relaxed), "recording out of the box");

        click(&ctx, &mut app, "Pause capture");
        assert!(app.capture_paused.load(Ordering::Relaxed), "the switch is on");
        assert!(app.recorder().paused(), "and the store the tools record through is paused");

        click(&ctx, &mut app, "Resume capture");
        assert!(!app.capture_paused.load(Ordering::Relaxed), "and off again");
        assert!(!app.recorder().paused());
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
        app.tab = Tab::Interactor;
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
            assert_eq!(app.tab, case.tab, "case #{idx} ({}): it opened the tool", case.name);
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

        assert!(app.history.entries().is_empty(), "relay traffic must not enter the shared traffic store");
        assert_eq!(*app.next_id.lock().unwrap_or_else(|e| e.into_inner()), 0);
    }
}
