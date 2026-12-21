use super::*;

// ---- Intruder (picture-16) ----------------------------------------------
pub fn intruder(app: &mut App, ui: &mut Ui, p: &Palette) {
    let sub_id = egui::Id::new("intruder_subtab");
    let mut sub: u8 = ui.ctx().data(|d| d.get_temp(sub_id)).unwrap_or(0);
    let done_count = app.intruder_done_count();
    let results_label = if app.intruder_paused() {
        format!("Results ({done_count} · paused)")
    } else if app.int_running {
        format!("Results ({done_count} · running)")
    } else if done_count > 0 {
        format!("Results ({done_count})")
    } else {
        "Results".to_string()
    };
    crate::ui_core::sub_tabs(ui, p, &["Configure", &results_label], &mut sub);
    ui.ctx().data_mut(|d| d.insert_temp(sub_id, sub));
    if sub == 1 {
        ui.add_space(4.0);
        draw_attack_results(app, ui, p, false);
        return;
    }
    // the two sides of the target/Host sync as they stood before this frame's edits
    let (target_before, template_before) = (app.int_target.clone(), app.int_template.clone());
    ui.add_space(4.0);
    let top_avail = ui.available_width().max(0.0);
    theme::wrapping_toolbar(ui, p, "intruder_top_bar", 6.0, 4.0, |ui, bar| {
        let running = app.int_running;
        let problem = actions::attack_problem_cached(app);
        bar.item(ui, |ui| {
            let combo_w = top_avail.min(220.0).max(130.0);
            egui::ComboBox::from_id_salt("attack").width(combo_w)
                .selected_text(format!("{} attack", app.int_attack.label()))
                .show_ui(ui, |ui| { for t in AttackType::ALL { ui.selectable_value(&mut app.int_attack, t, format!("{} attack", t.label())); } });
        });
        bar.item(ui, |ui| {
            let start = theme::action_button(ui, p, "Start attack", !running && problem.is_none(), egui::vec2(110.0, theme::CONTROL_H));
            if start.clicked() {
                actions::start_attack(app);
                if app.int_running {
                    app.show_attack = false;
                    ui.ctx().data_mut(|d| d.insert_temp(sub_id, 1u8));
                }
            }
        });
        bar.item(ui, |ui| {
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
        });
        bar.item(ui, |ui| {
            if theme::plain_button(ui, p, "Save…", true).on_hover_text("Save attack configuration (JSON)").clicked() {
                if let Some(path) = rfd::FileDialog::new().set_file_name("attack.json").add_filter("Attack config", &["json"]).save_file() {
                    let cfg = actions::intruder_export_config(app);
                    match serde_json::to_string_pretty(&cfg).map_err(std::io::Error::other).and_then(|s| crate::paths::write_private(&path, s.as_bytes()).map_err(std::io::Error::other)) {
                        Ok(()) => app.int_msg = format!("Saved attack config to {}", path.display()),
                        Err(e) => app.int_msg = format!("Couldn't save config: {e}"),
                    }
                }
            }
        });
        let note = if running { None } else { problem.or_else(|| (!app.int_msg.is_empty()).then(|| app.int_msg.clone())) };
        if let Some(note) = note {
            bar.item(ui, |ui| {
                ui.add(egui::Label::new(RichText::new(&note).size(theme::FONT_CAPTION).color(p.warning)).truncate())
                    .on_hover_text(&note);
            });
        }
    });
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new("Target").color(p.text));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.checkbox(&mut app.global.int_update_host, "Update Host header to match target")
                .on_hover_text("Off sends the Host header written below verbatim");
            let room = (ui.available_width() - ui.spacing().item_spacing.x).max(60.0);
            ui.add(egui::TextEdit::singleline(&mut app.int_target).desired_width(room));
        });
    });
    if intruder::host_marked(&app.int_template) {
        ui.add(egui::Label::new(RichText::new("Host header contains payload positions; editing Target leaves it unchanged.")
            .size(theme::FONT_CAPTION).color(p.warning)).wrap());
    }
    ui.add_space(6.0);
    let avail_w = ui.available_width().max(0.0);
    let pay_range = theme::panel_width_range(avail_w, 220.0, 640.0, 0.48, 260.0);
    egui::SidePanel::right("payloads").resizable(true).default_width(360.0_f32.clamp(*pay_range.start(), *pay_range.end())).width_range(pay_range)
        .frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin::same(10)))
        .show_separator_line(true)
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
                counts.push(input_set_len(ui.ctx(), &app.int_source_a, &app.int_payloads, &app.global.settings.scripts).unwrap_or(0));
                if set_count >= 2 {
                    counts.push(input_set_len(ui.ctx(), &app.int_source_b, &app.int_payloads_b, &app.global.settings.scripts).unwrap_or(0));
                }
                for k in 2..set_count {
                    let cfg = &app.int_extra_sets[k - 2];
                    counts.push(input_set_len(ui.ctx(), &cfg.source, &cfg.list, &app.global.settings.scripts).unwrap_or(0));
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
                        ui.add(egui::TextEdit::multiline(text).id_salt(salt).desired_rows(rows).desired_width(f32::INFINITY)
                            .font(FontId::monospace(theme::FONT_CODE)).frame(false).hint_text("One payload per line"));
                    });
                };
                let set_idx = app.project.int_active_set;
                let salt = format!("set_{set_idx}");
                let scripts_ref = &app.global.settings.scripts;
                let msg = &mut app.project.int_msg;
                let (source, list, rules): (&mut intruder::InputSource, &mut String, &mut Vec<intruder::ProcessingRule>) = match set_idx {
                    0 => (&mut app.project.int_source_a, &mut app.project.int_payloads, &mut app.project.int_rules_a),
                    1 => (&mut app.project.int_source_b, &mut app.project.int_payloads_b, &mut app.project.int_rules_b),
                    k => {
                        let cfg = &mut app.project.int_extra_sets[k - 2];
                        (&mut cfg.source, &mut cfg.list, &mut cfg.rules)
                    }
                };
                if input_source_picker(ui, p, source, scripts_ref, &salt) {
                    let dyn_rows = ((ui.available_height() - 180.0) / 17.0).floor().clamp(6.0, 22.0) as usize;
                    payload_box(ui, list, dyn_rows, &format!("int_payloads_{salt}"));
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
                    app.project.int_new_rule_kind = app.project.int_new_rule_kind.min(kinds.len() - 1);
                    ui.horizontal(|ui| {
                        egui::ComboBox::from_id_salt("int_new_rule_kind").width(135.0)
                            .selected_text(kinds[app.project.int_new_rule_kind])
                            .show_ui(ui, |ui| {
                                for (k, label) in kinds.iter().enumerate() {
                                    ui.selectable_value(&mut app.project.int_new_rule_kind, k, *label);
                                }
                            });
                        if theme::plain_button(ui, p, "Add", true).clicked() {
                            let mut rule = intruder::ProcessingRule::of_kind(app.project.int_new_rule_kind);
                            match &mut rule {
                                intruder::ProcessingRule::Prefix { value } | intruder::ProcessingRule::Suffix { value } => {
                                    *value = app.project.int_new_rule_arg1.clone();
                                }
                                intruder::ProcessingRule::RegexReplace { pattern, replacement } => {
                                    *pattern = app.project.int_new_rule_arg1.clone();
                                    *replacement = app.project.int_new_rule_arg2.clone();
                                }
                                _ => {}
                            }
                            rules.push(rule);
                            app.project.int_new_rule_arg1.clear();
                            app.project.int_new_rule_arg2.clear();
                        }
                    });
                    if matches!(app.project.int_new_rule_kind, 0 | 1) {
                        ui.add(egui::TextEdit::singleline(&mut app.project.int_new_rule_arg1).desired_width(ui.available_width()).hint_text("Text to prepend or append"));
                    } else if app.project.int_new_rule_kind == 14 {
                        ui.add(egui::TextEdit::singleline(&mut app.project.int_new_rule_arg1).desired_width(ui.available_width()).hint_text("Regex pattern"));
                        ui.add(egui::TextEdit::singleline(&mut app.project.int_new_rule_arg2).desired_width(ui.available_width()).hint_text("Replacement"));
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
                            if theme::plain_button(ui, p, "Add", !app.project.int_new_grep_pattern.trim().is_empty()).clicked() {
                                app.project.int_grep_match.push(intruder::GrepMatchRule {
                                    label: app.project.int_new_grep_label.trim().to_string(),
                                    pattern: app.project.int_new_grep_pattern.clone(),
                                    regex: app.project.int_new_grep_regex,
                                    case_sensitive: app.project.int_new_grep_case,
                                });
                                app.project.int_new_grep_label.clear();
                                app.project.int_new_grep_pattern.clear();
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
                            if theme::plain_button(ui, p, "Add", !app.project.int_new_extract_pattern.trim().is_empty()).clicked() {
                                app.project.int_grep_extract.push(intruder::GrepExtractRule {
                                    name: app.project.int_new_extract_name.trim().to_string(),
                                    pattern: app.project.int_new_extract_pattern.clone(),
                                });
                                app.project.int_new_extract_name.clear();
                                app.project.int_new_extract_pattern.clear();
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
pub(super) fn sync_intruder_target(app: &mut App, target_before: &str, template_before: &str) {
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
pub(super) fn input_source_picker(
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
        let src_w = (ui.available_width() - 4.0).clamp(100.0, 260.0);
        egui::ComboBox::from_id_salt(("int_source", salt)).selected_text(S::KINDS[kind]).width(src_w).show_ui(ui, |ui| {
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
pub(super) fn payload_controls(ui: &mut Ui, p: &Palette, list: &mut String, msg: &mut String, salt: &str) {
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

fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn export_intruder_csv_row(r: &crate::state::IntResult, extract_names: &[String]) -> String {
    let mut row = vec![
        r.request.to_string(),
        csv_escape(&r.payload),
        csv_escape(&r.status),
        r.length.to_string(),
        r.elapsed_ms.to_string(),
        if r.differs_from_baseline { "Diff".into() } else { String::new() },
        csv_escape(&r.grep_matches.join("; ")),
    ];
    for ex_idx in 0..extract_names.len() {
        row.push(csv_escape(r.extracts.get(ex_idx).map(String::as_str).unwrap_or("")));
    }
    row.push(csv_escape(&r.error));
    row.join(",")
}

fn export_intruder_csv_header(extract_names: &[String]) -> String {
    let mut header = vec![
        "Request".to_string(),
        "Payload".to_string(),
        "Status".to_string(),
        "Length".to_string(),
        "Time (ms)".to_string(),
        "Baseline Diff".to_string(),
        "Grep Matches".to_string(),
    ];
    header.extend(extract_names.iter().cloned());
    header.push("Error".to_string());
    header.iter().map(|h| csv_escape(h)).collect::<Vec<_>>().join(",")
}

#[cfg(test)]
fn export_intruder_csv(
    results: &[crate::state::IntResult],
    order: &[usize],
    extract_names: &[String],
) -> String {
    let mut out = export_intruder_csv_header(extract_names);
    out.push('\n');
    for &k in order {
        let Some(r) = results.get(k) else { continue };
        out.push_str(&export_intruder_csv_row(r, extract_names));
        out.push('\n');
    }
    out
}

fn export_intruder_results(
    ctx: &egui::Context,
    app: &App,
    order: &[usize],
    extract_names: &[String],
    as_har: bool,
) {
    use std::io::Write;
    let (ext, fname) = if as_har { ("har", "intruder-results.har") } else { ("csv", "intruder-results.csv") };
    let Some(path) = rfd::FileDialog::new()
        .add_filter(ext.to_uppercase(), &[ext])
        .set_file_name(fname)
        .save_file()
    else {
        return;
    };
    let use_store = app.intruder_using_sqlite_pages();
    let res: std::io::Result<usize> = if as_har {
        let mut ids = std::collections::HashSet::<usize>::new();
        if use_store {
            let store_filter = app.int_filter.to_store_filter();
            let store_sort = app
                .int_sort
                .sort_column
                .unwrap_or(crate::intruder::IntruderSortColumn::Request)
                .to_store_sort();
            let _ = app.global.history.for_each_intruder_result(
                app.int_attack_id,
                &store_filter,
                store_sort,
                !app.int_sort.sort_desc,
                |r| {
                    if r.history_id != 0 {
                        ids.insert(r.history_id);
                    }
                },
            );
        } else {
            for &k in order {
                if let Some(r) = app.int_results.get(k) {
                    if r.history_id != 0 {
                        ids.insert(r.history_id);
                    }
                }
            }
        }
        (|| -> std::io::Result<usize> {
            let mut w = crate::export::HarWriter::new(std::io::BufWriter::new(std::fs::File::create(&path)?))?;
            let mut count = 0usize;
            let mut failed = None;
            app.global.history.for_each_where(|r| ids.contains(&r.id), |e| {
                if failed.is_none() {
                    if let Err(err) = w.add(&e) {
                        failed = Some(err);
                    } else {
                        count += 1;
                    }
                }
            });
            match failed {
                Some(e) => Err(e),
                None => w.finish().map(|_| count),
            }
        })()
    } else if use_store {
        (|| -> std::io::Result<usize> {
            let mut w = std::io::BufWriter::new(std::fs::File::create(&path)?);
            writeln!(w, "{}", export_intruder_csv_header(extract_names))?;
            let mut count = 0usize;
            let mut write_err: Option<std::io::Error> = None;
            let store_filter = app.int_filter.to_store_filter();
            let store_sort = app
                .int_sort
                .sort_column
                .unwrap_or(crate::intruder::IntruderSortColumn::Request)
                .to_store_sort();
            app.global.history
                .for_each_intruder_result(
                    app.int_attack_id,
                    &store_filter,
                    store_sort,
                    !app.int_sort.sort_desc,
                    |stored| {
                        if write_err.is_none() {
                            let r = crate::state::IntResult::from_stored(stored);
                            if let Err(e) = writeln!(w, "{}", export_intruder_csv_row(&r, extract_names)) {
                                write_err = Some(e);
                            } else {
                                count += 1;
                            }
                        }
                    },
                )
                .map_err(std::io::Error::other)?;
            if let Some(e) = write_err {
                return Err(e);
            }
            w.flush()?;
            Ok(count)
        })()
    } else {
        (|| -> std::io::Result<usize> {
            let mut w = std::io::BufWriter::new(std::fs::File::create(&path)?);
            writeln!(w, "{}", export_intruder_csv_header(extract_names))?;
            for &k in order {
                let Some(r) = app.int_results.get(k) else { continue };
                writeln!(w, "{}", export_intruder_csv_row(r, extract_names))?;
            }
            w.flush()?;
            Ok(order.len())
        })()
    };
    match res {
        Ok(n) => theme::push_toast(ctx, theme::NoticeKind::Success, format!("Exported {n} results to {}", path.display())),
        Err(e) => theme::push_toast(ctx, theme::NoticeKind::Error, format!("Couldn't export results: {e}")),
    }
}

/// Refresh the Intruder SQLite page cache metadata (`total`) only when the query key changes,
/// preserving the currently cached scroll window when the user is scrolled past row 64.
fn ensure_intruder_meta(app: &mut App) {
    let rev = app.global.history.intruder_revision();
    let attack_id = app.int_attack_id;
    let sort_col = app.int_sort.sort_column;
    let sort_desc = app.int_sort.sort_desc;
    let cache = &app.int_page_cache;
    let meta_hit = cache.rev == rev
        && cache.attack_id == attack_id
        && cache.sort_col == sort_col
        && cache.sort_desc == sort_desc
        && cache.filter == app.int_filter
        && cache.limit > 0;
    if meta_hit {
        return;
    }
    ensure_intruder_page(app, 0, 64);
}

fn ensure_intruder_page(app: &mut App, offset: usize, limit: usize) {
    let rev = app.global.history.intruder_revision();
    let attack_id = app.int_attack_id;
    let sort_col = app.int_sort.sort_column;
    let sort_desc = app.int_sort.sort_desc;
    let want_limit = limit.max(64);
    let cache = &app.int_page_cache;
    let hit = cache.rev == rev
        && cache.attack_id == attack_id
        && cache.sort_col == sort_col
        && cache.sort_desc == sort_desc
        && cache.filter == app.int_filter
        && offset >= cache.offset
        && offset.saturating_add(limit) <= cache.offset.saturating_add(cache.limit);
    if hit {
        return;
    }
    let page_offset = offset.saturating_sub(32);
    let page_limit = want_limit.saturating_add(96);
    let store_filter = app.int_filter.to_store_filter();
    let store_sort = sort_col
        .unwrap_or(crate::intruder::IntruderSortColumn::Request)
        .to_store_sort();
    if let Ok((total, rows)) = app.global.history.query_intruder_results_page(
        attack_id,
        &store_filter,
        store_sort,
        !sort_desc,
        page_offset,
        page_limit,
    ) {
        app.int_page_cache = crate::state::IntruderPageCache {
            rev,
            attack_id,
            filter: app.int_filter.clone(),
            sort_col,
            sort_desc,
            offset: page_offset,
            limit: page_limit,
            total,
            rows: rows.into_iter().map(crate::state::IntResult::from_stored).collect(),
        };
    }
}

#[derive(Clone, PartialEq, Eq)]
struct IntruderOrderCacheKey {
    project_epoch: u64,
    attack_id: u64,
    results_len: usize,
    done: usize,
    sort_col: Option<crate::intruder::IntruderSortColumn>,
    sort_desc: bool,
    filter: crate::intruder::IntruderFilter,
}

#[derive(Clone)]
struct IntruderOrderCache {
    key: IntruderOrderCacheKey,
    order: std::sync::Arc<Vec<usize>>,
    rebuilds: u64,
}

#[cfg(test)]
pub(crate) fn intruder_order_cache_rebuilds(ctx: &egui::Context) -> u64 {
    ctx.data(|d| d.get_temp::<IntruderOrderCache>(egui::Id::new("int_order_cache")))
        .map_or(0, |c| c.rebuilds)
}

fn draw_attack_results(app: &mut App, ui: &mut Ui, p: &Palette, in_window: bool) {
    let done = app.intruder_done_count();
    let total = app.int_total.max(done);
    let use_sqlite_pages = app.intruder_using_sqlite_pages();
    let mut attack_pick: Option<(usize, actions::SendTo)> = None;
    let mut attack_ext_pick: Option<(usize, crate::ui_tools::ExternalToolPick)> = None;
    let menu_tools = menu_external_tools(&app.global.settings);
    let order: std::sync::Arc<Vec<usize>> = if use_sqlite_pages {
        ensure_intruder_meta(app);
        std::sync::Arc::new(Vec::new())
    } else {
        let cache_id = egui::Id::new("int_order_cache");
        let key = IntruderOrderCacheKey {
            project_epoch: app.global.project_epoch,
            attack_id: app.int_attack_id,
            results_len: app.int_results.len(),
            done,
            sort_col: app.int_sort.sort_column,
            sort_desc: app.int_sort.sort_desc,
            filter: app.int_filter.clone(),
        };
        if let Some(hit) = ui
            .ctx()
            .data(|d| d.get_temp::<IntruderOrderCache>(cache_id))
            .filter(|c| c.key == key)
        {
            hit.order
        } else {
            let built = std::sync::Arc::new(app.int_sort.filtered_order(&app.int_results, &app.int_filter));
            let prev_rebuilds = ui
                .ctx()
                .data(|d| d.get_temp::<IntruderOrderCache>(cache_id))
                .map_or(0, |c| c.rebuilds);
            ui.ctx().data_mut(|d| {
                d.insert_temp(
                    cache_id,
                    IntruderOrderCache {
                        key,
                        order: std::sync::Arc::clone(&built),
                        rebuilds: prev_rebuilds.saturating_add(1),
                    },
                );
            });
            built
        }
    };
    let filtered_total = if use_sqlite_pages { app.int_page_cache.total } else { order.len() };
    let extract_names = app.int_result_extract_names.clone();
    let id_tag = if in_window { "win" } else { "dock" };
    let paused = app.intruder_paused();

    ui.horizontal(|ui| {
        let state = if paused {
            "Paused"
        } else if app.int_running {
            "Running"
        } else if done == 0 && total == 0 {
            "Idle"
        } else if done < total {
            "Stopped"
        } else {
            "Finished"
        };
        ui.label(bold(format!("{} attack: {state}", app.int_attack.label()), theme::FONT_UI).color(p.strong));
        let errors = app.intruder_error_count();
        if errors > 0 {
            theme::status_badge(ui, p, &format!("{errors} errors"), p.error);
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if !in_window && theme::plain_button(ui, p, "Pop out", true).on_hover_text("Open results in a floating window").clicked() {
                app.show_attack = true;
            }
            if theme::plain_button(ui, p, "Stop", app.int_running).clicked() {
                app.int_stop.store(true, std::sync::atomic::Ordering::SeqCst);
                app.int_pause.store(false, std::sync::atomic::Ordering::SeqCst);
            }
            if app.int_running {
                let pause_lbl = if paused { "Resume" } else { "Pause" };
                if theme::plain_button(ui, p, pause_lbl, true).clicked() {
                    actions::toggle_pause_attack(app);
                }
            }
            if filtered_total > 0 {
                theme::menu_button_aligned(ui, p, ("int_export", id_tag), "Export", theme::PopupEdge::Right, |ui| {
                    if theme::context_menu_item(ui, p, "CSV — filtered results…", None, true).clicked() {
                        export_intruder_results(ui.ctx(), app, &order, &extract_names, false);
                        theme::close_bar_popup(ui);
                    }
                    if theme::context_menu_item(ui, p, "HAR — filtered results…", None, true).clicked() {
                        export_intruder_results(ui.ctx(), app, &order, &extract_names, true);
                        theme::close_bar_popup(ui);
                    }
                });
            }
        });
    });
    if total > 0 || app.int_running {
        let frac = if total == 0 { 0.0 } else { done as f32 / total as f32 };
        ui.add(egui::ProgressBar::new(frac).text(format!("{done} of {total} requests")).animate(app.int_running && !paused));
    }
    ui.add_space(4.0);
    // Filter bar for attack results
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        ui.add(egui::TextEdit::singleline(&mut app.int_filter.search).id_salt(("int_res_search", id_tag)).desired_width(180.0).hint_text("Filter payload, match, extract…"));
        ui.add(egui::TextEdit::singleline(&mut app.int_filter.status_filter).id_salt(("int_res_status", id_tag)).desired_width(110.0).hint_text("Status (2xx, !404)"));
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
    let mut col_specs: Vec<(f32, f32)> = vec![
        (56.0, 0.0),   // Request
        (150.0, 0.35), // Payload
        (168.0, 0.0),  // Status code
        (70.0, 0.0),   // Length
        (68.0, 0.0),   // Time (ms)
        (68.0, 0.0),   // Baseline
        (110.0, 0.25), // Match
    ];
    for _ in &extract_names {
        col_specs.push((120.0, 0.2));
    }
    col_specs.push((140.0, 0.2)); // Error
    let mut row_click = None;
    let mut sort_click = None;
    let mut close_detail = false;
    let detail = app.int_result_sel.map(|id| (id, app.global.history.load(id)));
    let avail_after_header = ui.available_height().max(0.0);
    if let Some((_id, entry)) = detail {
        let int_tallest = (avail_after_header - 110.0).max(90.0);
        egui::TopBottomPanel::bottom(egui::Id::new(("int_detail", id_tag)))
            .resizable(true)
            .default_height(240.0)
            .min_height(90.0_f32.min(int_tallest))
            .max_height(int_tallest)
            .frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin { top: 6, ..Default::default() }))
            .show_inside(ui, |ui| match entry {
                Some(e) => {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if theme::compact_button(ui, p, "×", true).on_hover_text("Close detail pane (Esc)").clicked() {
                                close_detail = true;
                            }
                            crate::ui_inspector::toggle_button(ui, &mut app.global.inspector);
                            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                                ui.label(bold(format!("#{}", e.id), theme::FONT_UI).color(p.strong));
                                ui.label(bold(&e.method, theme::FONT_CAPTION).color(method_color(p, &e.method)));
                                if !e.status.is_empty() {
                                    let short_st = e.status.split_whitespace().next().unwrap_or(&e.status);
                                    theme::status_badge(ui, p, short_st, crate::ui_core::status_color(p, &e.status))
                                        .on_hover_text(&e.status);
                                }
                                if e.elapsed_ms > 0 {
                                    ui.label(RichText::new(format!("{} ms", e.elapsed_ms)).size(theme::FONT_CAPTION).monospace().color(p.disabled));
                                }
                                if theme::plain_button(ui, p, "Repeater", true).on_hover_text("Send to Repeater").clicked() {
                                    actions::send_to(app, &e, actions::SendTo::Repeater);
                                }
                                theme::menu_button(ui, p, ("int_cmp", id_tag), "Comparer", |ui| {
                                    if ui.button("Send request").clicked() {
                                        actions::send_to(app, &e, actions::SendTo::ComparerRequest);
                                        theme::close_bar_popup(ui);
                                    }
                                    if ui.button("Send response").clicked() {
                                        actions::send_to(app, &e, actions::SendTo::Comparer);
                                        theme::close_bar_popup(ui);
                                    }
                                });
                                if theme::plain_button(ui, p, "Organizer", true).on_hover_text("Send to Organizer").clicked() {
                                    actions::send_to(app, &e, actions::SendTo::Organizer);
                                }
                                if theme::plain_button(ui, p, "Copy cURL", true).on_hover_text("Copy request as a curl command").clicked() {
                                    ui.ctx().copy_text(actions::entry_as_curl(&e));
                                    theme::push_toast(ui.ctx(), theme::NoticeKind::Success, "Copied as cURL");
                                }
                            });
                        });
                    });
                    ui.add_space(4.0);
                    let (req_t, resp_t) = (e.request.text(), e.response.text());
                    crate::ui_inspector::inspector_panel(ui, p, &mut app.global.inspector, id_tag, &e.id.to_string(), &req_t, Some(&resp_t));
                    egui::ScrollArea::vertical()
                        .id_salt(("int_detail_scroll", id_tag))
                        .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::VisibleWhenNeeded)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            let h = (ui.available_height() - 24.0).max(40.0);
                            let (out_req, out_resp) = theme::columns(ui, 2, |cols| {
                                cols[0].label(bold("Request", theme::FONT_UI).color(p.strong));
                                let req_v = editor::message_view_bytes(&mut cols[0], p, &format!("int_req_{id_tag}"), &req_t, e.request.bytes(), h);
                                cols[1].label(bold("Response", theme::FONT_UI).color(p.strong));
                                let resp_v = editor::message_view_bytes(&mut cols[1], p, &format!("int_resp_{id_tag}"), &resp_t, e.response.bytes(), h);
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
    let mut scroll_to_idx: Option<usize> = None;
    egui::CentralPanel::default().frame(egui::Frame::NONE).show_inside(ui, |ui| {
        let table_h = (ui.available_height() - 4.0).max(60.0);
        theme::fitted_table(ui, p, ("int_results_table", id_tag), table_h, &col_specs, |ui, w| {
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
            if done == 0 {
                let empty_msg = if app.int_running {
                    "Waiting for the first response…"
                } else {
                    "Configure positions and payloads, then click Start attack to see results here."
                };
                let _ = theme::empty_state(ui, p, EmptyIcon::History, "No attack results yet", empty_msg, None);
                return;
            }
            if filtered_total == 0 {
                let (_, reset) = theme::empty_state(
                    ui,
                    p,
                    EmptyIcon::History,
                    "No matching results",
                    "All rows are hidden by the active filter.",
                    Some("Reset filters"),
                );
                if reset {
                    app.int_filter = Default::default();
                }
                return;
            }
            if !use_sqlite_pages && !app.has_modal_or_overlay() && (in_window || !app.show_attack) {
                let cur_idx = app.int_result_sel.and_then(|sel_id| {
                    order.iter().position(|&k| app.int_results[k].history_id == sel_id)
                });
                if let Some(next_idx) = theme::table_arrow_nav(ui, order.len(), cur_idx) {
                    let hid = app.int_results[order[next_idx]].history_id;
                    if hid != 0 {
                        row_click = Some((hid, false));
                        scroll_to_idx = Some(next_idx);
                    }
                } else if app.int_result_sel.is_some() && app.global.drawer.is_none() && theme::detail_escape_pressed(ui) {
                    close_detail = true;
                }
            } else if use_sqlite_pages
                && !app.has_modal_or_overlay()
                && (in_window || !app.show_attack)
                && app.int_result_sel.is_some()
                && app.global.drawer.is_none()
                && theme::detail_escape_pressed(ui)
            {
                close_detail = true;
            }
            egui::ScrollArea::vertical().id_salt(("int_results", id_tag)).auto_shrink([false, false]).show_rows(ui, theme::ROW_HEIGHT, filtered_total, |ui, range| {
                if let Some(idx) = scroll_to_idx {
                    theme::scroll_row_into_view(ui, idx);
                }
                if use_sqlite_pages {
                    ensure_intruder_page(app, range.start, range.len());
                }
                for i in range.start..range.end {
                    let r_opt = if use_sqlite_pages {
                        i.checked_sub(app.int_page_cache.offset)
                            .and_then(|rel| app.int_page_cache.rows.get(rel))
                    } else {
                        order.get(i).and_then(|&k| app.int_results.get(k))
                    };
                    let Some(r) = r_opt else { continue };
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
                        row_click = Some((id, true));
                    }
                    if id != 0 {
                        row.context_menu(|ui| {
                            for (label, to) in traffic_context_menu_targets(Tab::Intruder) {
                                if to == actions::SendTo::Comparer {
                                    if theme::context_menu_item(ui, p, "Send request to Comparer", None, true).clicked() {
                                        attack_pick = Some((id, actions::SendTo::ComparerRequest));
                                        ui.close_menu();
                                    }
                                    if theme::context_menu_item(ui, p, "Send response to Comparer", None, true).clicked() {
                                        attack_pick = Some((id, actions::SendTo::Comparer));
                                        ui.close_menu();
                                    }
                                } else if theme::context_menu_item(ui, p, label, None, true).clicked() {
                                    attack_pick = Some((id, to));
                                    ui.close_menu();
                                }
                            }
                            if let Some(tp) = external_tools_menu_pick_with_options(ui, &menu_tools) {
                                attack_ext_pick = Some((id, tp));
                            }
                        });
                    }
                }
            });
        });
    });
    if close_detail {
        app.int_result_sel = None;
    } else if let Some((id, toggle)) = row_click {
        app.int_result_sel = if toggle && app.int_result_sel == Some(id) { None } else { Some(id) };
    }
    if let Some(col) = sort_click {
        app.int_sort.click_column(col);
    }
    if let Some((id, to)) = attack_pick {
        if let Some(e) = app.global.history.load(id) {
            actions::send_to(app, &e, to);
        }
    }
    if let Some((id, tp)) = attack_ext_pick {
        if let Some(e) = app.global.history.load(id) {
            let ctx = crate::tooling::tool_context(
                &actions::entry_url(&e),
                &actions::raw_request(&e),
                &e.response.text(),
            );
            actions::launch_external_tool(app, tp.index, ctx, tp.with_options);
        }
    }
}

/// Optional pop-out "Intruder attack" window: progress and one row per request as results come in.
pub fn attack_window(app: &mut App, ctx: &egui::Context, p: &Palette) {
    if !app.show_attack {
        return;
    }
    let mut open = true;
    theme::show_resizable_window(
        ctx,
        egui::Id::new("intruder_attack"),
        bold(format!("Intruder attack — {}", app.int_target.trim()), theme::FONT_TITLE).color(p.strong),
        &mut open,
        |ui| {
            let window_area = ui.available_rect_before_wrap();
            draw_attack_results(app, ui, p, true);
            ui.allocate_rect(window_area, egui::Sense::hover());
        },
    );
    if !open {
        app.show_attack = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intruder_csv_export_escapes_and_includes_extracts() {
        let results = vec![crate::state::IntResult {
            request: 1,
            payload: "a,\"b\"".into(),
            status: "200 OK".into(),
            length: 42,
            elapsed_ms: 15,
            differs_from_baseline: true,
            grep_matches: vec!["admin".into()],
            extracts: vec!["tok,1".into()],
            error: String::new(),
            history_id: 1,
        }];
        let csv = export_intruder_csv(&results, &[0], &["Token".into()]);
        let mut lines = csv.lines();
        assert_eq!(
            lines.next().unwrap(),
            "Request,Payload,Status,Length,Time (ms),Baseline Diff,Grep Matches,Token,Error"
        );
        assert_eq!(
            lines.next().unwrap(),
            "1,\"a,\"\"b\"\"\",200 OK,42,15,Diff,admin,\"tok,1\","
        );
    }
}

