//! Unified FTS5-backed search bar widget: token-tinting `LayoutJob`, inline error badge,
//! context-aware autocomplete popup, multi-select Presets dropdown with Save/Rename/Delete,
//! and 3-column `?` cheat-sheet popover.

use crate::presets::{self, FilterPreset, PresetScope};
use crate::query::{lexer, CompiledQuery, QueryError};
use crate::state::App;
use crate::theme::{self, Palette};
use eframe::egui;
use egui::{text::LayoutJob, Color32, FontId, RichText, Stroke, TextFormat, Ui};

const AUTOCOMPLETE_MAX: usize = 8;

/// Keys offered in autocomplete and the `?` cheat-sheet.
pub const KEY_HELP: &[(&str, &str)] = &[
    ("host:", "Host substring, :=exact, ^, $, /re/"),
    ("path:", "Path substring, :=exact, ^, $, /re/"),
    ("method:", "HTTP method (comma list)"),
    ("status:", "Code, 4xx, 400..499, >=500"),
    ("mime:", "MIME substring (comma list)"),
    ("ext:", "File extension without dot"),
    ("size:", "Response bytes (>10kb, 1kb..50kb)"),
    ("time:", "Elapsed time (>500ms, >2s)"),
    ("has:", "cookie, auth, body, json, graphql…"),
    ("req:", "FTS5 request headers + body"),
    ("res:", "FTS5 response headers + body"),
    ("header:", "Header name or name=value"),
    ("req.header:", "Request header name or name=value"),
    ("res.header:", "Response header name or name=value"),
    ("json:", "JSON path/value on full raw body"),
    ("source:", "Tool name (Proxy, Repeater…)"),
    ("id: / row:", "Entry ID, range, comparison"),
    ("preset:", "Expand saved/built-in preset"),
];

const EXAMPLES: &[(&str, &str)] = &[
    ("Hide static assets", "preset:no-static"),
    ("API errors", "host:api status:>=400"),
    ("Auth & cookies", "has:auth OR has:cookie"),
    ("Slow POST/PUT", "method:POST,PUT time:>500ms"),
    ("Header match", "res.header:set-cookie=httponly"),
    ("JSON path match", "json:user.role=admin"),
    ("Regex on response", r#"res:/"error"\s*:/"#),
    ("Missing HSTS on 2xx", "status:2xx -header:strict-transport-security"),
];

#[derive(Clone, Debug, Default)]
struct QueryBarUiState {
    ac_selected: usize,
    ac_dismissed_for: Option<String>,
    ac_was_open: bool,
    ac_rect: Option<egui::Rect>,
    save_name: String,
    save_desc: String,
    save_scope_global: bool,
    save_error: Option<String>,
    renaming: Option<(PresetScope, String, String)>,
}

#[derive(Clone, Debug)]
struct HostMimeCache {
    project_epoch: u64,
    history_rev: u64,
    hosts: Vec<String>,
    mimes: Vec<String>,
}

/// Draw the unified query bar (TextEdit with token tinting, clear button, error badge,
/// inline autocomplete), Presets multi-select dropdown, and `?` cheat-sheet popover.
pub fn unified_query_bar(
    app: &mut App,
    ui: &mut Ui,
    p: &Palette,
    query: &mut String,
    salt: &str,
    desired_width: f32,
) {
    let state_id = egui::Id::new((salt, "query_bar_state"));
    let mut qb: QueryBarUiState = ui.ctx().data(|d| d.get_temp(state_id)).unwrap_or_default();

    let project_presets = app.project.filter_presets.clone();
    let global_presets = app.global.settings.filter_presets.clone();
    let trimmed = query.trim();
    let parse_err: Option<QueryError> = (!trimmed.is_empty())
        .then(|| CompiledQuery::compile(trimmed, &project_presets, &global_presets).err())
        .flatten();
    let err_span = parse_err.as_ref().map(|e| {
        let lead = query.len().saturating_sub(query.trim_start().len());
        (lead + e.span.0, lead + e.span.1)
    });

    let p_copy = *p;
    let mut layouter = move |ui: &Ui, text: &str, wrap_width: f32| {
        let job = build_query_layout_job(text, &p_copy, err_span, wrap_width);
        ui.fonts(|f| f.layout_job(job))
    };

    let edit_id = ui.make_persistent_id((salt, "input"));
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 3.0;
        let edit = egui::TextEdit::singleline(query)
            .id(edit_id)
            .hint_text("Filter traffic… e.g. preset:no-static status:>=400 jwt")
            .desired_width(desired_width)
            .font(FontId::monospace(theme::FONT_CODE))
            .layouter(&mut layouter);
        let resp = ui.add(edit);

        if let Some(ref err) = parse_err {
            ui.label(RichText::new("!").strong().size(theme::FONT_UI).color(p.error))
                .on_hover_text(&err.message);
        }

        if !query.is_empty()
            && theme::close_button_sized(ui, p, 18.0, "Clear query").clicked()
        {
            query.clear();
            qb.ac_dismissed_for = None;
            qb.ac_selected = 0;
        }

        // Inline autocomplete popup while focused and typing a token.
        let cursor_byte = egui::TextEdit::load_state(ui.ctx(), edit_id)
            .and_then(|s| s.cursor.char_range())
            .map(|r| char_to_byte_idx(query, r.primary.index))
            .unwrap_or(query.len());
        let candidates = autocomplete_candidates(
            query,
            cursor_byte,
            &project_presets,
            &global_presets,
            app,
            ui.ctx(),
        );
        let dismissed = qb.ac_dismissed_for.as_deref() == Some(query.as_str());
        // Keep the popup alive while the pointer is pressing/releasing inside it, since clicking
        // the popup removes focus from the TextEdit on pointer-down before `clicked()` fires.
        let pointer_in_ac = qb.ac_rect.is_some_and(|r| {
            ui.ctx().input(|i| {
                i.pointer
                    .interact_pos()
                    .or(i.pointer.hover_pos())
                    .is_some_and(|pos| r.contains(pos))
            })
        });
        let show_ac = (resp.has_focus() || (qb.ac_was_open && pointer_in_ac))
            && !candidates.is_empty()
            && !dismissed;

        if show_ac {
            if qb.ac_selected >= candidates.len() {
                qb.ac_selected = 0;
            }
            let (move_down, move_up, accept, dismiss) = if resp.has_focus() {
                ui.input(|i| {
                    (
                        i.key_pressed(egui::Key::ArrowDown),
                        i.key_pressed(egui::Key::ArrowUp),
                        i.key_pressed(egui::Key::Tab) || i.key_pressed(egui::Key::Enter),
                        i.key_pressed(egui::Key::Escape),
                    )
                })
            } else {
                (false, false, false, false)
            };
            if move_down {
                qb.ac_selected = (qb.ac_selected + 1) % candidates.len();
            }
            if move_up {
                qb.ac_selected = (qb.ac_selected + candidates.len() - 1) % candidates.len();
            }
            if dismiss {
                qb.ac_dismissed_for = Some(query.clone());
                qb.ac_was_open = false;
                qb.ac_rect = None;
            } else if accept {
                if let Some((tok_start, tok_end, insert)) =
                    candidates.get(qb.ac_selected).cloned()
                {
                    apply_completion(query, tok_start, tok_end, &insert, edit_id, ui.ctx());
                    qb.ac_selected = 0;
                    qb.ac_dismissed_for = None;
                    qb.ac_was_open = false;
                    qb.ac_rect = None;
                    resp.request_focus();
                }
            } else {
                let mut clicked_idx: Option<usize> = None;
                let area_resp = egui::Area::new(ui.make_persistent_id((salt, "ac_popup")))
                    .order(egui::Order::Foreground)
                    .fixed_pos(egui::pos2(resp.rect.left(), resp.rect.bottom() + 2.0))
                    .show(ui.ctx(), |ui| {
                        egui::Frame::new()
                            .fill(p.panel)
                            .stroke(Stroke::new(1.0_f32, p.border_subtle))
                            .corner_radius(egui::CornerRadius::same(p.corner))
                            .inner_margin(egui::Margin::symmetric(4, 4))
                            .show(ui, |ui| {
                                ui.set_min_width(desired_width.clamp(220.0, 280.0));
                                for (idx, (_, _, label)) in candidates.iter().enumerate() {
                                    let selected = idx == qb.ac_selected;
                                    let text = RichText::new(label)
                                        .font(FontId::monospace(theme::FONT_CODE))
                                        .color(if selected { p.accent } else { p.text });
                                    if ui.selectable_label(selected, text).clicked() {
                                        clicked_idx = Some(idx);
                                    }
                                }
                            });
                    });
                qb.ac_was_open = true;
                qb.ac_rect = Some(area_resp.response.rect);
                if let Some(idx) = clicked_idx {
                    if let Some((tok_start, tok_end, insert)) = candidates.get(idx).cloned() {
                        apply_completion(query, tok_start, tok_end, &insert, edit_id, ui.ctx());
                        qb.ac_selected = 0;
                        qb.ac_dismissed_for = None;
                        qb.ac_was_open = false;
                        qb.ac_rect = None;
                        resp.request_focus();
                    }
                }
            }
        } else {
            qb.ac_was_open = false;
            qb.ac_rect = None;
            if !resp.has_focus() || resp.changed() {
                qb.ac_dismissed_for = None;
                qb.ac_selected = 0;
            }
        }

        // Multi-select Presets dropdown with inline Save / Rename / Delete.
        presets_dropdown(
            app,
            ui,
            p,
            query,
            parse_err.is_none(),
            salt,
            &mut qb,
        );

        // 3-column `?` cheat-sheet popover.
        cheat_sheet_popover(app, ui, p, query, salt);
    });

    ui.ctx().data_mut(|d| d.insert_temp(state_id, qb));
}

fn presets_dropdown(
    app: &mut App,
    ui: &mut Ui,
    p: &Palette,
    query: &mut String,
    query_valid: bool,
    salt: &str,
    qb: &mut QueryBarUiState,
) {
    let active_count = active_preset_names(query).len();
    let label = if active_count > 0 {
        format!("Presets ({active_count})")
    } else {
        "Presets".to_string()
    };

    let mut toggle_preset: Option<(String, bool)> = None;
    let mut delete_target: Option<(PresetScope, String)> = None;
    let mut commit_rename: Option<(PresetScope, String, String)> = None;
    let mut do_save = false;

    theme::menu_button(ui, p, (salt, "presets_menu"), &label, |ui| {
        ui.set_min_width(270.0);
        egui::ScrollArea::vertical()
            .max_height(320.0)
            .show(ui, |ui| {
                // Project tier
                ui.label(RichText::new("Project").size(theme::FONT_CAPTION).color(p.disabled));
                if app.project.filter_presets.is_empty() {
                    ui.label(RichText::new("  (none)").size(theme::FONT_CAPTION).color(p.disabled));
                } else {
                    let list = app.project.filter_presets.clone();
                    for pr in &list {
                        draw_preset_row(
                            ui,
                            p,
                            query,
                            pr,
                            Some(PresetScope::Project),
                            qb,
                            &mut toggle_preset,
                            &mut delete_target,
                            &mut commit_rename,
                        );
                    }
                }

                ui.separator();
                // Global tier
                ui.label(RichText::new("Global").size(theme::FONT_CAPTION).color(p.disabled));
                if app.global.settings.filter_presets.is_empty() {
                    ui.label(RichText::new("  (none)").size(theme::FONT_CAPTION).color(p.disabled));
                } else {
                    let list = app.global.settings.filter_presets.clone();
                    for pr in &list {
                        draw_preset_row(
                            ui,
                            p,
                            query,
                            pr,
                            Some(PresetScope::Global),
                            qb,
                            &mut toggle_preset,
                            &mut delete_target,
                            &mut commit_rename,
                        );
                    }
                }

                ui.separator();
                // Built-in tier
                ui.label(RichText::new("Built-in").size(theme::FONT_CAPTION).color(p.disabled));
                for pr in presets::builtin_presets() {
                    draw_preset_row(
                        ui,
                        p,
                        query,
                        &pr,
                        None,
                        qb,
                        &mut toggle_preset,
                        &mut delete_target,
                        &mut commit_rename,
                    );
                }
            });

        ui.separator();
        ui.label(RichText::new("Save current filter").size(theme::FONT_CAPTION).color(p.disabled));
        let can_save = !query.trim().is_empty() && query_valid;
        ui.add(
            egui::TextEdit::singleline(&mut qb.save_name)
                .id_salt((salt, "save_preset_name"))
                .hint_text("Preset name (e.g. api-errors)")
                .desired_width(220.0),
        );
        ui.add(
            egui::TextEdit::singleline(&mut qb.save_desc)
                .id_salt((salt, "save_preset_desc"))
                .hint_text("Description (optional)")
                .desired_width(220.0),
        );
        ui.horizontal(|ui| {
            ui.radio_value(&mut qb.save_scope_global, false, "Project");
            ui.radio_value(&mut qb.save_scope_global, true, "Global");
            if theme::compact_button(ui, p, "Save", can_save).clicked() {
                do_save = true;
            }
        });
        if let Some(ref err) = qb.save_error {
            ui.label(RichText::new(err).size(theme::FONT_CAPTION).color(p.error));
        }
    })
    .on_hover_text("Toggle multiple filter presets or save the current query");

    if let Some((name, checked)) = toggle_preset {
        if checked {
            append_preset_token(query, &name);
        } else {
            remove_preset_token(query, &name);
        }
    }
    if let Some((scope, name)) = delete_target {
        match scope {
            PresetScope::Project => {
                presets::delete_preset(&mut app.project.filter_presets, &name);
            }
            PresetScope::Global => {
                if presets::delete_preset(&mut app.global.settings.filter_presets, &name) {
                    let _ = app.global.settings.save(&crate::ca::config_dir());
                }
            }
        }
        remove_preset_token(query, &name);
    }
    if let Some((scope, old_name, new_name)) = commit_rename {
        let res = match scope {
            PresetScope::Project => {
                presets::rename_preset(&mut app.project.filter_presets, &old_name, &new_name)
            }
            PresetScope::Global => {
                let r = presets::rename_preset(
                    &mut app.global.settings.filter_presets,
                    &old_name,
                    &new_name,
                );
                if r.is_ok() {
                    let _ = app.global.settings.save(&crate::ca::config_dir());
                }
                r
            }
        };
        match res {
            Ok(clean) => {
                qb.renaming = None;
                qb.save_error = None;
                if has_preset_token(query, &old_name) {
                    remove_preset_token(query, &old_name);
                    append_preset_token(query, &clean);
                }
            }
            Err(e) => qb.save_error = Some(e),
        }
    }
    if do_save {
        let res = if qb.save_scope_global {
            let r = presets::upsert_preset(
                &mut app.global.settings.filter_presets,
                &qb.save_name,
                query,
                &qb.save_desc,
            );
            if r.is_ok() {
                let _ = app.global.settings.save(&crate::ca::config_dir());
            }
            r
        } else {
            presets::upsert_preset(
                &mut app.project.filter_presets,
                &qb.save_name,
                query,
                &qb.save_desc,
            )
        };
        match res {
            Ok(_) => {
                qb.save_name.clear();
                qb.save_desc.clear();
                qb.save_error = None;
            }
            Err(e) => qb.save_error = Some(e),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_preset_row(
    ui: &mut Ui,
    p: &Palette,
    query: &str,
    pr: &FilterPreset,
    editable_scope: Option<PresetScope>,
    qb: &mut QueryBarUiState,
    toggle_preset: &mut Option<(String, bool)>,
    delete_target: &mut Option<(PresetScope, String)>,
    commit_rename: &mut Option<(PresetScope, String, String)>,
) {
    let is_renaming = editable_scope.is_some_and(|scope| {
        qb.renaming
            .as_ref()
            .is_some_and(|(s, old, _)| *s == scope && old.eq_ignore_ascii_case(&pr.name))
    });
    if is_renaming {
        let mut cancel_rename = false;
        if let Some((scope, ref old, ref mut draft)) = qb.renaming {
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(draft).desired_width(130.0));
                if theme::compact_button(ui, p, "OK", true).clicked() {
                    *commit_rename = Some((scope, old.clone(), draft.clone()));
                }
                if theme::compact_button(ui, p, "Cancel", true).clicked() {
                    cancel_rename = true;
                }
            });
        }
        if cancel_rename {
            qb.renaming = None;
        }
        return;
    }

    let mut checked = has_preset_token(query, &pr.name);
    ui.horizontal(|ui| {
        let tip = if pr.description.is_empty() {
            pr.query.as_str()
        } else {
            pr.description.as_str()
        };
        if ui
            .checkbox(&mut checked, RichText::new(&pr.name).size(theme::FONT_UI).color(p.text))
            .on_hover_text(tip)
            .changed()
        {
            *toggle_preset = Some((pr.name.clone(), checked));
        }
        if let Some(scope) = editable_scope {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if theme::compact_button(ui, p, "x", true)
                    .on_hover_text("Delete preset")
                    .clicked()
                {
                    *delete_target = Some((scope, pr.name.clone()));
                }
                if theme::compact_button(ui, p, "ren", true)
                    .on_hover_text("Rename preset")
                    .clicked()
                {
                    qb.renaming = Some((scope, pr.name.clone(), pr.name.clone()));
                }
            });
        }
    });
}

fn cheat_sheet_popover(app: &App, ui: &mut Ui, p: &Palette, query: &mut String, salt: &str) {
    let mut insert_example: Option<String> = None;
    let mut toggle_preset: Option<(String, bool)> = None;
    let resolved = presets::resolve_all(
        &app.project.filter_presets,
        &app.global.settings.filter_presets,
    );

    theme::menu_button(ui, p, (salt, "help_popover"), "?", |ui| {
        ui.set_min_width(640.0);
        ui.columns(3, |cols| {
            // Column 1: Keys
            cols[0].label(RichText::new("Keys").strong().size(theme::FONT_UI).color(p.accent));
            cols[0].separator();
            for (k, desc) in KEY_HELP {
                cols[0].horizontal(|ui| {
                    ui.label(
                        RichText::new(*k)
                            .font(FontId::monospace(theme::FONT_CAPTION))
                            .color(p.ed_header_name),
                    );
                    ui.label(RichText::new(*desc).size(theme::FONT_CAPTION).color(p.text));
                });
            }

            // Column 2: Examples
            cols[1].label(RichText::new("Examples").strong().size(theme::FONT_UI).color(p.accent));
            cols[1].separator();
            for (label, ex) in EXAMPLES {
                if cols[1]
                    .selectable_label(
                        false,
                        RichText::new(*ex)
                            .font(FontId::monospace(theme::FONT_CAPTION))
                            .color(p.ed_param_value),
                    )
                    .on_hover_text(*label)
                    .clicked()
                {
                    insert_example = Some((*ex).to_string());
                }
            }

            // Column 3: Saved Presets
            cols[2].label(RichText::new("Saved Presets").strong().size(theme::FONT_UI).color(p.accent));
            cols[2].separator();
            for r in &resolved {
                let mut active = has_preset_token(query, &r.preset.name);
                let tier_tag = match r.tier {
                    presets::PresetTier::Project => "P",
                    presets::PresetTier::Global => "G",
                    presets::PresetTier::Builtin => "B",
                };
                if cols[2]
                    .checkbox(
                        &mut active,
                        RichText::new(format!("[{tier_tag}] {}", r.preset.name))
                            .size(theme::FONT_CAPTION)
                            .color(p.badge_info),
                    )
                    .on_hover_text(&r.preset.query)
                    .changed()
                {
                    toggle_preset = Some((r.preset.name.clone(), active));
                }
            }
        });
        ui.separator();
        ui.label(
            RichText::new(
                "Bare-word FTS5 queries scan the 16 KiB header / 64 KiB text-body prefix; \
                 /regex/ and json: scan full captured raw bodies (including > 64 KiB and unindexed rows).",
            )
            .size(theme::FONT_CAPTION)
            .color(p.disabled),
        );
    })
    .on_hover_text("Search query cheat-sheet");

    if let Some(ex) = insert_example {
        *query = ex;
    }
    if let Some((name, checked)) = toggle_preset {
        if checked {
            append_preset_token(query, &name);
        } else {
            remove_preset_token(query, &name);
        }
    }
}

/// Returns whether `preset:<name>` (or `p:<name>`) is present as a standalone token in `query`.
pub fn has_preset_token(query: &str, name: &str) -> bool {
    active_preset_names(query)
        .iter()
        .any(|n| n.eq_ignore_ascii_case(name))
}

/// Extract all active `preset:<name>` / `p:<name>` names from `query`.
pub fn active_preset_names(query: &str) -> Vec<String> {
    let mut out = Vec::new();
    for tok in query.split_whitespace() {
        let bare = tok.trim_matches(|c| c == '(' || c == ')');
        let Some((k, v)) = bare.split_once(':') else { continue };
        if (k.eq_ignore_ascii_case("preset") || k.eq_ignore_ascii_case("p")) && !v.is_empty() {
            out.push(v.to_string());
        }
    }
    out
}

/// Append `preset:<name>` to `query` without duplicating it or clobbering other filters.
pub fn append_preset_token(query: &mut String, name: &str) {
    if has_preset_token(query, name) {
        return;
    }
    let trimmed = query.trim_end();
    if !trimmed.is_empty() {
        let len = trimmed.len();
        query.truncate(len);
        query.push(' ');
    } else {
        query.clear();
    }
    query.push_str("preset:");
    query.push_str(name);
}

/// Remove `preset:<name>` (case-insensitive) without clobbering other presets or custom filters.
pub fn remove_preset_token(query: &mut String, name: &str) {
    let kept: Vec<&str> = query
        .split_whitespace()
        .filter(|tok| {
            let bare = tok.trim_matches(|c| c == '(' || c == ')');
            !matches!(
                bare.split_once(':'),
                Some((k, v))
                    if (k.eq_ignore_ascii_case("preset") || k.eq_ignore_ascii_case("p"))
                        && v.eq_ignore_ascii_case(name)
            )
        })
        .collect();
    *query = kept.join(" ");
}

/// Token-tinting `LayoutJob` for the unified query bar.
pub fn build_query_layout_job(
    text: &str,
    p: &Palette,
    err_span: Option<(usize, usize)>,
    wrap_width: f32,
) -> LayoutJob {
    let mut job = LayoutJob::default();
    job.wrap.max_width = wrap_width;
    let font = FontId::monospace(theme::FONT_CODE);
    let fmt = |col: Color32, underline: bool| TextFormat {
        font_id: font.clone(),
        color: col,
        underline: if underline { Stroke::new(1.0_f32, p.error) } else { Stroke::NONE },
        ..Default::default()
    };

    let mut pos = 0usize;
    let tokens = lexer::lex(text).ok();
    if let Some(tokens) = tokens {
        for tok in tokens {
            if tok.span.0 > pos {
                job.append(&text[pos..tok.span.0], 0.0, fmt(p.text, false));
            }
            let bad = err_span.is_some_and(|(s, e)| tok.span.0 < e && tok.span.1 > s);
            match tok.kind {
                lexer::TokenKind::LParen
                | lexer::TokenKind::RParen
                | lexer::TokenKind::Minus
                | lexer::TokenKind::Or
                | lexer::TokenKind::And
                | lexer::TokenKind::Not => {
                    job.append(&text[tok.span.0..tok.span.1], 0.0, fmt(if bad { p.error } else { p.accent }, bad));
                }
                lexer::TokenKind::Regex { .. } => {
                    job.append(&text[tok.span.0..tok.span.1], 0.0, fmt(if bad { p.error } else { p.warning }, bad));
                }
                lexer::TokenKind::Phrase(_) => {
                    job.append(&text[tok.span.0..tok.span.1], 0.0, fmt(if bad { p.error } else { p.ed_param_value }, bad));
                }
                lexer::TokenKind::KeyVal { key, key_span, .. } => {
                    let is_preset = key.eq_ignore_ascii_case("preset") || key.eq_ignore_ascii_case("p");
                    let colon_end = (key_span.1 + 1).min(tok.span.1);
                    if is_preset {
                        job.append(&text[tok.span.0..tok.span.1], 0.0, fmt(if bad { p.error } else { p.badge_info }, bad));
                    } else {
                        job.append(&text[tok.span.0..colon_end], 0.0, fmt(if bad { p.error } else { p.ed_header_name }, bad));
                        if colon_end < tok.span.1 {
                            let val_slice = &text[colon_end..tok.span.1];
                            let val_col = if bad {
                                p.error
                            } else if val_slice.starts_with('/') && val_slice.len() > 1 {
                                p.warning
                            } else if val_slice.starts_with('=')
                                || val_slice.starts_with('~')
                                || val_slice.starts_with('>')
                                || val_slice.starts_with('<')
                            {
                                p.accent
                            } else {
                                p.ed_param_value
                            };
                            job.append(val_slice, 0.0, fmt(val_col, bad));
                        }
                    }
                }
                lexer::TokenKind::Word(_) => {
                    job.append(&text[tok.span.0..tok.span.1], 0.0, fmt(if bad { p.error } else { p.text }, bad));
                }
            }
            pos = tok.span.1;
        }
    }
    if pos < text.len() {
        let bad = err_span.is_some_and(|(s, e)| pos < e && text.len() > s);
        job.append(&text[pos..], 0.0, fmt(if bad { p.error } else { p.text }, bad));
    }
    job
}

fn char_to_byte_idx(s: &str, char_idx: usize) -> usize {
    s.char_indices().nth(char_idx).map_or(s.len(), |(b, _)| b)
}

fn apply_completion(
    query: &mut String,
    start: usize,
    end: usize,
    insert: &str,
    edit_id: egui::Id,
    ctx: &egui::Context,
) {
    query.replace_range(start..end, insert);
    let new_char_pos = query[..start + insert.len()].chars().count();
    if let Some(mut state) = egui::TextEdit::load_state(ctx, edit_id) {
        let c = egui::text::CCursor::new(new_char_pos);
        state.cursor.set_char_range(Some(egui::text::CCursorRange::one(c)));
        state.store(ctx, edit_id);
    }
}

/// Compute context-aware autocomplete candidates `(replace_start, replace_end, replacement)`.
pub fn autocomplete_candidates(
    query: &str,
    cursor_byte: usize,
    project_presets: &[FilterPreset],
    global_presets: &[FilterPreset],
    app: &App,
    ctx: &egui::Context,
) -> Vec<(usize, usize, String)> {
    let cursor = cursor_byte.min(query.len());
    let before = &query[..cursor];
    let tok_start = before
        .rfind(|c: char| c.is_whitespace() || c == '(' || c == ')')
        .map_or(0, |i| i + before[i..].chars().next().map_or(1, char::len_utf8));
    let tok = &before[tok_start..];
    let (prefix_neg, inner) = if let Some(rest) = tok.strip_prefix('-') {
        (1, rest)
    } else {
        (0, tok)
    };
    let mut out = Vec::new();

    if let Some(colon) = inner.find(':') {
        let key = inner[..colon].to_ascii_lowercase();
        let val = &inner[colon + 1..];
        let val_low = val.to_ascii_lowercase();
        let val_start = tok_start + prefix_neg + colon + 1;

        let push = |out: &mut Vec<(usize, usize, String)>, cand: &str| {
            if out.len() < AUTOCOMPLETE_MAX
                && cand.to_ascii_lowercase().starts_with(&val_low)
                && !cand.eq_ignore_ascii_case(val)
            {
                out.push((val_start, cursor, cand.to_string()));
            }
        };

        match key.as_str() {
            "method" | "m" => {
                for m in ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"] {
                    push(&mut out, m);
                }
            }
            "status" | "s" => {
                for s in ["2xx", "3xx", "4xx", "5xx", "200", "302", "401", "403", "404", "500", ">=400"] {
                    push(&mut out, s);
                }
            }
            "has" => {
                for h in ["cookie", "auth", "body", "json", "graphql", "comment", "tag", "highlight"] {
                    push(&mut out, h);
                }
            }
            "source" | "tool" => {
                for t in ["Proxy", "Repeater", "Scanner", "Intruder", "Sequencer", "Discovery"] {
                    push(&mut out, t);
                }
            }
            "preset" | "p" => {
                for r in presets::resolve_all(project_presets, global_presets) {
                    push(&mut out, &r.preset.name);
                }
            }
            "host" | "mime" => {
                let (hosts, mimes) = cached_hosts_and_mimes(app, ctx);
                if val.is_empty() {
                    for op in ["=", "~", "/regex/"] {
                        push(&mut out, op);
                    }
                }
                let src = if key == "host" { &hosts } else { &mimes };
                for item in src {
                    push(&mut out, item);
                }
            }
            "path" | "req" | "res" | "resp" | "header" | "h" | "req.header" | "res.header" => {
                if val.is_empty() || matches!(val, "=" | "~") {
                    for op in ["=", "~", "/regex/"] {
                        push(&mut out, op);
                    }
                }
            }
            "size" | "len" => {
                for s in [">10kb", "<1mb", "500..4096"] {
                    push(&mut out, s);
                }
            }
            "time" | "ms" => {
                for t in [">500ms", ">1s", "100ms..1s"] {
                    push(&mut out, t);
                }
            }
            _ => {}
        }
        return out;
    }

    let key_low = inner.to_ascii_lowercase();
    let replace_start = tok_start + prefix_neg;
    for &(k, _) in KEY_HELP {
        let canonical = k.split('/').next().unwrap_or(k).trim();
        if out.len() < AUTOCOMPLETE_MAX && canonical.starts_with(&key_low) {
            out.push((replace_start, cursor, canonical.to_string()));
        }
    }
    if out.len() < AUTOCOMPLETE_MAX && "!=".starts_with(&key_low) && key_low.starts_with('!') {
        out.push((replace_start, cursor, "!=".to_string()));
    }
    out
}

fn cached_hosts_and_mimes(app: &App, ctx: &egui::Context) -> (Vec<String>, Vec<String>) {
    let cache_id = egui::Id::new("query_bar_host_mime_cache");
    let rev = app.global.history.revision();
    let epoch = app.global.project_epoch;
    if let Some(hit) = ctx
        .data(|d| d.get_temp::<HostMimeCache>(cache_id))
        .filter(|c| c.project_epoch == epoch && c.history_rev == rev)
    {
        return (hit.hosts, hit.mimes);
    }
    let mut host_counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut mime_counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for r in app.global.history.rows().iter() {
        if !r.host.is_empty() {
            *host_counts.entry(r.host.clone()).or_default() += 1;
        }
        if !r.mime.is_empty() {
            *mime_counts.entry(r.mime.clone()).or_default() += 1;
        }
    }
    let mut hosts: Vec<(String, usize)> = host_counts.into_iter().collect();
    hosts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let hosts: Vec<String> = hosts.into_iter().take(AUTOCOMPLETE_MAX).map(|(h, _)| h).collect();

    let mut mimes: Vec<(String, usize)> = mime_counts.into_iter().collect();
    mimes.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let mimes: Vec<String> = mimes.into_iter().take(AUTOCOMPLETE_MAX).map(|(m, _)| m).collect();

    ctx.data_mut(|d| {
        d.insert_temp(
            cache_id,
            HostMimeCache {
                project_epoch: epoch,
                history_rev: rev,
                hosts: hosts.clone(),
                mimes: mimes.clone(),
            },
        );
    });
    (hosts, mimes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_select_preset_tokens_compose_and_remove_cleanly() {
        let mut q = String::from("host:api.test");
        append_preset_token(&mut q, "no-static");
        assert_eq!(q, "host:api.test preset:no-static");
        append_preset_token(&mut q, "errors-only");
        assert_eq!(q, "host:api.test preset:no-static preset:errors-only");
        // Duplicate append is a no-op (case-insensitive)
        append_preset_token(&mut q, "NO-STATIC");
        assert_eq!(q, "host:api.test preset:no-static preset:errors-only");
        assert!(has_preset_token(&q, "no-static"));
        assert!(has_preset_token(&q, "errors-only"));
        assert_eq!(active_preset_names(&q), vec!["no-static", "errors-only"]);

        // Removing one preset preserves other presets and custom filters
        remove_preset_token(&mut q, "NO-STATIC");
        assert_eq!(q, "host:api.test preset:errors-only");
        assert!(!has_preset_token(&q, "no-static"));
        assert!(has_preset_token(&q, "errors-only"));

        remove_preset_token(&mut q, "errors-only");
        assert_eq!(q, "host:api.test");
    }

    #[test]
    fn layout_job_tints_tokens_and_underlines_error_span() {
        let p = theme::DARK_WORKSTATION;
        let src = r#"preset:no-static host:api status:>=400 res:/err\d+/"#;
        let job = build_query_layout_job(src, &p, None, 1000.0);
        let has_color = |c: Color32| job.sections.iter().any(|s| s.format.color == c);
        assert!(has_color(p.badge_info), "preset token tinted with badge_info");
        assert!(has_color(p.ed_header_name), "key tinted with ed_header_name");
        assert!(has_color(p.accent), "operator tinted with accent");
        assert!(has_color(p.warning), "regex tinted with warning");

        let bad_src = "preset:missing";
        let err = CompiledQuery::compile(bad_src, &[], &[]).unwrap_err();
        let err_job = build_query_layout_job(bad_src, &p, Some(err.span), 1000.0);
        assert!(
            err_job
                .sections
                .iter()
                .any(|s| s.format.color == p.error && s.format.underline != Stroke::NONE),
            "invalid span underlined in error color"
        );
    }

    #[test]
    fn autocomplete_suggests_keys_operators_and_presets() {
        let ctx = egui::Context::default();
        let app = crate::test_utils::MockAppBuilder::new().build();
        let project = vec![FilterPreset {
            name: "proj-custom".into(),
            query: "host:proj.test".into(),
            description: "".into(),
        }];
        let global = vec![FilterPreset {
            name: "glob-custom".into(),
            query: "status:500".into(),
            description: "".into(),
        }];

        // Keys prefix
        let keys = autocomplete_candidates("he", 2, &project, &global, &app, &ctx);
        assert!(keys.iter().any(|(_, _, v)| v == "header:"));

        // Operator suggestions after text key
        let ops = autocomplete_candidates("host:", 5, &project, &global, &app, &ctx);
        assert!(ops.iter().any(|(_, _, v)| v == "="));
        assert!(ops.iter().any(|(_, _, v)| v == "~"));
        assert!(ops.iter().any(|(_, _, v)| v == "/regex/"));

        // Preset suggestions across Project, Global, Built-in
        let presets = autocomplete_candidates("preset:", 7, &project, &global, &app, &ctx);
        assert!(presets.iter().any(|(_, _, v)| v == "proj-custom"));
        assert!(presets.iter().any(|(_, _, v)| v == "glob-custom"));
        assert!(presets.iter().any(|(_, _, v)| v == "no-static"));
    }

    #[test]
    fn clicking_autocomplete_candidate_inserts_into_query_box() {
        use egui_kittest::kittest::Queryable;
        let app = crate::test_utils::MockAppBuilder::new().build();
        let mut harness = egui_kittest::Harness::builder()
            .with_size(egui::vec2(900.0, 300.0))
            .build_ui_state(
                |ui, app: &mut App| {
                    let p = theme::DARK_WORKSTATION;
                    let mut q = std::mem::take(&mut app.project.history_filter.query);
                    unified_query_bar(app, ui, &p, &mut q, "test_ac", 300.0);
                    app.project.history_filter.query = q;
                },
                app,
            );
        harness.run_steps(2);
        let input = harness.get_by_role(egui::accesskit::Role::TextInput);
        input.click();
        input.type_text("he");
        harness.run_steps(2);
        harness.get_by_label("header:").click();
        harness.run_steps(2);
        assert_eq!(harness.state().project.history_filter.query, "header:");
    }
}
