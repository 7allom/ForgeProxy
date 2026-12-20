//! Sequencer: three tabs. "Capture" sends a request repeatedly and collects a token from each
//! response, "Manual load" takes tokens pasted in or read from a file instead, and "Analysis"
//! scores how random the collected tokens are. Both ways of collecting fill the same sample
//! buffer. The statistics engine and the detailed FIPS report are in [`crate::sequencer`].

use crate::editor;
use crate::sequencer::{self, TokenFormat, TokenLocation};
use crate::state::{App, Tab};
use crate::theme::{self, bold, Palette};
use crate::ui_core::sub_tabs;
use eframe::egui;
use egui::{FontId, RichText, Ui};

// The sub-views `App::seq_sub` indexes are named once, in `Tab::sub_views`, so the shell and
// this tool cannot disagree about what the second view is called.
const TAB_MANUAL: u8 = 1;
const TAB_ANALYSIS: u8 = 2;

pub fn sequencer(app: &mut App, ui: &mut Ui, p: &Palette) {
    sub_tabs(ui, p, Tab::Sequencer.sub_views(), &mut app.seq_sub);
    ui.add_space(8.0);
    match app.seq_sub {
        TAB_MANUAL => manual_load(app, ui, p),
        TAB_ANALYSIS => analysis(app, ui, p),
        _ => capture(app, ui, p),
    }
}
/// "Manual load": tokens pasted in or read from a file, rather than captured from a live
/// target. They go into the same sample buffer a capture fills, so the format detection and
/// the statistics that follow are the same either way.
fn manual_load(app: &mut App, ui: &mut Ui, p: &Palette) {
    theme::section_title(ui, p, "Manual load", "Paste tokens here, one per line, or load them from a text file. Blank lines and surrounding whitespace are ignored. Loading them replaces or adds to the sample that Analysis works on.");
    ui.add_space(6.0);

    let running = app.seq_running;
    if running {
        ui.label(RichText::new("A capture is running; stop it before loading tokens by hand.").size(theme::FONT_CAPTION).color(p.warning));
        ui.add_space(4.0);
    }

    ui.horizontal_wrapped(|ui| {
        if theme::plain_button(ui, p, "Load from file…", !running).on_hover_text("Read a text file with one token per line").clicked() {
            if let Some(path) = rfd::FileDialog::new()
                .add_filter("Text", &["txt"])
                .add_filter("All files", &["*"])
                .pick_file()
            {
                app.seq_message = match std::fs::read_to_string(&path) {
                    Ok(text) => {
                        let found = sequencer::tokens_from_text(&text).len();
                        if !app.seq_paste.is_empty() && !app.seq_paste.ends_with('\n') {
                            app.seq_paste.push('\n');
                        }
                        app.seq_paste.push_str(&text);
                        format!("Read {found} tokens from {}", path.display())
                    }
                    Err(e) => format!("Couldn't read {}: {e}", path.display()),
                };
            }
        }
        if theme::plain_button(ui, p, "Clear", !app.seq_paste.is_empty()).on_hover_text("Empty the box below; the sample itself is left alone").clicked() {
            app.seq_paste.clear();
            app.seq_message.clear();
        }
        // what the box holds right now, counted without allocating a Vec of 20k Strings every frame
        let found_count = app.seq_paste.lines().filter(|l| !l.trim().is_empty()).count().min(sequencer::MAX_TOKENS);
        ui.label(RichText::new(match found_count {
            0 => "No tokens yet".to_string(),
            1 => "1 token".to_string(),
            n => format!("{n} tokens"),
        }).size(theme::FONT_CAPTION).color(if found_count == 0 { p.disabled } else { p.text }));
        if found_count >= sequencer::MAX_TOKENS {
            ui.label(RichText::new(format!("(first {} used)", sequencer::MAX_TOKENS)).size(theme::FONT_CAPTION).color(p.disabled));
        }
    });

    ui.add_space(6.0);
    // the box fills what is left above the buttons (and any status message), including frame padding
    let reserve = if app.seq_message.is_empty() { 68.0 } else { 94.0 };
    let box_height = (ui.available_height() - reserve).max(60.0);
    theme::input_frame(p).inner_margin(egui::Margin::same(6)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        egui::ScrollArea::vertical().id_salt("seq_paste").max_height(box_height).auto_shrink([false, false]).show(ui, |ui| {
            ui.add_enabled(
                !running,
                egui::TextEdit::multiline(&mut app.seq_paste)
                    .id_salt("seq_paste_box")
                    .frame(false)
                    .font(FontId::monospace(theme::FONT_CODE))
                    .desired_width(f32::INFINITY)
                    .desired_rows(8)
                    .hint_text("One token per line"),
            );
        });
    });

    ui.add_space(6.0);
    let have = app.seq_paste.lines().any(|l| !l.trim().is_empty()) && !running;
    ui.horizontal_wrapped(|ui| {
        let analyse = theme::action_button(ui, p, "Analyse now", have, egui::vec2(96.0, theme::CONTROL_H))
            .on_disabled_hover_text("Paste at least one token first");
        if analyse.on_hover_text("Replace the sample with these tokens, analyse them and show the result").clicked() {
            app.seq_samples = sequencer::tokens_from_text(&app.seq_paste);
            app.seq_analysis = sequencer::analyze_tokens_with_format(&app.seq_samples, app.seq_format);
            app.seq_message = format!("Analysed {} tokens", app.seq_samples.len());
            app.seq_sub = TAB_ANALYSIS;
        }
        if theme::plain_button(ui, p, "Append to sample", have).on_hover_text("Add these tokens to the ones already collected").clicked() {
            let found = sequencer::tokens_from_text(&app.seq_paste);
            let before = app.seq_samples.len();
            app.seq_samples.extend(found);
            app.seq_samples.truncate(sequencer::MAX_TOKENS);
            let added = app.seq_samples.len() - before;
            app.seq_analysis = sequencer::analyze_tokens_with_format(&app.seq_samples, app.seq_format);
            app.seq_message = format!("Added {added} tokens; sample now holds {}", app.seq_samples.len());
        }
        ui.label(RichText::new(format!("Sample: {} tokens", app.seq_samples.len())).size(theme::FONT_CAPTION).color(p.disabled));
        if app.seq_samples.len() < sequencer::MIN_TOKENS {
            ui.label(RichText::new(format!("(min {} for FIPS)", sequencer::MIN_TOKENS)).size(theme::FONT_CAPTION).color(p.disabled));
        }
    });
    if !app.seq_message.is_empty() {
        ui.add_space(4.0);
        let col = if seq_is_error(&app.seq_message) { p.error } else { p.text };
        ui.add(egui::Label::new(RichText::new(&app.seq_message).size(theme::FONT_CAPTION).color(col)).wrap());
    }
}

fn seq_is_error(msg: &str) -> bool {
    let m = msg.to_ascii_lowercase();
    m.starts_with("couldn't") || m.contains("error") || m.contains("failed") || m.contains("invalid")
}

fn capture(app: &mut App, ui: &mut Ui, p: &Palette) {
    let outer_h = ui.available_height();
    egui::ScrollArea::vertical().id_salt("seq_capture_scroll").auto_shrink([false, false]).show(ui, |ui| {
        theme::section_title(ui, p, "Live capture request", "Send a request here from HTTP history, the site map or Repeater (\"Send to Sequencer\"), then edit it directly below before capturing.");
        ui.add_space(6.0);
        if app.seq_template.trim().is_empty() {
            ui.label(RichText::new("No request loaded. Right-click a request in Proxy, Site map, or Repeater and choose \"Send to Sequencer\".").size(theme::FONT_UI).color(p.disabled));
        } else {
            ui.horizontal(|ui| {
                if theme::plain_button(ui, p, "Remove", !app.seq_running).clicked() {
                    app.seq_template.clear();
                    app.seq_origin.clear();
                }
                ui.add(
                    egui::Label::new(
                        RichText::new(format!("Target: {}", app.seq_origin))
                            .monospace()
                            .size(theme::FONT_CAPTION)
                            .color(p.disabled),
                    )
                    .truncate(),
                );
            });
            ui.add_space(4.0);
            // the raw request is editable (monospace, multiline) until a capture is running, so
            // headers/cookies can be tweaked here before Start
            let out = editor::message_editor(ui, p, "seq_template", &mut app.project.seq_template, !app.project.seq_running, false, 140.0);
            let seq_url = app.seq_origin.clone();
            let seq_req = app.seq_template.clone();
            match crate::ui_tools::attach_editable_context_menu(&out, &seq_req, app, crate::state::Tab::Sequencer, &seq_url, None, "Sequencer request") {
                // the template is locked while a capture runs
                Some(c) if !app.seq_running => {
                    c.apply_to(&mut app.seq_template);
                }
                _ => {}
            }
        }

        ui.add_space(10.0);
        theme::section_title(ui, p, "Token extraction", "Where the token appears in each response and how to decode it.");
        ui.add_space(4.0);
        // the radio set switches the variant while carrying the text across
        let (mut kind, mut text) = match &app.seq_location {
            TokenLocation::Cookie(s) => (0u8, s.clone()),
            TokenLocation::Header(s) => (1u8, s.clone()),
            TokenLocation::Regex(s) => (2u8, s.clone()),
        };
        let running = app.seq_running;
        ui.add_enabled_ui(!running, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.radio_value(&mut kind, 0, "Cookie");
                ui.radio_value(&mut kind, 1, "Header");
                ui.radio_value(&mut kind, 2, "Regex");
                let hint = match kind {
                    0 => "cookie name (blank = first Set-Cookie)",
                    1 => "header name (e.g. X-Token)",
                    _ => "regex with one capture group",
                };
                let w = ui.available_width().clamp(160.0, 280.0);
                ui.add(egui::TextEdit::singleline(&mut text).desired_width(w).hint_text(hint));
            });
        });
        app.seq_location = match kind {
            0 => TokenLocation::Cookie(text),
            1 => TokenLocation::Header(text),
            _ => TokenLocation::Regex(text),
        };
        ui.add_space(6.0);
        let prev_format = app.seq_format;
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 12.0;
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                ui.label(RichText::new("Token format:").size(theme::FONT_UI).color(p.text));
                ui.add_enabled_ui(!running, |ui| {
                    egui::ComboBox::from_id_salt("seq_token_format")
                        .selected_text(app.seq_format.label())
                        .width(140.0)
                        .show_ui(ui, |ui| {
                            for fmt in TokenFormat::ALL {
                                ui.selectable_value(&mut app.seq_format, fmt, fmt.label());
                            }
                        });
                });
            });
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                ui.label(RichText::new("Sample size:").size(theme::FONT_UI).color(p.text));
                ui.add_enabled_ui(!running, |ui| {
                    egui::ComboBox::from_id_salt("seq_sample_size")
                        .selected_text(app.seq_target_samples.to_string())
                        .width(88.0)
                        .show_ui(ui, |ui| {
                            for n in [250usize, 500, 1000, 2000, 5000] {
                                ui.selectable_value(&mut app.seq_target_samples, n, n.to_string());
                            }
                        });
                });
            });
        });
        if app.seq_format != prev_format && !app.seq_samples.is_empty() {
            app.seq_analysis = sequencer::analyze_tokens_with_format(&app.seq_samples, app.seq_format);
        }

        ui.add_space(8.0);
        let has_req = !app.seq_template.trim().is_empty();
        ui.horizontal(|ui| {
            if !running {
                let start = theme::action_button(ui, p, "Start", has_req, egui::vec2(64.0, theme::CONTROL_H))
                    .on_disabled_hover_text("Load a request first via \"Send to Sequencer\"");
                if start.clicked() {
                    crate::actions::start_sequencer(app);
                }
            } else if theme::plain_button(ui, p, "Stop", true).clicked() {
                app.seq_stop.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            let can_clear = !app.seq_samples.is_empty() && !running;
            if theme::plain_button(ui, p, "Clear", can_clear).clicked() {
                app.seq_samples.clear();
                app.seq_analysis = None;
                app.seq_message.clear();
            }
            if running {
                ui.spinner();
            }
        });

        // live progress
        ui.add_space(6.0);
        let collected = app.seq_samples.len();
        let target = app.seq_target_samples.max(1);
        let frac = (collected as f32 / target as f32).clamp(0.0, 1.0);
        ui.add(egui::ProgressBar::new(frac).desired_width(ui.available_width().min(520.0)).text(format!("{collected} / {target} tokens collected")));
        if !app.seq_message.is_empty() {
            let col = if seq_is_error(&app.seq_message) { p.error } else { p.text };
            ui.add(egui::Label::new(RichText::new(&app.seq_message).size(theme::FONT_CAPTION).color(col)).wrap());
        }

        ui.add_space(8.0);
        ui.label(bold("Captured tokens", theme::FONT_UI).color(p.strong));
        let table_h = (outer_h * 0.42).clamp(180.0, 420.0);
        let rows_h = (table_h - 24.0).max(80.0);
        const COLS: [(f32, f32); 2] = [(60.0, 0.0), (260.0, 1.0)];
        theme::fitted_table(ui, p, "seq_tokens_table", table_h, &COLS, |ui, w| {
            theme::table_header(ui, p, &[("#", w[0]), ("Token", w[1])]);
            egui::ScrollArea::vertical().id_salt("seq_tokens").max_height(rows_h).min_scrolled_height(rows_h).auto_shrink([false, false]).show_rows(ui, theme::ROW_HEIGHT, collected, |ui, range| {
                for i in range {
                    let cells = [((i + 1).to_string(), w[0], None), (app.seq_samples[i].clone(), w[1], None)];
                    theme::table_row(ui, p, &cells, false, i % 2 == 1);
                }
            });
        });
    });
}

/// The least room the two analysis panels are given, for a window dragged very short.
const MIN_ANALYSIS_PANEL_H: f32 = 160.0;

fn analysis(app: &mut App, ui: &mut Ui, p: &Palette) {
    ui.horizontal(|ui| {
        theme::section_title(ui, p, "Analysis", "Randomness statistics for the captured tokens.");
        if theme::plain_button(ui, p, "Analyse now", !app.seq_samples.is_empty()).clicked() {
            app.seq_analysis = sequencer::analyze_tokens_with_format(&app.seq_samples, app.seq_format);
        }
    });
    ui.add_space(6.0);
    let Some(a) = app.seq_analysis.clone() else {
        ui.label(RichText::new("No analysis yet. Capture or load tokens, then press \"Analyse now\".").size(theme::FONT_UI).color(p.disabled));
        return;
    };

    let outer_h = ui.available_height();
    egui::ScrollArea::vertical().id_salt("seq_analysis_scroll").auto_shrink([false, false]).show(ui, |ui| {
        // scorecard
        let rating = sequencer::entropy_rating(a.overall_entropy, a.max_possible_entropy);
        let rating_col = match rating {
            "Excellent" => p.st_done,
            "Moderate" => p.medium,
            _ => p.high,
        };
        let len_text = if a.min_len == a.max_len {
            format!("{} chars", a.min_len)
        } else {
            format!("{}–{} chars (varies)", a.min_len, a.max_len)
        };
        egui::Frame::new()
            .fill(p.deep)
            .stroke(egui::Stroke::new(1.0_f32, p.border_subtle))
            .inner_margin(egui::Margin::symmetric(12, 8))
            .corner_radius(p.corner)
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    scorecard(ui, p, "Samples", &a.sample_count.to_string(), p.text, None);
                    scorecard(ui, p, "Token length", &len_text, p.text, None);
                    scorecard(
                        ui,
                        p,
                        "Shannon entropy",
                        &format!("{:.2} / {:.2} bits ({rating})", a.overall_entropy, a.max_possible_entropy),
                        rating_col,
                        None,
                    );
                    if a.fips_applicable {
                        let (mono, mono_col) = if a.fips_monobit_passed { ("Passed", p.st_done) } else { ("Failed", p.high) };
                        scorecard(ui, p, "FIPS monobit", &format!("{mono} ({:.3})", a.monobit_ratio), mono_col, None);
                    } else {
                        scorecard(
                            ui,
                            p,
                            "FIPS monobit",
                            "N/A (ASCII text)",
                            p.disabled,
                            Some("FIPS bitstream tests require decoded binary or hex tokens; rely on Shannon entropy for ASCII text."),
                        );
                    }
                    let comp_col = if a.compression_ratio >= 0.45 {
                        p.st_done
                    } else if a.compression_ratio >= 0.28 {
                        p.medium
                    } else {
                        p.high
                    };
                    scorecard(
                        ui,
                        p,
                        "Compression",
                        &format!("{:.0}%", a.compression_ratio * 100.0),
                        comp_col,
                        Some("Deflate compressed size relative to raw bytes. Lower values indicate predictable structure."),
                    );
                });
                if let Some(warn) = &a.correlation_warning {
                    ui.add_space(4.0);
                    ui.add(egui::Label::new(RichText::new(warn).size(theme::FONT_CAPTION).color(p.high)).wrap());
                }
            });

        ui.add_space(10.0);
        let has_fips = app.seq_samples.len() >= sequencer::MIN_TOKENS;
        let footer_reserve = if has_fips { 42.0 } else { 8.0 };
        let panel_h = (outer_h - 140.0 - footer_reserve).max(MIN_ANALYSIS_PANEL_H);
        let inner_pos_h = (panel_h - 4.0).max(80.0);
        let inner_chars_h = (panel_h - 24.0).max(80.0);
        theme::columns(ui, 2, |cols| {
            // per-position entropy
            cols[0].horizontal(|ui| {
                ui.label(bold("Per-position entropy", theme::FONT_UI).color(p.strong));
                theme::icon_help(ui, p).on_hover_text("Low bars mark fixed prefixes or timestamp digits.");
            });
            cols[0].add_space(4.0);
            let max_bits = a.per_char_entropy.iter().cloned().fold(0.0_f64, f64::max).max(1.0);
            theme::table_well(&mut cols[0], p, panel_h, |ui| {
                egui::ScrollArea::vertical().id_salt("seq_pos").max_height(inner_pos_h).min_scrolled_height(inner_pos_h).auto_shrink([false, false]).show(ui, |ui| {
                    egui::Frame::new().inner_margin(egui::Margin::same(8)).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        let label_w = 28.0_f32;
                        let value_w = 58.0_f32;
                        let gap = 8.0_f32;
                        let bar_h = 12.0_f32;
                        let row_h = theme::ROW_HEIGHT;
                        for (i, &e) in a.per_char_entropy.iter().enumerate() {
                            // avoid "-0.00": a zero entropy can arrive as a negative zero from the sum
                            let e = if e.abs() < 1e-4 { 0.0 } else { e };
                            let frac = (e / max_bits).clamp(0.0, 1.0) as f32;
                            let bar_col = if frac >= 0.70 {
                                p.st_done
                            } else if frac >= 0.35 {
                                p.medium
                            } else {
                                p.high
                            };
                            let row_w = ui.available_width().max(label_w + value_w + gap * 2.0 + 40.0);
                            let (row_rect, _) = ui.allocate_exact_size(egui::vec2(row_w, row_h), egui::Sense::hover());
                            if i % 2 == 1 {
                                ui.painter().rect_filled(row_rect, egui::CornerRadius::ZERO, p.row_stripe);
                            }
                            ui.painter().text(
                                egui::pos2(row_rect.left() + label_w - 2.0, row_rect.center().y),
                                egui::Align2::RIGHT_CENTER,
                                format!("{i}"),
                                egui::FontId::monospace(theme::FONT_CAPTION),
                                p.disabled,
                            );
                            let track_left = row_rect.left() + label_w + gap;
                            let track_right = (row_rect.right() - value_w - gap).max(track_left + 40.0);
                            let track_rect = egui::Rect::from_min_max(
                                egui::pos2(track_left, row_rect.center().y - bar_h * 0.5),
                                egui::pos2(track_right, row_rect.center().y + bar_h * 0.5),
                            );
                            let bar_resp = ui.interact(
                                track_rect,
                                ui.id().with(("seq_pos_bar", i)),
                                egui::Sense::hover(),
                            );
                            bar_resp.widget_info(|| {
                                egui::WidgetInfo::labeled(
                                    egui::WidgetType::ProgressIndicator,
                                    true,
                                    format!("Position {i}: {e:.2} bits"),
                                )
                            });
                            bar_resp.on_hover_text(format!("Position {i}: {e:.2} / {max_bits:.2} bits"));
                            let r = egui::CornerRadius::same(p.corner);
                            ui.painter().rect_filled(track_rect, r, p.deep);
                            ui.painter().rect_stroke(track_rect, r, egui::Stroke::new(1.0_f32, p.border_subtle), egui::StrokeKind::Inside);
                            let fill_w = (track_rect.width() * frac).max(if e > 0.0 { 2.0 } else { 0.0 });
                            if fill_w > 0.0 {
                                let fill_rect = egui::Rect::from_min_size(track_rect.min, egui::vec2(fill_w, track_rect.height()));
                                ui.painter().rect_filled(fill_rect, r, bar_col);
                            }
                            ui.painter().text(
                                egui::pos2(row_rect.right() - 2.0, row_rect.center().y),
                                egui::Align2::RIGHT_CENTER,
                                format!("{e:.2} b"),
                                egui::FontId::monospace(theme::FONT_CAPTION),
                                p.text,
                            );
                        }
                    });
                });
            });

            // character frequency
            cols[1].horizontal(|ui| {
                ui.label(bold("Character distribution", theme::FONT_UI).color(p.strong));
            });
            cols[1].add_space(4.0);
            let total: usize = a.char_distribution.values().sum();
            const DIST_COLS: [(f32, f32); 3] = [(72.0, 0.3), (80.0, 0.35), (64.0, 0.35)];
            theme::fitted_table(&mut cols[1], p, "seq_chars_table", panel_h, &DIST_COLS, |ui, w| {
                theme::table_header(ui, p, &[("Char", w[0]), ("Count", w[1]), ("%", w[2])]);
                egui::ScrollArea::vertical().id_salt("seq_chars").max_height(inner_chars_h).min_scrolled_height(inner_chars_h).auto_shrink([false, false]).show(ui, |ui| {
                    for (i, (c, n)) in a.char_distribution.iter().enumerate() {
                        let shown = match c {
                            ' ' => "· (space)".to_string(),
                            '\t' => "\\t".to_string(),
                            '\n' => "\\n".to_string(),
                            '\r' => "\\r".to_string(),
                            c if c.is_control() => format!("0x{:02x}", *c as u32),
                            c => c.to_string(),
                        };
                        let pct = if total > 0 { *n as f64 / total as f64 * 100.0 } else { 0.0 };
                        let cells = [(shown, w[0], None), (n.to_string(), w[1], None), (format!("{pct:.1}"), w[2], None)];
                        theme::table_row(ui, p, &cells, false, i % 2 == 1);
                    }
                });
            });
        });

        // the detailed bit-level FIPS report from the original engine (cached across frames)
        if has_fips {
            ui.add_space(10.0);
            egui::CollapsingHeader::new(bold("Detailed FIPS report", theme::FONT_UI).color(p.strong))
                .id_salt("seq_fips")
                .show(ui, |ui| {
                    type FipsCacheKey = (usize, TokenFormat, Option<String>, Option<String>);
                    let cache_id = egui::Id::new("seq_fips_report_cache");
                    let key: FipsCacheKey = (
                        app.seq_samples.len(),
                        app.seq_format,
                        app.seq_samples.first().cloned(),
                        app.seq_samples.last().cloned(),
                    );
                    let report = ui
                        .ctx()
                        .data(|d| d.get_temp::<(FipsCacheKey, String)>(cache_id))
                        .filter(|(k, _)| *k == key)
                        .map(|(_, text)| text)
                        .unwrap_or_else(|| {
                            let text = sequencer::analyse_with_format(&app.seq_samples, app.seq_format);
                            ui.ctx().data_mut(|d| d.insert_temp(cache_id, (key, text.clone())));
                            text
                        });
                    theme::input_frame(p).inner_margin(egui::Margin::same(8)).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        egui::ScrollArea::both().id_salt("seq_fips_scroll").max_height(260.0).min_scrolled_height(220.0).auto_shrink([false, false]).show(ui, |ui| {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(report)
                                        .monospace()
                                        .size(theme::FONT_CODE)
                                        .color(p.text),
                                )
                                .extend(),
                            );
                        });
                    });
                });
        }
    });
}

/// One labelled figure in the compact Analysis metric strip.
fn scorecard(ui: &mut Ui, p: &Palette, label: &str, value: &str, value_col: egui::Color32, tip: Option<&str>) {
    let resp = ui
        .horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            ui.label(RichText::new(format!("{label}:")).size(theme::FONT_CAPTION).color(p.disabled));
            ui.label(bold(value, theme::FONT_UI).color(value_col));
        })
        .response;
    if let Some(tip) = tip {
        resp.on_hover_text(tip);
    }
    ui.add_space(10.0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequencer_tab_renders_analysis_and_manual_load() {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        let mut app = App::new(&cc, Some("/dev/null".into()), Some(crate::state::Tab::Sequencer), false);
        app.global.force_exit = false;
        app.seq_samples = (0..120).map(|i| format!("{:016x}", (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15))).collect();
        app.seq_analysis = sequencer::analyze_tokens_with_format(&app.seq_samples, app.seq_format);
        app.seq_sub = TAB_ANALYSIS;
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1280.0, 800.0))),
            ..Default::default()
        };
        let _ = ctx.run(input, |ctx| crate::ui_core::frame(&mut app, ctx));
        let analysis = app.seq_analysis.as_ref().expect("analysis populated");
        assert_eq!(analysis.sample_count, 120);
        assert!(analysis.compression_ratio > 0.35, "pseudo-random hex should not compress heavily: {}", analysis.compression_ratio);
    }
}
