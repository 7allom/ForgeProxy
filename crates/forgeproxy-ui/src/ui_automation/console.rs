//! Automation execution console: tabs (Combined, Standard output, Standard error, Imported
//! issues), resolved `$ <command> <args>` header, and ANSI SGR color rendering via
//! `egui::text::LayoutJob`.

use crate::state::App;
use crate::theme::{self, Palette};
use crate::tooling::{CombinedSegment, ConsoleStream, ToolRun};
use eframe::egui;
use egui::{Color32, FontId, RichText, Stroke, TextFormat, Ui};

/// Which of the console's tabs is showing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsoleTab {
    Combined,
    Stdout,
    Stderr,
    Imported,
}

impl ConsoleTab {
    pub const ALL: [ConsoleTab; 4] = [
        ConsoleTab::Combined,
        ConsoleTab::Stdout,
        ConsoleTab::Stderr,
        ConsoleTab::Imported,
    ];

    pub fn label(self) -> &'static str {
        match self {
            ConsoleTab::Combined => "Combined",
            ConsoleTab::Stdout => "Standard output",
            ConsoleTab::Stderr => "Standard error",
            ConsoleTab::Imported => "Imported issues",
        }
    }

    pub fn compact_label(self) -> &'static str {
        match self {
            ConsoleTab::Combined => "Combined",
            ConsoleTab::Stdout => "Stdout",
            ConsoleTab::Stderr => "Stderr",
            ConsoleTab::Imported => "Issues",
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct AnsiStyle {
    fg: Option<Color32>,
    bg: Option<Color32>,
    bold: bool,
    dim: bool,
    italic: bool,
    underline: bool,
}

impl AnsiStyle {
    fn reset(&mut self) {
        *self = Self::default();
    }

    fn apply_sgr(&mut self, params: &[u16], p: &Palette) {
        if params.is_empty() {
            self.reset();
            return;
        }
        let mut i = 0;
        while i < params.len() {
            match params[i] {
                0 => self.reset(),
                1 => self.bold = true,
                2 => self.dim = true,
                3 => self.italic = true,
                4 => self.underline = true,
                22 => {
                    self.bold = false;
                    self.dim = false;
                }
                23 => self.italic = false,
                24 => self.underline = false,
                30..=37 => self.fg = Some(p.ansi_color((params[i] - 30) as u8)),
                39 => self.fg = None,
                40..=47 => {
                    let base = p.ansi_color((params[i] - 40) as u8);
                    self.bg = Some(theme::blend(p.deep, base, 0.35));
                }
                49 => self.bg = None,
                90..=97 => self.fg = Some(p.ansi_color((params[i] - 90 + 8) as u8)),
                100..=107 => {
                    let base = p.ansi_color((params[i] - 100 + 8) as u8);
                    self.bg = Some(theme::blend(p.deep, base, 0.45));
                }
                38 | 48 => {
                    let is_fg = params[i] == 38;
                    if i + 2 < params.len() && params[i + 1] == 5 {
                        let c = p.ansi_256_color(params[i + 2].min(255) as u8);
                        if is_fg {
                            self.fg = Some(c);
                        } else {
                            self.bg = Some(theme::blend(p.deep, c, 0.4));
                        }
                        i += 2;
                    } else if i + 4 < params.len() && params[i + 1] == 2 {
                        let c = Color32::from_rgb(
                            params[i + 2].min(255) as u8,
                            params[i + 3].min(255) as u8,
                            params[i + 4].min(255) as u8,
                        );
                        if is_fg {
                            self.fg = Some(c);
                        } else {
                            self.bg = Some(theme::blend(p.deep, c, 0.4));
                        }
                        i += 4;
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }

    fn to_format(self, p: &Palette, font_size: f32, default_fg: Color32) -> TextFormat {
        let base_fg = match self.fg {
            Some(c) => c,
            None if self.bold && default_fg == p.ed_text => p.strong,
            None if self.dim => p.disabled,
            None => default_fg,
        };
        let fg = if self.dim && self.fg.is_some() {
            theme::blend(base_fg, p.disabled, 0.45)
        } else {
            base_fg
        };
        TextFormat {
            font_id: FontId::monospace(font_size),
            color: fg,
            background: self.bg.unwrap_or(Color32::TRANSPARENT),
            italics: self.italic,
            underline: if self.underline {
                Stroke::new(1.0_f32, fg)
            } else {
                Stroke::NONE
            },
            ..Default::default()
        }
    }
}

/// Parse CSI (`\x1b[...<final>`) or OSC (`\x1b]...(\x07|\x1b\\)`) starting at `bytes[esc_idx] == 0x1b`.
/// Returns `(next_index, optional_sgr_params)`.
fn parse_escape(bytes: &[u8], esc_idx: usize) -> Option<(usize, Option<Vec<u16>>)> {
    if esc_idx + 1 >= bytes.len() {
        return None;
    }
    match bytes[esc_idx + 1] {
        b'[' => {
            let mut i = esc_idx + 2;
            while i < bytes.len() {
                let b = bytes[i];
                if (0x40..=0x7E).contains(&b) {
                    if b == b'm' {
                        let raw = std::str::from_utf8(&bytes[esc_idx + 2..i]).unwrap_or("");
                        let params = if raw.is_empty() {
                            Vec::new()
                        } else {
                            raw.split(';')
                                .map(|part| part.parse::<u16>().unwrap_or(0))
                                .collect()
                        };
                        return Some((i + 1, Some(params)));
                    }
                    return Some((i + 1, None));
                }
                i += 1;
            }
            // Incomplete trailing CSI sequence: swallow it cleanly.
            Some((bytes.len(), None))
        }
        b']' => {
            let mut i = esc_idx + 2;
            while i < bytes.len() {
                if bytes[i] == 0x07 {
                    return Some((i + 1, None));
                }
                if bytes[i] == 0x1B && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                    return Some((i + 2, None));
                }
                i += 1;
            }
            Some((bytes.len(), None))
        }
        _ => None,
    }
}

fn append_ansi_with_default(
    job: &mut egui::text::LayoutJob,
    p: &Palette,
    text: &str,
    font_size: f32,
    default_fg: Color32,
) {
    let bytes = text.as_bytes();
    let mut style = AnsiStyle::default();
    let mut i = 0usize;
    let mut seg_start = 0usize;

    while i < bytes.len() {
        if bytes[i] == 0x1B {
            if let Some((next, sgr)) = parse_escape(bytes, i) {
                if i > seg_start {
                    job.append(
                        &text[seg_start..i],
                        0.0,
                        style.to_format(p, font_size, default_fg),
                    );
                }
                if let Some(params) = sgr {
                    style.apply_sgr(&params, p);
                }
                i = next;
                seg_start = i;
                continue;
            }
        }
        i += 1;
    }

    if seg_start < bytes.len() {
        job.append(
            &text[seg_start..],
            0.0,
            style.to_format(p, font_size, default_fg),
        );
    }
}

/// Convert ANSI-escaped console text into an `egui::text::LayoutJob` styled with `Palette`.
pub fn ansi_to_layout_job(p: &Palette, text: &str, font_size: f32) -> egui::text::LayoutJob {
    let mut job = egui::text::LayoutJob::default();
    append_ansi_with_default(&mut job, p, text, font_size, p.ed_text);
    if job.text.is_empty() {
        job.append(
            "",
            0.0,
            AnsiStyle::default().to_format(p, font_size, p.ed_text),
        );
    }
    job
}

/// Default foreground tint for uncolored `stderr` text in the `Combined` console tab.
pub fn combined_stderr_tint(p: &Palette) -> Color32 {
    theme::blend(p.error, p.warning, 0.25)
}

/// Convert stream-tagged `Combined` console segments into a styled `LayoutJob` so uncolored
/// `stderr` lines render with an error/warning tint and runner notes render in info blue, while
/// explicit ANSI SGR colors are preserved.
pub fn combined_to_layout_job(
    p: &Palette,
    segments: &[CombinedSegment],
    font_size: f32,
) -> egui::text::LayoutJob {
    let mut job = egui::text::LayoutJob::default();
    let stderr_fg = combined_stderr_tint(p);
    for seg in segments {
        let default_fg = match seg.stream {
            ConsoleStream::Stdout => p.ed_text,
            ConsoleStream::Stderr => stderr_fg,
            ConsoleStream::Note => p.badge_info,
        };
        append_ansi_with_default(&mut job, p, &seg.text, font_size, default_fg);
    }
    if job.text.is_empty() {
        job.append(
            "",
            0.0,
            AnsiStyle::default().to_format(p, font_size, p.ed_text),
        );
    }
    job
}

/// Strip ANSI CSI and OSC escape sequences for plain-text clipboard copying.
pub fn strip_ansi(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    let mut seg_start = 0usize;

    while i < bytes.len() {
        if bytes[i] == 0x1B {
            if let Some((next, _)) = parse_escape(bytes, i) {
                if i > seg_start {
                    out.push_str(&text[seg_start..i]);
                }
                i = next;
                seg_start = i;
                continue;
            }
        }
        i += 1;
    }
    if seg_start < bytes.len() {
        out.push_str(&text[seg_start..]);
    }
    out
}

pub(super) fn output_pane(
    app: &mut App,
    ui: &mut Ui,
    p: &Palette,
    run: Option<&ToolRun>,
    height: f32,
) {
    ui.spacing_mut().item_spacing.y = 0.0;
    let active_text = run.map(|r| match app.automation_console {
        ConsoleTab::Combined => r.combined.clone(),
        ConsoleTab::Stdout => r.stdout.clone(),
        ConsoleTab::Stderr => r.stderr.clone(),
        ConsoleTab::Imported => {
            if r.imported.is_empty() {
                String::new()
            } else {
                r.imported.join("\n")
            }
        }
    });
    let header_resp = ui.horizontal(|ui| {
        ui.set_min_height(theme::TOOLBAR_H);
        ui.spacing_mut().item_spacing.x = 0.0;
        let compact = ui.available_width() < 460.0;
        let pad_x = if compact { 14.0 } else { 18.0 };
        for tab in ConsoleTab::ALL {
            let is_sel = app.automation_console == tab;
            let visible = if compact { tab.compact_label() } else { tab.label() };
            let galley = ui.painter().layout_no_wrap(
                visible.to_string(),
                FontId::proportional(theme::FONT_UI),
                if is_sel { p.strong } else { p.text },
            );
            let w = galley.size().x + pad_x;
            let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, theme::TOOLBAR_H), egui::Sense::click());
            resp.widget_info(|| {
                egui::WidgetInfo::selected(egui::WidgetType::Button, true, is_sel, tab.label())
            });
            if is_sel {
                ui.painter().rect_filled(
                    rect,
                    egui::CornerRadius { nw: p.corner, ne: p.corner, sw: 0, se: 0 },
                    p.panel,
                );
            } else if resp.hovered() {
                let pill = rect.shrink2(egui::vec2(2.0, 4.0));
                ui.painter().rect_filled(pill, egui::CornerRadius::same(p.corner), p.hover);
            }
            let pos = egui::pos2(
                rect.center().x - galley.size().x / 2.0,
                rect.center().y - galley.size().y / 2.0,
            );
            ui.painter().galley(pos, galley, p.text);
            if is_sel {
                let underline = egui::Rect::from_min_max(
                    egui::pos2(rect.left(), rect.bottom() - 2.0),
                    rect.right_bottom(),
                );
                ui.painter().rect_filled(underline, 0.0, p.accent);
            }
            let resp = if compact && visible != tab.label() {
                resp.on_hover_text(tab.label())
            } else {
                resp
            };
            if resp.clicked() {
                app.automation_console = tab;
            }
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let has_text = active_text
                .as_deref()
                .is_some_and(|t| !t.trim().is_empty());
            if theme::compact_button(ui, p, "Copy", has_text)
                .on_hover_text("Copy active console output to clipboard")
                .clicked()
            {
                if let Some(ref t) = active_text {
                    let plain = if app.automation_console == ConsoleTab::Imported {
                        t.clone()
                    } else {
                        strip_ansi(t)
                    };
                    ui.ctx().copy_text(plain);
                    theme::push_toast(ui.ctx(), theme::NoticeKind::Success, "Copied console output");
                }
            }
        });
    });
    let body_h = (height - header_resp.response.rect.height()).max(30.0);
    theme::table_well(ui, p, body_h, |ui| {
        let Some(run) = run else {
            ui.centered_and_justified(|ui| {
                ui.label(
                    RichText::new(
                        "No run selected — run a program or pipeline to view its output.",
                    )
                    .size(theme::FONT_CAPTION)
                    .color(p.disabled),
                );
            });
            return;
        };
        let text = active_text.unwrap_or_default();
        let header_lines: Vec<&str> = if !run.command_lines.is_empty() {
            run.command_lines.iter().map(String::as_str).collect()
        } else if !run.command_line.is_empty() {
            vec![run.command_line.as_str()]
        } else {
            Vec::new()
        };
        if !header_lines.is_empty() {
            egui::Frame::new()
                .fill(p.deep)
                .inner_margin(egui::Margin::symmetric(8, 5))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    let mut cmd_job = egui::text::LayoutJob::default();
                    for (idx, line) in header_lines.iter().enumerate() {
                        if idx > 0 {
                            cmd_job.append(
                                "\n",
                                0.0,
                                TextFormat {
                                    font_id: FontId::monospace(theme::FONT_CAPTION),
                                    color: p.strong,
                                    ..Default::default()
                                },
                            );
                        }
                        cmd_job.append(
                            "$ ",
                            0.0,
                            TextFormat {
                                font_id: FontId::monospace(theme::FONT_CAPTION),
                                color: p.badge_info,
                                ..Default::default()
                            },
                        );
                        cmd_job.append(
                            line,
                            0.0,
                            TextFormat {
                                font_id: FontId::monospace(theme::FONT_CAPTION),
                                color: p.strong,
                                ..Default::default()
                            },
                        );
                    }
                    ui.add(egui::Label::new(cmd_job).wrap().selectable(true));
                });
            theme::chrome_divider(ui, p);
        }
        let empty = match app.automation_console {
            ConsoleTab::Combined => "No output recorded yet.",
            ConsoleTab::Stdout => "Nothing on standard output yet.",
            ConsoleTab::Stderr => "Nothing on standard error.",
            ConsoleTab::Imported => "No issues were imported by this run.",
        };
        egui::ScrollArea::vertical()
            .id_salt("automation_output_scroll")
            .auto_shrink([false, false])
            .stick_to_bottom(true)
            .show(ui, |ui| {
                egui::Frame::new()
                    .inner_margin(egui::Margin::same(8))
                    .show(ui, |ui| {
                        if text.trim().is_empty() {
                            ui.label(
                                RichText::new(empty)
                                    .size(theme::FONT_CAPTION)
                                    .color(p.disabled),
                            );
                        } else if app.automation_console == ConsoleTab::Imported {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(&text)
                                        .size(theme::FONT_CODE - 0.5)
                                        .monospace()
                                        .color(p.ed_text),
                                )
                                .wrap()
                                .selectable(true),
                            );
                        } else if app.automation_console == ConsoleTab::Combined
                            && !run.combined_segments.is_empty()
                        {
                            let job = combined_to_layout_job(
                                p,
                                &run.combined_segments,
                                theme::FONT_CODE - 0.5,
                            );
                            ui.add(egui::Label::new(job).wrap().selectable(true));
                        } else {
                            let job = ansi_to_layout_job(p, &text, theme::FONT_CODE - 0.5);
                            ui.add(egui::Label::new(job).wrap().selectable(true));
                        }
                    });
            });
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ansi_sgr_renders_colors_attributes_and_resets() {
        for p in [&theme::DARK_WORKSTATION, &theme::LIGHT_WORKSTATION] {
            let input = "plain \x1b[31mred\x1b[0m \x1b[1;32mbold-green\x1b[0m \x1b[3;4;96mstyled\x1b[0m end";
            let job = ansi_to_layout_job(p, input, 12.0);
            assert_eq!(job.text, "plain red bold-green styled end");

            assert!(
                job.sections
                    .iter()
                    .any(|s| &job.text[s.byte_range.clone()] == "red" && s.format.color == p.error),
                "SGR 31 should map to palette error"
            );
            assert!(
                job.sections.iter().any(|s| {
                    &job.text[s.byte_range.clone()] == "bold-green" && s.format.color == p.success
                }),
                "SGR 1;32 should map to palette success"
            );
            assert!(
                job.sections.iter().any(|s| {
                    &job.text[s.byte_range.clone()] == "styled"
                        && s.format.color == p.syn_key
                        && s.format.italics
                        && s.format.underline != Stroke::NONE
                }),
                "SGR 3;4;96 should set italic, underline, and bright cyan"
            );
            assert!(
                job.sections
                    .iter()
                    .any(|s| &job.text[s.byte_range.clone()] == " end" && s.format.color == p.ed_text),
                "SGR 0 should reset to default ed_text"
            );
        }
    }

    #[test]
    fn ansi_sgr_supports_256_and_truecolor_and_strips_non_sgr_csi() {
        let p = &theme::DARK_WORKSTATION;
        let input = "\x1b[2K\x1b[?25l\x1b[38;2;12;34;56mrgb\x1b[0m \x1b[38;5;196m256\x1b[0m\x1b]0;title\x07";
        let job = ansi_to_layout_job(p, input, 12.0);
        assert_eq!(job.text, "rgb 256");
        assert!(job.sections.iter().any(|s| {
            &job.text[s.byte_range.clone()] == "rgb"
                && s.format.color == Color32::from_rgb(12, 34, 56)
        }));
        assert!(job.sections.iter().any(|s| {
            &job.text[s.byte_range.clone()] == "256" && s.format.color == p.ansi_256_color(196)
        }));
        assert_eq!(strip_ansi(input), "rgb 256");
    }

    #[test]
    fn combined_layout_tints_uncolored_stderr_and_notes_while_preserving_ansi() {
        let p = &theme::DARK_WORKSTATION;
        let segments = vec![
            CombinedSegment {
                stream: ConsoleStream::Note,
                text: "Step 1 of 1\n".into(),
            },
            CombinedSegment {
                stream: ConsoleStream::Stdout,
                text: "ok-out\n".into(),
            },
            CombinedSegment {
                stream: ConsoleStream::Stderr,
                text: "plain-err \x1b[32mgreen-err\x1b[0m\n".into(),
            },
        ];
        let job = combined_to_layout_job(p, &segments, 12.0);
        assert_eq!(job.text, "Step 1 of 1\nok-out\nplain-err green-err\n");
        assert!(job.sections.iter().any(|s| {
            &job.text[s.byte_range.clone()] == "Step 1 of 1\n" && s.format.color == p.badge_info
        }));
        assert!(job.sections.iter().any(|s| {
            &job.text[s.byte_range.clone()] == "ok-out\n" && s.format.color == p.ed_text
        }));
        assert!(job.sections.iter().any(|s| {
            &job.text[s.byte_range.clone()] == "plain-err "
                && s.format.color == combined_stderr_tint(p)
        }));
        assert!(job.sections.iter().any(|s| {
            &job.text[s.byte_range.clone()] == "green-err" && s.format.color == p.success
        }));
    }
}
