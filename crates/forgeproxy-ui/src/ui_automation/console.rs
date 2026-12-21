//! Automation execution console: tabs (Combined, Standard output, Standard error, Imported
//! issues), resolved `$ <command> <args>` header, and ANSI SGR color rendering via
//! `egui::text::LayoutJob`.

use crate::state::App;
use crate::theme::{self, Palette};
use crate::tooling::{CombinedSegment, ConsoleStream, ToolRun};
use eframe::egui;
use egui::{Color32, FontId, RichText, Stroke, TextFormat, Ui};

/// Cache key for the rendered ANSI `LayoutJob` so scrolling/hovering never re-parses ANSI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsoleCacheKey {
    pub run_id: u64,
    pub tab: ConsoleTab,
    pub revision: u64,
    pub dark_mode: bool,
    pub search_query: String,
}

/// Per-session UI state and cached layout for the execution console.
#[derive(Clone, Debug, Default)]
pub struct ConsoleState {
    pub search_open: bool,
    pub search_query: String,
    pub focus_search: bool,
    pub cache_key: Option<ConsoleCacheKey>,
    pub cached_job: Option<std::sync::Arc<egui::text::LayoutJob>>,
    pub cached_galley: Option<(u32, u32, std::sync::Arc<egui::Galley>)>,
    pub match_count: usize,
    /// Monotonic counter incremented whenever the cached `LayoutJob` is rebuilt.
    pub rebuild_count: u64,
}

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
            ConsoleTab::Imported => "Imported findings",
        }
    }

    pub fn compact_label(self) -> &'static str {
        match self {
            ConsoleTab::Combined => "Combined",
            ConsoleTab::Stdout => "Stdout",
            ConsoleTab::Stderr => "Stderr",
            ConsoleTab::Imported => "Findings",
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

/// Filter a `LayoutJob` to lines matching `query` (case-insensitive) and highlight all match spans.
/// Returns `(filtered_job, match_count)`. When `query` is empty, returns the original job unchanged.
pub fn filter_and_highlight_job(
    job: &egui::text::LayoutJob,
    query: &str,
    p: &Palette,
) -> (egui::text::LayoutJob, usize) {
    let q = query.trim();
    if q.is_empty() {
        return (job.clone(), 0);
    }
    let q_lower = q.to_ascii_lowercase();
    let mut out = egui::text::LayoutJob::default();
    let mut total_matches = 0usize;
    let hl_bg = theme::blend(p.deep, p.warning, 0.45);

    let full = job.text.as_str();
    let mut line_start = 0usize;
    let mut sec_idx = 0usize;
    let mut first_line = true;

    while line_start <= full.len() {
        let line_end = full[line_start..]
            .find('\n')
            .map(|rel| line_start + rel)
            .unwrap_or(full.len());
        let line = &full[line_start..line_end];
        let line_lower = line.to_ascii_lowercase();

        if line_lower.contains(&q_lower) {
            if !first_line {
                let newline_fmt = job
                    .sections
                    .first()
                    .map(|s| s.format.clone())
                    .unwrap_or_else(|| {
                        AnsiStyle::default().to_format(p, theme::FONT_CODE - 0.5, p.ed_text)
                    });
                out.append("\n", 0.0, newline_fmt);
            }
            first_line = false;

            // Collect match byte ranges relative to `line` (using ASCII case-insensitive search
            // so byte offsets align when ASCII, and falling back cleanly on non-ASCII).
            let mut match_spans: Vec<(usize, usize)> = Vec::new();
            if line.len() == line_lower.len() {
                let mut pos = 0usize;
                while let Some(rel) = line_lower[pos..].find(&q_lower) {
                    let s = pos + rel;
                    let e = s + q_lower.len();
                    match_spans.push((s, e));
                    total_matches += 1;
                    pos = e.max(pos + 1);
                }
            } else {
                total_matches += 1;
            }

            // Advance a monotonic cursor across `job.sections` so matching is O(lines + sections).
            while sec_idx < job.sections.len() && job.sections[sec_idx].byte_range.end <= line_start {
                sec_idx += 1;
            }
            let mut k = sec_idx;
            while k < job.sections.len() {
                let sec = &job.sections[k];
                if sec.byte_range.start >= line_end {
                    break;
                }
                let s0 = sec.byte_range.start.max(line_start);
                let s1 = sec.byte_range.end.min(line_end);
                if s0 >= s1 {
                    k += 1;
                    continue;
                }
                let rel_start = s0 - line_start;
                let rel_end = s1 - line_start;
                let mut cursor = rel_start;
                for &(ms, me) in &match_spans {
                    if me <= cursor {
                        continue;
                    }
                    if ms >= rel_end {
                        break;
                    }
                    if ms > cursor {
                        out.append(&line[cursor..ms], 0.0, sec.format.clone());
                    }
                    let hs = ms.max(cursor);
                    let he = me.min(rel_end);
                    if he > hs {
                        let mut hl_fmt = sec.format.clone();
                        hl_fmt.background = hl_bg;
                        hl_fmt.color = p.strong;
                        out.append(&line[hs..he], 0.0, hl_fmt);
                    }
                    cursor = he;
                }
                if cursor < rel_end {
                    out.append(&line[cursor..rel_end], 0.0, sec.format.clone());
                }
                if sec.byte_range.end <= line_end {
                    k += 1;
                    sec_idx = k;
                } else {
                    // Section continues onto subsequent lines; leave `sec_idx` on it.
                    sec_idx = k;
                    break;
                }
            }
        }

        if line_end == full.len() {
            break;
        }
        line_start = line_end + 1;
    }

    if out.text.is_empty() {
        out.append(
            "",
            0.0,
            AnsiStyle::default().to_format(p, theme::FONT_CODE - 0.5, p.ed_text),
        );
    }
    (out, total_matches)
}

/// Return a cached `LayoutJob` for `(run.id, tab, run.revision, dark_mode, search_query)`,
/// rebuilding only when one of the key components changes.
pub fn cached_layout_job<'a>(
    state: &'a mut ConsoleState,
    p: &Palette,
    run: &ToolRun,
    tab: ConsoleTab,
    dark_mode: bool,
    font_size: f32,
) -> (&'a egui::text::LayoutJob, usize) {
    let active_query = if state.search_open {
        state.search_query.trim().to_string()
    } else {
        String::new()
    };
    let key = ConsoleCacheKey {
        run_id: run.id,
        tab,
        revision: run.revision,
        dark_mode,
        search_query: active_query.clone(),
    };
    if state.cache_key.as_ref() != Some(&key) || state.cached_job.is_none() {
        let base_job = match tab {
            ConsoleTab::Combined if !run.combined_segments.is_empty() => {
                combined_to_layout_job(p, &run.combined_segments, font_size)
            }
            ConsoleTab::Combined => ansi_to_layout_job(p, &run.combined_text(), font_size),
            ConsoleTab::Stdout => ansi_to_layout_job(p, &run.stdout, font_size),
            ConsoleTab::Stderr => ansi_to_layout_job(p, &run.stderr, font_size),
            ConsoleTab::Imported => ansi_to_layout_job(p, &run.imported.join("\n"), font_size),
        };
        let (final_job, matches) = filter_and_highlight_job(&base_job, &active_query, p);
        state.cache_key = Some(key);
        state.cached_job = Some(std::sync::Arc::new(final_job));
        state.cached_galley = None;
        state.match_count = matches;
        state.rebuild_count = state.rebuild_count.saturating_add(1);
    }
    let job = state
        .cached_job
        .as_deref()
        .unwrap_or_else(|| unreachable!("cached_job was just populated"));
    (job, state.match_count)
}

/// Extract the first `http://` or `https://` URL from a snippet of selected console text.
pub fn extract_first_url(text: &str) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    for token in trimmed.split_whitespace() {
        let cleaned = token.trim_matches(|c: char| {
            matches!(c, '"' | '\'' | '<' | '>' | '(' | ')' | '[' | ']' | ',' | ';')
        });
        if cleaned.starts_with("http://") || cleaned.starts_with("https://") {
            return Some(cleaned.to_string());
        }
    }
    None
}

/// Extract a scope prefix (`https://host/` or `http://host/`) from selected console text.
pub fn extract_scope_prefix(text: &str) -> Option<String> {
    if let Some(url) = extract_first_url(text) {
        let origin = crate::actions::origin_of(&url);
        if !origin.is_empty() {
            return Some(format!("{origin}/"));
        }
    }
    let token = text
        .split_whitespace()
        .next()?
        .trim_matches(|c: char| matches!(c, '"' | '\'' | '<' | '>' | '(' | ')' | '[' | ']' | ',' | ';'));
    if token.contains('.') && !token.contains('/') && token.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':')) {
        return Some(format!("https://{token}/"));
    }
    None
}

/// Jump to the imported finding described by `line` in `Dashboard > Findings` (syncing
/// source filter, search, and selection so the exact finding is selected).
pub fn jump_to_imported_finding(app: &mut App, line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return false;
    }
    // `drain_tool_findings` formats lines as `[new|merged] [<Severity>] <name> — <host><path>`.
    let idx = app.findings.iter().position(|f| {
        let suffix = format!("[{}] {} — {}{}", f.severity.label(), f.name, f.host, f.path);
        trimmed.ends_with(&suffix)
            || (!f.name.is_empty() && trimmed.contains(&f.name) && trimmed.contains(&f.host))
    });
    if let Some(i) = idx {
        let target = app.findings[i].clone();
        crate::ui_dash::jump_to_finding(app, &target);
        true
    } else {
        false
    }
}

fn has_active_console_text(run: &ToolRun, tab: ConsoleTab) -> bool {
    match tab {
        ConsoleTab::Combined => {
            if !run.combined_segments.is_empty() {
                run.combined_segments.iter().any(|s| !s.text.trim().is_empty())
            } else {
                !run.stdout.trim().is_empty() || !run.stderr.trim().is_empty()
            }
        }
        ConsoleTab::Stdout => !run.stdout.trim().is_empty(),
        ConsoleTab::Stderr => !run.stderr.trim().is_empty(),
        ConsoleTab::Imported => run.imported.iter().any(|l| !l.trim().is_empty()),
    }
}

fn active_console_text_for_copy(run: &ToolRun, tab: ConsoleTab) -> String {
    match tab {
        ConsoleTab::Combined => strip_ansi(&run.combined_text()),
        ConsoleTab::Stdout => strip_ansi(&run.stdout),
        ConsoleTab::Stderr => strip_ansi(&run.stderr),
        ConsoleTab::Imported => run.imported.join("\n"),
    }
}

pub(super) fn output_pane(
    app: &mut App,
    ui: &mut Ui,
    p: &Palette,
    run: Option<&ToolRun>,
    height: f32,
    id_salt_prefix: &str,
) {
    ui.spacing_mut().item_spacing.y = 0.0;
    let header_resp = ui.horizontal(|ui| {
        ui.set_min_height(theme::TOOLBAR_H);
        let compact = ui.available_width() < 540.0;
        let items: Vec<(&str, &str)> = ConsoleTab::ALL
            .iter()
            .map(|t| (if compact { t.compact_label() } else { t.label() }, t.label()))
            .collect();
        let mut sel_idx = ConsoleTab::ALL
            .iter()
            .position(|&t| t == app.automation_console)
            .unwrap_or(0) as u8;
        theme::segmented_labeled(ui, p, &items, &mut sel_idx);
        if let Some(&tab) = ConsoleTab::ALL.get(sel_idx as usize) {
            app.automation_console = tab;
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let has_text = run.is_some_and(|r| has_active_console_text(r, app.automation_console));
            if theme::compact_button(ui, p, "Copy", has_text)
                .on_hover_text("Copy active console output to clipboard")
                .clicked()
            {
                if let Some(r) = run {
                    let plain = active_console_text_for_copy(r, app.automation_console);
                    ui.ctx().copy_text(plain);
                    theme::push_toast(ui.ctx(), theme::NoticeKind::Success, "Copied console output");
                }
            }
            if app.automation_console != ConsoleTab::Imported && ui.available_width() >= 48.0 {
                ui.add_space(4.0);
                if theme::pill(ui, p, "Find", app.automation_console_state.search_open)
                    .on_hover_text("Filter console output (Ctrl/Cmd+F)")
                    .clicked()
                {
                    app.automation_console_state.search_open =
                        !app.automation_console_state.search_open;
                    if app.automation_console_state.search_open {
                        app.automation_console_state.focus_search = true;
                    }
                }
            }
        });
    });
    ui.add_space(4.0);
    let body_h = (height - header_resp.response.rect.height() - 4.0).max(30.0);
    let mut jump_line: Option<String> = None;
    let mut send_url: Option<String> = None;
    let mut add_scope: Option<String> = None;

    theme::table_well(ui, p, body_h, |ui| {
        let well_rect = ui.max_rect();
        if app.automation_console != ConsoleTab::Imported
            && !app.has_modal_or_overlay()
            && ui.rect_contains_pointer(well_rect)
            && ui.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::F))
        {
            app.automation_console_state.search_open = true;
            app.automation_console_state.focus_search = true;
        }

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

        if app.automation_console != ConsoleTab::Imported && app.automation_console_state.search_open {
            egui::Frame::new()
                .fill(p.panel)
                .inner_margin(egui::Margin::symmetric(8, 4))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let search_id = ui.id().with((id_salt_prefix, "console_find"));
                        let resp = ui.add(
                            egui::TextEdit::singleline(&mut app.automation_console_state.search_query)
                                .id(search_id)
                                .desired_width((ui.available_width() - 120.0).clamp(120.0, 280.0))
                                .hint_text("Filter console lines…"),
                        );
                        if app.automation_console_state.focus_search {
                            resp.request_focus();
                            app.automation_console_state.focus_search = false;
                        }
                        if resp.has_focus()
                            && ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape))
                        {
                            app.automation_console_state.search_open = false;
                        }
                        if !app.automation_console_state.search_query.trim().is_empty() {
                            ui.label(
                                RichText::new(format!("{} match(es)", app.automation_console_state.match_count))
                                    .size(theme::FONT_CAPTION)
                                    .color(p.disabled),
                            );
                        }
                        if theme::compact_button(ui, p, "×", true)
                            .on_hover_text("Close search")
                            .clicked()
                        {
                            app.automation_console_state.search_open = false;
                        }
                    });
                });
            theme::chrome_divider(ui, p);
        }

        let has_console_text = has_active_console_text(run, app.automation_console);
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
            ConsoleTab::Imported => "No findings were imported by this run.",
        };
        let dark_mode = ui.visuals().dark_mode;
        egui::ScrollArea::vertical()
            .id_salt((id_salt_prefix, "automation_output_scroll"))
            .auto_shrink([false, false])
            .stick_to_bottom(true)
            .show(ui, |ui| {
                egui::Frame::new()
                    .inner_margin(egui::Margin::same(8))
                    .show(ui, |ui| {
                        if !has_console_text {
                            ui.label(
                                RichText::new(empty)
                                    .size(theme::FONT_CAPTION)
                                    .color(p.disabled),
                            );
                        } else if app.automation_console == ConsoleTab::Imported {
                            for line in &run.imported {
                                let resp = ui
                                    .selectable_label(
                                        false,
                                        RichText::new(line)
                                            .size(theme::FONT_CODE - 0.5)
                                            .monospace()
                                            .color(p.ed_text),
                                    )
                                    .on_hover_text("Click to inspect this finding in Findings");
                                if resp.clicked() {
                                    jump_line = Some(line.clone());
                                }
                            }
                        } else {
                            let filtering = app.automation_console_state.search_open
                                && !app.automation_console_state.search_query.trim().is_empty();
                            let (job, _) = cached_layout_job(
                                &mut app.project.automation_console_state,
                                p,
                                run,
                                app.project.automation_console,
                                dark_mode,
                                theme::FONT_CODE - 0.5,
                            );
                            if job.text.trim().is_empty() && filtering {
                                ui.label(
                                    RichText::new("No lines match the current filter.")
                                        .size(theme::FONT_CAPTION)
                                        .color(p.disabled),
                                );
                            } else {
                                let job_arc = app
                                    .automation_console_state
                                    .cached_job
                                    .as_ref()
                                    .map(std::sync::Arc::clone);
                                if let Some(job_arc) = job_arc {
                                    let plain: &str = job_arc.text.as_str();
                                    let mut read_only_ref: &str = plain;
                                    let console_tab_id = app.automation_console as u8;
                                    let cached_galley = &mut app.automation_console_state.cached_galley;
                                    let mut layouter = |ui: &Ui, _buf: &str, wrap_width: f32| {
                                        let w_bits = wrap_width.to_bits();
                                        let ppp_bits = ui.ctx().pixels_per_point().to_bits();
                                        if let Some((cw, cp, ref g)) = *cached_galley {
                                            if cw == w_bits && cp == ppp_bits {
                                                return std::sync::Arc::clone(g);
                                            }
                                        }
                                        let mut j = (*job_arc).clone();
                                        j.wrap.max_width = wrap_width;
                                        let g = ui.fonts(|f| f.layout_job(j));
                                        *cached_galley = Some((w_bits, ppp_bits, std::sync::Arc::clone(&g)));
                                        g
                                    };
                                    let out = egui::TextEdit::multiline(&mut read_only_ref)
                                        .id_source((id_salt_prefix, "console_text", run.id, console_tab_id))
                                        .frame(false)
                                        .desired_width(f32::INFINITY)
                                        .layouter(&mut layouter)
                                        .show(ui);
                                    let selected = crate::editor::prepare_context_menu(&out, plain);
                                    out.response.context_menu(|ui| {
                                    let pal = theme::palette_for(ui);
                                    let sel_text = selected.as_deref().unwrap_or("");
                                    let url_candidate = extract_first_url(sel_text);
                                    let scope_candidate = extract_scope_prefix(sel_text);
                                    if theme::context_menu_item(ui, &pal, "Copy selection", None, !sel_text.is_empty())
                                        .clicked()
                                    {
                                        ui.ctx().copy_text(sel_text.to_string());
                                        theme::push_toast(
                                            ui.ctx(),
                                            theme::NoticeKind::Success,
                                            "Copied selection",
                                        );
                                        ui.close_menu();
                                    }
                                    if theme::context_menu_item(ui, &pal, "Send URL to Repeater", None, url_candidate.is_some())
                                        .on_disabled_hover_text("Select an http:// or https:// URL first")
                                        .clicked()
                                    {
                                        send_url = url_candidate;
                                        ui.close_menu();
                                    }
                                    if theme::context_menu_item(ui, &pal, "Add host to Scope", None, scope_candidate.is_some())
                                        .on_disabled_hover_text("Select a URL or hostname first")
                                        .clicked()
                                    {
                                        add_scope = scope_candidate;
                                        ui.close_menu();
                                    }
                                });
                                }
                            }
                        }
                    });
            });
    });

    if let Some(line) = jump_line {
        jump_to_imported_finding(app, &line);
    }
    if let Some(url) = send_url {
        let req = crate::actions::synthetic_get_request(&url);
        crate::actions::send_to_repeater(app, "GET", &url, &req);
    }
    if let Some(prefix) = add_scope {
        app.target_scope.add(&prefix);
        app.toast(
            theme::NoticeKind::Success,
            format!("Added {prefix} to Target scope"),
        );
    }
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

    #[test]
    fn cached_layout_job_reuses_cache_until_revision_or_query_changes() {
        let p = &theme::DARK_WORKSTATION;
        let runs = crate::tooling::RunLog::default();
        let tctx = crate::tooling::tool_context("https://shop.test/", "", "");
        let id = runs.begin("test", crate::tooling::RunOrigin::Program("test".into()), &tctx);
        runs.append_stdout(id, "line one\nalpha match\nline three\n");
        let mut run = runs.get(id).expect("run exists");
        let mut state = ConsoleState::default();

        // First call builds the job
        let (job1, m1) = cached_layout_job(&mut state, p, &run, ConsoleTab::Combined, true, 12.0);
        assert_eq!(m1, 0);
        assert!(job1.text.contains("alpha match"));
        assert_eq!(state.rebuild_count, 1);

        // Repeated call with identical key does NOT rebuild
        let _ = cached_layout_job(&mut state, p, &run, ConsoleTab::Combined, true, 12.0);
        assert_eq!(state.rebuild_count, 1, "cache hit must not rebuild LayoutJob");

        // Revision change invalidates cache
        run.revision += 1;
        let _ = cached_layout_job(&mut state, p, &run, ConsoleTab::Combined, true, 12.0);
        assert_eq!(state.rebuild_count, 2, "revision bump must invalidate cache");

        // Enabling search query filters lines and highlights matches
        state.search_open = true;
        state.search_query = "ALPHA".into();
        let (filtered, matches) =
            cached_layout_job(&mut state, p, &run, ConsoleTab::Combined, true, 12.0);
        assert_eq!(matches, 1);
        assert_eq!(filtered.text, "alpha match");
        assert!(filtered.sections.iter().any(|s| {
            &filtered.text[s.byte_range.clone()] == "alpha" && s.format.background != Color32::TRANSPARENT
        }));
        assert_eq!(state.rebuild_count, 3, "search query change must invalidate cache");
    }

    #[test]
    fn filter_and_highlight_job_handles_spanning_and_multi_section_lines() {
        let p = theme::palette(theme::ThemeMode::DarkWorkstation);
        let mut job = egui::text::LayoutJob::default();
        let fmt_a = egui::TextFormat {
            font_id: egui::FontId::monospace(12.0),
            color: p.ed_text,
            ..Default::default()
        };
        let fmt_b = egui::TextFormat {
            font_id: egui::FontId::monospace(12.0),
            color: p.badge_info,
            ..Default::default()
        };
        // One section spanning two lines, then two sections on the third line.
        job.append("hit one\nskip line\nhit two\n", 0.0, fmt_a.clone());
        job.append("prefix ", 0.0, fmt_a);
        job.append("HIT three", 0.0, fmt_b);

        let (filtered, matches) = filter_and_highlight_job(&job, "hit", &p);
        assert_eq!(matches, 3);
        assert_eq!(filtered.text, "hit one\nhit two\nprefix HIT three");
        let highlighted: Vec<&str> = filtered
            .sections
            .iter()
            .filter(|s| s.format.background != Color32::TRANSPARENT)
            .map(|s| &filtered.text[s.byte_range.clone()])
            .collect();
        assert_eq!(highlighted, vec!["hit", "hit", "HIT"]);
    }

    #[test]
    fn console_selection_extracts_url_and_scope_prefix() {
        assert_eq!(
            extract_first_url("found https://app.test:8443/admin?x=1 in output"),
            Some("https://app.test:8443/admin?x=1".to_string())
        );
        assert_eq!(
            extract_scope_prefix("found https://app.test:8443/admin?x=1 in output"),
            Some("https://app.test:8443/".to_string())
        );
        assert_eq!(
            extract_scope_prefix("api.shop.test"),
            Some("https://api.shop.test/".to_string())
        );
        assert_eq!(extract_first_url("no url here"), None);
    }
}
