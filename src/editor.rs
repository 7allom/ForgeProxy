//! HTTP message editor: line numbers, the theme's message colours (first line, header
//! name/value, parameter name/value) and § payload positions drawn as lozenges.

use crate::theme::Palette;
use egui::text::{LayoutJob, TextFormat};
use egui::{Color32, FontId, Ui};

/// The editor's selected text, if any (the selection survives losing focus, so this still
/// works while its right-click menu is open).
pub fn selected_text(out: &egui::text_edit::TextEditOutput, text: &str) -> Option<String> {
    let range = out.state.cursor.char_range()?;
    let [a, b] = range.sorted();
    let (a, b) = (a.index, b.index);
    (a != b).then(|| text.chars().skip(a).take(b - a).collect())
}

/// egui collapses a text selection on any pointer press over the editor, the right button
/// included, so right-clicking selected text would lose it. Remember the selection each
/// frame and put it back in the frame a right-click lands.
fn keep_selection_on_right_click(out: &egui::text_edit::TextEditOutput) {
    let ctx = &out.response.ctx;
    let key = out.response.id.with("selection_before_right_click");
    let right_press = out.response.hovered() && ctx.input(|i| i.pointer.button_pressed(egui::PointerButton::Secondary));
    if right_press {
        if let Some(previous) = ctx.data(|d| d.get_temp::<egui::text::CCursorRange>(key)) {
            let mut state = out.state.clone();
            state.cursor.set_char_range(Some(previous));
            state.store(ctx, out.response.id);
        }
    } else if let Some(range) = out.state.cursor.char_range() {
        ctx.data_mut(|d| d.insert_temp(key, range));
    }
}

/// Where a message editor's right-click menu sends text.
#[allow(dead_code)]
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum SendText { Decoder, Comparer }

/// What was picked in a message editor's right-click menu: the destination, the text, and
/// whether it was a selection (rather than the whole message).
#[allow(dead_code)]
pub struct MenuPick {
    pub to: SendText,
    pub text: String,
    pub selection: bool,
}

#[allow(dead_code)]
impl MenuPick {
    /// Comparer item label: "Repeater response" or "Repeater response selection (142 bytes)".
    pub fn label(&self, what: &str) -> String {
        if self.selection { format!("{what} selection ({} bytes)", self.text.len()) } else { what.to_string() }
    }
}

/// Preserve the editor's selection across a secondary-button click and offer any focused
/// selection to the Inspector's Auto-Decoder. Returns the currently selected text, if any.
pub fn prepare_context_menu(out: &egui::text_edit::TextEditOutput, shown: &str) -> Option<String> {
    keep_selection_on_right_click(out);
    let selection = selected_text(out, shown);
    // only the pane being worked in feeds the Auto-Decoder: a selection left behind in a
    // pane that has lost focus mustn't keep replacing what was picked since
    if let Some(sel) = selection.as_ref().filter(|_| out.response.has_focus()) {
        offer_to_decoder(&out.response.ctx, "Selection", sel);
    }
    selection
}

/// Right-click menu on a message editor: send the selection (or the whole message when
/// nothing is selected) to the Decoder or the Comparer, or copy the selection.
#[allow(dead_code)]
pub fn message_menu(out: &egui::text_edit::TextEditOutput, text: &str) -> Option<MenuPick> {
    menu_for(out, text, text, "message")
}

/// The menu for a view showing `shown` (Pretty or Hex text) of the message `raw`: a
/// selection is taken from what's shown; "the message" is always the original.
/// `noun` names the whole message in the menu ("message", "response").
#[allow(dead_code)]
fn menu_for(out: &egui::text_edit::TextEditOutput, shown: &str, raw: &str, noun: &str) -> Option<MenuPick> {
    let selection = prepare_context_menu(out, shown);
    let mut pick = None;
    out.response.context_menu(|ui| {
        let what = if selection.is_some() { "selection" } else { noun };
        for (to, name) in [(SendText::Decoder, "Decoder"), (SendText::Comparer, "Comparer")] {
            if ui.button(format!("Send {what} to {name}")).clicked() {
                pick = Some(MenuPick { to, text: selection.clone().unwrap_or_else(|| raw.to_string()), selection: selection.is_some() });
                ui.close_menu();
            }
        }
        if let Some(sel) = &selection {
            if ui.button("Copy selection").clicked() {
                ui.ctx().copy_text(sel.clone());
                ui.close_menu();
            }
        }
        if ui.button(format!("Copy whole {noun}")).on_hover_text("Exactly as received, whatever the view").clicked() {
            ui.ctx().copy_text(raw.to_string());
            ui.close_menu();
        }
    });
    pick
}

/// What the Inspector's Auto-Decoder looks at: the last Inspector row clicked or text
/// selected in a message (`source` says which).
#[derive(Clone, Debug, PartialEq)]
pub struct DecodePick {
    pub source: String,
    pub text: String,
}

fn decode_pick_id() -> egui::Id {
    egui::Id::new("auto_decoder_pick")
}

/// Give the Auto-Decoder something to decode (large text is cut to its first 64 KiB).
pub fn offer_to_decoder(ctx: &egui::Context, source: &str, text: &str) {
    let text = capped(text, crate::autodecode::MAX_INPUT);
    let same = ctx.data(|d| d.get_temp::<DecodePick>(decode_pick_id())).is_some_and(|p| p.text == text);
    if !same {
        ctx.data_mut(|d| d.insert_temp(decode_pick_id(), DecodePick { source: source.to_string(), text: text.to_string() }));
        // the Inspector was drawn before this pane: show the new input straight away
        ctx.request_repaint();
    }
}

/// Clear the Auto-Decoder's input when what's on screen changes. `slot` is what's being
/// tracked ("view": the tab and sub-tab; "message": the message the Inspector shows) and
/// `key` its current value; a change from the last frame's value clears the input. Text
/// still selected in the focused pane comes straight back (see `menu_for`), so an active
/// highlight survives.
pub fn decoder_context(ctx: &egui::Context, slot: &'static str, key: String) {
    let id = egui::Id::new("auto_decoder_context").with(slot);
    let changed = ctx.data(|d| d.get_temp::<String>(id)).is_none_or(|old| old != key);
    if changed {
        ctx.data_mut(|d| d.insert_temp(id, key));
        clear_decoder_pick(ctx);
    }
}

/// The Auto-Decoder's current input, if any.
pub fn decoder_pick(ctx: &egui::Context) -> Option<DecodePick> {
    ctx.data(|d| d.get_temp(decode_pick_id()))
}

/// The last key `decoder_context` saw for `slot`.
#[cfg(test)]
pub fn decoder_context_key(ctx: &egui::Context, slot: &'static str) -> Option<String> {
    ctx.data(|d| d.get_temp(egui::Id::new("auto_decoder_context").with(slot)))
}

pub fn clear_decoder_pick(ctx: &egui::Context) {
    ctx.data_mut(|d| d.remove::<DecodePick>(decode_pick_id()));
}

/// Default size of the monospace HTTP message editors.
pub const DEFAULT_FONT: f32 = 12.5;

/// Editor font size for this frame (Settings > Display > Editor font size).
pub fn set_font_size(ctx: &egui::Context, size: f32) {
    ctx.data_mut(|d| d.insert_temp(egui::Id::new("editor_font_size"), size));
}

fn font_size(ctx: &egui::Context) -> f32 {
    ctx.data(|d| d.get_temp(egui::Id::new("editor_font_size"))).unwrap_or(DEFAULT_FONT)
}

fn fmt(color: Color32) -> TextFormat {
    TextFormat { font_id: FontId::monospace(DEFAULT_FONT), color, ..Default::default() }
}

/// Colour one message. `positions` = draw §…§ segments as lozenges.
pub fn highlight(p: &Palette, text: &str, positions: bool) -> LayoutJob {
    let mut job = LayoutJob::default();
    let mut in_body = false;
    let mut inside = false;
    for (i, line) in text.split_inclusive('\n').enumerate() {
        let bare = line.trim_end_matches(['\n', '\r']);
        let nl = &line[bare.len()..];
        if i == 0 {
            push_params(&mut job, p, bare, p.ed_first_line, positions, &mut inside);
        } else if !in_body && bare.is_empty() {
            in_body = true;
        } else if !in_body {
            match bare.split_once(':') {
                Some((name, value)) => {
                    push_marked(&mut job, p, name, p.ed_header_name, positions, &mut inside);
                    push_marked(&mut job, p, ":", p.ed_header_name, positions, &mut inside);
                    let cookie = name.eq_ignore_ascii_case("cookie");
                    if cookie {
                        push_params(&mut job, p, value, p.ed_header_value, positions, &mut inside);
                    } else {
                        push_marked(&mut job, p, value, p.ed_header_value, positions, &mut inside);
                    }
                }
                None => push_marked(&mut job, p, bare, p.ed_text, positions, &mut inside),
            }
        } else {
            push_params(&mut job, p, bare, p.ed_text, positions, &mut inside);
        }
        if !nl.is_empty() {
            job.append(nl, 0.0, fmt(p.ed_text));
        }
    }
    if text.is_empty() {
        job.append("", 0.0, fmt(p.ed_text));
    }
    job
}

/// Colour `name=value` pairs (query string, cookie, body); other text in `base`.
fn push_params(job: &mut LayoutJob, p: &Palette, s: &str, base: Color32, positions: bool, inside: &mut bool) {
    // split into segments at separators; a segment "name=value" gets name/value colours
    let mut seg_text = String::new();
    let emit = |job: &mut LayoutJob, seg_text: &str, inside: &mut bool| {
        match seg_text.split_once('=') {
            Some((n, v)) if !n.is_empty() && !n.contains('/') => {
                push_marked(job, p, n, p.ed_param_name, positions, inside);
                push_marked(job, p, "=", base, positions, inside);
                push_marked(job, p, v, p.ed_param_value, positions, inside);
            }
            _ => push_marked(job, p, seg_text, base, positions, inside),
        }
    };
    for ch in s.chars() {
        if matches!(ch, '?' | '&' | ';' | ' ') {
            emit(job, &seg_text, inside);
            seg_text.clear();
            let mut tmp = [0u8; 4];
            push_marked(job, p, ch.encode_utf8(&mut tmp), base, positions, inside);
        } else {
            seg_text.push(ch);
        }
    }
    emit(job, &seg_text, inside);
}

/// Append text; §…§ ranges get the lozenge background when `positions` is on.
fn push_marked(job: &mut LayoutJob, p: &Palette, s: &str, col: Color32, positions: bool, inside: &mut bool) {
    if !positions {
        job.append(s, 0.0, fmt(col));
        return;
    }
    if !s.contains('§') {
        if !s.is_empty() {
            job.append(s, 0.0, seg(p, col, *inside));
        }
        return;
    }
    let mut buf = String::new();
    for ch in s.chars() {
        if ch == '§' {
            if !buf.is_empty() {
                job.append(&buf, 0.0, seg(p, col, *inside));
                buf.clear();
            }
            job.append("§", 0.0, TextFormat { background: p.ed_lozenge, ..fmt(p.accent) });
            *inside = !*inside;
        } else {
            buf.push(ch);
        }
    }
    if !buf.is_empty() {
        job.append(&buf, 0.0, seg(p, col, *inside));
    }
}

fn seg(p: &Palette, col: Color32, inside: bool) -> TextFormat {
    if inside {
        TextFormat { background: p.ed_lozenge, ..fmt(p.ed_param_value) }
    } else {
        fmt(col)
    }
}

/// Messages longer than this are shown cut to their first `DISPLAY_LIMIT` bytes (read-only)
/// until "Show full message" is pressed: laying out multi-megabyte text every frame would
/// freeze the window.
pub const DISPLAY_LIMIT: usize = 256 * 1024;

/// Settings > Proxy > Storage and limits: how much of a message is laid out before it is
/// shown cut short. Kept beside the editor font size and set from the same place once a frame.
const DISPLAY_LIMIT_KEY: &str = "display_limit_bytes";

pub fn set_display_limit(ctx: &egui::Context, bytes: usize) {
    ctx.data_mut(|d| d.insert_temp(egui::Id::new(DISPLAY_LIMIT_KEY), bytes));
}

/// The cut-off in force, which is the default until Settings says otherwise.
pub fn display_limit(ctx: &egui::Context) -> usize {
    ctx.data(|d| d.get_temp(egui::Id::new(DISPLAY_LIMIT_KEY))).unwrap_or(DISPLAY_LIMIT)
}

/// The start of `s`, at most `limit` bytes, ending on a character boundary.
pub fn capped(s: &str, limit: usize) -> &str {
    if s.len() <= limit {
        return s;
    }
    let mut end = limit;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// "12.3 MiB", "512 KiB", "900 bytes".
pub fn human_size(n: usize) -> String {
    match n {
        n if n >= 1 << 20 => format!("{:.1} MiB", n as f64 / (1u64 << 20) as f64),
        n if n >= 1 << 10 => format!("{} KiB", n >> 10),
        n => format!("{n} bytes"),
    }
}

enum Buffer<'a> {
    Edit(&'a mut String),
    View(&'a str),
}

/// Editable (or read-only) message with a line-number gutter. Returns the TextEdit output.
/// A message over `DISPLAY_LIMIT` is shown cut short and read-only, with a note and a
/// button to show (and edit) all of it.
pub fn message_editor(
    ui: &mut Ui,
    p: &Palette,
    id: &str,
    text: &mut String,
    editable: bool,
    positions: bool,
    min_height: f32,
) -> egui::text_edit::TextEditOutput {
    let buf = if editable { Buffer::Edit(text) } else { Buffer::View(text.as_str()) };
    show_message(ui, p, id, buf, positions, min_height)
}

pub use crate::viewer::MessageViewMode;

/// A read-only message view as drawn: the TextEdit output and the text it showed (the
/// Pretty or Hex rendering; None in Raw, where it's the message itself).
pub struct MessageView {
    pub out: egui::text_edit::TextEditOutput,
    shown: Option<String>,
}

impl MessageView {
    /// Text as currently rendered in this view (Pretty/Hex formatting, or `raw` in Raw mode).
    pub fn shown_text<'a>(&'a self, raw: &'a str) -> &'a str {
        self.shown.as_deref().unwrap_or(raw)
    }

    /// The right-click menu (see `message_menu`): selections come from what's shown, the
    /// whole message is always `raw`, the original.
    #[allow(dead_code)]
    pub fn menu(&self, raw: &str) -> Option<MenuPick> {
        self.menu_named(raw, "message")
    }

    /// `menu`, with the whole message called `noun` ("Send response to Comparer").
    #[allow(dead_code)]
    pub fn menu_named(&self, raw: &str, noun: &str) -> Option<MenuPick> {
        menu_for(&self.out, self.shown_text(raw), raw, noun)
    }
}

/// The view mode of the message view `id` (kept for the session, per view).
/// Settings > Display: which way a pane opens before anyone has switched it. Kept beside the
/// editor font size, and set once a frame from the same place.
const DEFAULT_VIEW_KEY: &str = "default_message_view";

pub fn set_default_view_mode(ctx: &egui::Context, mode: MessageViewMode) {
    ctx.data_mut(|d| d.insert_temp(egui::Id::new(DEFAULT_VIEW_KEY), mode));
}

/// How this pane is showing its message: whatever it was last switched to, and the setting's
/// default until it is switched. A pane that has been switched keeps its own choice, so
/// changing the default does not pull the pane someone is reading out from under them.
pub fn view_mode(ctx: &egui::Context, id: &str) -> MessageViewMode {
    if let Some(mode) = ctx.data(|d| d.get_temp::<MessageViewMode>(egui::Id::new(id).with("view_mode"))) {
        return mode;
    }
    ctx.data(|d| d.get_temp(egui::Id::new(DEFAULT_VIEW_KEY))).unwrap_or_default()
}

pub fn set_view_mode(ctx: &egui::Context, id: &str, mode: MessageViewMode) {
    ctx.data_mut(|d| d.insert_temp(egui::Id::new(id).with("view_mode"), mode));
}

/// The [ Raw | Pretty | Hex ] switch.
/// The bar over a message pane: the Raw / Pretty / Hex segmented control, how much message
/// there is, and a Copy that takes the whole of it.
///
/// The size and the Copy live here rather than in each of the dozen callers, so every message
/// pane in the app says the same things in the same place.
/// The view a pane actually draws, given the one the operator chose and whether this message
/// has a GraphQL document in it.
///
/// The choice is kept as the operator made it -- stepping onto a response, or onto a request
/// that is not an operation, must not forget that they had asked for GraphQL -- but a pane with
/// no document to show falls back to Pretty, and the buttons mark Pretty as the one in force so
/// the view that is on screen is the view that reads as selected.
fn effective_mode(stored: MessageViewMode, has_graphql: bool) -> MessageViewMode {
    match stored {
        MessageViewMode::GraphQl if !has_graphql => MessageViewMode::Pretty,
        other => other,
    }
}

fn mode_switch(ui: &mut Ui, p: &Palette, id: &str, text: &str) -> MessageViewMode {
    // offered only where it has something of its own to draw, so it is never a button that
    // changes nothing; cached so large messages are not re-parsed every frame
    let cap = display_limit(ui.ctx());
    let sample = capped(text, cap);
    let has_graphql = ui.ctx().memory_mut(|m| m.caches.cache::<GraphQlCache>().get((sample,))).is_some();
    let mut chosen = view_mode(ui.ctx(), id);
    let mut picked = false;
    let mode = effective_mode(chosen, has_graphql);
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        let modes: Vec<MessageViewMode> = MessageViewMode::ALL
            .into_iter()
            .filter(|m| *m != MessageViewMode::GraphQl || has_graphql)
            .collect();
        const PAD: f32 = 10.0;
        const SEG_H: f32 = crate::theme::TOOLBAR_H - 4.0;
        let widths: Vec<f32> = modes
            .iter()
            .map(|m| {
                ui.painter()
                    .layout_no_wrap(m.label().to_string(), FontId::proportional(crate::theme::FONT_CAPTION), p.text)
                    .size()
                    .x
                    + PAD * 2.0
            })
            .collect();
        let total: f32 = widths.iter().sum::<f32>() + 4.0;
        let (track, _) = ui.allocate_exact_size(egui::vec2(total.min(ui.available_width()), crate::theme::TOOLBAR_H), egui::Sense::hover());
        ui.painter().rect_filled(track, egui::CornerRadius::same(p.corner), p.bg_input);
        ui.painter().rect_stroke(
            track,
            egui::CornerRadius::same(p.corner),
            egui::Stroke::new(1.0_f32, p.border_subtle),
            egui::StrokeKind::Inside,
        );
        let mut x = track.left() + 2.0;
        for (i, m) in modes.iter().enumerate() {
            let is_sel = mode == *m;
            let seg = egui::Rect::from_min_size(egui::pos2(x, track.top() + 2.0), egui::vec2(widths[i], SEG_H));
            x += widths[i];
            let resp = ui.interact(seg, ui.id().with((id, "mode_seg", i)), egui::Sense::click());
            resp.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::Button, true, is_sel, m.label()));
            if is_sel {
                ui.painter().rect_filled(seg.shrink(0.5), egui::CornerRadius::same(p.corner), p.header);
                ui.painter().rect_stroke(
                    seg.shrink(0.5),
                    egui::CornerRadius::same(p.corner),
                    egui::Stroke::new(1.0_f32, p.accent),
                    egui::StrokeKind::Inside,
                );
            } else if resp.hovered() {
                ui.painter().rect_filled(seg.shrink(0.5), egui::CornerRadius::same(p.corner), p.hover);
            }
            let ink = if is_sel { p.strong } else { p.text };
            let galley = ui.painter().layout_no_wrap(m.label().to_string(), FontId::proportional(crate::theme::FONT_CAPTION), ink);
            ui.painter().galley(egui::Align2::CENTER_CENTER.anchor_size(seg.center(), galley.size()).min, galley, ink);
            let tip = match m {
                MessageViewMode::Raw => "The message as received",
                MessageViewMode::Pretty => "JSON re-indented and coloured; XML and HTML tags indented",
                MessageViewMode::Hex => "Every byte, 16 per row, with an ASCII column",
                MessageViewMode::GraphQl => "GraphQL operation document and variables",
            };
            if resp.on_hover_text(tip).clicked() {
                chosen = *m;
                picked = true;
            }
        }
        if text.is_empty() {
            return;
        }
        let room = ui.available_width();
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if room >= 48.0 {
                let copy = egui::Button::new(egui::RichText::new("Copy").size(crate::theme::FONT_CAPTION).color(p.text))
                    .fill(p.header)
                    .stroke(egui::Stroke::new(1.0_f32, p.border_subtle))
                    .corner_radius(egui::CornerRadius::same(p.corner))
                    .min_size(egui::vec2(0.0, crate::theme::TOOLBAR_H));
                if ui.add(copy).on_hover_text("Copy the whole message").clicked() {
                    ui.ctx().copy_text(text.to_string());
                }
            }
            // hide byte/line figure on narrow split panes so it never collides with the mode switch
            if room >= 150.0 {
                let lines = text.lines().count();
                ui.label(
                    egui::RichText::new(format!("{} B · {lines} ln", text.len()))
                        .size(crate::theme::FONT_CAPTION)
                        .monospace()
                        .color(p.disabled),
                )
                .on_hover_text("Bytes and lines in this message");
            }
        });
    });
    // only pin a per-pane override when the operator actually clicks a mode button, so
    // changing Settings > Display > Default message view takes effect for untouched panes
    if picked {
        set_view_mode(ui.ctx(), id, chosen);
    }
    effective_mode(chosen, has_graphql)
}

#[derive(Default)]
struct HexComputer;

impl egui::cache::ComputerMut<(&[u8],), String> for HexComputer {
    fn compute(&mut self, (bytes,): (&[u8],)) -> String {
        crate::viewer::hex_dump(bytes)
    }
}

/// Hex dump renderings, cached once per message rather than recomputed every frame.
type HexCache = egui::cache::FrameCache<String, HexComputer>;

#[derive(Default)]
struct PrettyComputer;

impl egui::cache::ComputerMut<(&str,), (String, crate::viewer::BodyKind)> for PrettyComputer {
    fn compute(&mut self, (s,): (&str,)) -> (String, crate::viewer::BodyKind) {
        crate::viewer::pretty_message(s)
    }
}

/// Pretty renderings, computed once per message rather than every frame.
type PrettyCache = egui::cache::FrameCache<(String, crate::viewer::BodyKind), PrettyComputer>;

#[derive(Default)]
struct GraphQlComputer;

impl egui::cache::ComputerMut<(&str,), Option<String>> for GraphQlComputer {
    fn compute(&mut self, (s,): (&str,)) -> Option<String> {
        crate::graphql::formatted(s)
    }
}

/// GraphQL renderings, on the same footing as the Pretty ones: worked out once per message
/// rather than once per frame, because a table of them is redrawn continuously.
type GraphQlCache = egui::cache::FrameCache<Option<String>, GraphQlComputer>;

/// "Large message" note with its "Show full message" button; true when the whole message
/// should be shown (it's under `limit`, or the button was pressed for this message).
fn large_note(ui: &mut Ui, p: &Palette, id: &str, full_len: usize, limit: usize) -> bool {
    // "show full" lasts for this message (by its length), so the next big one is cut again
    let full_key = egui::Id::new(id).with("show_full");
    if full_len <= limit || ui.ctx().data(|d| d.get_temp::<usize>(full_key)) == Some(full_len) {
        return true;
    }
    crate::theme::banner_frame(p).inner_margin(egui::Margin::symmetric(8, 4)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            ui.label(
                egui::RichText::new(format!(
                    "Showing first {} of {} (read-only).",
                    human_size(limit),
                    human_size(full_len)
                ))
                .size(crate::theme::FONT_CAPTION)
                .color(p.text),
            );
            if crate::theme::plain_button(ui, p, "Show full message", true)
                .on_hover_text("Lay out the whole message; this can make the window slow")
                .clicked()
            {
                ui.ctx().data_mut(|d| d.insert_temp(full_key, full_len));
            }
        });
    });
    false
}

/// Read-only message view of borrowed text (no copy is made to show it in Raw), with the
/// [ Raw | Pretty | Hex ] switch above it. Only the display changes: copying, sending and
/// forwarding always use `text` itself.
pub fn message_view(ui: &mut Ui, p: &Palette, id: &str, text: &str, min_height: f32) -> MessageView {
    message_view_bytes(ui, p, id, text, text.as_bytes(), min_height)
}

/// [`message_view`] of a recorded message: `text` is it decoded for Raw, Pretty and GraphQL,
/// and Hex shows `raw`, the bytes themselves, so a binary body is seen as it is rather than as
/// the replacement characters its text has in their place.
pub fn message_view_bytes(ui: &mut Ui, p: &Palette, id: &str, text: &str, raw: &[u8], min_height: f32) -> MessageView {
    let before = ui.cursor().top();
    let mode = mode_switch(ui, p, id, text);
    let min_height = (min_height - (ui.cursor().top() - before)).max(40.0);
    // each mode has its own text widget state (cursor positions don't carry over)
    let wid = format!("{id}:{}", mode.label());
    match mode {
        MessageViewMode::Raw => MessageView { out: show_message(ui, p, &wid, Buffer::View(text), false, min_height), shown: None },
        MessageViewMode::Pretty => {
            let cap = display_limit(ui.ctx());
            let note_top = ui.cursor().top();
            let full = large_note(ui, p, &wid, text.len(), cap);
            let min_height = (min_height - (ui.cursor().top() - note_top)).max(40.0);
            let src = if full { text } else { capped(text, cap) };
            let (pretty, kind) = ui.ctx().memory_mut(|m| m.caches.cache::<PrettyCache>().get((src,)));
            let out = show_text(ui, p, &wid, Buffer::View(&pretty), Style::Pretty(kind), min_height);
            MessageView { out, shown: Some(pretty) }
        }
        MessageViewMode::GraphQl => {
            // a message carrying no GraphQL has nothing of its own to show, so it falls back
            // to Pretty rather than leaving the pane blank
            let cap = display_limit(ui.ctx());
            let note_top = ui.cursor().top();
            let full = large_note(ui, p, &wid, text.len(), cap);
            let min_height = (min_height - (ui.cursor().top() - note_top)).max(40.0);
            let src = if full { text } else { capped(text, cap) };
            match ui.ctx().memory_mut(|m| m.caches.cache::<GraphQlCache>().get((src,))) {
                Some(doc) => {
                    let out = show_text(ui, p, &wid, Buffer::View(&doc), Style::Pretty(crate::viewer::BodyKind::GraphQl), min_height);
                    MessageView { out, shown: Some(doc) }
                }
                None => {
                    let (pretty, kind) = ui.ctx().memory_mut(|m| m.caches.cache::<PrettyCache>().get((src,)));
                    let out = show_text(ui, p, &wid, Buffer::View(&pretty), Style::Pretty(kind), min_height);
                    MessageView { out, shown: Some(pretty) }
                }
            }
        }
        MessageViewMode::Hex => {
            let note_top = ui.cursor().top();
            let full = large_note(ui, p, &wid, raw.len(), crate::viewer::HEX_LIMIT);
            let min_height = (min_height - (ui.cursor().top() - note_top)).max(40.0);
            let bytes = raw;
            let src = if full { bytes } else { &bytes[..crate::viewer::HEX_LIMIT.min(bytes.len())] };
            let dump = ui.ctx().memory_mut(|m| m.caches.cache::<HexCache>().get((src,)));
            let out = show_text(ui, p, &wid, Buffer::View(&dump), Style::Hex, min_height);
            MessageView { out, shown: Some(dump) }
        }
    }
}

fn show_message(ui: &mut Ui, p: &Palette, id: &str, buf: Buffer, positions: bool, min_height: f32) -> egui::text_edit::TextEditOutput {
    let full_len = match &buf { Buffer::Edit(t) => t.len(), Buffer::View(t) => t.len() };
    let cap = display_limit(ui.ctx());
    let note_top = ui.cursor().top();
    let buf = if large_note(ui, p, id, full_len, cap) {
        buf
    } else {
        // only the start is laid out, read-only; the text itself is untouched
        let all: &str = match buf { Buffer::Edit(t) => t.as_str(), Buffer::View(t) => t };
        Buffer::View(capped(all, cap))
    };
    let min_height = (min_height - (ui.cursor().top() - note_top)).max(40.0);
    show_text(ui, p, id, buf, Style::Http { positions }, min_height)
}

/// How `show_text` colours its text.
#[derive(Clone, Copy)]
enum Style {
    Http { positions: bool },
    Pretty(crate::viewer::BodyKind),
    Hex,
}

fn show_text(ui: &mut Ui, p: &Palette, id: &str, buf: Buffer, style: Style, min_height: f32) -> egui::text_edit::TextEditOutput {
    let pal = *p;
    let size = font_size(ui.ctx());
    let mut layouter = move |ui: &Ui, s: &str, wrap: f32| {
        let mut job = match style {
            Style::Http { positions } => highlight(&pal, s, positions),
            Style::Pretty(kind) => crate::viewer::pretty_job(&pal, s, kind, size),
            Style::Hex => crate::viewer::hex_job(&pal, s, size),
        };
        let _ = wrap;
        for section in &mut job.sections {
            section.format.font_id.size = size;
        }
        // Nothing wraps: a wrapped line breaks mid-token (a URL, a JWT, a one-line JSON body
        // comes apart) and pushes the rest of the message out of step with the line numbers
        // in the gutter. Lines wider than the pane are reached with the horizontal scrollbar.
        job.wrap.max_width = f32::INFINITY;
        ui.fonts(|f| f.layout_job(job))
    };
    let gutter = !matches!(style, Style::Hex); // the offsets are the hex view's line numbers
    let text_now: &str = match &buf { Buffer::Edit(t) => t.as_str(), Buffer::View(t) => t };
    let hex_width = if gutter {
        f32::INFINITY
    } else if text_now.is_empty() {
        ui.available_width().max(40.0)
    } else {
        let ch_w = ui.fonts(|f| f.glyph_width(&FontId::monospace(size), '0'));
        (ch_w * 80.0).max(ui.available_width())
    };
    let lines = text_now.lines().count().max(1) + usize::from(text_now.ends_with('\n'));
    let digits = lines.to_string().len().max(3);
    let mut out = None;
    let mut buf = buf;
    // the message's vertical scroll offset, reported each frame so the gutter can follow it
    let offset_id = egui::Id::new(id).with("gutter_follow");
    let min_height = min_height.max(32.0);
    crate::theme::input_frame(p).show(ui, |ui| {
        let inner_h = (min_height - 2.0).max(28.0);
        ui.set_min_height(inner_h);
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            // the gutter sits outside the message's scroll area, so the line numbers stay put
            // when it is scrolled sideways; it is scrolled vertically to match instead
            if gutter {
                let follow: f32 = ui.ctx().data(|d| d.get_temp(offset_id)).unwrap_or(0.0);
                let ch_w = ui.fonts(|f| f.glyph_width(&FontId::monospace(size), '0'));
                let gutter_w = ch_w * digits as f32 + 12.0;
                egui::Frame::new()
                    .fill(p.ed_gutter)
                    .inner_margin(egui::Margin { left: 6, right: 6, top: 3, bottom: 2 })
                    .show(ui, |ui| {
                        ui.set_width((gutter_w - 12.0).max(16.0));
                        egui::ScrollArea::vertical()
                            .id_salt((id, "gutter"))
                            .vertical_scroll_offset(follow)
                            .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysHidden)
                            .auto_shrink([false, false])
                            .max_height((inner_h - 5.0).max(16.0))
                            .show(ui, |ui| {
                                let nums: String = (1..=lines).map(|n| format!("{n:>digits$}\n")).collect();
                                ui.add(
                                    egui::Label::new(
                                        egui::RichText::new(nums.trim_end())
                                            .font(FontId::monospace(size))
                                            .color(p.ed_line_numbers),
                                    )
                                    .selectable(false),
                                );
                            });
                    });
                let (r, _) = ui.allocate_exact_size(egui::vec2(1.0, inner_h), egui::Sense::hover());
                ui.painter().rect_filled(r, 0.0, p.border_subtle);
            }
            // both axes scroll, and the area fills its box rather than shrinking to the text,
            // so a line wider than the pane gets a horizontal scrollbar instead of being cut
            // off at the edge. `max_height` keeps that box to the height the caller asked for.
            ui.spacing_mut().scroll.floating = false;
            let area = egui::ScrollArea::both().id_salt(id).auto_shrink([false, false]).max_height(inner_h).show(ui, |ui| {
                let row_h = ui.fonts(|f| f.row_height(&FontId::monospace(size))).max(1.0);
                let bar = ui.spacing().scroll.bar_width + ui.spacing().scroll.bar_inner_margin;
                let rows = ((inner_h - 6.0 - bar) / row_h).floor().max(1.0) as usize;
                let te = match &mut buf {
                    Buffer::Edit(t) => egui::TextEdit::multiline(*t),
                    Buffer::View(t) => egui::TextEdit::multiline(t),
                };
                out = Some(
                    te.id_salt(id)
                        .frame(false)
                        .margin(egui::Margin { left: 6, right: 6, top: 3, bottom: 2 })
                        .desired_width(hex_width)
                        .desired_rows(rows)
                        .font(FontId::monospace(size))
                        .layouter(&mut layouter)
                        .show(ui),
                );
            });
            let prev: f32 = ui.ctx().data(|d| d.get_temp(offset_id)).unwrap_or(0.0);
            if (area.state.offset.y - prev).abs() > 0.5 {
                ui.ctx().data_mut(|d| d.insert_temp(offset_id, area.state.offset.y));
                ui.ctx().request_repaint();
            }
        });
    });
    out.unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::assert_table;

    /// The GraphQL view shows the operation's document re-indented, not the escaped JSON
    /// string the request actually carries.
    #[test]
    fn the_graphql_view_shows_the_document_not_the_envelope() {
        let raw = "POST /graphql HTTP/1.1\nHost: shop.test\nContent-Type: application/json\n\n                   {\"query\":\"mutation Pay { pay }\"}";
        let ctx = egui::Context::default();
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(800.0, 600.0))),
            ..Default::default()
        };
        let mut shown = String::new();
        let _ = ctx.run(input, |ctx| {
            super::set_view_mode(ctx, "gql_test", super::MessageViewMode::GraphQl);
            egui::CentralPanel::default().show(ctx, |ui| {
                let view = super::message_view(ui, &crate::theme::DARK_WORKSTATION, "gql_test", raw, 300.0);
                shown = view.shown_text(raw).to_string();
            });
        });
        assert_eq!(shown, "mutation Pay {\n  pay\n}", "the view shows the document");
    }

    /// A recorded binary body shows its own bytes in Hex, not the UTF-8 of the replacement
    /// characters its text carries in their place.
    #[test]
    fn hex_shows_a_binary_message_as_its_bytes() {
        let raw: &[u8] = &[b'H', b'I', b'\n', b'\n', 0x89, 0xff, 0x00];
        let text = String::from_utf8_lossy(raw).into_owned();
        let ctx = egui::Context::default();
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(800.0, 600.0))),
            ..Default::default()
        };
        let mut shown = String::new();
        let _ = ctx.run(input, |ctx| {
            super::set_view_mode(ctx, "hex_test", super::MessageViewMode::Hex);
            egui::CentralPanel::default().show(ctx, |ui| {
                let view = super::message_view_bytes(ui, &crate::theme::DARK_WORKSTATION, "hex_test", &text, raw, 300.0);
                shown = view.shown_text(&text).to_string();
            });
        });
        assert_eq!(shown, crate::viewer::hex_dump(raw), "the dump is of the bytes");
        assert!(shown.contains("89 ff 00") || shown.contains("89 FF 00"), "{shown}");
        assert!(!shown.to_ascii_lowercase().contains("ef bf bd"), "no replacement characters: {shown}");
    }

    /// Lay out one message in a pane far narrower than it, and count the rows the editor
    /// produced. Wrapping would turn a long line into many rows (and put the text out of step
    /// with the line numbers in the gutter); not wrapping keeps one row per line, and the
    /// overflow is reached with the horizontal scrollbar instead.
    fn rows_laid_out(text: &str) -> usize {
        let ctx = egui::Context::default();
        let mut rows = 0;
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(300.0, 400.0))),
            ..Default::default()
        };
        let _ = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                let mut buf = text.to_string();
                let out = super::message_editor(ui, &crate::theme::DARK_WORKSTATION, "wrap_test", &mut buf, true, false, 200.0);
                rows = out.galley.rows.len();
            });
        });
        rows
    }

    #[test]
    fn long_lines_scroll_sideways_rather_than_wrapping() {
        let long_path = format!("GET /api/v1/inventory?cursor={} HTTP/1.1", "x".repeat(400));
        let jwt_header = format!("GET / HTTP/1.1\nAuthorization: Bearer {}\nConnection: close", "e".repeat(300));
        let one_line_json = format!("{{\"items\":[{}]}}", "\"abcdefghij\",".repeat(60));
        let cases: [(&str, &str); 5] = [
            ("a request line far wider than the pane", &long_path),
            ("a long token between short headers", &jwt_header),
            ("a one-line JSON payload", &one_line_json),
            ("lines that already fit", "GET / HTTP/1.1\nHost: a.test"),
            ("a single short line", "GET / HTTP/1.1"),
        ];
        assert_table!(cases, |i, (what, text)| {
            let lines = text.lines().count();
            assert_eq!(rows_laid_out(text), lines, "case {i} ({what}): one row per line, whatever its width");
        });
    }

    #[test]
    fn display_cap_cuts_on_a_char_boundary() {
        assert_eq!(super::capped("short", 10), "short");
        assert_eq!(super::capped("abcdef", 3), "abc");
        // "é" is two bytes: a cut in its middle steps back before it
        assert_eq!(super::capped("aé", 2), "a");
        let big = "x".repeat(super::DISPLAY_LIMIT + 100);
        assert_eq!(super::capped(&big, super::DISPLAY_LIMIT).len(), super::DISPLAY_LIMIT);
        assert_eq!(super::human_size(900), "900 bytes");
        assert_eq!(super::human_size(256 * 1024), "256 KiB");
        assert_eq!(super::human_size(12 * 1024 * 1024 + 300 * 1024), "12.3 MiB");
    }

    /// The GraphQL view is offered only by a message that has a GraphQL document to show, and
    /// never stands selected over a pane it is doing nothing to.
    ///
    /// It used to be offered on every pane. On a response it drew exactly what Pretty drew --
    /// pixel for pixel -- while sitting there highlighted as though it were a view of its own,
    /// and the same went for any request that was not a GraphQL operation.
    #[test]
    fn the_graphql_view_is_offered_only_where_it_shows_something() {
        let query = "POST /graphql HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"query\":\"{ users { id } }\"}";
        let response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"data\":{\"users\":[{\"id\":1}]}}";
        let plain = "GET /item?id=1 HTTP/1.1\r\nHost: a.test\r\n\r\n";

        assert!(crate::graphql::formatted(query).is_some(), "a GraphQL request has a document");
        assert!(crate::graphql::formatted(response).is_none(), "a GraphQL response does not");
        assert!(crate::graphql::formatted(plain).is_none(), "nor does an ordinary request");

        // what the pane draws, and what the buttons show as chosen
        let cases = [
            ("chosen and available", MessageViewMode::GraphQl, true, MessageViewMode::GraphQl),
            ("chosen but nothing to show", MessageViewMode::GraphQl, false, MessageViewMode::Pretty),
            ("raw is unaffected", MessageViewMode::Raw, false, MessageViewMode::Raw),
            ("hex is unaffected", MessageViewMode::Hex, true, MessageViewMode::Hex),
        ];
        assert_table!(cases, |(name, stored, has_graphql, expected)| {
            assert_eq!(effective_mode(stored, has_graphql), expected, "{name}");
        });
    }
}
