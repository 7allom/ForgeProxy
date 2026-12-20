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

/// A transformation of the selected text that an editable message offers in its right-click
/// menu: the selection is replaced by what it becomes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Convert {
    UrlEncodeKey,
    UrlEncodeAll,
    UrlDecode,
    Base64Encode,
    Base64Decode,
    HtmlEncode,
    HtmlDecode,
}

impl Convert {
    pub const ALL: [Convert; 7] = [
        Convert::UrlEncodeKey,
        Convert::UrlEncodeAll,
        Convert::UrlDecode,
        Convert::Base64Encode,
        Convert::Base64Decode,
        Convert::HtmlEncode,
        Convert::HtmlDecode,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Convert::UrlEncodeKey => "URL-encode key characters",
            Convert::UrlEncodeAll => "URL-encode all characters",
            Convert::UrlDecode => "URL-decode",
            Convert::Base64Encode => "Base64-encode",
            Convert::Base64Decode => "Base64-decode",
            Convert::HtmlEncode => "HTML-encode",
            Convert::HtmlDecode => "HTML-decode",
        }
    }

    /// What `text` becomes, or `None` when it can't be turned into text that way (Base64 that
    /// decodes to bytes which are not UTF-8: replacing the selection with them would lose them).
    pub fn apply(self, text: &str) -> Option<String> {
        use crate::codec;
        Some(match self {
            Convert::UrlEncodeKey => codec::url_encode(text, false),
            Convert::UrlEncodeAll => codec::url_encode(text, true),
            Convert::UrlDecode => codec::url_decode(text),
            Convert::Base64Encode => codec::base64_encode(text.as_bytes(), false, true),
            Convert::Base64Decode => String::from_utf8(codec::base64_decode(text)).ok()?,
            Convert::HtmlEncode => codec::html_encode(text, codec::HtmlMode::Standard),
            Convert::HtmlDecode => codec::html_decode(text),
        })
    }
}

/// A conversion picked in an editable message's menu, for the characters `range` (by char
/// index) of the text it was picked on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conversion {
    pub convert: Convert,
    pub range: std::ops::Range<usize>,
}

impl Conversion {
    /// Replace the range in `text` with what it converts to. Returns whether `text` changed: a
    /// range that no longer fits it (the text changed meanwhile), or a conversion that can't
    /// be made, leaves it alone.
    pub fn apply_to(&self, text: &mut String) -> bool {
        let byte = |chars: usize| text.char_indices().nth(chars).map(|(b, _)| b).or((chars == text.chars().count()).then_some(text.len()));
        let (Some(a), Some(b)) = (byte(self.range.start), byte(self.range.end)) else { return false };
        if a >= b {
            return false;
        }
        match self.convert.apply(&text[a..b]) {
            Some(new) if new != text[a..b] => {
                text.replace_range(a..b, &new);
                true
            }
            _ => false,
        }
    }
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
/// still selected in the focused pane comes straight back (see `prepare_context_menu`), so an active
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
pub use crate::rules::DEFAULT_EDITOR_FONT as DEFAULT_FONT;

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
    let mut offset = 0usize;
    for (i, line) in text.split_inclusive('\n').enumerate() {
        let bare = line.trim_end_matches(['\n', '\r']);
        let nl = &line[bare.len()..];
        if i == 0 {
            highlight_first_line(&mut job, p, bare, positions, &mut inside);
        } else if !in_body && bare.is_empty() {
            in_body = true;
            if !nl.is_empty() {
                job.append(nl, 0.0, fmt(p.ed_text));
            }
            offset += line.len();
            if !positions && offset < text.len() {
                let body = &text[offset..];
                if crate::viewer::highlight_raw_body(&mut job, p, body, DEFAULT_FONT) {
                    return job;
                }
            }
            continue;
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
        offset += line.len();
    }
    if text.is_empty() {
        job.append("", 0.0, fmt(p.ed_text));
    }
    job
}

/// Colour the request or status line with semantic method / status-code hues.
fn highlight_first_line(job: &mut LayoutJob, p: &Palette, bare: &str, positions: bool, inside: &mut bool) {
    // Response line: "HTTP/1.1 200 OK" or version-less "200 OK"
    if bare.starts_with("HTTP/") {
        if let Some((ver, rest)) = bare.split_once(' ') {
            push_marked(job, p, ver, p.ed_first_line, positions, inside);
            push_marked(job, p, " ", p.ed_first_line, positions, inside);
            let (code, has_space, tail) = match rest.split_once(' ') {
                Some((c, t)) => (c, true, t),
                None => (rest, false, ""),
            };
            if code.len() == 3 && code.bytes().all(|b| b.is_ascii_digit()) {
                let col = crate::ui_core::status_color(p, code);
                push_marked(job, p, code, col, positions, inside);
                if has_space {
                    push_marked(job, p, " ", p.ed_first_line, positions, inside);
                    if !tail.is_empty() {
                        push_marked(job, p, tail, p.ed_first_line, positions, inside);
                    }
                }
                return;
            }
            push_marked(job, p, rest, p.ed_first_line, positions, inside);
            return;
        }
    }
    // Request line: "METHOD /path?a=1 HTTP/1.1"
    if let Some((method, rest)) = bare.split_once(' ') {
        if !method.is_empty() && method.len() <= 10 && method.bytes().all(|b| b.is_ascii_uppercase()) {
            let mcol = match method {
                "GET" | "HEAD" | "OPTIONS" => p.get,
                "POST" | "PUT" | "PATCH" => p.post,
                "DELETE" => p.error,
                _ => p.other_method,
            };
            push_marked(job, p, method, mcol, positions, inside);
            push_marked(job, p, " ", p.ed_first_line, positions, inside);
            push_params(job, p, rest, p.ed_first_line, positions, inside);
            return;
        }
    }
    push_params(job, p, bare, p.ed_first_line, positions, inside);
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

pub use crate::codec::capped;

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

/// Compact `CONTROL_H` action bar (`Find`, `Wrap`, `Copy`) for editable request panes so
/// they share the same header height and line-1 alignment as [`message_view`].
pub fn editor_action_bar(ui: &mut Ui, p: &Palette, id: &str, text: &str) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        ui.set_min_height(crate::theme::CONTROL_H);
        let mut st: FindState = ui.ctx().data(|d| d.get_temp(find_state_id(id))).unwrap_or_default();
        if crate::theme::pill(ui, p, "Find", st.open)
            .on_hover_text("Find in request")
            .clicked()
        {
            st.open = !st.open;
            if st.open {
                st.focus_field = true;
                st.reveal = true;
            }
            ui.ctx().data_mut(|d| d.insert_temp(find_state_id(id), st));
        }
        let wrap = wrap_enabled(ui.ctx(), id);
        if crate::theme::pill(ui, p, "Wrap", wrap)
            .on_hover_text("Toggle soft line wrapping")
            .clicked()
        {
            set_wrap_enabled(ui.ctx(), id, !wrap);
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if crate::theme::compact_button(ui, p, "Copy", !text.is_empty())
                .on_hover_text("Copy raw request")
                .clicked()
            {
                ui.ctx().copy_text(text.to_owned());
                crate::theme::push_toast(ui.ctx(), crate::theme::NoticeKind::Success, "Copied request");
            }
        });
    });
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
    shown: Option<std::sync::Arc<String>>,
}

impl MessageView {
    /// Text as currently rendered in this view (Pretty/Hex formatting, or `raw` in Raw mode).
    pub fn shown_text<'a>(&'a self, raw: &'a str) -> &'a str {
        self.shown.as_deref().map(String::as_str).unwrap_or(raw)
    }
}

/// Fast hash of the syntax/editor colors in `Palette`, used to key cached `LayoutJob`/`Galley`
/// entries so Dark <-> Light theme switches invalidate immediately.
pub fn palette_syntax_hash(p: &Palette) -> u64 {
    egui::util::hash([
        p.panel,
        p.text,
        p.disabled,
        p.accent,
        p.ed_text,
        p.ed_first_line,
        p.ed_header_name,
        p.ed_header_value,
        p.ed_param_name,
        p.ed_param_value,
        p.syn_key,
        p.syn_string,
        p.syn_number,
        p.syn_literal,
        p.ed_lozenge,
        p.find_match,
        p.find_current,
        p.jwt_header,
        p.jwt_payload,
        p.jwt_sig,
    ])
}

/// Fast byte-scan equivalent of `text.lines().count()`.
#[inline]
fn fast_line_count(text: &str) -> usize {
    if text.is_empty() {
        return 0;
    }
    let newlines = text.as_bytes().iter().filter(|&&b| b == b'\n').count();
    newlines + usize::from(!text.ends_with('\n'))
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

pub fn has_view_mode(ctx: &egui::Context, id: &str) -> bool {
    ctx.data(|d| d.get_temp::<MessageViewMode>(egui::Id::new(id).with("view_mode")).is_some())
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
        let labels: Vec<&str> = modes.iter().map(|m| m.label()).collect();
        let cur_idx = modes.iter().position(|&m| m == mode).unwrap_or(0) as u8;
        let mut sel_idx = cur_idx;
        crate::theme::segmented(ui, p, &labels, &mut sel_idx);
        if sel_idx != cur_idx {
            if let Some(&m) = modes.get(sel_idx as usize) {
                chosen = m;
                picked = true;
            }
        }
        if text.is_empty() {
            return;
        }
        let room = ui.available_width();
        let show_copy = room >= 54.0;
        let show_wrap = mode != MessageViewMode::Hex && room >= 110.0;
        let show_find = room >= 158.0;
        let show_stats = room >= 250.0;
        let any_hidden = !show_copy || !show_find || (mode != MessageViewMode::Hex && !show_wrap);
        let (_, body) = crate::actions::split_head_body(text);
        let is_request = looks_like_request(text);
        let copy_id = ui.id().with(("msg_copy", id));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if any_hidden {
                crate::theme::menu_button_aligned(
                    ui,
                    p,
                    (id, "msg_overflow"),
                    "…",
                    crate::theme::PopupEdge::Right,
                    |ui| {
                        if !show_find && crate::theme::menu_item(ui, p, "Find in message", None).clicked() {
                            let mut st: FindState = ui.ctx().data(|d| d.get_temp(find_state_id(id))).unwrap_or_default();
                            st.open = true;
                            st.focus_field = true;
                            st.reveal = true;
                            ui.ctx().data_mut(|d| d.insert_temp(find_state_id(id), st));
                            crate::theme::close_bar_popup(ui);
                        }
                        if mode != MessageViewMode::Hex && !show_wrap {
                            let mut wrapped = wrap_enabled(ui.ctx(), id);
                            let wrap_lbl = if wrapped { "Disable word wrap" } else { "Enable word wrap" };
                            if crate::theme::menu_item(ui, p, wrap_lbl, None).clicked() {
                                wrapped = !wrapped;
                                set_wrap_enabled(ui.ctx(), id, wrapped);
                                crate::theme::close_bar_popup(ui);
                            }
                        }
                        if !show_copy {
                            if crate::theme::menu_item(ui, p, "Copy message", None).clicked() {
                                ui.ctx().copy_text(text.to_string());
                                crate::theme::mark_copied(ui.ctx(), copy_id);
                                crate::theme::push_toast(ui.ctx(), crate::theme::NoticeKind::Success, "Copied message");
                                crate::theme::close_bar_popup(ui);
                            }
                            if !body.is_empty() && crate::theme::menu_item(ui, p, "Copy body", None).clicked() {
                                ui.ctx().copy_text(body.to_string());
                                crate::theme::mark_copied(ui.ctx(), copy_id);
                                crate::theme::push_toast(ui.ctx(), crate::theme::NoticeKind::Success, "Copied body");
                                crate::theme::close_bar_popup(ui);
                            }
                            if is_request && crate::theme::menu_item(ui, p, "Copy as cURL", None).clicked() {
                                let origin = infer_origin_from_raw(text);
                                let curl = crate::export::to_curl(text, &origin);
                                ui.ctx().copy_text(curl);
                                crate::theme::mark_copied(ui.ctx(), copy_id);
                                crate::theme::push_toast(ui.ctx(), crate::theme::NoticeKind::Success, "Copied as cURL");
                                crate::theme::close_bar_popup(ui);
                            }
                        }
                    },
                )
                .on_hover_text("More message actions");
            }
            if show_copy {
                let copied = crate::theme::copy_feedback_active(ui.ctx(), copy_id);
                let label = if copied { "Copied" } else { "Copy" };
                crate::theme::menu_button_aligned(
                    ui,
                    p,
                    (id, "msg_copy_menu"),
                    label,
                    crate::theme::PopupEdge::Right,
                    |ui| {
                        if crate::theme::menu_item(ui, p, "Copy message", None).clicked() {
                            ui.ctx().copy_text(text.to_string());
                            crate::theme::mark_copied(ui.ctx(), copy_id);
                            crate::theme::push_toast(ui.ctx(), crate::theme::NoticeKind::Success, "Copied message");
                            crate::theme::close_bar_popup(ui);
                        }
                        if !body.is_empty() && crate::theme::menu_item(ui, p, "Copy body", None).clicked() {
                            ui.ctx().copy_text(body.to_string());
                            crate::theme::mark_copied(ui.ctx(), copy_id);
                            crate::theme::push_toast(ui.ctx(), crate::theme::NoticeKind::Success, "Copied body");
                            crate::theme::close_bar_popup(ui);
                        }
                        if is_request && crate::theme::menu_item(ui, p, "Copy as cURL", None).clicked() {
                            let origin = infer_origin_from_raw(text);
                            let curl = crate::export::to_curl(text, &origin);
                            ui.ctx().copy_text(curl);
                            crate::theme::mark_copied(ui.ctx(), copy_id);
                            crate::theme::push_toast(ui.ctx(), crate::theme::NoticeKind::Success, "Copied as cURL");
                            crate::theme::close_bar_popup(ui);
                        }
                    },
                )
                .on_hover_text("Copy message, body, or cURL");
            }
            if show_wrap {
                let mut wrapped = wrap_enabled(ui.ctx(), id);
                if crate::theme::pill(ui, p, "Wrap", wrapped)
                    .on_hover_text("Toggle soft line wrapping for this pane")
                    .clicked()
                {
                    wrapped = !wrapped;
                    set_wrap_enabled(ui.ctx(), id, wrapped);
                }
            }
            if show_find {
                let find_open = ui
                    .ctx()
                    .data(|d| d.get_temp::<FindState>(find_state_id(id)))
                    .is_some_and(|f| f.open);
                if crate::theme::pill(ui, p, "Find", find_open)
                    .on_hover_text("Search in this message")
                    .clicked()
                {
                    let mut st: FindState = ui.ctx().data(|d| d.get_temp(find_state_id(id))).unwrap_or_default();
                    st.open = !st.open;
                    if st.open {
                        st.focus_field = true;
                        st.reveal = true;
                    }
                    ui.ctx().data_mut(|d| d.insert_temp(find_state_id(id), st));
                }
            }
            // hide byte/line figure on narrow split panes so it never collides with the mode switch
            if show_stats {
                let lines = fast_line_count(text);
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

/// Strip any per-mode suffix (`:Raw`, `:Pretty`, `:Hex`, `:GraphQL`) so Find and Wrap state
/// stay shared between `mode_switch` (base id) and `show_text` (mode-suffixed widget id).
fn pane_base_id(pane: &str) -> &str {
    pane.strip_suffix(":Raw")
        .or_else(|| pane.strip_suffix(":Pretty"))
        .or_else(|| pane.strip_suffix(":Hex"))
        .or_else(|| pane.strip_suffix(":GraphQL"))
        .unwrap_or(pane)
}

fn wrap_id(pane: &str) -> egui::Id {
    egui::Id::new(("message_wrap", pane_base_id(pane)))
}

fn wrap_enabled(ctx: &egui::Context, pane: &str) -> bool {
    ctx.data(|d| d.get_temp::<bool>(wrap_id(pane))).unwrap_or(false)
}

fn set_wrap_enabled(ctx: &egui::Context, pane: &str, on: bool) {
    ctx.data_mut(|d| d.insert_temp(wrap_id(pane), on));
}

fn looks_like_request(raw: &str) -> bool {
    let first = raw.lines().next().unwrap_or("");
    let Some((method, rest)) = first.split_once(' ') else { return false };
    let rest = rest.trim();
    !method.is_empty()
        && method.len() <= 10
        && method.bytes().all(|b| b.is_ascii_uppercase())
        && !method.starts_with("HTTP")
        && (rest.starts_with('/')
            || rest.starts_with('*')
            || rest.starts_with("http://")
            || rest.starts_with("https://")
            || rest.contains("HTTP/"))
}

fn infer_origin_from_raw(raw: &str) -> String {
    let host = raw
        .lines()
        .skip(1)
        .take_while(|l| !l.trim().is_empty())
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            let v = v.trim();
            (k.trim().eq_ignore_ascii_case("host") && !v.is_empty()).then(|| v.to_string())
        })
        .unwrap_or_else(|| "localhost".to_string());
    let lower = host.to_ascii_lowercase();
    let (hostname, port) = if let Some(rest) = lower.strip_prefix('[') {
        match rest.split_once(']') {
            Some((h, p)) => (h, p.strip_prefix(':')),
            None => (lower.as_str(), None),
        }
    } else {
        match lower.rsplit_once(':') {
            Some((h, p)) if p.bytes().all(|b| b.is_ascii_digit()) => (h, Some(p)),
            _ => (lower.as_str(), None),
        }
    };
    let is_local = hostname == "localhost"
        || hostname == "::1"
        || hostname.parse::<std::net::Ipv4Addr>().is_ok_and(|ip| ip.is_loopback());
    let scheme = if is_local || port == Some("80") { "http" } else { "https" };
    format!("{scheme}://{host}")
}

#[derive(Default)]
struct LineNumComputer;

impl egui::util::cache::ComputerMut<(usize, usize), std::sync::Arc<String>> for LineNumComputer {
    fn compute(&mut self, (lines, digits): (usize, usize)) -> std::sync::Arc<String> {
        let mut s = String::with_capacity(lines.saturating_mul(digits + 1));
        for n in 1..=lines {
            use std::fmt::Write;
            if n > 1 {
                s.push('\n');
            }
            let _ = write!(&mut s, "{n:>digits$}");
        }
        std::sync::Arc::new(s)
    }
}

type LineNumCache = egui::util::cache::FrameCache<std::sync::Arc<String>, LineNumComputer>;

#[derive(Default)]
struct HexComputer;

impl egui::cache::ComputerMut<(&[u8],), std::sync::Arc<String>> for HexComputer {
    fn compute(&mut self, (bytes,): (&[u8],)) -> std::sync::Arc<String> {
        std::sync::Arc::new(crate::viewer::hex_dump(bytes))
    }
}

/// Hex dump renderings, cached once per message rather than recomputed every frame.
type HexCache = egui::cache::FrameCache<std::sync::Arc<String>, HexComputer>;

#[derive(Default)]
struct PrettyComputer;

impl egui::cache::ComputerMut<(&str,), (std::sync::Arc<String>, crate::viewer::BodyKind)> for PrettyComputer {
    fn compute(&mut self, (s,): (&str,)) -> (std::sync::Arc<String>, crate::viewer::BodyKind) {
        let (pretty, kind) = crate::viewer::pretty_message(s);
        (std::sync::Arc::new(pretty), kind)
    }
}

/// Pretty renderings, computed once per message rather than every frame.
type PrettyCache = egui::cache::FrameCache<(std::sync::Arc<String>, crate::viewer::BodyKind), PrettyComputer>;

#[derive(Default)]
struct GraphQlComputer;

impl egui::cache::ComputerMut<(&str,), Option<std::sync::Arc<String>>> for GraphQlComputer {
    fn compute(&mut self, (s,): (&str,)) -> Option<std::sync::Arc<String>> {
        crate::graphql::formatted(s).map(std::sync::Arc::new)
    }
}

/// GraphQL renderings, on the same footing as the Pretty ones: worked out once per message
/// rather than once per frame, because a table of them is redrawn continuously.
type GraphQlCache = egui::cache::FrameCache<Option<std::sync::Arc<String>>, GraphQlComputer>;

#[derive(Default)]
struct FindMatchesComputer;

impl egui::cache::ComputerMut<(&str, &str, bool, bool), (std::sync::Arc<Vec<std::ops::Range<usize>>>, Option<String>)>
    for FindMatchesComputer
{
    fn compute(&mut self, (text, query, case_sensitive, use_regex): (&str, &str, bool, bool)) -> (std::sync::Arc<Vec<std::ops::Range<usize>>>, Option<String>) {
        let (matches, err) = find_matches_with(text, query, case_sensitive, use_regex);
        (std::sync::Arc::new(matches), err)
    }
}

/// Cached find-in-message matches so leaving the Find bar open does not re-scan every frame.
type FindMatchesCache =
    egui::cache::FrameCache<(std::sync::Arc<Vec<std::ops::Range<usize>>>, Option<String>), FindMatchesComputer>;

/// Per-pane cached laid-out `Galley`, avoiding syntax highlighting and glyph shaping on steady frames.
#[derive(Clone)]
struct CachedGalley {
    key: GalleyCacheKey,
    galley: std::sync::Arc<egui::Galley>,
    rebuilds: u64,
}

#[derive(Clone, PartialEq, Eq)]
struct GalleyCacheKey {
    text_len: usize,
    text_hash: u64,
    style: u8,
    palette_hash: u64,
    font_size_bits: u32,
    wrap_width_bits: u32,
    ppp_bits: u32,
    find_key: Option<(u64, usize, bool, bool)>,
}

/// Generic per-widget cached `Galley` helper for syntax-highlighted text editors (Rhai, JWT, JSON).
pub fn cached_highlighted_galley(
    ui: &Ui,
    cache_salt: impl std::hash::Hash,
    s: &str,
    palette_hash: u64,
    font_size: f32,
    wrap_width: f32,
    build: impl FnOnce() -> egui::text::LayoutJob,
) -> std::sync::Arc<egui::Galley> {
    let cache_id = egui::Id::new(("highlighted_galley", cache_salt));
    let key = GalleyCacheKey {
        text_len: s.len(),
        text_hash: egui::util::hash(s),
        style: 0,
        palette_hash,
        font_size_bits: font_size.to_bits(),
        wrap_width_bits: wrap_width.to_bits(),
        ppp_bits: ui.ctx().pixels_per_point().to_bits(),
        find_key: None,
    };
    if let Some(entry) = ui.ctx().data(|d| d.get_temp::<CachedGalley>(cache_id)) {
        if entry.key == key {
            return entry.galley;
        }
    }
    let mut job = build();
    job.wrap.max_width = wrap_width;
    let galley = ui.fonts(|f| f.layout_job(job));
    let prev_rebuilds = ui
        .ctx()
        .data(|d| d.get_temp::<CachedGalley>(cache_id))
        .map_or(0, |e| e.rebuilds);
    ui.ctx().data_mut(|d| {
        d.insert_temp(
            cache_id,
            CachedGalley {
                key,
                galley: std::sync::Arc::clone(&galley),
                rebuilds: prev_rebuilds.saturating_add(1),
            },
        );
    });
    galley
}

#[cfg(test)]
pub(crate) fn editor_galley_rebuilds(ctx: &egui::Context, pane_id: &str) -> u64 {
    let cache_id = egui::Id::new(("editor_galley", pane_id));
    ctx.data(|d| d.get_temp::<CachedGalley>(cache_id))
        .map_or(0, |e| e.rebuilds)
}

#[cfg(test)]
pub(crate) fn highlighted_galley_rebuilds(ctx: &egui::Context, cache_salt: impl std::hash::Hash) -> u64 {
    let cache_id = egui::Id::new(("highlighted_galley", cache_salt));
    ctx.data(|d| d.get_temp::<CachedGalley>(cache_id))
        .map_or(0, |e| e.rebuilds)
}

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

// ---- find in a message ----------------------------------------------------------------
//
// Every message pane -- a read-only view in any mode, or an editor -- can search the text it
// shows: a bar above the pane with the search, how many matches and which one is current,
// and previous/next. All matches are marked; the current one is selected and scrolled to.

/// Most matches marked in one message: past this the count says "10000+" and only these are
/// marked, which bounds the work a one-letter search of a large body costs each frame.
const MAX_MATCHES: usize = 10_000;

/// One pane's find bar.
#[derive(Clone, Default)]
struct FindState {
    open: bool,
    query: String,
    replace: String,
    case_sensitive: bool,
    use_regex: bool,
    /// Which match is current (an index into the matches).
    current: usize,
    /// Put the keyboard in the search field on the next frame (the bar was just opened).
    focus_field: bool,
    /// Select the current match and scroll it into view on the next frame.
    reveal: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReplaceAction {
    One,
    All,
}

fn find_state_id(pane: &str) -> egui::Id {
    egui::Id::new(("message_find", pane_base_id(pane)))
}

/// The pane a find was asked for (its text widget's id), until that pane takes it.
fn find_request_id() -> egui::Id {
    egui::Id::new("message_find_request")
}

/// The text widget's id of the pane named `pane`, as it was last drawn.
fn find_widget_id(pane: &str) -> egui::Id {
    egui::Id::new(("message_find_widget", pane))
}

/// The pane last focused, last under the pointer, and last drawn (their text widgets' ids).
fn active_pane_ids() -> (egui::Id, egui::Id, egui::Id) {
    (
        egui::Id::new("message_find_focused"),
        egui::Id::new("message_find_hovered"),
        egui::Id::new("message_find_last_drawn"),
    )
}

/// Open the find bar of the pane whose text widget is `widget` (from a right-click menu).
pub fn request_find(ctx: &egui::Context, widget: egui::Id) {
    ctx.data_mut(|d| d.insert_temp(find_request_id(), widget));
    ctx.request_repaint();
}

/// The "Find in message" shortcut: the pane being typed in, else the one under the pointer,
/// else the primary visible message pane drawn in the current/previous pass.
pub fn request_find_in_active_pane(ctx: &egui::Context) {
    let (focused, hovered, last_drawn) = active_pane_ids();
    let pass = ctx.cumulative_pass_nr();
    let fresh = |key: egui::Id| -> Option<egui::Id> {
        ctx.data(|d| d.get_temp::<(egui::Id, u64)>(key))
            .filter(|(_, seen)| pass.saturating_sub(*seen) <= 2)
            .map(|(id, _)| id)
    };
    let target = ctx.memory(|m| m.focused()).and_then(|f| {
        let last: Option<egui::Id> = ctx.data(|d| d.get_temp(focused));
        last.filter(|id| *id == f)
    });
    if let Some(widget) = target.or_else(|| fresh(hovered)).or_else(|| fresh(last_drawn)) {
        request_find(ctx, widget);
    }
}

/// Where `query` occurs in `text`, ignoring the case of ASCII letters, as byte ranges that
/// don't overlap, at most [`MAX_MATCHES`] of them. Empty for an empty query.
pub fn find_matches(text: &str, query: &str) -> Vec<std::ops::Range<usize>> {
    find_matches_with(text, query, false, false).0
}

/// Find matches in `text` with optional case sensitivity and regular expressions.
/// Returns `(ranges, regex_error)`.
pub fn find_matches_with(
    text: &str,
    query: &str,
    case_sensitive: bool,
    use_regex: bool,
) -> (Vec<std::ops::Range<usize>>, Option<String>) {
    let mut out = Vec::new();
    if query.is_empty() {
        return (out, None);
    }
    if use_regex {
        let re = match regex::RegexBuilder::new(query)
            .case_insensitive(!case_sensitive)
            .size_limit(1 << 20)
            .build()
        {
            Ok(r) => r,
            Err(e) => return (out, Some(format!("Invalid regex: {e}"))),
        };
        for m in re.find_iter(text).filter(|m| m.start() < m.end()).take(MAX_MATCHES) {
            out.push(m.start()..m.end());
        }
        return (out, None);
    }
    if case_sensitive {
        for (idx, _) in text.match_indices(query).take(MAX_MATCHES) {
            out.push(idx..idx + query.len());
        }
        return (out, None);
    }
    let (hay, needle) = (text.as_bytes(), query.as_bytes());
    let mut i = 0;
    while i + needle.len() <= hay.len() && out.len() < MAX_MATCHES {
        // an ASCII byte never sits inside a multi-byte character, so a match found byte by
        // byte starts and ends on character boundaries whenever the query does
        if hay[i..i + needle.len()].eq_ignore_ascii_case(needle) && text.is_char_boundary(i) && text.is_char_boundary(i + needle.len()) {
            out.push(i..i + needle.len());
            i += needle.len();
        } else {
            i += 1;
        }
    }
    (out, None)
}

/// Give the parts of `job` that `ranges` cover the `bg` background, and the range at
/// `current` the `current_bg` one, splitting sections where a match starts or ends.
fn mark_matches(job: &mut LayoutJob, ranges: &[std::ops::Range<usize>], current: Option<usize>, bg: Color32, current_bg: Color32) {
    if ranges.is_empty() {
        return;
    }
    let mut out = Vec::with_capacity(job.sections.len() + ranges.len() * 2);
    let mut r = 0;
    for section in job.sections.drain(..) {
        let mut start = section.byte_range.start;
        let end = section.byte_range.end;
        while start < end {
            while r < ranges.len() && ranges[r].end <= start {
                r += 1;
            }
            let (piece_end, hit) = match ranges.get(r) {
                Some(m) if m.start <= start => (m.end.min(end), Some(r)),
                Some(m) => (m.start.min(end), None),
                None => (end, None),
            };
            let mut piece = section.clone();
            piece.byte_range = start..piece_end;
            if let Some(i) = hit {
                piece.format.background = if Some(i) == current { current_bg } else { bg };
            }
            out.push(piece);
            start = piece_end;
        }
    }
    job.sections = out;
}

/// The find bar, while it is open: the search, case/regex toggles, count, previous/next,
/// optional replace controls for editable panes, and close.
fn find_bar(
    ui: &mut Ui,
    p: &Palette,
    pane: &str,
    mut st: FindState,
    total: usize,
    regex_err: Option<&str>,
    editable: bool,
) -> (FindState, Option<ReplaceAction>) {
    st.current = st.current.min(total.saturating_sub(1));
    let mut replace_action = None;
    let bar_resp = egui::Frame::new()
        .fill(p.panel)
        .inner_margin(egui::Margin::symmetric(4, 3))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 5.0;
                let field = ui.add(
                    egui::TextEdit::singleline(&mut st.query)
                        .id_salt((pane, "find_field"))
                        .hint_text("Find in message")
                        .desired_width(ui.available_width().min(200.0).max(90.0)),
                );
                if std::mem::take(&mut st.focus_field) {
                    field.request_focus();
                }
                if field.changed() {
                    st.current = 0;
                    st.reveal = true;
                }
                if crate::theme::pill(ui, p, "Aa", st.case_sensitive)
                    .on_hover_text("Match case")
                    .clicked()
                {
                    st.case_sensitive = !st.case_sensitive;
                    st.current = 0;
                    st.reveal = true;
                }
                if crate::theme::pill(ui, p, ".*", st.use_regex)
                    .on_hover_text("Use regular expression")
                    .clicked()
                {
                    st.use_regex = !st.use_regex;
                    st.current = 0;
                    st.reveal = true;
                }
                let (enter, shift, escape) = ui.input(|i| (i.key_pressed(egui::Key::Enter), i.modifiers.shift, i.key_pressed(egui::Key::Escape)));
                let mut typing = field.has_focus() || field.lost_focus();
                let (count, is_err) = if let Some(err) = regex_err {
                    (err.to_string(), true)
                } else {
                    let s = match total {
                        0 if st.query.is_empty() => String::new(),
                        0 => "No matches".to_string(),
                        n if n >= MAX_MATCHES => format!("{} of {MAX_MATCHES}+", st.current + 1),
                        n => format!("{} of {n}", st.current + 1),
                    };
                    (s, total == 0 && !st.query.is_empty())
                };
                ui.label(
                    egui::RichText::new(count)
                        .size(crate::theme::FONT_CAPTION)
                        .color(if is_err { p.error } else { p.disabled }),
                );
                let prev = crate::theme::plain_button(ui, p, "Prev", total > 0).on_hover_text("Previous match (Shift+Enter)").clicked();
                let next = crate::theme::plain_button(ui, p, "Next", total > 0).on_hover_text("Next match (Enter)").clicked();
                if total > 0 && (next || (typing && enter && !shift)) {
                    st.current = (st.current + 1) % total;
                    st.reveal = true;
                    field.request_focus();
                } else if total > 0 && (prev || (typing && enter && shift)) {
                    st.current = (st.current + total - 1) % total;
                    st.reveal = true;
                    field.request_focus();
                }
                if editable {
                    let rep_field = ui.add(
                        egui::TextEdit::singleline(&mut st.replace)
                            .id_salt((pane, "replace_field"))
                            .hint_text("Replace with...")
                            .desired_width(130.0),
                    );
                    typing |= rep_field.has_focus() || rep_field.lost_focus();
                    if crate::theme::plain_button(ui, p, "Replace", total > 0)
                        .on_hover_text("Replace current match")
                        .clicked()
                    {
                        replace_action = Some(ReplaceAction::One);
                    }
                    if crate::theme::plain_button(ui, p, "All", total > 0)
                        .on_hover_text("Replace all matches")
                        .clicked()
                    {
                        replace_action = Some(ReplaceAction::All);
                    }
                }
                let close = crate::theme::close_button(ui, p, "Close (Esc)").clicked();
                if close || (typing && escape) {
                    st.open = false;
                }
            });
        })
        .response;
    let br = bar_resp.rect;
    ui.painter().line_segment(
        [egui::pos2(br.left(), br.bottom() - 0.5), egui::pos2(br.right(), br.bottom() - 0.5)],
        egui::Stroke::new(1.0_f32, p.border_subtle),
    );
    st.current = st.current.min(total.saturating_sub(1));
    (st, replace_action)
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
    let ctx = ui.ctx().clone();

    let mut buf = buf;
    let editable = matches!(buf, Buffer::Edit(_));
    // find: open when this pane was asked for (by its text widget's id as last drawn)
    let mut find: FindState = ctx.data(|d| d.get_temp(find_state_id(id))).unwrap_or_default();
    let widget: Option<egui::Id> = ctx.data(|d| d.get_temp(find_widget_id(id)));
    if widget.is_some() && ctx.data(|d| d.get_temp::<egui::Id>(find_request_id())) == widget {
        ctx.data_mut(|d| d.remove::<egui::Id>(find_request_id()));
        (find.open, find.focus_field, find.reveal) = (true, true, true);
    }
    let mut cached_matches: std::sync::Arc<Vec<std::ops::Range<usize>>> = std::sync::Arc::new(Vec::new());
    let mut cached_sig: (usize, u64) = (0, 0);
    if find.open {
        let shown: &str = match &buf { Buffer::Edit(t) => t.as_str(), Buffer::View(t) => t };
        let shown_sig = (shown.len(), egui::util::hash(shown));
        let (matches, regex_err) = ui
            .ctx()
            .memory_mut(|m| m.caches.cache::<FindMatchesCache>().get((shown, find.query.as_str(), find.case_sensitive, find.use_regex)));
        let (new_find, action) = find_bar(ui, p, id, find, matches.len(), regex_err.as_deref(), editable);
        find = new_find;
        if let (Some(act), Buffer::Edit(text_mut)) = (action, &mut buf) {
            let mut next_after: Option<usize> = None;
            match act {
                ReplaceAction::One => {
                    if let Some(m) = matches.get(find.current) {
                        next_after = Some(m.start + find.replace.len());
                        text_mut.replace_range(m.clone(), &find.replace);
                        find.reveal = true;
                    }
                }
                ReplaceAction::All => {
                    for m in matches.iter().rev() {
                        text_mut.replace_range(m.clone(), &find.replace);
                    }
                    find.current = 0;
                    find.reveal = true;
                }
            }
            cached_matches = std::sync::Arc::new(find_matches_with(text_mut, &find.query, find.case_sensitive, find.use_regex).0);
            if let Some(after) = next_after {
                find.current = cached_matches.iter().position(|r| r.start >= after).unwrap_or(0);
            } else {
                find.current = find.current.min(cached_matches.len().saturating_sub(1));
            }
            cached_sig = (text_mut.len(), egui::util::hash(text_mut.as_str()));
        } else {
            cached_matches = matches;
            cached_sig = shown_sig;
        }
    }
    let marking = (find.open && !find.query.is_empty()).then(|| {
        (
            find.query.clone(),
            find.current,
            find.case_sensitive,
            find.use_regex,
            cached_matches.clone(),
            cached_sig,
        )
    });
    let soft_wrap = !matches!(style, Style::Hex) && wrap_enabled(ui.ctx(), id);
    let scroll_bar_w = ui.spacing().scroll.bar_width + ui.spacing().scroll.bar_inner_margin + 14.0;
    let wrap_limit = (ui.available_width() - scroll_bar_w).max(60.0);
    let pal_hash = palette_syntax_hash(&pal);
    let style_tag: u8 = match style {
        Style::Http { positions: false } => 0,
        Style::Http { positions: true } => 1,
        Style::Pretty(kind) => 10 + (kind as u8),
        Style::Hex => 2,
    };
    let galley_cache_id = egui::Id::new(("editor_galley", id));

    let mut layouter = move |ui: &Ui, s: &str, _wrap: f32| {
        let wrap_max = if soft_wrap { wrap_limit } else { f32::INFINITY };
        let find_key = marking.as_ref().map(|(q, cur, cs, re, _, _)| (egui::util::hash(q), *cur, *cs, *re));
        let key = GalleyCacheKey {
            text_len: s.len(),
            text_hash: egui::util::hash(s),
            style: style_tag,
            palette_hash: pal_hash,
            font_size_bits: size.to_bits(),
            wrap_width_bits: wrap_max.to_bits(),
            ppp_bits: ui.ctx().pixels_per_point().to_bits(),
            find_key,
        };
        if let Some(entry) = ui.ctx().data(|d| d.get_temp::<CachedGalley>(galley_cache_id)) {
            if entry.key == key {
                return entry.galley;
            }
        }
        let mut job = match style {
            Style::Http { positions } => highlight(&pal, s, positions),
            Style::Pretty(kind) => crate::viewer::pretty_job(&pal, s, kind, size),
            Style::Hex => crate::viewer::hex_job(&pal, s, size),
        };
        if let Some((query, current, case_sensitive, use_regex, precomputed, sig)) = &marking {
            if s.len() == sig.0 && egui::util::hash(s) == sig.1 {
                mark_matches(&mut job, precomputed, Some(*current), pal.find_match, pal.find_current);
            } else {
                let (m, _) = find_matches_with(s, query, *case_sensitive, *use_regex);
                mark_matches(&mut job, &m, Some(*current), pal.find_match, pal.find_current);
            }
        }
        for section in &mut job.sections {
            section.format.font_id.size = size;
        }
        // Soft-wrap only when the operator toggled Wrap for this pane; default is no wrap so
        // lines stay aligned with the line-number gutter and tokens never break mid-line.
        job.wrap.max_width = wrap_max;
        let galley = ui.fonts(|f| f.layout_job(job));
        let prev_rebuilds = ui
            .ctx()
            .data(|d| d.get_temp::<CachedGalley>(galley_cache_id))
            .map_or(0, |e| e.rebuilds);
        ui.ctx().data_mut(|d| {
            d.insert_temp(
                galley_cache_id,
                CachedGalley {
                    key,
                    galley: std::sync::Arc::clone(&galley),
                    rebuilds: prev_rebuilds.saturating_add(1),
                },
            );
        });
        galley
    };
    let gutter = !matches!(style, Style::Hex) && !soft_wrap;
    let text_now: &str = match &buf { Buffer::Edit(t) => t.as_str(), Buffer::View(t) => t };
    let hex_width = if soft_wrap {
        wrap_limit
    } else if gutter {
        f32::INFINITY
    } else if text_now.is_empty() {
        ui.available_width().max(40.0)
    } else {
        let ch_w = ui.fonts(|f| f.glyph_width(&FontId::monospace(size), '0'));
        (ch_w * 80.0).max(ui.available_width())
    };
    let lines = text_now.as_bytes().iter().filter(|&&b| b == b'\n').count() + 1;
    let digits = lines.to_string().len().max(3);
    let mut out = None;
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
                                let nums = ui.ctx().memory_mut(|m| m.caches.cache::<LineNumCache>().get((lines, digits)));
                                ui.add(
                                    egui::Label::new(
                                        egui::RichText::new(nums.as_str())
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
            let scroll_area = if soft_wrap {
                egui::ScrollArea::vertical()
            } else {
                egui::ScrollArea::both()
            };
            let area = scroll_area.id_salt(id).auto_shrink([false, false]).max_height(inner_h).show(ui, |ui| {
                let row_h = ui.fonts(|f| f.row_height(&FontId::monospace(size))).max(1.0);
                let bar = ui.spacing().scroll.bar_width + ui.spacing().scroll.bar_inner_margin;
                let rows = ((inner_h - 6.0 - bar) / row_h).floor().max(1.0) as usize;
                let te = match &mut buf {
                    Buffer::Edit(t) => egui::TextEdit::multiline(*t),
                    Buffer::View(t) => egui::TextEdit::multiline(t),
                };
                let shown = te.id_salt(id)
                    .frame(false)
                    .margin(egui::Margin { left: 6, right: 6, top: 3, bottom: 2 })
                    .desired_width(hex_width)
                    .desired_rows(rows)
                    .font(FontId::monospace(size))
                    .layouter(&mut layouter)
                    .show(ui);
                // the current match: selected, and brought into view
                if find.open && std::mem::take(&mut find.reveal) {
                    let text = shown.galley.text();
                    let found_range = if text.len() == cached_sig.0 && egui::util::hash(text) == cached_sig.1 {
                        cached_matches.get(find.current).cloned()
                    } else {
                        find_matches_with(text, &find.query, find.case_sensitive, find.use_regex)
                            .0
                            .get(find.current)
                            .cloned()
                    };
                    if let Some(m) = found_range {
                        let (a, b) = (text[..m.start].chars().count(), text[..m.end].chars().count());
                        let mut state = shown.state.clone();
                        state.cursor.set_char_range(Some(egui::text::CCursorRange::two(egui::text::CCursor::new(a), egui::text::CCursor::new(b))));
                        state.store(ui.ctx(), shown.response.id);
                        let at = shown.galley.pos_from_ccursor(egui::text::CCursor::new(a)).translate(shown.galley_pos.to_vec2());
                        ui.scroll_to_rect(at.expand(row_h), Some(egui::Align::Center));
                    }
                }
                out = Some(shown);
            });
            let prev: f32 = ui.ctx().data(|d| d.get_temp(offset_id)).unwrap_or(0.0);
            if (area.state.offset.y - prev).abs() > 0.5 {
                ui.ctx().data_mut(|d| d.insert_temp(offset_id, area.state.offset.y));
                ui.ctx().request_repaint();
            }
        });
    });
    let out = out.unwrap();
    // remembered for find: which widget this pane is, and whether it is the one in use
    let (focused, hovered, last_drawn) = active_pane_ids();
    let pass = ctx.cumulative_pass_nr();
    // read before the context's data is locked below: asking about focus locks it too
    let (has_focus, is_hovered) = (out.response.has_focus(), out.response.hovered());
    ctx.data_mut(|d| {
        d.insert_temp(find_widget_id(id), out.response.id);
        d.insert_temp(last_drawn, (out.response.id, pass));
        if has_focus {
            d.insert_temp(focused, out.response.id);
        }
        if is_hovered {
            d.insert_temp(hovered, (out.response.id, pass));
        }
        d.insert_temp(find_state_id(id), find);
    });
    out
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

    /// Converting a selection replaces just those characters, counting by character (not
    /// byte), and leaves the text alone when the range no longer fits or the result could not
    /// be text.
    #[test]
    fn a_selection_converts_in_place() {
        use super::{Conversion, Convert};
        let convert = |text: &str, range: std::ops::Range<usize>, convert: Convert| {
            let mut t = text.to_string();
            let changed = Conversion { convert, range }.apply_to(&mut t);
            (changed, t)
        };
        // "é" is two bytes but one character: the range counts characters
        let req = "GET /?q=é a&b HTTP/1.1";
        let (start, end) = (8, 13);
        assert_eq!(&req.chars().skip(start).take(end - start).collect::<String>(), "é a&b");
        assert_eq!(convert(req, start..end, Convert::UrlEncodeKey), (true, "GET /?q=%c3%a9%20a%26b HTTP/1.1".into()));
        assert_eq!(convert("x=%41%42", 2..8, Convert::UrlDecode), (true, "x=AB".into()));
        assert_eq!(convert("ab", 0..2, Convert::UrlEncodeAll), (true, "%61%62".into()));
        assert_eq!(convert("t=hi", 2..4, Convert::Base64Encode), (true, "t=aGk=".into()));
        assert_eq!(convert("t=aGk=", 2..6, Convert::Base64Decode), (true, "t=hi".into()));
        assert_eq!(convert("<b>", 0..3, Convert::HtmlEncode), (true, "&lt;b&gt;".into()));
        assert_eq!(convert("&lt;b&gt;", 0..9, Convert::HtmlDecode), (true, "<b>".into()));
        // Base64 of bytes that are not text is refused rather than mangled
        let binary = crate::codec::base64_encode(&[0xff, 0xfe], false, true);
        assert_eq!(convert(&binary, 0..binary.len(), Convert::Base64Decode), (false, binary.clone()));
        assert!(Convert::Base64Decode.apply(&binary).is_none(), "and the menu offers it disabled");
        // a range past the end (the text was edited meanwhile) changes nothing
        assert_eq!(convert("short", 3..40, Convert::UrlEncodeAll), (false, "short".into()));
        assert_eq!(convert("short", 2..2, Convert::UrlEncodeAll), (false, "short".into()));
    }

    /// Find matches ignore the case of ASCII letters, never overlap, never split a character,
    /// and stop at the cap.
    #[test]
    fn find_matches_matrix() {
        assert_eq!(super::find_matches("Set-Cookie: SID=1; sid=2", "sid"), vec![12..15, 19..22]);
        assert_eq!(super::find_matches("aaaa", "aa"), vec![0..2, 2..4], "no overlaps");
        assert!(super::find_matches("abc", "").is_empty());
        assert!(super::find_matches("ab", "abc").is_empty());
        assert_eq!(super::find_matches("é é", "é"), vec![0..2, 3..5], "a multi-byte query matches whole characters");
        let many = "x".repeat(super::MAX_MATCHES + 50);
        assert_eq!(super::find_matches(&many, "x").len(), super::MAX_MATCHES, "capped");
    }

    /// Marking splits the coloured sections where matches start and end, gives the matches the
    /// highlight, the current one its own, and leaves the text and its colours alone.
    #[test]
    fn marks_split_sections_without_changing_the_text() {
        let p = crate::theme::DARK_WORKSTATION;
        let mut job = super::highlight(&p, "GET /a?q=token HTTP/1.1\nX-Token: token\n\n", false);
        let before: Vec<(std::ops::Range<usize>, Color32)> = job.sections.iter().map(|s| (s.byte_range.clone(), s.format.color)).collect();
        let ranges = super::find_matches(&job.text, "token");
        assert_eq!(ranges.len(), 3);
        super::mark_matches(&mut job, &ranges, Some(1), p.find_match, p.find_current);
        // the sections still tile the text, in order, each keeping the colour it had
        let mut at = 0;
        for s in &job.sections {
            assert_eq!(s.byte_range.start, at);
            at = s.byte_range.end;
            let colour = before.iter().find(|(r, _)| r.start <= s.byte_range.start && s.byte_range.end <= r.end).map(|(_, c)| *c);
            assert_eq!(Some(s.format.color), colour, "{:?}", s.byte_range);
        }
        assert_eq!(at, job.text.len());
        let bg_of = |r: &std::ops::Range<usize>| job.sections.iter().filter(|s| s.byte_range.start >= r.start && s.byte_range.end <= r.end).map(|s| s.format.background).collect::<Vec<_>>();
        assert!(bg_of(&ranges[0]).iter().all(|c| *c == p.find_match));
        assert!(bg_of(&ranges[1]).iter().all(|c| *c == p.find_current), "the current match stands out");
        assert!(bg_of(&ranges[2]).iter().all(|c| *c == p.find_match));
        let outside = job.sections.iter().filter(|s| !ranges.iter().any(|r| r.start <= s.byte_range.start && s.byte_range.end <= r.end));
        assert!(outside.into_iter().all(|s| s.format.background != p.find_match && s.format.background != p.find_current));
    }

    /// The shortcut opens the bar of the pane in use; a search marks and selects the first
    /// match, and "next" moves the selection to the one after it.
    #[test]
    fn find_opens_in_the_pane_in_use_and_steps_through_matches() {
        let text = "GET /a HTTP/1.1\nCookie: sid=one\n\nsid=two";
        // the view draws one pane per mode; Raw's is this one
        const PANE: &str = "find_test:Raw";
        let ctx = egui::Context::default();
        let frame = |ctx: &egui::Context| {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(800.0, 600.0))),
                ..Default::default()
            };
            let mut widget = None;
            let _ = ctx.run(input, |ctx| {
                super::set_view_mode(ctx, "find_test", super::MessageViewMode::Raw);
                egui::CentralPanel::default().show(ctx, |ui| {
                    let view = super::message_view(ui, &crate::theme::DARK_WORKSTATION, "find_test", text, 300.0);
                    widget = Some(view.out.response.id);
                });
            });
            widget.expect("drawn")
        };
        let widget = frame(&ctx);
        // the pane is the one in use (focused), then the shortcut asks for find
        ctx.memory_mut(|m| m.request_focus(widget));
        frame(&ctx);
        super::request_find_in_active_pane(&ctx);
        frame(&ctx);
        let state = |ctx: &egui::Context| ctx.data(|d| d.get_temp::<super::FindState>(super::find_state_id(PANE))).unwrap_or_default();
        assert!(state(&ctx).open, "the bar is open");
        // a search (as typed into the bar), then a frame to select the first match
        ctx.data_mut(|d| d.insert_temp(super::find_state_id(PANE), super::FindState { open: true, query: "SID".into(), reveal: true, ..Default::default() }));
        frame(&ctx);
        let selected = |ctx: &egui::Context| egui::text_edit::TextEditState::load(ctx, widget).and_then(|s| s.cursor.char_range()).map(|r| (r.primary.index.min(r.secondary.index), r.primary.index.max(r.secondary.index)));
        let first = text.find("sid").unwrap();
        assert_eq!(selected(&ctx), Some((first, first + 3)), "the first match is selected");
        // "next"
        let next = super::FindState { current: 1, reveal: true, ..state(&ctx) };
        ctx.data_mut(|d| d.insert_temp(super::find_state_id(PANE), next));
        frame(&ctx);
        let second = text.rfind("sid").unwrap();
        assert_eq!(selected(&ctx), Some((second, second + 3)), "and then the second");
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

    #[test]
    fn find_matches_with_supports_case_sensitivity_and_regex() {
        let text = "GET /api/Users HTTP/1.1\nHost: example.com\nX-Id: 42\n";
        let (ci, err) = find_matches_with(text, "users", false, false);
        assert!(err.is_none());
        assert_eq!(ci.len(), 1);
        let (cs, err) = find_matches_with(text, "users", true, false);
        assert!(err.is_none());
        assert!(cs.is_empty());
        let (re, err) = find_matches_with(text, r"X-Id:\s+\d+", true, true);
        assert!(err.is_none());
        assert_eq!(re.len(), 1);
        let (bad, err) = find_matches_with(text, "[unclosed", false, true);
        assert!(bad.is_empty());
        assert!(err.is_some());
        // Zero-length regex matches must not starve real matches.
        let (zl, err) = find_matches_with("bbb_aaa", "a*", false, true);
        assert!(err.is_none());
        assert_eq!(zl, vec![4..7]);
    }

    #[test]
    fn raw_highlight_colours_method_status_and_json_body() {
        let p = crate::theme::palette(crate::theme::ThemeMode::DarkWorkstation);
        let req = "POST /v1/login HTTP/1.1\nHost: a.test\n\n{\"user\":\"alice\"}";
        let job = highlight(&p, req, false);
        assert_eq!(job.text, req);
        assert_eq!(job.sections[0].format.color, p.post);
        let key_pos = job.text.find("\"user\"").unwrap();
        let key_col = job.sections.iter().find(|s| s.byte_range.contains(&key_pos)).unwrap().format.color;
        assert_eq!(key_col, p.syn_key);

        let res = "HTTP/1.1 404 Not Found\nContent-Type: text/plain\n\nmissing";
        let rjob = highlight(&p, res, false);
        assert_eq!(rjob.text, res);
        let code_pos = rjob.text.find("404").unwrap();
        let code_col = rjob.sections.iter().find(|s| s.byte_range.contains(&code_pos)).unwrap().format.color;
        assert_eq!(code_col, p.warning);

        // Trailing space after status code (empty reason phrase) must be preserved in LayoutJob.
        let empty_reason = "HTTP/1.1 200 \nHost: a.test\n";
        assert_eq!(highlight(&p, empty_reason, false).text, empty_reason);

        // Copy-as-cURL origin and request heuristics.
        assert!(!looks_like_request("ERROR timeout"));
        assert!(looks_like_request("GET /ok HTTP/1.1\nHost: a.test"));
        assert_eq!(infer_origin_from_raw("GET / HTTP/1.1\nHost: \n\n"), "http://localhost");
        assert_eq!(infer_origin_from_raw("GET / HTTP/1.1\nHost: localhost.example.com\n\n"), "https://localhost.example.com");
        assert_eq!(infer_origin_from_raw("GET / HTTP/1.1\nHost: example.com:80\n\n"), "http://example.com:80");
    }

    #[test]
    fn find_and_wrap_share_state_across_mode_switch_and_text_pane() {
        let ctx = egui::Context::default();
        crate::theme::install_fonts(&ctx);
        let p = crate::theme::palette(crate::theme::ThemeMode::DarkWorkstation);
        let long = format!("GET /{} HTTP/1.1\nHost: a.test\n\n", "segment_".repeat(40));
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(420.0, 260.0));

        // Unwrapped by default: first line stays on one visual row.
        let mut rows_unwrapped = 0;
        let _ = ctx.run(egui::RawInput { screen_rect: Some(screen), ..Default::default() }, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                let view = message_view(ui, &p, "demo_pane", &long, 200.0);
                rows_unwrapped = view.out.galley.rows.len();
            });
        });

        // Toggling Wrap and Find on the base pane id affects the mode-suffixed text pane.
        set_wrap_enabled(&ctx, "demo_pane", true);
        let mut st: FindState = ctx.data(|d| d.get_temp(find_state_id("demo_pane"))).unwrap_or_default();
        st.open = true;
        st.query = "segment".into();
        ctx.data_mut(|d| d.insert_temp(find_state_id("demo_pane"), st));

        let mut rows_wrapped = 0;
        let _ = ctx.run(egui::RawInput { screen_rect: Some(screen), ..Default::default() }, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                let view = message_view(ui, &p, "demo_pane", &long, 200.0);
                rows_wrapped = view.out.galley.rows.len();
            });
        });
        assert!(rows_wrapped > rows_unwrapped, "Wrap should split long line into multiple visual rows ({rows_unwrapped} -> {rows_wrapped})");
        assert!(ctx.data(|d| d.get_temp::<FindState>(find_state_id("demo_pane:Raw"))).is_some_and(|f| f.open));
    }

    #[test]
    fn editor_and_highlighted_galley_caches_reuse_layout_on_steady_frames() {
        let ctx = egui::Context::default();
        crate::theme::install_fonts(&ctx);
        let dark = crate::theme::palette(crate::theme::ThemeMode::DarkWorkstation);
        let light = crate::theme::palette(crate::theme::ThemeMode::LightWorkstation);
        let msg = "GET /api/items?limit=10 HTTP/1.1\nHost: api.test\n\n";
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(520.0, 260.0));

        let draw = |p: &Palette, text: &str| {
            let _ = ctx.run(egui::RawInput { screen_rect: Some(screen), ..Default::default() }, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    let _ = message_view(ui, p, "cache_pane", text, 180.0);
                    let pal_hash = palette_syntax_hash(p);
                    let _ = cached_highlighted_galley(ui, "rhai_test_salt", text, pal_hash, 12.0, f32::INFINITY, || {
                        highlight(p, text, false)
                    });
                });
            });
        };

        draw(&dark, msg);
        assert_eq!(editor_galley_rebuilds(&ctx, "cache_pane:Raw"), 1);
        assert_eq!(highlighted_galley_rebuilds(&ctx, "rhai_test_salt"), 1);

        // Steady second frame with identical inputs must hit the cache (no rebuild).
        draw(&dark, msg);
        assert_eq!(editor_galley_rebuilds(&ctx, "cache_pane:Raw"), 1);
        assert_eq!(highlighted_galley_rebuilds(&ctx, "rhai_test_salt"), 1);

        // Theme switch invalidates both caches immediately.
        draw(&light, msg);
        assert_eq!(editor_galley_rebuilds(&ctx, "cache_pane:Raw"), 2);
        assert_eq!(highlighted_galley_rebuilds(&ctx, "rhai_test_salt"), 2);

        // Text edit invalidates both caches immediately.
        draw(&light, "POST /api/items HTTP/1.1\nHost: api.test\n\n");
        assert_eq!(editor_galley_rebuilds(&ctx, "cache_pane:Raw"), 3);
        assert_eq!(highlighted_galley_rebuilds(&ctx, "rhai_test_salt"), 3);
    }
}
