//! The ForgeProxy design system: the surface ladder and accent tokens, the typography and
//! geometry every control is laid out to, and the shared widgets built on them -- tables,
//! pills, header strips and empty states.
//!
//! Swatch index n = shades[n-1], 0 = core. The dark palette was checked against the
//! reference screenshots (reference/picture-8..26).

use egui::{Color32, FontData, FontDefinitions, FontFamily, FontId, RichText, Stroke, Ui};
use std::sync::Arc;

const fn c(hex: u32) -> Color32 {
    Color32::from_rgb((hex >> 16) as u8, (hex >> 8) as u8, hex as u8)
}

pub use crate::highlights::ThemeMode;

#[derive(Clone, Copy)]
pub struct Palette {
    /// The corner radius every control and framed surface rounds to. Both themes share it:
    /// they are one design read twice, and geometry is not what tells them apart.
    pub corner: u8,
    // The surface ladder, deepest first. Each step is a clear luminance apart, so a pane
    // sitting on another reads as raised without needing a border to say so.
    /// The canvas behind every panel: editors, the tab strip, side panels.
    pub deep: Color32,
    /// The primary workspace surface: tab bodies, the title and status bars.
    pub panel: Color32,
    /// Raised chrome: toolbars, table headers, editor bars, buttons.
    pub header: Color32,
    /// What a raised surface becomes under the pointer.
    pub hover: Color32,
    /// Informational banners and task cards.
    pub banner: Color32,
    /// The tinted fill of a selected row.
    pub selection: Color32,
    /// The text drawn on that fill, which has to stay legible against it.
    pub selection_text: Color32,
    /// The softer selected fill, for the rows and chips whose foreground belongs to egui or
    /// to the caller and so cannot be recoloured with it: a tint the ordinary text colour is
    /// still readable on. egui's own selected labels and in-field text selection use this.
    pub selection_soft: Color32,
    /// Recessed text fields, which sit *below* the canvas so an input reads as a well.
    pub bg_input: Color32,
    /// The surface a list or table row is drawn on, and the stripe every other row takes.
    pub row_bg: Color32,
    pub row_stripe: Color32,
    /// A 1px divider or frame: visible, never loud.
    pub border_subtle: Color32,
    /// The 1px frame around whatever has the keyboard.
    pub border_focus: Color32,
    pub text: Color32,
    pub strong: Color32,
    pub disabled: Color32,
    pub link: Color32,
    /// The primary action fill: warm amber-orange, with [`Palette::accent_text`] over it.
    pub accent: Color32,
    /// The primary action under the pointer, and while it is being pressed.
    pub accent_hover: Color32,
    pub accent_active: Color32,
    /// Text and icons drawn on top of an accent fill, kept at high contrast against it.
    pub accent_text: Color32,
    /// Status tokens for badges and pills. These say what a thing *is* -- running, finished,
    /// gone wrong -- and are separate from the severity colours below, which grade a finding.
    pub badge_info: Color32,
    pub success: Color32,
    pub warning: Color32,
    pub error: Color32,
    pub get: Color32,
    pub post: Color32,
    pub other_method: Color32,
    pub critical: Color32,
    pub high: Color32,
    pub medium: Color32,
    pub low: Color32,
    pub info: Color32,
    pub ed_text: Color32,
    pub ed_header_name: Color32,
    pub ed_header_value: Color32,
    pub ed_first_line: Color32,
    pub ed_line_numbers: Color32,
    pub ed_param_name: Color32,
    pub ed_param_value: Color32,
    /// Pretty view syntax colours: JSON keys / XML tag names, strings / attribute values,
    /// numbers / attribute names, and true / false / null.
    pub syn_key: Color32,
    pub syn_string: Color32,
    pub syn_number: Color32,
    pub syn_literal: Color32,
    pub ed_gutter: Color32,
    pub ed_lozenge: Color32,
    pub st_new: Color32,
    pub st_progress: Color32,
    pub st_postponed: Color32,
    pub st_done: Color32,
    pub st_ignored: Color32,
    /// Diff highlights (Comparer word and byte views).
    pub diff_add: Color32,
    pub diff_del: Color32,
    pub diff_mod: Color32,
    pub diff_text: Color32,
    /// Find in a message: behind every match, and behind the current one. The editor's text
    /// colours stay readable on both.
    pub find_match: Color32,
    pub find_current: Color32,
    /// JWT segment accents (Decoder > JWT Inspector).
    pub jwt_header: Color32,
    pub jwt_payload: Color32,
    pub jwt_sig: Color32,
    /// Backdrop scrim behind modal drawers and overlays.
    pub scrim: Color32,
}

/// Dark Workstation: neutral charcoal surfaces with lifted cobalt accents and tight rounding.
pub const DARK_WORKSTATION: Palette = Palette {
    corner: CORNER,
    deep: c(0x121215),
    panel: c(0x19191D),
    header: c(0x222228),
    hover: c(0x2C2C34),
    banner: c(0x181C26),
    selection: c(0x1F3058),
    selection_text: c(0xFFFFFF),
    selection_soft: c(0x1F3058),
    bg_input: c(0x0F0F12),
    row_bg: c(0x141418),
    row_stripe: c(0x1A1A20),
    border_subtle: c(0x2C2C33),
    border_focus: c(0x4F7DF3),
    text: c(0xD0D2D9),
    strong: c(0xF4F5F8),
    disabled: c(0x7B7F8C),
    link: c(0x648EF6),
    // lifted cobalt primary action tuned to keep #FFFFFF >= 4.5:1 across all states
    accent: c(0x3B68DF),
    accent_hover: c(0x3F6EE8),
    accent_active: c(0x2D53B5),
    accent_text: c(0xFFFFFF),
    badge_info: c(0x648EF6),
    success: c(0x4CBE80),
    warning: c(0xE0C24C),
    error: c(0xE4596E),
    get: c(0x5BC0DE),
    post: c(0x7E8AF0),
    other_method: c(0x5FBAC2),
    critical: c(0xE879F9),
    high: c(0xE8556A),
    medium: c(0xE0B84C),
    low: c(0x6AA8E0),
    info: c(0x9DA2A7),
    ed_text: c(0xCECECE),
    ed_header_name: c(0x79B8FF),
    ed_header_value: c(0xD0D2D9),
    ed_first_line: c(0x79B8FF),
    ed_line_numbers: c(0x8B909D),
    ed_param_name: c(0x9CDCFE),
    ed_param_value: c(0xE5A07B),
    syn_key: c(0x79B8FF),
    syn_string: c(0xE5A07B),
    syn_number: c(0x56D4C2),
    syn_literal: c(0xC586C0),
    ed_gutter: c(0x141418),
    ed_lozenge: c(0x363A48),
    st_new: c(0xCADAF0),
    st_progress: c(0x7E8AF0),
    st_postponed: c(0xE0B84C),
    st_done: c(0x7DC164),
    st_ignored: c(0xEE95A1),
    diff_add: c(0x1E4B32),
    diff_del: c(0x59222C),
    diff_mod: c(0x4A3D17),
    diff_text: c(0xFFFFFF),
    find_match: c(0x3F3410),
    find_current: c(0x6B5410),
    jwt_header: c(0xE8556A),
    jwt_payload: c(0xB589F5),
    jwt_sig: c(0x648EF6),
    scrim: Color32::from_black_alpha(120),
};

/// Light Workstation: neutral gray chrome paired with pure white reading wells and cobalt
/// accents that preserve crisp separation and WCAG AA contrast.
pub const LIGHT_WORKSTATION: Palette = Palette {
    corner: CORNER,
    // Neutral gray chrome; `header` is crisp white so controls, cards, and table headers read
    // as raised surfaces above the canvas alongside pure white reading wells.
    deep: c(0xE9ECF1),
    panel: c(0xF2F3F6),
    header: c(0xFFFFFF),
    hover: c(0xE4E8F0),
    banner: c(0xE2E9F7),
    selection: c(0xCFE0FC),
    selection_text: c(0x0F1E3D),
    selection_soft: c(0xDCE8FC),
    // Pure white for reading wells: fields, editors, and table rows.
    bg_input: c(0xFFFFFF),
    row_bg: c(0xFFFFFF),
    row_stripe: c(0xF3F5F9),
    border_subtle: c(0xD0D4DD),
    border_focus: c(0x2558D4),
    text: c(0x1E2028),
    strong: c(0x0F1117),
    disabled: c(0x545A68),
    link: c(0x2558D4),
    // Cobalt primary action with high-contrast white text across resting, hover, and press.
    accent: c(0x2558D4),
    accent_hover: c(0x1E4BC0),
    accent_active: c(0x183CA0),
    accent_text: c(0xFFFFFF),
    badge_info: c(0x2558D4),
    success: c(0x15803D),
    warning: c(0x9A5B00),
    error: c(0xBE123C),
    get: c(0x15803D),
    post: c(0x4F46E5),
    other_method: c(0x2558D4),
    critical: c(0x86198F),
    high: c(0xBE123C),
    medium: c(0x9A5B00),
    low: c(0x1D4ED8),
    info: c(0x475569),
    ed_text: c(0x1E2028),
    ed_header_name: c(0x2558D4),
    ed_header_value: c(0x334155),
    ed_first_line: c(0x0F1117),
    ed_line_numbers: c(0x5E6472),
    ed_param_name: c(0x4F46E5),
    ed_param_value: c(0x15803D),
    syn_key: c(0x2558D4),
    syn_string: c(0xB42318),
    syn_number: c(0x0F766E),
    syn_literal: c(0x7E22CE),
    ed_gutter: c(0xF2F4F8),
    ed_lozenge: c(0xE2E5EC),
    st_new: c(0x1D4ED8),
    st_progress: c(0x4F46E5),
    st_postponed: c(0x9A5B00),
    st_done: c(0x15803D),
    st_ignored: c(0xBE123C),
    diff_add: c(0xDCFCE7),
    diff_del: c(0xFFE4E6),
    diff_mod: c(0xFEF3C7),
    diff_text: c(0x0F1117),
    find_match: c(0xFEF08A),
    find_current: c(0xFCD34D),
    jwt_header: c(0xBE123C),
    jwt_payload: c(0x6D28D9),
    jwt_sig: c(0x2558D4),
    scrim: Color32::from_black_alpha(56),
};

/// Highlight colours (ui.highlight.0..8, same in both themes).
pub const HIGHLIGHTS: [(&str, Color32); 9] = [
    ("Red", c(0xFF6464)),
    ("Orange", c(0xFFC864)),
    ("Yellow", c(0xFFFF64)),
    ("Green", c(0x64FF64)),
    ("Cyan", c(0x64FFFF)),
    ("Blue", c(0x6464FF)),
    ("Pink", c(0xFFC8C8)),
    ("Magenta", c(0xFF64FF)),
    ("Gray", c(0xB4B4B4)),
];

pub fn palette(mode: ThemeMode) -> Palette {
    match mode {
        ThemeMode::DarkWorkstation => DARK_WORKSTATION,
        ThemeMode::LightWorkstation => LIGHT_WORKSTATION,
    }
}

/// Resolve the active [`Palette`] from `ui.visuals().dark_mode`.
pub fn palette_for(ui: &Ui) -> Palette {
    palette(if ui.visuals().dark_mode {
        ThemeMode::DarkWorkstation
    } else {
        ThemeMode::LightWorkstation
    })
}

/// Theme-aware border tint for highlight-colored tab accents (darkened in Light mode for contrast).
pub fn highlight_border(p: &Palette, raw: Color32) -> Color32 {
    if text_on(p.panel) == DARK_WORKSTATION.bg_input {
        blend(raw, p.strong, 0.35)
    } else {
        raw
    }
}

/// Canonical severity colour from [`Palette`], mapping every [`crate::scan::Severity`] variant
/// including `Critical` to its own semantic token.
pub fn sev_color(p: &Palette, s: crate::scan::Severity) -> Color32 {
    match s {
        crate::scan::Severity::Critical => p.critical,
        crate::scan::Severity::High => p.high,
        crate::scan::Severity::Medium => p.medium,
        crate::scan::Severity::Low => p.low,
        crate::scan::Severity::Info => p.info,
        crate::scan::Severity::FalsePositive => p.disabled,
    }
}

impl Palette {
    /// Theme-aware ANSI 16-color palette (indices 0..15) for the Automation console.
    pub fn ansi_color(&self, idx: u8) -> Color32 {
        match idx {
            0 => self.disabled,
            1 => self.error,
            2 => self.success,
            3 => self.warning,
            4 => self.low,
            5 => self.jwt_payload,
            6 => self.badge_info,
            7 => self.ed_text,
            8 => self.disabled,
            9 => self.high,
            10 => self.st_done,
            11 => self.medium,
            12 => self.accent,
            13 => self.syn_literal,
            14 => self.syn_key,
            15 => self.strong,
            _ => self.ed_text,
        }
    }

    /// Map an xterm 256-color index (0..=255) to a `Color32`, using theme tokens for 0..=15.
    pub fn ansi_256_color(&self, idx: u8) -> Color32 {
        match idx {
            0..=15 => self.ansi_color(idx),
            16..=231 => {
                let v = idx - 16;
                let r = v / 36;
                let g = (v % 36) / 6;
                let b = v % 6;
                let level = |c: u8| if c == 0 { 0 } else { 55 + c * 40 };
                Color32::from_rgb(level(r), level(g), level(b))
            }
            232..=255 => {
                let gray = 8 + (idx - 232) * 10;
                Color32::from_rgb(gray, gray, gray)
            }
        }
    }
}

/// Noto Sans for the interface, Noto Sans Mono for messages and metrics.
pub fn install_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    fonts.font_data.insert(
        "noto".into(),
        Arc::new(FontData::from_static(include_bytes!("../../../assets/fonts/NotoSans-Regular.ttf"))),
    );
    fonts.font_data.insert(
        "noto-bold".into(),
        Arc::new(FontData::from_static(include_bytes!("../../../assets/fonts/NotoSans-Bold.ttf"))),
    );
    fonts.font_data.insert(
        "noto-mono".into(),
        Arc::new(FontData::from_static(include_bytes!("../../../assets/fonts/NotoSansMono-Regular.ttf"))),
    );
    fonts.families.entry(FontFamily::Proportional).or_default().insert(0, "noto".into());
    fonts.families.entry(FontFamily::Monospace).or_default().insert(0, "noto-mono".into());
    fonts.families.insert(FontFamily::Name("bold".into()), vec!["noto-bold".into(), "noto".into()]);
    ctx.set_fonts(fonts);
}

/// Configure egui's `Visuals` and `Style` for `mode`: surfaces, strokes, geometry and the
/// typography split that keeps HTTP panes monospace while the chrome follows the theme. This is
/// the one entry point; everything the app paints reads from the palette it installs.
pub fn apply_theme(ctx: &egui::Context, mode: ThemeMode) {
    let p = palette(mode);
    let mut style = (*ctx.style()).clone();
    style.visuals = if mode.is_dark() { egui::Visuals::dark() } else { egui::Visuals::light() };
    let v = &mut style.visuals;
    v.panel_fill = p.panel;
    v.window_fill = p.panel;
    // a text field is a well: it sits below the canvas rather than on it
    v.extreme_bg_color = p.bg_input;
    // the stripe on every other table row, a hair away from the surface under it
    v.faint_bg_color = p.row_stripe;
    v.override_text_color = None;
    v.hyperlink_color = p.link;
    v.selection.bg_fill = p.selection_soft;
    v.selection.stroke = Stroke::new(1.0_f32, p.border_focus);
    v.window_stroke = Stroke::new(1.0_f32, p.border_subtle);
    let corner = egui::CornerRadius::same(p.corner);
    for w in [&mut v.widgets.noninteractive, &mut v.widgets.inactive, &mut v.widgets.hovered, &mut v.widgets.active, &mut v.widgets.open] {
        w.fg_stroke.color = p.text;
        w.corner_radius = corner;
    }
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.border_subtle);
    v.widgets.inactive.weak_bg_fill = p.header;
    v.widgets.inactive.bg_fill = p.header;
    v.widgets.hovered.weak_bg_fill = p.hover;
    v.widgets.hovered.bg_fill = p.hover;
    v.widgets.active.weak_bg_fill = p.selection_soft;
    v.widgets.active.bg_fill = p.selection_soft;
    v.widgets.open.weak_bg_fill = p.header;
    // every control carries the same 1px frame, which steps up on hover and again for focus
    let border_hover = blend(p.border_subtle, p.text, 0.25);
    v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, p.border_subtle);
    v.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, border_hover);
    v.widgets.active.bg_stroke = Stroke::new(1.0_f32, p.border_focus);
    v.widgets.open.bg_stroke = Stroke::new(1.0_f32, p.border_subtle);
    v.widgets.hovered.expansion = 0.0;
    v.widgets.active.expansion = 0.0;
    v.widgets.open.expansion = 0.0;
    // a menu, a dropdown list or a tooltip floats over the work: a soft shadow is what says so
    let shade = if mode.is_dark() { Color32::from_black_alpha(96) } else { Color32::from_black_alpha(28) };
    v.popup_shadow = egui::epaint::Shadow { offset: [0, 3], blur: 10, spread: 0, color: shade };
    v.window_shadow = egui::epaint::Shadow { offset: [0, 6], blur: 18, spread: 0, color: shade };
    // the surface floating popups sit on
    v.widgets.open.bg_fill = p.header;
    // menus, dropdown lists and dialogs carry the same corner as everything else
    v.menu_corner_radius = corner;
    v.window_corner_radius = corner;
    style.spacing.item_spacing = egui::vec2(8.0, 5.0);
    style.spacing.button_padding = egui::vec2(10.0, 3.0);
    // compact floating scrollbars with clear handle contrast in both themes
    style.spacing.scroll = egui::style::ScrollStyle {
        bar_width: 6.0,
        handle_min_length: 24.0,
        floating_width: 3.0,
        foreground_color: true,
        ..egui::style::ScrollStyle::floating()
    };
    style.interaction.resize_grab_radius_side = 5.0;
    style.interaction.resize_grab_radius_corner = 8.0;
    // one height for every button, field and dropdown, so a toolbar row lines up
    style.spacing.interact_size.y = CONTROL_H;
    style.text_styles.insert(egui::TextStyle::Body, FontId::proportional(FONT_UI));
    style.text_styles.insert(egui::TextStyle::Button, FontId::proportional(FONT_UI));
    style.text_styles.insert(egui::TextStyle::Monospace, FontId::monospace(FONT_CODE));
    style.text_styles.insert(egui::TextStyle::Small, FontId::proportional(FONT_CAPTION));
    style.text_styles.insert(egui::TextStyle::Heading, FontId::new(FONT_TITLE, FontFamily::Name("bold".into())));
    ctx.set_style(style);
}

/// The one control height every button, text field, dropdown and toolbar control is laid out
/// at, so a row of mixed controls shares a baseline and a centre line.
pub const CONTROL_H: f32 = TOOLBAR_H;

/// The one corner radius, on every control and every framed surface.
pub const CORNER: u8 = 2;

/// Muted captions, badge text and column counts.
pub const FONT_CAPTION: f32 = 11.0;
/// Dense table text and UI controls: the size most of the app is written in.
pub const FONT_UI: f32 = 12.5;
/// Message bodies, hex, and any figure meant to line up under another.
pub const FONT_CODE: f32 = 12.5;
/// Section titles.
pub const FONT_TITLE: f32 = 14.0;

pub fn bold(text: impl Into<String>, size: f32) -> RichText {
    RichText::new(text).font(FontId::new(size, FontFamily::Name("bold".into())))
}

/// Bold font when `install_fonts` has registered the `"bold"` family, falling back to the
/// proportional family in bare headless test contexts.
pub fn bold_font(ui: &Ui, size: f32) -> FontId {
    let has_bold = ui.fonts(|f| f.families().iter().any(|fam| *fam == FontFamily::Name("bold".into())));
    if has_bold {
        FontId::new(size, FontFamily::Name("bold".into()))
    } else {
        FontId::proportional(size)
    }
}

/// The primary action, as "Start attack", "Open browser", "Next": the accent as a fill, with
/// [`Palette::accent_text`] over it.
pub fn primary_button(ui: &mut Ui, p: &Palette, label: &str) -> egui::Response {
    // drawn twice: once to learn whether the pointer is on it, then again in the shade that
    // answers. egui settles on the second frame, which is the frame anyone can see.
    let id = ui.next_auto_id();
    let fill = match ui.ctx().read_response(id) {
        Some(r) if r.is_pointer_button_down_on() => p.accent_active,
        Some(r) if r.hovered() => p.accent_hover,
        _ => p.accent,
    };
    ui.add(
        egui::Button::new(bold(label, FONT_UI).color(p.accent_text))
            .fill(fill)
            .stroke(Stroke::NONE)
            .corner_radius(egui::CornerRadius::same(p.corner))
            .min_size(egui::vec2(0.0, CONTROL_H)),
    )
}

/// A named action sized by the caller ("Send", "Start attack", "Compare words"). The same
/// face as [`primary_button`] when enabled; subdued surface when disabled so text stays
/// legible and the button never shouts while inactive.
pub fn action_button(ui: &mut Ui, p: &Palette, label: &str, enabled: bool, min_size: egui::Vec2) -> egui::Response {
    let min_size = egui::vec2(min_size.x, min_size.y.max(CONTROL_H));
    let id = ui.next_auto_id();
    let fill = if !enabled {
        p.header
    } else {
        match ui.ctx().read_response(id) {
            Some(r) if r.is_pointer_button_down_on() => p.accent_active,
            Some(r) if r.hovered() => p.accent_hover,
            _ => p.accent,
        }
    };
    let stroke = if enabled { Stroke::NONE } else { Stroke::new(1.0_f32, p.border_subtle) };
    // `ui.add_enabled(false, ...)` already multiplies colours by `disabled_alpha`, so pass
    // `p.text` rather than `p.disabled` to avoid double-dimming disabled buttons in Dark mode.
    let text = if enabled {
        bold(label, FONT_UI).color(p.accent_text)
    } else {
        RichText::new(label).size(FONT_UI).color(p.text)
    };
    ui.add_enabled(
        enabled,
        egui::Button::new(text)
            .fill(fill)
            .stroke(stroke)
            .corner_radius(egui::CornerRadius::same(p.corner))
            .min_size(min_size),
    )
}

/// Secondary button ("Add", "Edit", "Cancel"): regular weight so primary actions stand apart.
pub fn plain_button(ui: &mut Ui, p: &Palette, label: &str, enabled: bool) -> egui::Response {
    secondary_button(ui, p, label, FONT_UI, enabled, egui::vec2(0.0, CONTROL_H))
}

/// Destructive action button ("Delete"): filled in `p.error` with high-contrast text.
pub fn danger_button(ui: &mut Ui, p: &Palette, label: &str, enabled: bool) -> egui::Response {
    let id = ui.next_auto_id();
    let fill = if !enabled {
        p.header
    } else {
        match ui.ctx().read_response(id) {
            Some(r) if r.is_pointer_button_down_on() => blend(p.error, p.strong, 0.2),
            Some(r) if r.hovered() => blend(p.error, p.strong, 0.1),
            _ => p.error,
        }
    };
    let stroke = if enabled { Stroke::NONE } else { Stroke::new(1.0_f32, p.border_subtle) };
    let text = if enabled {
        bold(label, FONT_UI).color(text_on(p.error))
    } else {
        RichText::new(label).size(FONT_UI).color(p.text)
    };
    ui.add_enabled(
        enabled,
        egui::Button::new(text)
            .fill(fill)
            .stroke(stroke)
            .corner_radius(egui::CornerRadius::same(p.corner))
            .min_size(egui::vec2(72.0, CONTROL_H)),
    )
}

/// Painted vector close/clear (`×`) button at standard [`TOOLBAR_H`] size.
pub fn close_button(ui: &mut Ui, p: &Palette, tooltip: &str) -> egui::Response {
    close_button_sized(ui, p, TOOLBAR_H, tooltip)
}

/// Painted vector close/clear (`×`) button at a custom square `size`.
pub fn close_button_sized(ui: &mut Ui, p: &Palette, size: f32, tooltip: &str) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::click());
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, tooltip));
    if resp.hovered() {
        ui.painter().rect_filled(rect, egui::CornerRadius::same(p.corner), p.hover);
    }
    let c = rect.center();
    let arm = (size * 0.22).clamp(3.0, 5.0);
    let stroke = Stroke::new(1.3_f32, if resp.hovered() { p.strong } else { p.disabled });
    ui.painter().line_segment([c + egui::vec2(-arm, -arm), c + egui::vec2(arm, arm)], stroke);
    ui.painter().line_segment([c + egui::vec2(-arm, arm), c + egui::vec2(arm, -arm)], stroke);
    resp.on_hover_text(tooltip)
}

/// Compact inline button for dense list rows and tight tool strips (18px tall, themed stroke/fill).
pub fn compact_button(ui: &mut Ui, p: &Palette, label: &str, enabled: bool) -> egui::Response {
    secondary_button(ui, p, label, FONT_CAPTION, enabled, egui::vec2(0.0, 18.0))
}

fn secondary_button(ui: &mut Ui, p: &Palette, label: &str, font_size: f32, enabled: bool, min_size: egui::Vec2) -> egui::Response {
    let id = ui.next_auto_id();
    let (fill, border) = if !enabled {
        (p.header, p.border_subtle)
    } else {
        match ui.ctx().read_response(id) {
            Some(r) if r.is_pointer_button_down_on() => (p.selection_soft, p.border_focus),
            Some(r) if r.hovered() => (p.hover, p.border_subtle),
            Some(r) if r.has_focus() => (p.header, p.border_focus),
            _ => (p.header, p.border_subtle),
        }
    };
    let txt = RichText::new(label).size(font_size).color(p.text);
    ui.add_enabled(
        enabled,
        egui::Button::new(txt)
            .fill(fill)
            .stroke(Stroke::new(1.0_f32, border))
            .corner_radius(egui::CornerRadius::same(p.corner))
            .min_size(min_size),
    )
}

/// Framed menu trigger matching [`plain_button`] with a painted downward chevron (avoiding
/// missing-glyph Unicode triangles) and a click-to-toggle [`bar_popup`].
pub fn menu_button(
    ui: &mut Ui,
    p: &Palette,
    id: impl std::hash::Hash,
    label: &str,
    add: impl FnOnce(&mut Ui),
) -> egui::Response {
    menu_button_aligned(ui, p, id, label, PopupEdge::Left, add)
}

/// Like [`menu_button`], aligning the popup to `edge` (`PopupEdge::Right` for triggers near the
/// right edge of a bar or modal so the menu opens inward).
pub fn menu_button_aligned(
    ui: &mut Ui,
    p: &Palette,
    id: impl std::hash::Hash,
    label: &str,
    edge: PopupEdge,
    add: impl FnOnce(&mut Ui),
) -> egui::Response {
    let popup_id = ui.id().with(id);
    let open = ui.memory(|m| m.is_popup_open(popup_id));
    const PAD_L: f32 = 10.0;
    const PAD_R: f32 = 8.0;
    const CHEVRON: f32 = 14.0;
    let galley = ui.painter().layout_no_wrap(label.to_string(), FontId::proportional(FONT_UI), p.text);
    let w = PAD_L + galley.size().x + CHEVRON + PAD_R;
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, CONTROL_H), egui::Sense::click());
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, label));
    let fill = if resp.hovered() || open { p.hover } else { p.header };
    let stroke = if open { p.border_focus } else { p.border_subtle };
    ui.painter().rect_filled(rect, egui::CornerRadius::same(p.corner), fill);
    ui.painter().rect_stroke(
        rect,
        egui::CornerRadius::same(p.corner),
        Stroke::new(1.0_f32, stroke),
        egui::StrokeKind::Inside,
    );
    let mid = rect.center().y;
    let gw = galley.size().x;
    ui.painter().galley(
        egui::Align2::LEFT_CENTER.anchor_size(egui::pos2(rect.left() + PAD_L, mid), galley.size()).min,
        galley,
        p.text,
    );
    paint_chevron_down(ui.painter(), egui::pos2(rect.left() + PAD_L + gw + CHEVRON / 2.0 + 1.0, mid), p.disabled);
    bar_popup(ui, popup_id, &resp, edge, add);
    resp
}

/// Fixed-width stacked button for the left-of-table button columns.
pub fn side_button(ui: &mut Ui, p: &Palette, label: &str, enabled: bool) -> egui::Response {
    secondary_button(ui, p, label, FONT_UI, enabled, egui::vec2(76.0, CONTROL_H))
}

/// Text tabs with an accent underline under the selected one (main and sub tabs).
pub fn underline_tabs<T: Copy + PartialEq>(ui: &mut Ui, p: &Palette, items: &[(T, &str)], selected: &mut T, height: f32) {
    if items.is_empty() {
        return;
    }
    let widths: Vec<f32> = items
        .iter()
        .map(|(_, label)| {
            ui.painter()
                .layout_no_wrap((*label).to_string(), FontId::proportional(FONT_UI), p.text)
                .size()
                .x
                + 22.0
        })
        .collect();
    let total: f32 = widths.iter().sum();
    let avail = ui.available_width().max(0.0);
    let scale = if total > avail && total > 0.0 && avail > 0.0 { avail / total } else { 1.0 };
    for (i, (value, label)) in items.iter().enumerate() {
        let is_sel = *selected == *value;
        let galley = ui.painter().layout_no_wrap(
            (*label).to_string(),
            FontId::proportional(FONT_UI),
            if is_sel { p.strong } else { p.text },
        );
        let w = widths[i] * scale;
        let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, height), egui::Sense::click());
        resp.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::Button, true, is_sel, *label));
        // the tab being read is a surface of its own; one not being read lifts only under the
        // pointer, as a rounded pill inset from the strip
        if is_sel {
            ui.painter().rect_filled(rect, egui::CornerRadius { nw: p.corner, ne: p.corner, sw: 0, se: 0 }, p.panel);
        } else if resp.hovered() {
            let pill = rect.shrink2(egui::vec2(2.0, 4.0));
            ui.painter().rect_filled(pill, egui::CornerRadius::same(p.corner), p.hover);
        }
        let pos = egui::Align2::CENTER_CENTER.anchor_size(rect.center(), galley.size()).min;
        let clip = rect.shrink2(egui::vec2(2.0, 0.0)).intersect(ui.clip_rect());
        if clip.is_positive() {
            ui.painter().with_clip_rect(clip).galley(pos, galley, p.text);
        }
        if is_sel {
            let r = egui::Rect::from_min_max(egui::pos2(rect.left(), rect.bottom() - 2.0), rect.right_bottom());
            ui.painter().rect_filled(r, 0.0, p.accent);
        }
        if resp.clicked() {
            *selected = *value;
        }
    }
}

/// Bold section title with the round "?" on its right.
/// One compact strip per tool: the name, and a `?` that explains it on hover.
///
/// The explanation used to sit under the title as a paragraph of its own, on every tab, with a
/// gear beside it that did nothing. A tool is used far more often than it is read about, so
/// the words move into the tooltip and the vertical space goes to the work.
pub fn section_title(ui: &mut Ui, p: &Palette, title: &str, description: &str) -> bool {
    let mut clicked = false;
    ui.horizontal(|ui| {
        ui.label(bold(title, FONT_TITLE).color(p.strong));
        if !description.is_empty()
            && icon_help(ui, p).on_hover_text(description).clicked()
        {
            clicked = true;
        }
    });
    clicked
}

/// The round `?` that carries a tooltip: a 1px circle with the glyph dead-centre in it.
///
/// Centred on the glyph's *ink*. A galley's `rect` is its line box, which carries the room the
/// font leaves below the baseline for descenders; "?" has none, so centring on the line box
/// leaves the glyph sitting visibly high in the circle. `mesh_bounds` is the rectangle the
/// glyph actually covers, which is what the eye judges the centre by.
pub fn icon_help(ui: &mut Ui, p: &Palette) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(18.0, 18.0), egui::Sense::click());
    let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    let centre = rect.center();
    let lit = resp.hovered();
    if lit {
        ui.painter().circle_filled(centre, 8.0, p.hover);
    }
    ui.painter().circle_stroke(centre, 7.5, Stroke::new(1.0_f32, if lit { p.strong } else { p.disabled }));
    let colour = if lit { p.strong } else { p.text };
    let galley = ui.painter().layout_no_wrap("?".to_string(), FontId::proportional(11.0), colour);
    ui.painter().galley(centre - glyph_ink(&galley).center().to_vec2(), galley, colour);
    resp
}

/// The rectangle a laid-out glyph's ink covers, for placing it by eye rather than by line box.
/// Falls back to the line box when there is no ink to measure -- whitespace, or a font that
/// reported nothing.
fn glyph_ink(galley: &egui::Galley) -> egui::Rect {
    let ink = galley.mesh_bounds;
    if ink.is_positive() && ink.is_finite() {
        ink
    } else {
        galley.rect
    }
}

pub fn paint_gear(painter: &egui::Painter, c0: egui::Pos2, rad: f32, col: Color32) {
    for i in 0..8 {
        let a = i as f32 * std::f32::consts::TAU / 8.0;
        let d = egui::vec2(a.cos(), a.sin());
        painter.line_segment([c0 + d * (rad - 2.0), c0 + d * (rad + 0.5)], Stroke::new(2.2_f32, col));
    }
    painter.circle_stroke(c0, rad - 2.0, Stroke::new(1.4_f32, col));
    painter.circle_stroke(c0, 2.2, Stroke::new(1.2_f32, col));
}

pub fn paint_globe(painter: &egui::Painter, c0: egui::Pos2, rad: f32, col: Color32) {
    let s = Stroke::new(1.2_f32, col);
    painter.circle_stroke(c0, rad, s);
    painter.line_segment([c0 - egui::vec2(rad, 0.0), c0 + egui::vec2(rad, 0.0)], s);
    painter.line_segment([c0 - egui::vec2(0.0, rad), c0 + egui::vec2(0.0, rad)], s);
    painter.add(egui::Shape::ellipse_stroke(c0, egui::vec2(rad * 0.45, rad), s));
}

/// Small toggle switch, filled in the accent when on, with an explicit accessible label.
pub fn toggle_labeled(ui: &mut Ui, on: &mut bool, label: &str) -> egui::Response {
    let p = palette(if ui.visuals().dark_mode { ThemeMode::DarkWorkstation } else { ThemeMode::LightWorkstation });
    let p = &p;
    let (rect, mut resp) = ui.allocate_exact_size(egui::vec2(28.0, 15.0), egui::Sense::click());
    if resp.clicked() {
        *on = !*on;
        resp.mark_changed();
    }
    let label_owned = label.to_string();
    resp.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::Checkbox, ui.is_enabled(), *on, label_owned.clone()));
    let bg = match (*on, resp.hovered()) {
        (true, true) => p.accent_hover,
        (true, false) => p.accent,
        (false, true) => p.hover,
        (false, false) => p.header,
    };
    ui.painter().rect_filled(rect, 7.5, bg);
    if resp.has_focus() {
        let ring_col = if *on { p.strong } else { p.border_focus };
        ui.painter().rect_stroke(rect, 7.5, Stroke::new(1.5_f32, ring_col), egui::StrokeKind::Outside);
    } else if !*on {
        let stroke_col = if resp.hovered() { p.disabled } else { p.border_subtle };
        ui.painter().rect_stroke(rect, 7.5, Stroke::new(1.0_f32, stroke_col), egui::StrokeKind::Inside);
    }
    let x = if *on { rect.right() - 7.5 } else { rect.left() + 7.5 };
    ui.painter().circle_filled(egui::pos2(x, rect.center().y), 5.0, text_on(bg));
    resp
}

/// Small toggle switch, filled in the accent when on.
#[allow(dead_code)]
pub fn toggle(ui: &mut Ui, on: &mut bool) -> egui::Response {
    toggle_labeled(ui, on, "Toggle")
}

#[derive(Clone, Copy)]
pub enum EmptyIcon {
    SiteMap,
    History,
    Intercept,
    Logger,
    Organizer,
    Radar,
    Repeater,
}

impl EmptyIcon {
    /// The drawn icon for a name used with `empty_state_card` ("repeater", "sitemap", ...).
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "sitemap" => EmptyIcon::SiteMap,
            "history" => EmptyIcon::History,
            "intercept" => EmptyIcon::Intercept,
            "logger" => EmptyIcon::Logger,
            "organizer" => EmptyIcon::Organizer,
            "radar" => EmptyIcon::Radar,
            "repeater" => EmptyIcon::Repeater,
            _ => return None,
        })
    }

    fn name(self) -> &'static str {
        match self {
            EmptyIcon::SiteMap => "sitemap",
            EmptyIcon::History => "history",
            EmptyIcon::Intercept => "intercept",
            EmptyIcon::Logger => "logger",
            EmptyIcon::Organizer => "organizer",
            EmptyIcon::Radar => "radar",
            EmptyIcon::Repeater => "repeater",
        }
    }
}

const EMPTY_ICON: egui::Vec2 = egui::vec2(40.0, 40.0);
const EMPTY_MAX_WIDTH: f32 = 340.0;

/// "Nothing here yet" state, centred horizontally and vertically in the space left in `ui`
/// (which it then fills): an icon (a drawn illustration named as in `EmptyIcon::from_name`,
/// or any other text as a glyph), a bold title, a dimmed wrapped subtitle, and an optional
/// button. Sits directly on the workspace surface without a nested card box.
pub fn empty_state_card(ui: &mut Ui, icon: Option<&str>, title: &str, subtitle: &str, action_label: Option<&str>) -> Option<egui::Response> {
    let p = palette(if ui.visuals().dark_mode { ThemeMode::DarkWorkstation } else { ThemeMode::LightWorkstation });
    let avail = ui.available_rect_before_wrap();
    let width = EMPTY_MAX_WIDTH.min((avail.width() - 24.0).max(80.0)).max(80.0);
    // measure first, so the whole block (not just its top) sits in the middle
    let title_font = FontId::new(FONT_TITLE, egui::FontFamily::Name("bold".into()));
    let sub_font = FontId::proportional(FONT_UI);
    let title_h = ui.fonts(|f| f.row_height(&title_font));
    let sub_h = if subtitle.is_empty() {
        0.0
    } else {
        ui.fonts(|f| f.layout(subtitle.to_string(), sub_font.clone(), p.disabled, width).size().y)
    };
    let (gap_icon, gap_title, gap_button, button_h) = (12.0, 6.0, 14.0, CONTROL_H);
    let height = icon.map_or(0.0, |_| EMPTY_ICON.y + gap_icon)
        + title_h
        + if subtitle.is_empty() { 0.0 } else { gap_title + sub_h }
        + action_label.map_or(0.0, |_| gap_button + button_h);
    let top = (avail.center().y - height / 2.0).max(avail.top() + 8.0);
    let card = egui::Rect::from_min_size(
        egui::pos2(avail.center().x - width / 2.0, top),
        egui::vec2(width, height.min((avail.bottom() - top).max(0.0))),
    );
    let mut clicked = None;
    ui.allocate_new_ui(egui::UiBuilder::new().max_rect(card), |ui| {
        ui.set_clip_rect(avail.intersect(ui.clip_rect()));
        ui.vertical_centered(|ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            if let Some(name) = icon {
                let (r, _) = ui.allocate_exact_size(EMPTY_ICON, egui::Sense::hover());
                match EmptyIcon::from_name(name) {
                    Some(drawn) => paint_empty_icon(ui.painter(), r, drawn, &p),
                    None => { ui.painter().text(r.center(), egui::Align2::CENTER_CENTER, name, FontId::proportional(32.0), p.text); }
                }
                ui.add_space(gap_icon);
            }
            ui.label(RichText::new(title).font(title_font.clone()).color(p.strong));
            if !subtitle.is_empty() {
                ui.add_space(gap_title);
                ui.add(egui::Label::new(RichText::new(subtitle).font(sub_font.clone()).color(p.disabled)).wrap());
            }
            if let Some(label) = action_label {
                ui.add_space(gap_button);
                clicked = Some(primary_button(ui, &p, label));
            }
        });
    });
    // own the rest of this area
    ui.allocate_rect(avail, egui::Sense::hover());
    clicked
}

/// `empty_state_card` with one of the drawn icons. Returns (learn_more_clicked, primary_clicked);
/// the first is always false (there is no "Learn more" link).
pub fn empty_state(
    ui: &mut Ui,
    _p: &Palette,
    icon: EmptyIcon,
    title: &str,
    text: &str,
    primary: Option<&str>,
) -> (bool, bool) {
    let r = empty_state_card(ui, Some(icon.name()), title, text, primary);
    (false, r.is_some_and(|r| r.clicked()))
}

/// One quiet monochrome line icon, drawn inside a rounded badge.
pub fn paint_empty_icon(painter: &egui::Painter, r: egui::Rect, icon: EmptyIcon, p: &Palette) {
    let badge = egui::Rect::from_center_size(r.center(), EMPTY_ICON);
    painter.rect_filled(badge, egui::CornerRadius::same(p.corner), p.header);
    painter.rect_stroke(
        badge,
        egui::CornerRadius::same(p.corner),
        Stroke::new(1.0_f32, p.border_subtle),
        egui::StrokeKind::Inside,
    );
    let cc = badge.center();
    let ink = Stroke::new(1.5_f32, p.disabled);
    let at = |dx: f32, dy: f32| cc + egui::vec2(dx, dy);
    let line = |a: egui::Pos2, b: egui::Pos2| painter.line_segment([a, b], ink);
    // every icon is drawn inside the same 22x22 box in the middle of the badge
    match icon {
        // three nodes joined by the branches between them
        EmptyIcon::SiteMap => {
            line(at(-7.0, -7.0), at(-7.0, 7.0));
            line(at(-7.0, -7.0), at(5.0, -7.0));
            line(at(-7.0, 0.0), at(5.0, 0.0));
            line(at(-7.0, 7.0), at(5.0, 7.0));
            for dy in [-7.0, 0.0, 7.0] {
                painter.circle_stroke(at(7.5, dy), 2.5, ink);
            }
        }
        // a sheet of paper with lines of text on it
        EmptyIcon::History | EmptyIcon::Logger => {
            let page = egui::Rect::from_min_max(at(-7.0, -9.0), at(7.0, 9.0));
            painter.rect_stroke(page, egui::CornerRadius::same(2), ink, egui::StrokeKind::Inside);
            for dy in [-4.0, 0.0, 4.0] {
                line(at(-4.0, dy), at(4.0, dy));
            }
        }
        // a tray with a tab above it
        EmptyIcon::Organizer => {
            line(at(-8.0, -6.0), at(-1.0, -6.0));
            let body = egui::Rect::from_min_max(at(-9.0, -2.0), at(9.0, 8.0));
            painter.rect_stroke(body, egui::CornerRadius::same(2), ink, egui::StrokeKind::Inside);
            line(at(-9.0, 3.0), at(9.0, 3.0));
        }
        // two bars: traffic held rather than passed
        EmptyIcon::Intercept => {
            for dx in [-4.0, 4.0] {
                line(at(dx, -8.0), at(dx, 8.0));
            }
            painter.circle_stroke(cc, 11.0, Stroke::new(1.0_f32, p.border_subtle));
        }
        // pulse rings going out from a point, and one return
        EmptyIcon::Radar => {
            for k in 1..=3 {
                painter.circle_stroke(cc, 3.5 * k as f32, ink);
            }
            painter.circle_filled(at(7.0, -7.0), 2.0, p.accent);
        }
        // a packet out and a packet back
        EmptyIcon::Repeater => {
            line(at(-8.0, -5.0), at(6.0, -5.0));
            line(at(2.0, -9.0), at(7.0, -5.0));
            line(at(2.0, -1.0), at(7.0, -5.0));
            line(at(8.0, 5.0), at(-6.0, 5.0));
            line(at(-2.0, 1.0), at(-7.0, 5.0));
            line(at(-2.0, 9.0), at(-7.0, 5.0));
        }
    }
}

/// Table header row: raised bar with column titles clipped to their column widths.
pub fn table_header(ui: &mut Ui, p: &Palette, cols: &[(&str, f32)]) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 22.0), egui::Sense::hover());
    ui.painter().rect_filled(rect, 0.0, p.header);
    let mut x = rect.left() + 6.0;
    for (i, (name, w)) in cols.iter().enumerate() {
        let clip = egui::Rect::from_min_max(
            egui::pos2(x, rect.top()),
            egui::pos2((x + w - 8.0).min(rect.right()).max(x), rect.bottom()),
        )
        .intersect(ui.clip_rect());
        if clip.is_positive() {
            ui.painter().with_clip_rect(clip).text(
                egui::pos2(x, rect.center().y),
                egui::Align2::LEFT_CENTER,
                *name,
                bold_font(ui, FONT_CAPTION),
                p.text,
            );
        }
        x += w;
        if i + 1 < cols.len() {
            ui.painter().line_segment(
                [egui::pos2(x - 4.0, rect.top() + 3.0), egui::pos2(x - 4.0, rect.bottom() - 3.0)],
                Stroke::new(1.0_f32, p.border_subtle),
            );
        }
    }
}

/// How tall a table row is when it holds nothing but text.
pub const ROW_HEIGHT: f32 = 23.0;

/// How tall a table row is when it holds widgets of its own -- a dropdown, an editor --
/// rather than text alone: enough room for the controls to sit in.
pub const WIDGET_ROW_HEIGHT: f32 = 24.0;

/// A table row the caller fills in: the background is painted here and the rectangle of each
/// column comes back, for text to be drawn in with [`cell_text`] or a widget to be put in
/// with `Ui::put`.
///
/// The background is the selection colour, else a wash of `tint` over the row -- a
/// highlighted item, kept faint enough to read dark text or light text on -- else the stripe.
/// The row senses clicks, as [`table_row`] does, and anything the caller puts in it is added
/// afterwards and so lies on top: a click on a dropdown in a cell goes to the dropdown, and a
/// click anywhere else in the row goes to the row.
#[allow(clippy::too_many_arguments)]
pub fn table_row_cells(
    ui: &mut Ui,
    p: &Palette,
    id_salt: impl std::hash::Hash,
    widths: &[f32],
    height: f32,
    selected: bool,
    stripe: bool,
    tint: Option<Color32>,
) -> (egui::Response, Vec<egui::Rect>) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), height), egui::Sense::hover());
    // the row is interacted with under an id of its own, from what the row stands for rather
    // than from where it is in the table. egui keeps a context menu, and the hover and drag
    // it tracks, against that id: a row identified by its place loses them the moment the
    // table is re-sorted or the panel above it changes height, which closes an open menu
    // under the pointer.
    let resp = ui.interact(rect, ui.id().with(id_salt), egui::Sense::click());
    let base = if selected {
        p.selection
    } else if resp.hovered() {
        if p.hover == p.row_bg {
            p.banner
        } else {
            p.hover
        }
    } else if stripe {
        p.row_stripe
    } else {
        p.row_bg
    };
    // a selected row keeps the selection colour: of the two things a row can be, which one is
    // being read matters more than which colour it was marked with
    let bg = match tint {
        Some(highlight) if !selected => row_tint(base, highlight),
        _ => base,
    };
    ui.painter().rect_filled(rect, 0.0, bg);
    // the bar is what does the work: solid, the full height of the row, and at the very edge
    // the eye runs down. The row being read claims it in the accent; otherwise it shows
    // whichever colour the row was marked with.
    let edge = match (selected, tint) {
        (true, _) => Some(p.accent),
        (false, Some(highlight)) => Some(highlight),
        (false, None) => None,
    };
    if let Some(colour) = edge {
        let bar = egui::Rect::from_min_max(rect.left_top(), egui::pos2(rect.left() + ROW_ACCENT, rect.bottom()));
        ui.painter().rect_filled(bar, 0.0, colour);
    }
    let mut x = rect.left() + 6.0;
    let cells = widths
        .iter()
        .map(|w| {
            let cell = egui::Rect::from_min_max(egui::pos2(x, rect.top()), egui::pos2((x + w - 8.0).max(x), rect.bottom()));
            x += w;
            cell
        })
        .collect();
    (resp, cells)
}

/// How much of a highlight colour is mixed into the row that carries it.
const ROW_TINT: f32 = 0.12;
/// Light surfaces need a gentler wash so the 3px left accent bar carries the highlight cleanly.
const ROW_TINT_LIGHT: f32 = 0.08;

/// A row's background with a wash of its highlight colour mixed into it.
///
/// Faint on purpose: what marks a highlighted row out is the bar down its left edge, and the
/// wash only has to say which colour it is. Any heavier and the coloured text in the row --
/// the method, the status, the status code -- would be read against a different background
/// from every other row's and lose its contrast.
///
/// The mixing is done here and the result painted once, opaque, rather than laying a
/// translucent rectangle over the row: a translucent paint comes out as many times heavier as
/// the row happens to be painted, and a row is painted more than once per frame.
pub fn row_tint(base: Color32, highlight: Color32) -> Color32 {
    let amount = if base.r() > 180 { ROW_TINT_LIGHT } else { ROW_TINT };
    blend(base, highlight, amount)
}

/// `over` mixed into `under` by `amount` of its strength, as an opaque colour.
pub fn blend(under: Color32, over: Color32, amount: f32) -> Color32 {
    let mix = |a: u8, b: u8| (a as f32 + (b as f32 - a as f32) * amount).round().clamp(0.0, 255.0) as u8;
    Color32::from_rgb(mix(under.r(), over.r()), mix(under.g(), over.g()), mix(under.b(), over.b()))
}

/// How wide the bar down the left edge of a highlighted row is.
const ROW_ACCENT: f32 = 3.0;

/// A small triangle pointing down, drawn rather than written: the bundled fonts have no
/// such glyph. It marks something that opens when it is clicked.
pub fn caret(ui: &Ui, center: egui::Pos2, color: Color32) {
    let pts = vec![
        center + egui::vec2(-3.5, -1.75),
        center + egui::vec2(3.5, -1.75),
        center + egui::vec2(0.0, 2.25),
    ];
    ui.painter().add(egui::Shape::convex_polygon(pts, color, Stroke::NONE));
}

/// Draw one cell's text with right padding and ellipsis truncation so long values do not collide.
pub fn cell_text(ui: &Ui, cell: egui::Rect, text: &str, color: Color32) {
    let max_w = (cell.width() - 6.0).max(0.0);
    if max_w <= 2.0 {
        return;
    }
    let clip = cell.intersect(ui.clip_rect());
    if !clip.is_positive() {
        return;
    }
    let mut job = egui::text::LayoutJob::single_section(
        text.to_string(),
        egui::TextFormat { font_id: FontId::proportional(12.5), color, ..Default::default() },
    );
    job.wrap = egui::text::TextWrapping {
        max_width: max_w,
        max_rows: 1,
        break_anywhere: true,
        overflow_character: Some('\u{2026}'),
    };
    let galley = ui.painter().layout_job(job);
    ui.painter().with_clip_rect(clip).galley(
        egui::pos2(cell.left(), cell.center().y - galley.size().y / 2.0),
        galley,
        color,
    );
}

/// Draw one tabular/numeric cell left-aligned in monospace so digits line up vertically.
pub fn cell_text_mono(ui: &Ui, cell: egui::Rect, text: &str, color: Color32) {
    let max_w = (cell.width() - 6.0).max(0.0);
    if max_w <= 2.0 {
        return;
    }
    let clip = cell.intersect(ui.clip_rect());
    if !clip.is_positive() {
        return;
    }
    let mut job = egui::text::LayoutJob::single_section(
        text.to_string(),
        egui::TextFormat { font_id: FontId::monospace(12.0), color, ..Default::default() },
    );
    job.wrap = egui::text::TextWrapping {
        max_width: max_w,
        max_rows: 1,
        break_anywhere: true,
        overflow_character: Some('\u{2026}'),
    };
    let galley = ui.painter().layout_job(job);
    ui.painter().with_clip_rect(clip).galley(
        egui::pos2(cell.left(), cell.center().y - galley.size().y / 2.0),
        galley,
        color,
    );
}

/// Draw one numeric/tabular cell right-aligned in monospace so digits line up vertically.
pub fn cell_text_right(ui: &Ui, cell: egui::Rect, text: &str, color: Color32) {
    let clip = cell.intersect(ui.clip_rect());
    if clip.is_positive() {
        ui.painter().with_clip_rect(clip).text(
            egui::pos2((cell.right() - 4.0).max(cell.left()), cell.center().y),
            egui::Align2::RIGHT_CENTER,
            text,
            FontId::monospace(12.0),
            color,
        );
    }
}

/// The table header with each column a button: click to sort by it, again to reverse.
/// The column currently sorted on shows a triangle (up: ascending). Returns the column that
/// was clicked, if any; the caller owns the sort state, so every sortable table shares this.
pub fn sort_header<C: Copy + PartialEq>(ui: &mut Ui, p: &Palette, cols: &[(&str, f32, C)], active: Option<C>, ascending: bool) -> Option<C> {
    let wrapped: Vec<(&str, f32, Option<C>)> = cols.iter().map(|&(n, w, c)| (n, w, Some(c))).collect();
    sort_header_optional(ui, p, &wrapped, active, ascending)
}

/// Like [`sort_header`], but columns with `None` are non-sortable (no hover fill, click, or
/// misleading "Sort by ..." tooltip).
pub fn sort_header_optional<C: Copy + PartialEq>(
    ui: &mut Ui,
    p: &Palette,
    cols: &[(&str, f32, Option<C>)],
    active: Option<C>,
    ascending: bool,
) -> Option<C> {
    let mut clicked = None;
    let (rect, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 22.0), egui::Sense::hover());
    ui.painter().rect_filled(rect, 0.0, p.header);
    let mut x = rect.left();
    for (i, (name, w, col)) in cols.iter().enumerate() {
        let cell = egui::Rect::from_min_max(egui::pos2(x, rect.top()), egui::pos2((x + w).min(rect.right()).max(x), rect.bottom()));
        let text_clip = egui::Rect::from_min_max(
            egui::pos2(x + 6.0, rect.top()),
            egui::pos2((cell.right() - 4.0).max(x + 6.0), rect.bottom()),
        )
        .intersect(ui.clip_rect());
        if let Some(col_id) = *col {
            let r = ui.interact(cell, ui.id().with(("sort_col", i)), egui::Sense::click());
            r.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, *name));
            if r.hovered() {
                ui.painter().rect_filled(cell, 0.0, p.hover);
            }
            if text_clip.is_positive() {
                let col_fg = if active == Some(col_id) || r.hovered() { p.strong } else { p.text };
                let label = ui.painter().with_clip_rect(text_clip).text(
                    egui::pos2(x + 6.0, rect.center().y),
                    egui::Align2::LEFT_CENTER,
                    *name,
                    bold_font(ui, FONT_CAPTION),
                    col_fg,
                );
                if active == Some(col_id) {
                    let c = egui::pos2((label.right() + 8.0).min(cell.right() - 8.0), rect.center().y);
                    let pts = if ascending {
                        vec![c + egui::vec2(-3.5, 2.0), c + egui::vec2(3.5, 2.0), c + egui::vec2(0.0, -2.5)]
                    } else {
                        vec![c + egui::vec2(-3.5, -2.0), c + egui::vec2(3.5, -2.0), c + egui::vec2(0.0, 2.5)]
                    };
                    ui.painter().add(egui::Shape::convex_polygon(pts, p.strong, Stroke::NONE));
                }
            }
            if r.on_hover_text(format!("Sort by {name}")).clicked() {
                clicked = Some(col_id);
            }
        } else if text_clip.is_positive() {
            ui.painter().with_clip_rect(text_clip).text(
                egui::pos2(x + 6.0, rect.center().y),
                egui::Align2::LEFT_CENTER,
                *name,
                bold_font(ui, FONT_CAPTION),
                p.text,
            );
        }
        x += w;
        if i + 1 < cols.len() {
            ui.painter().line_segment(
                [egui::pos2(x - 4.0, rect.top() + 3.0), egui::pos2(x - 4.0, rect.bottom() - 3.0)],
                Stroke::new(1.0_f32, p.border_subtle),
            );
        }
    }
    clicked
}

/// The colour a table cell's text takes. A cell given a semantic colour of its own keeps it,
/// selected or not: in the severity column the colour *is* the information, and flattening it to
/// the selection's text colour threw that away exactly when the row was being read. Muted
/// metadata (`p.disabled`) promotes to `p.selection_text` on a selected row so it stays legible.
fn cell_color(p: &Palette, col: Option<Color32>, selected: bool) -> Color32 {
    match col {
        Some(c) if selected && c == p.disabled => p.selection_text,
        Some(c) => c,
        None if selected => p.selection_text,
        None => p.text,
    }
}

/// One table row (text cells at the same widths). Returns the click response.
pub fn table_row(ui: &mut Ui, p: &Palette, cells: &[(String, f32, Option<Color32>)], selected: bool, stripe: bool) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(ui.available_width(), ROW_HEIGHT), egui::Sense::click());
    let bg = if selected {
        p.selection
    } else if resp.hovered() {
        p.hover
    } else if stripe {
        p.row_stripe
    } else {
        p.row_bg
    };
    ui.painter().rect_filled(rect, 0.0, bg);
    if selected {
        let bar = egui::Rect::from_min_max(rect.left_top(), egui::pos2(rect.left() + ROW_ACCENT, rect.bottom()));
        ui.painter().rect_filled(bar, 0.0, p.accent);
    }
    let mut x = rect.left() + 6.0;
    for (text, w, col) in cells {
        let clip = egui::Rect::from_min_max(
            egui::pos2(x, rect.top()),
            egui::pos2((x + w - 8.0).min(rect.right()).max(x), rect.bottom()),
        )
        .intersect(ui.clip_rect());
        if clip.is_positive() {
            ui.painter().with_clip_rect(clip).text(
                egui::pos2(x, rect.center().y),
                egui::Align2::LEFT_CENTER,
                text,
                FontId::proportional(12.5),
                cell_color(p, *col, selected),
            );
        }
        x += w;
    }
    resp
}

/// Side-by-side columns, with the check egui's own `Ui::columns` is missing. It divides the
/// space left by the number of columns without making sure there is any ("TODO: ensure there
/// is space", says its source) and hands the result to `set_width`, which panics on a negative
/// width -- so a window dragged narrow enough takes the app with it. Below the width the
/// columns need, they are laid out at that width inside a sideways scroll area instead.
pub fn columns<R>(ui: &mut Ui, count: usize, add: impl FnOnce(&mut [Ui]) -> R) -> R {
    /// Narrower than this a column has nothing left to show.
    const MIN_COLUMN: f32 = 40.0;
    let count = count.max(1);
    let needed = MIN_COLUMN * count as f32 + ui.spacing().item_spacing.x * (count as f32 - 1.0);
    if ui.available_width() >= needed {
        return ui.columns(count, |columns| {
            // a column is whatever width it was handed: nothing inside one may decide that
            // the window has to stay wider than it is
            for column in columns.iter_mut() {
                column.set_min_width(0.0);
            }
            add(columns)
        });
    }
    egui::ScrollArea::horizontal().show(ui, |ui| {
        ui.set_max_width(needed);
        ui.columns(count, add)
    }).inner
}

/// Space left around a resizable window when it first opens, so no border of it is flush
/// against the edge of the screen and every one can be taken hold of.
const WINDOW_MARGIN: f32 = 48.0;
/// The smallest a resizable window's contents may be squeezed to. Small enough that the
/// window is never held open by what is inside it.
const WINDOW_MIN: egui::Vec2 = egui::vec2(360.0, 240.0);
/// Kept clear between the largest a window may grow to and the edge of the screen.
const WINDOW_SLACK: f32 = 16.0;

/// What a window adds around the area its contents are given: the frame's margins and
/// outline, and across the top the title bar and the hairline under it.
///
/// Every bound a window is given -- the minimum, the maximum -- applies to its contents, and
/// the chrome is added outside them. egui works this sum out for itself when it caps a window
/// to the screen, but leaves the frame's margins out of that one, so a window held back by
/// egui's cap alone still comes out a little larger than the display it is on. Taking the
/// chrome off here is what keeps the whole of the window inside the screen.
///
/// It is measured from the window itself, by [`show_resizable_window`], since only the window
/// knows how tall its own title bar came out. Until it has been drawn once, a deliberate
/// over-estimate stands in: a window a few pixels smaller than it could be, and never one too
/// large to fit.
fn window_chrome(ctx: &egui::Context, id: egui::Id) -> egui::Vec2 {
    ctx.data(|d| d.get_temp(chrome_id(id))).unwrap_or_else(|| {
        let style = ctx.style();
        let frame = egui::Frame::window(&style);
        // a row of text in the frame's margins, with the frame's hairline under it
        let title_bar = style.spacing.interact_size.y.max(24.0) + frame.inner_margin.sum().y + frame.stroke.width;
        frame.total_margin().sum() + egui::vec2(0.0, title_bar)
    })
}

/// Where a window's measured chrome is kept between frames.
fn chrome_id(id: egui::Id) -> egui::Id {
    id.with("window_chrome")
}

/// The smallest the contents of a resizable window may be on this screen.
fn window_min(ctx: &egui::Context) -> egui::Vec2 {
    // never negative: a window can be asked for on a screen smaller than the margins
    let room = (ctx.screen_rect().size() - egui::Vec2::splat(WINDOW_MARGIN * 2.0)).max(egui::Vec2::splat(80.0));
    WINDOW_MIN.min(room)
}

/// A floating window the user can resize, with bounds worked out from the screen it opens on:
/// about 85% of it, centred, leaving a margin on every side so all four resize borders are on
/// screen and can be taken hold of. The minimum is small and does not depend on what is inside,
/// so dragging the left or top border shrinks the window instead of pushing it sideways. The
/// maximum is the screen less the chrome and a hair, worked out again on every frame, so no
/// sequence of drags can leave a window larger than the display it is on.
///
/// No anchor is set, on purpose. An anchor pins one corner every frame, so dragging the
/// opposite border moves the whole window rather than resizing it. `constrain` takes its
/// place: it keeps the window inside the screen, and egui also uses it to cap a window that
/// was left larger than the screen it now opens on, which is what brings a window saved on a
/// bigger display back into view.
pub fn resizable_window<'a>(ctx: &egui::Context, id: egui::Id, title: impl Into<egui::WidgetText>) -> egui::Window<'a> {
    let screen = ctx.screen_rect();
    let min = window_min(ctx);
    let room = (screen.size() - egui::Vec2::splat(WINDOW_MARGIN * 2.0)).max(egui::Vec2::splat(80.0));
    let size = (screen.size() * 0.85).min(room);
    // the room left for the contents once the chrome has taken its share, less a hair so the
    // window is never flush with the edge of the screen. The floor wins on a screen too
    // small to hold even that: a maximum below the minimum is not a size at all.
    let max = (screen.size() - window_chrome(ctx, id) - egui::Vec2::splat(WINDOW_SLACK)).max(min);
    egui::Window::new(title)
        .id(id)
        .default_rect(egui::Rect::from_center_size(screen.center(), size))
        .min_width(min.x)
        .min_height(min.y)
        .max_width(max.x)
        .max_height(max.y)
        .resizable(true)
        // there is no roll-up caret on a dialog of this era: it is closed, not collapsed
        .collapsible(false)
        .constrain(true)
}

/// Show a window built by [`resizable_window`], keeping the far border still when the near
/// one is dragged past a size the window cannot be drawn at.
///
/// A border drag puts the dragged edge under the pointer and leaves the opposite one where it
/// is, which is right for as long as the size between them is one the window can take. Once
/// it is not -- smaller than the window can shrink to, or larger than the screen allows --
/// the size stops following the pointer and the position does not: egui puts the near edge
/// under the pointer anyway, the far edge travels with it, and the window walks off across
/// the screen. Dragging the near border inwards walks the far one out of the far side of the
/// screen; carrying on outwards walks the near one off its own side, title bar and all.
///
/// So on those frames the window is held where it stood on the last frame that still resized
/// it, and taken out of the drag for as long as the pointer stays past the border. What does
/// the taking out is `movable`: it is what decides whether the left and top borders can be
/// dragged at all -- the right and bottom ones stay live either way -- and, unlike the
/// resizable flag, it belongs to the window's position and not to the state that remembers
/// the size a drag is asking for. That state is left alone, so letting the border go, or
/// dragging it back the other way, carries on from the size that is on screen rather than
/// from one the window had several frames ago.
///
/// Where the drag has got to is worked out before the window is drawn, so there is no frame
/// on which the window is drawn slid over and put back afterwards.
pub fn show_resizable_window<R>(
    ctx: &egui::Context,
    id: egui::Id,
    title: impl Into<egui::WidgetText>,
    open: &mut bool,
    add: impl FnOnce(&mut Ui) -> R,
) -> Option<egui::InnerResponse<Option<R>>> {
    let previous_id = id.with("previous_rect");
    let previous: Option<egui::Rect> = ctx.data(|d| d.get_temp(previous_id));
    let pointer = ctx.input(|i| i.pointer.interact_pos());

    // Which border the pointer has hold of. The ids are the ones egui gives a window's resize
    // borders, and which one is being dragged is read from the pointer rather than from the
    // borders themselves, so it is still there to be read on the frames when the near
    // borders are not registered at all. A drag of the title bar is neither of them, and
    // moves the whole window as it should.
    let border = egui::Id::new(egui::LayerId::new(egui::Order::Middle, id)).with("edge_drag");
    let dragged = ctx.dragged_id();
    let dragging = |names: [&str; 3]| {
        dragged.is_some_and(|held| names.iter().any(|name| held == border.with(name)))
    };
    let from_left = dragging(["left", "left_top", "left_bottom"]);
    let from_top = dragging(["top", "left_top", "right_top"]);

    // The smallest and largest the window is ever drawn at, chrome and all.
    let chrome = window_chrome(ctx, id);
    let floor = window_min(ctx) + chrome;
    let ceiling = (ctx.screen_rect().size() - egui::Vec2::splat(WINDOW_SLACK)).max(floor);
    // Keeping the far edge where it is, the near one can be put anywhere between the two: no
    // closer than the floor leaves it, no further than the ceiling allows. A pointer outside
    // that is asking for a window that cannot be drawn, so the window is held still instead.
    let hold = previous
        .zip(pointer)
        .filter(|(was, at)| {
            (from_left && (at.x < was.right() - ceiling.x || at.x > was.right() - floor.x))
                || (from_top && (at.y < was.bottom() - ceiling.y || at.y > was.bottom() - floor.y))
        })
        .map(|(was, _)| was);

    let mut window = resizable_window(ctx, id, title).open(open);
    if let Some(was) = hold {
        window = window.current_pos(was.left_top()).movable(false);
    }
    // what the contents took, which is what the window was drawn around: the difference
    // between the two is the chrome, for the next frame to work its bounds out from
    let mut content = None;
    let shown = window.show(ctx, |ui| {
        let inner = add(ui);
        content = Some(ui.min_rect().size());
        inner
    });
    match (shown.as_ref(), content) {
        (Some(response), Some(content)) => ctx.data_mut(|d| {
            let rect = response.response.rect;
            d.insert_temp(previous_id, rect);
            d.insert_temp(chrome_id(id), (rect.size() - content).max(egui::Vec2::ZERO));
        }),
        // closed, or collapsed, or faded out: nothing to measure, and nowhere it has to stay
        _ => ctx.data_mut(|d| d.remove::<egui::Rect>(previous_id)),
    }
    shown
}

/// Dark well behind a table body, filling the given height and the available width.
pub fn table_well(ui: &mut Ui, p: &Palette, height: f32, add: impl FnOnce(&mut Ui)) {
    let width = ui.available_width();
    table_well_sized(ui, p, width, height, add);
}

/// Table well of an exact width. Its contents always stack top to bottom, even when the
/// well sits in a horizontal row (next to a button column, say); otherwise the header and
/// the rows would be laid out side by side.
///
/// The width and height are floored at zero: a window dragged narrower than the panels
/// inside it leaves negative space over, and egui asserts on a negative size.
pub fn table_well_sized(ui: &mut Ui, p: &Palette, width: f32, height: f32, add: impl FnOnce(&mut Ui)) {
    let r = egui::Frame::new()
        .fill(p.row_bg)
        .stroke(Stroke::new(1.0_f32, p.border_subtle))
        .corner_radius(egui::CornerRadius::same(p.corner))
        .show(ui, |ui| {
            ui.set_min_height(height.max(0.0));
            ui.set_width((width - 2.0).max(0.0));
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                add(ui);
            });
        });
    let _ = r;
}

/// Column widths for a table `avail` wide: every column gets its minimum, and what's left
/// is shared out by weight. Columns with weight 0 stay at their minimum.
pub fn fit_columns(avail: f32, cols: &[(f32, f32)]) -> Vec<f32> {
    let min_total: f32 = cols.iter().map(|c| c.0).sum();
    let weights: f32 = cols.iter().map(|c| c.1).sum();
    let spare = (avail - min_total).max(0.0);
    cols.iter().map(|&(min, w)| if weights > 0.0 { min + spare * w / weights } else { min }).collect()
}

/// A table that fits the available width while its columns' minimums fit, and otherwise
/// scrolls sideways inside its own area (never widening its container). `add` gets the
/// column widths to use.
pub fn fitted_table(ui: &mut Ui, p: &Palette, id: impl std::hash::Hash, height: f32, cols: &[(f32, f32)], add: impl FnOnce(&mut Ui, &[f32])) {
    // never negative: a squeezed window can leave a panel with less than no room
    let avail = ui.available_width().max(0.0);
    let min_total: f32 = cols.iter().map(|c| c.0).sum::<f32>() + 12.0;
    if min_total <= avail {
        let widths = fit_columns((avail - 12.0).max(0.0), cols);
        table_well(ui, p, height, |ui| add(ui, &widths));
    } else {
        let widths = fit_columns((min_total - 12.0).max(0.0), cols);
        // reserve room for the horizontal scrollbar so the table doesn't overflow vertically
        let bar_h = ui.spacing().scroll.bar_width + ui.spacing().scroll.bar_inner_margin + 2.0;
        let inner_h = (height - bar_h).max(0.0);
        egui::ScrollArea::horizontal().id_salt(id).auto_shrink([false, true]).max_width(avail).show(ui, |ui| {
            table_well_sized(ui, p, min_total, inner_h, |ui| add(ui, &widths));
        });
    }
}

/// Recessed well frame for code, payload, paste, and diff panes (white in Light theme,
/// deep well in Dark theme, crisp 1px subtle border and shared corner).
pub fn input_frame(p: &Palette) -> egui::Frame {
    egui::Frame::new()
        .fill(p.bg_input)
        .stroke(Stroke::new(1.0_f32, p.border_subtle))
        .corner_radius(egui::CornerRadius::same(p.corner))
}

/// Subtle informational or warning banner frame.
pub fn banner_frame(p: &Palette) -> egui::Frame {
    egui::Frame::new()
        .fill(p.banner)
        .stroke(Stroke::new(1.0_f32, p.border_subtle))
        .corner_radius(egui::CornerRadius::same(p.corner))
        .inner_margin(egui::Margin::symmetric(10, 6))
}

/// Vertically centred label for 2-column `egui::Grid` forms so labels align with `CONTROL_H`
/// text fields, dropdowns and drag values beside them.
pub fn grid_label(ui: &mut Ui, p: &Palette, text: &str) {
    let galley = ui.painter().layout_no_wrap(text.to_string(), FontId::proportional(FONT_UI), p.text);
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(galley.size().x, CONTROL_H), egui::Sense::hover());
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Label, true, text));
    ui.painter().galley(egui::Align2::LEFT_CENTER.anchor_size(rect.left_center(), galley.size()).min, galley, p.text);
}

/// Screen-safe width for modal dialogs so they never clip off narrow viewports.
pub fn modal_width(ctx: &egui::Context, ideal: f32) -> f32 {
    let max_w = (ctx.screen_rect().width() - 48.0).max(260.0);
    ideal.min(max_w)
}

/// Crisp 12×12 overlapping-sheets copy icon.
pub fn paint_copy_icon(painter: &egui::Painter, centre: egui::Pos2, col: Color32) {
    let c0 = centre.round();
    let s = Stroke::new(1.2_f32, col);
    let front = egui::Rect::from_min_max(c0 + egui::vec2(-2.5, -1.5), c0 + egui::vec2(4.5, 5.5));
    painter.rect_stroke(front, egui::CornerRadius::same(1), s, egui::StrokeKind::Middle);
    // back sheet: top and left edges peeking behind
    let back_pts = vec![
        c0 + egui::vec2(-2.5, 2.5),
        c0 + egui::vec2(-4.5, 2.5),
        c0 + egui::vec2(-4.5, -4.5),
        c0 + egui::vec2(2.5, -4.5),
        c0 + egui::vec2(2.5, -1.5),
    ];
    painter.add(egui::Shape::line(back_pts, s));
}

/// Crisp warning triangle with exclamation mark (replaces missing Unicode "⚠" glyph).
pub fn paint_warning_icon(painter: &egui::Painter, centre: egui::Pos2, col: Color32) {
    let c0 = centre.round();
    let s = Stroke::new(1.3_f32, col);
    painter.add(egui::Shape::closed_line(
        vec![c0 + egui::vec2(0.0, -5.5), c0 + egui::vec2(6.0, 5.0), c0 + egui::vec2(-6.0, 5.0)],
        s,
    ));
    painter.line_segment([c0 + egui::vec2(0.0, -2.0), c0 + egui::vec2(0.0, 1.5)], s);
    painter.circle_filled(c0 + egui::vec2(0.0, 3.3), 0.9, col);
}

/// Crisp eye icon for the command palette's intercept toggle.
pub fn paint_eye_icon(painter: &egui::Painter, centre: egui::Pos2, col: Color32) {
    let c0 = centre.round();
    let s = Stroke::new(1.3_f32, col);
    painter.add(egui::Shape::ellipse_stroke(c0, egui::vec2(6.0, 3.6), s));
    painter.circle_filled(c0, 1.8, col);
}

/// Crisp list/log icon for the command palette's Event log action.
pub fn paint_log_icon(painter: &egui::Painter, centre: egui::Pos2, col: Color32) {
    let c0 = centre.round();
    let s = Stroke::new(1.3_f32, col);
    for dy in [-3.5_f32, 0.0, 3.5] {
        painter.line_segment([c0 + egui::vec2(-5.0, dy), c0 + egui::vec2(5.0, dy)], s);
    }
}

/// Whichever of the palette's near-black and near-white reads better on `fill`.
///
/// For text on a coloured fill that is neither of the theme's surfaces nor the accent -- a
/// destructive action's crimson, a highlight swatch. The answer depends on the fill alone, so
/// it is the same in either theme.
pub fn text_on(fill: Color32) -> Color32 {
    // Pick whichever of the palette's near-black and near-white gives the higher WCAG contrast ratio.
    let lum = |c: Color32| {
        let channel = |v: u8| {
            let v = f32::from(v) / 255.0;
            if v <= 0.03928 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) }
        };
        0.2126 * channel(c.r()) + 0.7152 * channel(c.g()) + 0.0722 * channel(c.b())
    };
    let ratio = |a: f32, b: f32| {
        let (hi, lo) = if a > b { (a, b) } else { (b, a) };
        (hi + 0.05) / (lo + 0.05)
    };
    let bg = lum(fill);
    let dark = DARK_WORKSTATION.bg_input;
    let light = LIGHT_WORKSTATION.bg_input;
    if ratio(lum(dark), bg) >= ratio(lum(light), bg) { dark } else { light }
}

/// A status pill for the chrome: a filled dot in `colour` and a word beside it, on a raised
/// rounded fill with a subtle 1px border so it remains distinct on any chrome surface.
pub fn status_pill(ui: &mut Ui, p: &Palette, text: &str, colour: Color32) -> egui::Response {
    status_pill_inner(ui, p, text, None, colour, true)
}

/// Non-interactive status badge (flat, borderless, no click sense) for passive state readouts.
pub fn status_badge(ui: &mut Ui, p: &Palette, text: &str, colour: Color32) -> egui::Response {
    let galley = ui.painter().layout_no_wrap(text.to_string(), FontId::proportional(FONT_CAPTION), p.text);
    let size = egui::vec2(galley.size().x + 20.0, (galley.size().y + 6.0).max(20.0));
    let (rect, resp) = ui.allocate_exact_size(size, egui::Sense::hover());
    ui.painter().circle_filled(egui::pos2(rect.left() + 6.0, rect.center().y), 3.5, colour);
    ui.painter().galley(egui::pos2(rect.left() + 14.0, rect.center().y - galley.size().y / 2.0), galley, p.text);
    resp
}

fn status_pill_inner(ui: &mut Ui, p: &Palette, text: &str, count: Option<usize>, colour: Color32, clickable: bool) -> egui::Response {
    let galley = ui.painter().layout_no_wrap(text.to_string(), FontId::proportional(FONT_CAPTION), p.text);
    let count_galley = count.map(|n| {
        let s = if n > 999 { "999+".to_string() } else { n.to_string() };
        ui.painter().layout_no_wrap(s, bold_font(ui, FONT_CAPTION - 0.5), p.disabled)
    });
    let extra_w = count_galley.as_ref().map(|g| g.size().x + 6.0).unwrap_or(0.0);
    let size = egui::vec2(galley.size().x + extra_w + 24.0, (galley.size().y + 7.0).max(20.0));
    let sense = if clickable { egui::Sense::click() } else { egui::Sense::hover() };
    let (rect, resp) = ui.allocate_exact_size(size, sense);
    if clickable {
        resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, text));
    }
    let fill = if clickable && resp.hovered() { p.hover } else { p.header };
    ui.painter().rect_filled(rect, egui::CornerRadius::same(p.corner), fill);
    ui.painter().rect_stroke(
        rect,
        egui::CornerRadius::same(p.corner),
        Stroke::new(1.0_f32, p.border_subtle),
        egui::StrokeKind::Inside,
    );
    ui.painter().circle_filled(egui::pos2(rect.left() + 9.0, rect.center().y), 3.5, colour);
    let text_x = rect.left() + 17.0;
    let text_w = galley.size().x;
    ui.painter().galley(egui::pos2(text_x, rect.center().y - galley.size().y / 2.0), galley, p.text);
    if let Some(cg) = count_galley {
        ui.painter().galley(egui::pos2(text_x + text_w + 6.0, rect.center().y - cg.size().y / 2.0), cg, p.disabled);
    }
    resp
}

/// A flat, borderless status-bar segment: a coloured dot, a label, and optional count.
/// Shows a subtle `p.hover` fill when hovered.
pub fn status_segment(ui: &mut Ui, p: &Palette, text: &str, colour: Color32) -> egui::Response {
    status_segment_inner(ui, p, text, None, colour)
}

/// Like [`status_segment`], showing a compact trailing count when `count > 0` while keeping the
/// accessible button name stable as `text`.
pub fn status_segment_count(ui: &mut Ui, p: &Palette, text: &str, count: usize, colour: Color32) -> egui::Response {
    status_segment_inner(ui, p, text, (count > 0).then_some(count), colour)
}

fn status_segment_inner(ui: &mut Ui, p: &Palette, text: &str, count: Option<usize>, colour: Color32) -> egui::Response {
    let galley = ui.painter().layout_no_wrap(text.to_string(), FontId::proportional(FONT_CAPTION), p.text);
    let count_galley = count.map(|n| {
        let s = if n > 999 { "999+".to_string() } else { n.to_string() };
        ui.painter().layout_no_wrap(s, bold_font(ui, FONT_CAPTION - 0.5), p.disabled)
    });
    let extra_w = count_galley.as_ref().map(|g| g.size().x + 5.0).unwrap_or(0.0);
    let size = egui::vec2(galley.size().x + extra_w + 20.0, (galley.size().y + 6.0).max(20.0));
    let (rect, resp) = ui.allocate_exact_size(size, egui::Sense::click());
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, text));
    if resp.hovered() {
        ui.painter().rect_filled(rect, egui::CornerRadius::same(p.corner), p.hover);
    }
    ui.painter().circle_filled(egui::pos2(rect.left() + 7.0, rect.center().y), 3.0, colour);
    let text_x = rect.left() + 14.0;
    let text_w = galley.size().x;
    ui.painter().galley(egui::pos2(text_x, rect.center().y - galley.size().y / 2.0), galley, p.text);
    if let Some(cg) = count_galley {
        ui.painter().galley(egui::pos2(text_x + text_w + 5.0, rect.center().y - cg.size().y / 2.0), cg, p.disabled);
    }
    resp
}

/// A thin upright divider between two groups of chrome.
pub fn chrome_divider(ui: &mut Ui, p: &Palette) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(9.0, 16.0), egui::Sense::hover());
    let x = rect.center().x;
    ui.painter().line_segment(
        [egui::pos2(x, rect.top()), egui::pos2(x, rect.bottom())],
        Stroke::new(1.0_f32, p.border_subtle),
    );
}

/// Compute a safe `SidePanel` width range `(min..=max)` relative to `avail_w` so shrinking
/// the window never pushes a panel off-screen or crushes `CentralPanel` below `min_central`.
/// Always guarantees `min <= max`.
pub fn panel_width_range(
    avail_w: f32,
    min_pref: f32,
    max_pref: f32,
    max_share: f32,
    min_central: f32,
) -> std::ops::RangeInclusive<f32> {
    let avail = avail_w.max(0.0);
    let max_by_share = avail * max_share;
    let max_by_central = (avail - min_central).max(0.0);
    let raw_max = if avail > min_central + 80.0 {
        max_by_share.min(max_by_central)
    } else {
        max_by_share
    };
    let max_w = raw_max.min(max_pref).max(0.0);
    let min_w = min_pref.min(max_w);
    min_w..=max_w
}

/// Collector / immediate-mode layout cursor for atomic toolbar groups laid out by
/// [`wrapping_toolbar`].
///
/// Each `.item(...)` executes immediately, so callers can borrow `&mut app` freely inside every
/// group without closure-aliasing conflicts.
pub struct WrappingBar {
    cache_id: egui::Id,
    max_w: f32,
    gap_x: f32,
    gap_y: f32,
    left: f32,
    start_top: f32,
    top: f32,
    row_x: f32,
    row_h: f32,
    row_items: usize,
    pending_divider: bool,
    idx: usize,
    prev_widths: Vec<f32>,
    new_widths: Vec<f32>,
    any_overflow: bool,
}

impl WrappingBar {
    /// Add one atomic control group (for example, a label paired with a dropdown or input).
    /// The entire group stays together and wraps to the next row before clipping at the edge.
    pub fn item(&mut self, ui: &mut Ui, f: impl FnOnce(&mut Ui)) {
        const DIV_W: f32 = 9.0;
        let idx = self.idx;
        self.idx += 1;
        let est = self.prev_widths.get(idx).copied().unwrap_or(0.0);
        let div_prefix = if self.pending_divider && self.row_items > 0 {
            DIV_W + self.gap_x
        } else {
            0.0
        };
        let gap_prefix = if self.row_items > 0 { self.gap_x } else { 0.0 };
        if self.row_items > 0 && est > 0.0 && self.row_x + gap_prefix + div_prefix + est > self.max_w + 0.5 {
            self.top += self.row_h.max(CONTROL_H) + self.gap_y;
            self.row_x = 0.0;
            self.row_h = 0.0;
            self.row_items = 0;
            self.pending_divider = false;
        }
        if self.row_items > 0 {
            self.row_x += self.gap_x;
        }
        let div_rect = if self.pending_divider && self.row_items > 0 {
            let x = self.left + self.row_x + DIV_W * 0.5;
            self.row_x += DIV_W + self.gap_x;
            self.pending_divider = false;
            Some(x)
        } else {
            self.pending_divider = false;
            None
        };
        // Give the child a generous horizontal bound so it measures its true natural width;
        // on the very next frame the cache wraps it cleanly to a new row.
        // Keep the vertical bound tight to CONTROL_H so Align::Center never inflates row height.
        let child_min = egui::pos2(self.left + self.row_x, self.top);
        let child_max = egui::pos2(child_min.x + self.max_w.max(2000.0), self.top + CONTROL_H);
        let mut child = ui.new_child(
            egui::UiBuilder::new()
                .id_salt((self.cache_id, "wrap_item", idx))
                .max_rect(egui::Rect::from_min_max(child_min, child_max))
                .layout(egui::Layout::left_to_right(egui::Align::Center)),
        );
        child.spacing_mut().item_spacing.x = 4.0;
        let min_row_h = CONTROL_H;
        child.set_min_height(min_row_h);
        f(&mut child);
        let used = child.min_rect();
        let w = used.width().max(1.0);
        let h = used.height().max(min_row_h);
        if let Some(div_x) = div_rect {
            let cy = self.top + h * 0.5;
            ui.painter().line_segment(
                [egui::pos2(div_x, cy - 8.0), egui::pos2(div_x, cy + 8.0)],
                Stroke::new(1.0_f32, ui.style().visuals.widgets.noninteractive.bg_stroke.color),
            );
        }
        if self.left + self.row_x + w > self.left + self.max_w + 1.0 {
            self.any_overflow = true;
        }
        self.new_widths.push(w);
        self.row_x += w;
        self.row_h = self.row_h.max(h);
        self.row_items += 1;
    }

    /// Add a chrome divider that is automatically omitted when it lands at a row boundary.
    pub fn divider(&mut self) {
        if self.row_items > 0 {
            self.pending_divider = true;
        }
    }
}

/// Lay out atomic toolbar groups across horizontal rows using cached per-group widths.
///
/// Unlike `Ui::horizontal_wrapped`, which cannot look ahead inside a nested `ui.horizontal`
/// group, this checks each group's cached width from the previous frame against remaining row
/// width and breaks *before* drawing so `label + control` pairs never clip at the right edge.
/// When widths change (or on the first frame before widths are cached), a repaint is requested
/// so rows settle immediately.
pub fn wrapping_toolbar(
    ui: &mut Ui,
    p: &Palette,
    id: impl std::hash::Hash,
    gap_x: f32,
    gap_y: f32,
    build: impl FnOnce(&mut Ui, &mut WrappingBar),
) {
    let _ = p;
    let cache_id = egui::Id::new(id).with("atomic_wrap_widths");
    let prev_widths: Vec<f32> = ui.ctx().data(|d| d.get_temp(cache_id)).unwrap_or_default();
    let avail = ui.available_rect_before_wrap();
    let max_w = avail.width().max(0.0);
    let mut bar = WrappingBar {
        cache_id,
        max_w,
        gap_x,
        gap_y,
        left: avail.left(),
        start_top: avail.top(),
        top: avail.top(),
        row_x: 0.0,
        row_h: 0.0,
        row_items: 0,
        pending_divider: false,
        idx: 0,
        prev_widths,
        new_widths: Vec::new(),
        any_overflow: false,
    };
    build(ui, &mut bar);
    let total_h = if bar.row_items > 0 {
        (bar.top - bar.start_top) + bar.row_h
    } else {
        bar.top - bar.start_top
    };
    ui.allocate_exact_size(egui::vec2(max_w, total_h.max(0.0)), egui::Sense::hover());

    let changed = bar.prev_widths.len() != bar.new_widths.len()
        || bar
            .prev_widths
            .iter()
            .zip(bar.new_widths.iter())
            .any(|(a, b)| (*a - *b).abs() > 1.0);
    if changed || (bar.any_overflow && bar.prev_widths.is_empty()) {
        ui.ctx().data_mut(|d| d.insert_temp(bar.cache_id, bar.new_widths));
        ui.ctx().request_repaint();
    }
}

/// Small rounded on/off toggle (the Settings scope filter, the history filter ribbon, Proxy Hold bar).
pub fn pill(ui: &mut Ui, p: &Palette, label: &str, on: bool) -> egui::Response {
    let text_col = if on { p.selection_text } else { p.disabled };
    let galley = ui.painter().layout_no_wrap(label.to_string(), FontId::proportional(FONT_CAPTION), text_col);
    let dot_space = if on { 10.0 } else { 0.0 };
    let size = egui::vec2(galley.size().x + 14.0 + dot_space, (galley.size().y + 6.0).max(22.0));
    let (rect, resp) = ui.allocate_exact_size(size, egui::Sense::click());
    resp.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::Button, true, on, label));
    let fill = if on {
        p.selection
    } else if resp.hovered() {
        p.hover
    } else {
        p.deep
    };
    let border = if on {
        Stroke::new(1.25_f32, p.accent)
    } else if resp.hovered() {
        Stroke::new(1.0_f32, p.border_focus)
    } else {
        Stroke::new(1.0_f32, p.border_subtle)
    };
    ui.painter().rect_filled(rect, egui::CornerRadius::same(p.corner), fill);
    ui.painter().rect_stroke(rect, egui::CornerRadius::same(p.corner), border, egui::StrokeKind::Inside);
    if on {
        let dot_pos = egui::pos2(rect.left() + 8.0, rect.center().y);
        ui.painter().circle_filled(dot_pos, 2.5, p.accent);
        let text_x = rect.left() + 14.0 + (rect.width() - 14.0 - 6.0 - galley.size().x).max(0.0) * 0.5;
        ui.painter().galley(egui::pos2(text_x, rect.center().y - galley.size().y * 0.5), galley, text_col);
    } else {
        ui.painter().galley(rect.center() - galley.size() / 2.0, galley, text_col);
    }
    resp
}


/// Semantic level for transient toasts and inline status banners.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NoticeKind {
    Info,
    Success,
    Warning,
    Error,
}

/// Semantic accent colour for a [`NoticeKind`].
pub fn notice_color(p: &Palette, kind: NoticeKind) -> Color32 {
    match kind {
        NoticeKind::Info => p.badge_info,
        NoticeKind::Success => p.success,
        NoticeKind::Warning => p.warning,
        NoticeKind::Error => p.error,
    }
}

/// Infer a [`NoticeKind`] from a status message when the producer hasn't tagged one yet.
pub fn infer_notice_kind(msg: &str) -> NoticeKind {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("could not")
        || lower.contains("couldn't")
        || lower.contains("failed")
        || lower.contains("error")
        || lower.contains("cannot")
    {
        NoticeKind::Error
    } else if lower.contains("in use") || lower.contains("warning") || lower.contains("fallback") {
        NoticeKind::Warning
    } else if lower.contains("saved") || lower.contains("copied") || lower.contains("exported") || lower.contains("loaded") {
        NoticeKind::Success
    } else {
        NoticeKind::Info
    }
}

/// Compact, dismissible inline status banner with a semantic dot and close (`x`) button.
/// Returns `true` when the user dismisses the banner.
pub fn status_banner(ui: &mut Ui, p: &Palette, kind: NoticeKind, text: &str) -> bool {
    let accent = notice_color(p, kind);
    let mut dismissed = false;
    egui::Frame::new()
        .fill(p.banner)
        .stroke(Stroke::new(1.0_f32, p.border_subtle))
        .corner_radius(egui::CornerRadius::same(p.corner))
        .inner_margin(egui::Margin { left: 8, right: 6, top: 4, bottom: 4 })
        .show(ui, |ui| {
            ui.horizontal_top(|ui| {
                let (dot_r, _) = ui.allocate_exact_size(egui::vec2(8.0, 14.0), egui::Sense::hover());
                ui.painter().circle_filled(dot_r.center(), 3.5, accent);
                let close_w = 20.0;
                let text_w = (ui.available_width() - close_w - 6.0).max(0.0);
                ui.allocate_ui_with_layout(egui::vec2(text_w, 0.0), egui::Layout::top_down(egui::Align::LEFT), |ui| {
                    let fg = if kind == NoticeKind::Error { p.error } else { p.text };
                    ui.add(egui::Label::new(RichText::new(text).size(FONT_CAPTION).color(fg)).wrap());
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
                    let (xr, resp) = ui.allocate_exact_size(egui::vec2(16.0, 16.0), egui::Sense::click());
                    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, "Dismiss"));
                    if resp.hovered() {
                        ui.painter().rect_filled(xr, egui::CornerRadius::same(p.corner), p.hover);
                    }
                    let c = xr.center();
                    let s = Stroke::new(1.3_f32, if resp.hovered() { p.strong } else { p.disabled });
                    ui.painter().line_segment([c + egui::vec2(-3.0, -3.0), c + egui::vec2(3.0, 3.0)], s);
                    ui.painter().line_segment([c + egui::vec2(-3.0, 3.0), c + egui::vec2(3.0, -3.0)], s);
                    if resp.on_hover_text("Dismiss").clicked() {
                        dismissed = true;
                    }
                });
            });
        });
    dismissed
}

const COPY_FEEDBACK_SECS: f32 = 1.5;

/// Record that the copy control `id` was just triggered so it can briefly render `"Copied"`.
pub fn mark_copied(ctx: &egui::Context, id: egui::Id) {
    let key = id.with("copied_at");
    ctx.data_mut(|d| d.insert_temp(key, Some(std::time::Instant::now())));
    ctx.request_repaint_after(std::time::Duration::from_millis((COPY_FEEDBACK_SECS * 1000.0) as u64 + 50));
}

/// Whether `id` was copied within the last [`COPY_FEEDBACK_SECS`] seconds. Re-schedules a
/// repaint for the remaining duration so the button always reverts even if another event
/// consumes the initial timer, and evicts expired timestamps from temp storage.
pub fn copy_feedback_active(ctx: &egui::Context, id: egui::Id) -> bool {
    let key = id.with("copied_at");
    let Some(t) = ctx.data(|d| d.get_temp::<Option<std::time::Instant>>(key)).flatten() else {
        return false;
    };
    let elapsed = t.elapsed().as_secs_f32();
    if elapsed < COPY_FEEDBACK_SECS {
        let remaining = (COPY_FEEDBACK_SECS - elapsed).max(0.01);
        ctx.request_repaint_after(std::time::Duration::from_secs_f32(remaining) + std::time::Duration::from_millis(50));
        true
    } else {
        ctx.data_mut(|d| d.remove_temp::<Option<std::time::Instant>>(key));
        false
    }
}

#[derive(Clone)]
struct ToastEntry {
    kind: NoticeKind,
    text: String,
    created: std::time::Instant,
}

impl ToastEntry {
    fn ttl(&self) -> std::time::Duration {
        match self.kind {
            NoticeKind::Error => std::time::Duration::from_secs(5),
            _ => std::time::Duration::from_millis(3200),
        }
    }
}

const MAX_TOASTS: usize = 3;

fn toast_store_id() -> egui::Id {
    egui::Id::new("forgeproxy_toast_queue")
}

/// Queue a transient toast notification directly from any UI context.
pub fn push_toast(ctx: &egui::Context, kind: NoticeKind, text: impl Into<String>) {
    let text = text.into();
    if text.trim().is_empty() {
        return;
    }
    ctx.data_mut(|d| {
        let mut queue: Vec<ToastEntry> = d.get_temp(toast_store_id()).unwrap_or_default();
        if let Some(last) = queue.last_mut() {
            if last.text == text && last.kind == kind {
                last.created = std::time::Instant::now();
                d.insert_temp(toast_store_id(), queue);
                return;
            }
        }
        queue.push(ToastEntry { kind, text, created: std::time::Instant::now() });
        while queue.len() > MAX_TOASTS {
            queue.remove(0);
        }
        d.insert_temp(toast_store_id(), queue);
    });
    ctx.request_repaint();
}

/// Drain `pending` notifications and paint active toasts stacked above the bottom-right status bar.
pub fn render_toasts(ctx: &egui::Context, p: &Palette, pending: &mut Vec<(NoticeKind, String)>) {
    for (kind, text) in pending.drain(..) {
        push_toast(ctx, kind, text);
    }
    let mut queue: Vec<ToastEntry> = ctx.data(|d| d.get_temp(toast_store_id())).unwrap_or_default();
    queue.retain(|t| t.created.elapsed() < t.ttl());
    if queue.is_empty() {
        ctx.data_mut(|d| d.remove_temp::<Vec<ToastEntry>>(toast_store_id()));
        return;
    }
    let mut dismiss_idx: Option<usize> = None;
    let max_w = (ctx.screen_rect().width() - 28.0).clamp(160.0, 340.0);
    let text_w = (max_w - 54.0).max(80.0);
    egui::Area::new(egui::Id::new("toast_overlay"))
        .order(egui::Order::Foreground)
        .anchor(egui::Align2::RIGHT_BOTTOM, egui::vec2(-14.0, -34.0))
        .interactable(true)
        .show(ctx, |ui| {
            ui.set_max_width(max_w);
            ui.spacing_mut().item_spacing.y = 6.0;
            for (i, t) in queue.iter().enumerate() {
                let accent = notice_color(p, t.kind);
                let frame = egui::Frame::new()
                    .fill(p.panel)
                    .stroke(Stroke::new(1.0_f32, p.border_subtle))
                    .shadow(ui.visuals().popup_shadow)
                    .corner_radius(egui::CornerRadius::same(p.corner))
                    .inner_margin(egui::Margin { left: 10, right: 8, top: 7, bottom: 7 });
                let resp = frame.show(ui, |ui| {
                    ui.horizontal_top(|ui| {
                        let (dot_r, _) = ui.allocate_exact_size(egui::vec2(8.0, 14.0), egui::Sense::hover());
                        ui.painter().circle_filled(dot_r.center(), 3.5, accent);
                        ui.allocate_ui_with_layout(egui::vec2(text_w, 0.0), egui::Layout::top_down(egui::Align::LEFT), |ui| {
                            ui.add(egui::Label::new(RichText::new(&t.text).size(FONT_CAPTION).color(p.strong)).wrap());
                        });
                        let (xr, xresp) = ui.allocate_exact_size(egui::vec2(16.0, 16.0), egui::Sense::click());
                        xresp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, "Dismiss notification"));
                        if xresp.hovered() {
                            ui.painter().rect_filled(xr, egui::CornerRadius::same(p.corner), p.hover);
                        }
                        let c = xr.center();
                        let s = Stroke::new(1.3_f32, if xresp.hovered() { p.strong } else { p.disabled });
                        ui.painter().line_segment([c + egui::vec2(-3.0, -3.0), c + egui::vec2(3.0, 3.0)], s);
                        ui.painter().line_segment([c + egui::vec2(-3.0, 3.0), c + egui::vec2(3.0, -3.0)], s);
                        if xresp.clicked() {
                            dismiss_idx = Some(i);
                        }
                    });
                });
                let bar = egui::Rect::from_min_max(
                    egui::pos2(resp.response.rect.left(), resp.response.rect.top() + 2.0),
                    egui::pos2(resp.response.rect.left() + 3.0, resp.response.rect.bottom() - 2.0),
                );
                ui.painter().rect_filled(bar, egui::CornerRadius::same(1), accent);
            }
        });
    if let Some(i) = dismiss_idx {
        if i < queue.len() {
            queue.remove(i);
        }
        ctx.request_repaint();
    }
    if queue.is_empty() {
        ctx.data_mut(|d| d.remove_temp::<Vec<ToastEntry>>(toast_store_id()));
    } else {
        let next_expiry = queue
            .iter()
            .map(|t| t.ttl().saturating_sub(t.created.elapsed()))
            .min()
            .unwrap_or_default();
        ctx.data_mut(|d| d.insert_temp(toast_store_id(), queue));
        ctx.request_repaint_after(next_expiry + std::time::Duration::from_millis(25));
    }
}

/// A full-width menu item with an optional right-aligned dimmed shortcut hint.
pub fn menu_item(ui: &mut Ui, p: &Palette, label: &str, shortcut: Option<&str>) -> egui::Response {
    context_menu_item(ui, p, label, shortcut, true)
}

/// A full-width menu item supporting an `enabled` state and optional right-aligned shortcut hint.
pub fn context_menu_item(ui: &mut Ui, p: &Palette, label: &str, shortcut: Option<&str>, enabled: bool) -> egui::Response {
    let sc_galley = shortcut.map(|s| ui.painter().layout_no_wrap(s.to_string(), FontId::proportional(FONT_CAPTION), p.disabled));
    let right_pad = sc_galley.as_ref().map(|g| g.size().x + 16.0).unwrap_or(8.0);
    let label_measure = ui.painter().layout_no_wrap(label.to_string(), FontId::proportional(FONT_UI), p.text);
    let needed_w = 8.0 + label_measure.size().x + right_pad;
    // Size against `min_rect().width()` (initialized by `bar_popup` to 220px) rather than
    // `available_width()`, which is the full screen width inside an unconstrained `egui::Area`.
    let w = ui.min_rect().width().max(needed_w).max(160.0);
    let sense = if enabled { egui::Sense::click() } else { egui::Sense::hover() };
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, CONTROL_H), sense);
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, enabled, label));
    if enabled && (resp.hovered() || resp.has_focus()) {
        ui.painter().rect_filled(rect, egui::CornerRadius::same(p.corner), p.hover);
    }
    if enabled && resp.has_focus() {
        ui.painter().rect_stroke(rect, egui::CornerRadius::same(p.corner), Stroke::new(1.0_f32, p.border_focus), egui::StrokeKind::Inside);
    }
    let fg = if !enabled { p.disabled } else if resp.hovered() || resp.has_focus() { p.strong } else { p.text };
    let mid = rect.center().y;
    let clip = egui::Rect::from_min_max(
        egui::pos2(rect.left() + 8.0, rect.top()),
        egui::pos2((rect.right() - right_pad).max(rect.left() + 8.0), rect.bottom()),
    )
    .intersect(ui.clip_rect());
    if clip.is_positive() {
        let galley = ui.painter().layout_no_wrap(label.to_string(), FontId::proportional(FONT_UI), fg);
        ui.painter().with_clip_rect(clip).galley(
            egui::Align2::LEFT_CENTER.anchor_size(egui::pos2(rect.left() + 8.0, mid), galley.size()).min,
            galley,
            fg,
        );
    }
    if let Some(sc) = sc_galley {
        ui.painter().galley(
            egui::Align2::RIGHT_CENTER.anchor_size(egui::pos2(rect.right() - 8.0, mid), sc.size()).min,
            sc,
            p.disabled,
        );
    }
    resp
}

/// A full-width menu item with a painted vector checkmark on the left when `checked`.
pub fn menu_check_item(ui: &mut Ui, p: &Palette, label: &str, checked: bool, shortcut: Option<&str>) -> egui::Response {
    let sc_galley = shortcut.map(|s| ui.painter().layout_no_wrap(s.to_string(), FontId::proportional(FONT_CAPTION), p.disabled));
    let right_pad = sc_galley.as_ref().map(|g| g.size().x + 16.0).unwrap_or(8.0);
    let left_pad = 24.0;
    let label_measure = ui.painter().layout_no_wrap(label.to_string(), FontId::proportional(FONT_UI), p.text);
    let needed_w = left_pad + label_measure.size().x + right_pad;
    let w = ui.min_rect().width().max(needed_w).max(160.0);
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, CONTROL_H), egui::Sense::click());
    resp.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::Checkbox, true, checked, label));
    if resp.hovered() || resp.has_focus() {
        ui.painter().rect_filled(rect, egui::CornerRadius::same(p.corner), p.hover);
    }
    if resp.has_focus() {
        ui.painter().rect_stroke(rect, egui::CornerRadius::same(p.corner), Stroke::new(1.0_f32, p.border_focus), egui::StrokeKind::Inside);
    }
    let fg = if resp.hovered() || resp.has_focus() { p.strong } else { p.text };
    let mid = rect.center().y;
    if checked {
        let c = egui::pos2(rect.left() + 12.0, mid);
        let s = Stroke::new(1.5_f32, p.accent);
        ui.painter().line_segment([c + egui::vec2(-3.5, 0.0), c + egui::vec2(-1.0, 2.5)], s);
        ui.painter().line_segment([c + egui::vec2(-1.0, 2.5), c + egui::vec2(3.5, -2.5)], s);
    }
    let clip = egui::Rect::from_min_max(
        egui::pos2(rect.left() + left_pad, rect.top()),
        egui::pos2((rect.right() - right_pad).max(rect.left() + left_pad), rect.bottom()),
    )
    .intersect(ui.clip_rect());
    if clip.is_positive() {
        let galley = ui.painter().layout_no_wrap(label.to_string(), FontId::proportional(FONT_UI), fg);
        ui.painter().with_clip_rect(clip).galley(
            egui::Align2::LEFT_CENTER.anchor_size(egui::pos2(rect.left() + left_pad, mid), galley.size()).min,
            galley,
            fg,
        );
    }
    if let Some(sc) = sc_galley {
        ui.painter().galley(
            egui::Align2::RIGHT_CENTER.anchor_size(egui::pos2(rect.right() - 8.0, mid), sc.size()).min,
            sc,
            p.disabled,
        );
    }
    resp
}

/// Step a table selection with Up/Down arrow keys when no text field or popup owns keyboard focus.
/// Consumes the pressed arrow key and returns `Some(new_index)` when moved.
pub fn table_arrow_nav(ui: &Ui, len: usize, current: Option<usize>) -> Option<usize> {
    if len == 0 || ui.ctx().wants_keyboard_input() || ui.memory(|m| m.any_popup_open()) {
        return None;
    }
    let (up, down) = ui.input_mut(|i| (
        i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowUp),
        i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowDown),
    ));
    if !up && !down {
        return None;
    }
    let next = match current {
        Some(idx) if down => (idx + 1).min(len - 1),
        Some(idx) if up => idx.saturating_sub(1),
        None if down => 0,
        None => len - 1,
        Some(idx) => idx,
    };
    Some(next)
}

/// Scroll a virtualized `show_rows` table so `row_idx` is visible.
pub fn scroll_row_into_view(ui: &mut Ui, row_idx: usize) {
    let spacing_y = ui.spacing().item_spacing.y;
    let y = row_idx as f32 * (ROW_HEIGHT + spacing_y);
    ui.scroll_to_rect(
        egui::Rect::from_min_size(egui::pos2(ui.min_rect().left(), ui.min_rect().top() + y), egui::vec2(1.0, ROW_HEIGHT)),
        None,
    );
}

/// True when Escape was pressed with no text input or popup open (consuming Escape).
pub fn detail_escape_pressed(ui: &Ui) -> bool {
    !ui.ctx().wants_keyboard_input()
        && !ui.memory(|m| m.any_popup_open())
        && ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape))
}

mod icons;
pub use icons::*;

#[cfg(test)]
mod tests;
