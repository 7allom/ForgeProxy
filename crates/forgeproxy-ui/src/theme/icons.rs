use super::*;

// ---- the outer shell -----------------------------------------------------------------------
//
// The workstation shell is a navigation rail down the left, one slim command bar across the
// top, and the open tool filling the workspace edge to edge between hairlines. The geometry it is laid out to lives
// here with everything else, so the shell and the tools round, inset and shade alike.

/// The rail with room for a group caption and a label beside every icon.
pub const RAIL_W: f32 = 200.0;
/// The rail with room for the icons alone, each carrying its name as a tooltip.
pub const RAIL_W_COLLAPSED: f32 = 52.0;
/// At or above this window width the rail may show labels.
pub const RAIL_LABELS_MIN: f32 = 1200.0;
/// Below this window width the rail has no column of its own and opens over the work.
pub const RAIL_OVERLAY_MAX: f32 = 820.0;
/// One rail row, tall enough to hit comfortably without spreading twelve of them off-screen.
pub const RAIL_ROW_H: f32 = 28.0;
/// The command bar's height, which is the whole of the chrome above the work.
pub const COMMAND_BAR_H: f32 = 34.0;
/// Every control that sits in a bar -- the command bar's chips and buttons, a tool's
/// segmented sub-views, a toolbar row such as Intercept's -- is this tall, so a row of them
/// shares one top, one bottom and one centreline.
pub const TOOLBAR_H: f32 = 24.0;
/// A rail group caption's room above the text and below it.
const RAIL_CAPTION_TOP: f32 = 10.0;
const RAIL_CAPTION_BOTTOM: f32 = 4.0;
/// The collapse control at the foot of the rail.
const RAIL_FOOTER_H: f32 = 32.0;



/// The glyph a tool is known by in the rail. Drawn in code rather than set as text: the
/// interface font is not guaranteed to carry any particular symbol, and a missing glyph in
/// the only label a collapsed rail has would leave a tool unreachable by eye.
///
/// Every glyph is laid out on a 16x16 grid whose origin is snapped to a whole pixel. Strokes
/// are 1.5px and sit on half-pixel centres (`n + 0.5`); straight bars and solid marks are
/// filled whole-pixel rectangles. Both rules keep the edges from smearing across two pixel
/// columns, which is what made the earlier set read as grey smudges at rail size.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ToolIcon {
    /// Four tiles of a bento layout, two short and two tall.
    Dashboard,
    /// Two opposing traffic arrows.
    Proxy,
    /// A reticle: ring, four cardinal ticks and a centre dot.
    Target,
    /// A three-quarter replay arrow turning clockwise.
    Repeater,
    /// A target diamond with an impact bolt inside.
    Intruder,
    /// A beacon: a node with two signal arcs either side.
    Interactor,
    /// Four equal bars of stepped height.
    Sequencer,
    /// Code brackets around a slash.
    Decoder,
    /// One frame split into two panes, each with its own diff ticks.
    Comparer,
    /// A folder with its tab at the top left.
    Organizer,
    /// A lightning bolt, so it can never be mistaken for the Settings gear.
    Automation,
}

#[cfg(test)]
impl ToolIcon {
    /// Every glyph, for the tests that check each one is drawn and fits its box.
    pub const ALL: [ToolIcon; 11] = [
        ToolIcon::Dashboard,
        ToolIcon::Proxy,
        ToolIcon::Target,
        ToolIcon::Repeater,
        ToolIcon::Intruder,
        ToolIcon::Interactor,
        ToolIcon::Sequencer,
        ToolIcon::Decoder,
        ToolIcon::Comparer,
        ToolIcon::Organizer,
        ToolIcon::Automation,
    ];
}

/// The side of the square every [`ToolIcon`] is drawn inside.
pub const TOOL_ICON: f32 = 16.0;

/// Draw `icon` centred on `centre`, inside a 16x16 box, in `col`.
pub fn paint_tool_icon(painter: &egui::Painter, centre: egui::Pos2, icon: ToolIcon, col: Color32) {
    use std::f32::consts::PI;
    // the grid's top-left corner, on a whole pixel, so the half-pixel and whole-pixel rules
    // below land where they say
    let origin = (centre - egui::vec2(TOOL_ICON / 2.0, TOOL_ICON / 2.0)).round();
    let at = |x: f32, y: f32| origin + egui::vec2(x, y);
    let s = Stroke::new(1.5_f32, col);
    let line = |pts: &[(f32, f32)]| {
        painter.add(egui::Shape::line(pts.iter().map(|&(x, y)| at(x, y)).collect(), s));
    };
    let closed = |pts: &[(f32, f32)]| {
        painter.add(egui::Shape::closed_line(pts.iter().map(|&(x, y)| at(x, y)).collect(), s));
    };
    // a solid whole-pixel rectangle
    let bar = |x0: f32, y0: f32, x1: f32, y1: f32| {
        painter.rect_filled(egui::Rect::from_min_max(at(x0, y0), at(x1, y1)), 0.0, col);
    };
    // a stroked box whose edges run along half-pixel centres
    let frame = |x0: f32, y0: f32, x1: f32, y1: f32| {
        painter.rect_stroke(
            egui::Rect::from_min_max(at(x0, y0), at(x1, y1)),
            egui::CornerRadius::same(1),
            s,
            egui::StrokeKind::Middle,
        );
    };
    let solid = |pts: &[(f32, f32)]| {
        painter.add(egui::Shape::convex_polygon(pts.iter().map(|&(x, y)| at(x, y)).collect(), col, Stroke::NONE));
    };
    let arc = |cx: f32, cy: f32, r: f32, from: f32, to: f32| {
        let steps = ((to - from).abs() * r / 1.5).ceil().max(4.0) as usize;
        let pts = (0..=steps)
            .map(|k| {
                let t = from + (to - from) * k as f32 / steps as f32;
                at(cx + r * t.cos(), cy + r * t.sin())
            })
            .collect();
        painter.add(egui::Shape::line(pts, s));
    };
    match icon {
        ToolIcon::Dashboard => {
            frame(1.5, 1.5, 6.5, 8.5);
            frame(1.5, 11.5, 6.5, 14.5);
            frame(9.5, 1.5, 14.5, 4.5);
            frame(9.5, 7.5, 14.5, 14.5);
        }
        ToolIcon::Proxy => {
            line(&[(1.5, 4.5), (14.0, 4.5)]);
            line(&[(11.5, 1.5), (14.5, 4.5), (11.5, 7.5)]);
            line(&[(2.0, 11.5), (14.5, 11.5)]);
            line(&[(4.5, 8.5), (1.5, 11.5), (4.5, 14.5)]);
        }
        ToolIcon::Target => {
            painter.circle_stroke(at(8.0, 8.0), 4.75, s);
            bar(7.0, 0.0, 9.0, 4.0);
            bar(7.0, 12.0, 9.0, 16.0);
            bar(0.0, 7.0, 4.0, 9.0);
            bar(12.0, 7.0, 16.0, 9.0);
            painter.circle_filled(at(8.0, 8.0), 1.5, col);
        }
        ToolIcon::Repeater => {
            // three quarters of a turn, clockwise from three o'clock round to twelve, with the
            // head at twelve pointing on round
            arc(8.0, 8.5, 5.0, 0.0, 1.5 * PI);
            solid(&[(11.5, 3.5), (7.5, 0.5), (7.5, 6.5)]);
        }
        ToolIcon::Intruder => {
            closed(&[(8.0, 1.0), (15.0, 8.0), (8.0, 15.0), (1.0, 8.0)]);
            // the bolt is two overlapping wedges, each convex, so each fills cleanly
            solid(&[(9.5, 4.0), (5.5, 9.0), (9.0, 9.0)]);
            solid(&[(7.0, 7.0), (10.5, 7.0), (6.5, 12.0)]);
        }
        ToolIcon::Interactor => {
            painter.circle_filled(at(8.0, 8.0), 1.75, col);
            for r in [4.0_f32, 6.75] {
                arc(8.0, 8.0, r, -0.28 * PI, 0.28 * PI);
                arc(8.0, 8.0, r, 0.72 * PI, 1.28 * PI);
            }
        }
        ToolIcon::Sequencer => {
            for (k, top) in [10.0_f32, 7.0, 4.0, 1.0].into_iter().enumerate() {
                let x = 1.0 + 4.0 * k as f32;
                bar(x, top, x + 2.0, 15.0);
            }
        }
        ToolIcon::Decoder => {
            line(&[(5.0, 3.5), (1.0, 8.0), (5.0, 12.5)]);
            line(&[(11.0, 3.5), (15.0, 8.0), (11.0, 12.5)]);
            line(&[(9.5, 2.5), (6.5, 13.5)]);
        }
        ToolIcon::Comparer => {
            frame(1.5, 2.5, 14.5, 13.5);
            bar(7.0, 3.0, 9.0, 13.0);
            // the panes agree on the first line and differ on the second
            bar(3.0, 6.0, 6.0, 7.0);
            bar(3.0, 9.0, 6.0, 10.0);
            bar(10.0, 6.0, 13.0, 7.0);
            bar(10.0, 9.0, 12.0, 10.0);
        }
        ToolIcon::Organizer => {
            closed(&[(1.5, 2.5), (6.0, 2.5), (7.5, 4.5), (14.5, 4.5), (14.5, 13.5), (1.5, 13.5)]);
            line(&[(1.5, 6.5), (14.5, 6.5)]);
        }
        ToolIcon::Automation => {
            solid(&[(10.5, 0.5), (3.0, 9.0), (8.5, 9.0)]);
            solid(&[(7.5, 7.0), (13.0, 7.0), (5.5, 15.5)]);
        }
    }
}

/// Crisp 64x64 RGBA PNG derived from `assets/logo.png`, used for the window icon.
pub const LOGO_ICON_PNG: &[u8] = include_bytes!("../../../../assets/logo-icon.png");

/// Decode the bundled app logo icon to `(rgba, width, height)`.
pub fn decode_logo_rgba() -> Option<(Vec<u8>, u32, u32)> {
    let img = image::load_from_memory(LOGO_ICON_PNG).ok()?;
    let rgba = img.to_rgba8();
    let (w, h) = rgba.dimensions();
    Some((rgba.into_raw(), w, h))
}

/// Paint a clean, minimal vector anvil/hammer silhouette in cobalt (`p.accent`) and `p.strong`
/// for the small 22x22 command-bar mark. The detailed `logo.png` / `LOGO_ICON_PNG` remains
/// untouched for the window icon, About view, and README.
pub fn paint_app_logo(ui: &mut egui::Ui, rect: egui::Rect, p: &Palette) {
    let painter = ui.painter();
    let ox = rect.left();
    let oy = rect.top();
    let sx = rect.width() / 22.0;
    let sy = rect.height() / 22.0;
    let pt = |x: f32, y: f32| egui::pos2(ox + x * sx, oy + y * sy);
    let r = |x0: f32, y0: f32, x1: f32, y1: f32| egui::Rect::from_min_max(pt(x0, y0), pt(x1, y1));

    // Hammer handle & head above the anvil (strong contrast in both themes)
    painter.line_segment(
        [pt(10.0, 5.4), pt(17.8, 2.5)],
        Stroke::new((1.9 * sx.min(sy)).max(1.2), p.strong),
    );
    painter.add(egui::Shape::convex_polygon(
        vec![pt(6.2, 4.0), pt(9.0, 2.4), pt(11.8, 7.2), pt(9.0, 8.8)],
        p.strong,
        Stroke::NONE,
    ));

    // Minimal anvil silhouette in cobalt
    // Horn (left taper)
    painter.add(egui::Shape::convex_polygon(
        vec![pt(1.6, 11.4), pt(6.5, 10.2), pt(6.5, 13.4)],
        p.accent,
        Stroke::NONE,
    ));
    // Face
    painter.rect_filled(r(6.2, 10.2, 18.8, 13.4), egui::CornerRadius::same(1), p.accent);
    // Waist
    painter.rect_filled(r(8.4, 13.0, 14.8, 16.6), 0.0, p.accent);
    // Base flare & plinth
    painter.add(egui::Shape::convex_polygon(
        vec![pt(5.5, 18.5), pt(7.8, 16.0), pt(15.4, 16.0), pt(17.7, 18.5)],
        p.accent,
        Stroke::NONE,
    ));
    painter.rect_filled(r(5.0, 18.0, 18.2, 19.8), egui::CornerRadius::same(1), p.accent);
}

/// A magnifier, for the command bar's search affordance.
pub fn paint_search(painter: &egui::Painter, centre: egui::Pos2, rad: f32, col: Color32) {
    let s = Stroke::new(1.3_f32, col);
    painter.circle_stroke(centre - egui::vec2(rad * 0.2, rad * 0.2), rad * 0.7, s);
    painter.line_segment([centre + egui::vec2(rad * 0.25, rad * 0.25), centre + egui::vec2(rad, rad)], s);
}

/// A browser window, for the command bar's Open browser action.
pub fn paint_browser_icon(painter: &egui::Painter, centre: egui::Pos2, rad: f32, col: Color32) {
    let s = Stroke::new(1.3_f32, col);
    let c0 = centre.round();
    let rect = egui::Rect::from_center_size(c0, egui::vec2(rad * 2.0, rad * 1.65));
    painter.rect_stroke(rect, egui::CornerRadius::same(2), s, egui::StrokeKind::Middle);
    let bar_y = rect.top() + (rect.height() * 0.34).round();
    painter.line_segment([egui::pos2(rect.left(), bar_y), egui::pos2(rect.right(), bar_y)], s);
    let dot_y = (rect.top() + bar_y) * 0.5;
    painter.circle_filled(egui::pos2(rect.left() + 3.0, dot_y), 0.9, col);
    painter.circle_filled(egui::pos2(rect.left() + 5.8, dot_y), 0.9, col);
}

/// The three dots of an overflow menu.
pub fn paint_overflow(painter: &egui::Painter, centre: egui::Pos2, col: Color32) {
    for dx in [-4.5_f32, 0.0, 4.5] {
        painter.circle_filled(centre + egui::vec2(dx, 0.0), 1.5, col);
    }
}

/// The three bars that open the rail when it has no column of its own.
pub fn paint_rail_handle(painter: &egui::Painter, centre: egui::Pos2, col: Color32) {
    let s = Stroke::new(1.4_f32, col);
    for dy in [-4.0_f32, 0.0, 4.0] {
        painter.line_segment([centre + egui::vec2(-6.0, dy), centre + egui::vec2(6.0, dy)], s);
    }
}

/// A pair of chevrons, pointing left to collapse the rail or right to open it again.
pub fn paint_chevrons(painter: &egui::Painter, centre: egui::Pos2, left: bool, col: Color32) {
    let s = Stroke::new(1.3_f32, col);
    let dir = if left { -1.0_f32 } else { 1.0 };
    for dx in [-3.0_f32, 1.5] {
        let tip = centre + egui::vec2(dx + dir * 1.5, 0.0);
        painter.line_segment([tip + egui::vec2(-dir * 3.0, -3.5), tip], s);
        painter.line_segment([tip + egui::vec2(-dir * 3.0, 3.5), tip], s);
    }
}

/// Compact operational indicator drawn on a navigation rail item.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RailBadge {
    /// A small semantic status dot (e.g., active scan or intercept armed).
    Dot(Color32),
    /// A compact numeric pill (e.g., held requests or discovered issues).
    Count(usize, Color32),
}

/// Parameters for a single row in the navigation rail.
pub struct RailRow<'a> {
    pub icon: ToolIcon,
    pub label: &'a str,
    pub shortcut: &'a str,
    pub selected: bool,
    pub collapsed: bool,
    pub badge: Option<RailBadge>,
}

/// One row of the navigation rail: the tool's icon, its name when there is room for one, and
/// an accent bar down the left of whichever row is open.
///
/// Collapsed, the name becomes the row's tooltip and its accessibility label, so the tool is
/// still named to a screen reader and to the tests.
pub fn rail_item(
    ui: &mut Ui,
    p: &Palette,
    icon: ToolIcon,
    label: &str,
    shortcut: &str,
    selected: bool,
    collapsed: bool,
) -> egui::Response {
    rail_item_badged(ui, p, RailRow { icon, label, shortcut, selected, collapsed, badge: None })
}

/// Like [`rail_item`], with an optional live operational badge (dot or count pill).
pub fn rail_item_badged(ui: &mut Ui, p: &Palette, row: RailRow<'_>) -> egui::Response {
    let RailRow { icon, label, shortcut, selected, collapsed, badge } = row;
    let w = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, RAIL_ROW_H), egui::Sense::click());
    resp.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::Button, true, selected, label));
    // the row being read is a raised surface; one not being read lifts only under the pointer
    let body = rect.shrink2(egui::vec2(3.0, 1.0));
    if selected {
        ui.painter().rect_filled(body, egui::CornerRadius::same(CORNER), p.header);
    } else if resp.hovered() {
        ui.painter().rect_filled(body, egui::CornerRadius::same(CORNER), p.hover);
    }
    // the accent is a bar down the open row's left edge, where the old strip put an underline:
    // it is what tells one level of navigation from the other at a glance
    if selected {
        let bar = egui::Rect::from_min_max(
            egui::pos2(body.left(), body.top() + 4.0),
            egui::pos2(body.left() + 2.0, body.bottom() - 4.0),
        );
        ui.painter().rect_filled(bar, egui::CornerRadius::same(1), p.accent);
    }
    let ink = if selected || resp.hovered() { p.strong } else { p.text };
    // the icon and the label share the row's centreline: the icon's box is centred on it and
    // the label's line box is anchored to it by its left middle
    let mid = rect.center().y;
    let icon_x = if collapsed { rect.center().x } else { body.left() + 8.0 + TOOL_ICON / 2.0 };
    paint_tool_icon(ui.painter(), egui::pos2(icon_x, mid), icon, ink);
    let badge_tip = match badge {
        Some(RailBadge::Count(n, _)) if n > 0 => format!(" ({n})"),
        _ => String::new(),
    };
    let tip = if shortcut.is_empty() {
        format!("{label}{badge_tip}")
    } else {
        format!("{label}{badge_tip}   {shortcut}")
    };
    if collapsed {
        if let Some(b) = badge {
            let col = match b {
                RailBadge::Dot(c) => Some(c),
                RailBadge::Count(n, c) if n > 0 => Some(c),
                RailBadge::Count(_, _) => None,
            };
            if let Some(col) = col {
                let dot_pos = egui::pos2(body.right() - 6.5, mid);
                ui.painter().circle_filled(dot_pos, 2.5, col);
            }
        }
        return resp.on_hover_text(tip);
    }
    let mut right_limit = body.right() - 6.0;
    if let Some(b) = badge {
        match b {
            RailBadge::Dot(col) => {
                let dot_x = body.right() - 10.0;
                ui.painter().circle_filled(egui::pos2(dot_x, mid), 3.5, col);
                right_limit = dot_x - 8.0;
            }
            RailBadge::Count(n, col) if n > 0 => {
                let text = if n > 99 { "99+".to_string() } else { n.to_string() };
                let fg = super::text_on(col);
                let g = ui.painter().layout_no_wrap(
                    text,
                    super::bold_font(ui, FONT_CAPTION - 1.0),
                    fg,
                );
                let pw = (g.size().x + 8.0).max(16.0);
                let ph = 15.0;
                let pill = egui::Rect::from_min_size(egui::pos2(body.right() - 6.0 - pw, mid - ph / 2.0), egui::vec2(pw, ph));
                ui.painter().rect_filled(pill, egui::CornerRadius::same(7), col);
                let gpos = egui::Align2::CENTER_CENTER.anchor_size(pill.center(), g.size()).min;
                ui.painter().galley(gpos, g, fg);
                right_limit = pill.left() - 6.0;
            }
            RailBadge::Count(_, _) => {}
        }
    }
    let galley = ui.painter().layout_no_wrap(label.to_string(), FontId::proportional(FONT_UI), ink);
    let anchor = egui::pos2(body.left() + 8.0 + TOOL_ICON + 10.0, mid);
    let pos = egui::Align2::LEFT_CENTER.anchor_size(anchor, galley.size()).min;
    let clip = egui::Rect::from_min_max(
        egui::pos2(anchor.x, body.top()),
        egui::pos2(right_limit.max(anchor.x), body.bottom()),
    )
    .intersect(ui.clip_rect());
    if clip.is_positive() {
        ui.painter().with_clip_rect(clip).galley(pos, galley, ink);
    }
    resp.on_hover_text(tip)
}

/// A group caption in the rail: small, dimmed and letter-spaced by the eye rather than the
/// font, because it is a divider that happens to have a name and not something to read.
///
/// It keeps [`RAIL_CAPTION_TOP`] above its text and [`RAIL_CAPTION_BOTTOM`] below, so every
/// group opens with the same gap whatever the font's line box happens to be.
pub fn rail_caption(ui: &mut Ui, p: &Palette, text: &str) {
    let galley = ui.painter().layout_no_wrap(
        text.to_uppercase(),
        super::bold_font(ui, FONT_CAPTION - 0.5),
        p.disabled,
    );
    let h = RAIL_CAPTION_TOP + galley.size().y + RAIL_CAPTION_BOTTOM;
    let (rect, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), h), egui::Sense::hover());
    // lined up with the rail rows' icons, so a caption reads as heading the column below it
    ui.painter().galley(egui::pos2(rect.left() + 11.0, rect.top() + RAIL_CAPTION_TOP), galley, p.disabled);
}

/// The control at the foot of the rail that collapses it to icons or opens it out again: the
/// full width of the rail, with its chevrons and (when there is room) its word on the
/// footer's centreline.
pub fn rail_footer_button(ui: &mut Ui, p: &Palette, collapsed: bool) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(ui.available_width(), RAIL_FOOTER_H), egui::Sense::click());
    let hint = if collapsed { "Expand the rail" } else { "Collapse the rail to icons" };
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, hint));
    let body = egui::Rect::from_min_max(rect.min + egui::vec2(4.0, 4.0), rect.max - egui::vec2(4.0, 3.0));
    if resp.hovered() {
        ui.painter().rect_filled(body, egui::CornerRadius::same(CORNER), p.hover);
    }
    let ink = if resp.hovered() { p.strong } else { p.disabled };
    let mid = body.center().y;
    if collapsed {
        paint_chevrons(ui.painter(), egui::pos2(body.center().x, mid), false, ink);
    } else {
        // the chevrons sit in the icon column, and the word where the rows' labels start
        paint_chevrons(ui.painter(), egui::pos2(body.left() + 4.0 + TOOL_ICON / 2.0, mid), true, ink);
        let galley = ui.painter().layout_no_wrap("Collapse".to_string(), FontId::proportional(FONT_UI), ink);
        let anchor = egui::pos2(body.left() + 4.0 + TOOL_ICON + 10.0, mid);
        ui.painter().galley(egui::Align2::LEFT_CENTER.anchor_size(anchor, galley.size()).min, galley, ink);
    }
    resp.on_hover_text(hint)
}

/// A hairline across the rail, standing in for a caption there is no room to write.
pub fn rail_rule(ui: &mut Ui, p: &Palette) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 11.0), egui::Sense::hover());
    let y = rect.center().y;
    ui.painter().line_segment(
        [egui::pos2(rect.left() + 10.0, y), egui::pos2(rect.right() - 10.0, y)],
        Stroke::new(1.0_f32, p.border_subtle),
    );
}

/// The segmented bar a tool's sub-views are chosen with: one track of the recessed surface,
/// with the open view as a raised pill inside it.
///
/// This is deliberately not [`underline_tabs`]. The rail now carries the accent for choosing a
/// *tool*, so choosing a *view within* one had to look like something else or the two levels
/// would read as the same control at two sizes.
pub fn segmented(ui: &mut Ui, p: &Palette, labels: &[&str], sel: &mut u8) {
    let items: Vec<(&str, &str)> = labels.iter().map(|&l| (l, l)).collect();
    segmented_labeled(ui, p, &items, sel);
}

/// Like [`segmented`], with separate `(visible_label, accessible_label)` pairs so compact
/// labels preserve full screen-reader / kittest names.
pub fn segmented_labeled(ui: &mut Ui, p: &Palette, items: &[(&str, &str)], sel: &mut u8) {
    if items.is_empty() {
        return;
    }
    const PAD: f32 = 13.0;
    // the track is the control's whole height; each segment is inset 2px inside it
    const H: f32 = TOOLBAR_H - 4.0;
    let widths: Vec<f32> = items
        .iter()
        .map(|(l, _)| ui.painter().layout_no_wrap((*l).to_string(), FontId::proportional(FONT_UI), p.text).size().x + PAD * 2.0)
        .collect();
    let total: f32 = widths.iter().sum::<f32>() + 4.0;
    let avail = ui.available_width().max(0.0);
    let track_w = total.min(avail);
    let inner_w = (track_w - 4.0).max(0.0);
    let sum_w: f32 = widths.iter().sum();
    let scale = if sum_w > inner_w && sum_w > 0.0 { inner_w / sum_w } else { 1.0 };
    let (track, track_resp) = ui.allocate_exact_size(egui::vec2(track_w, H + 4.0), egui::Sense::hover());
    ui.painter().rect_filled(track, egui::CornerRadius::same(CORNER), p.bg_input);
    ui.painter().rect_stroke(
        track,
        egui::CornerRadius::same(CORNER),
        Stroke::new(1.0_f32, p.border_subtle),
        egui::StrokeKind::Inside,
    );
    let base_id = track_resp.id;
    let mut x = track.left() + 2.0;
    for (i, (label, a11y_label)) in items.iter().enumerate() {
        let is_sel = *sel as usize == i;
        let seg_w = widths[i] * scale;
        let seg = egui::Rect::from_min_size(egui::pos2(x, track.top() + 2.0), egui::vec2(seg_w, H));
        x += seg_w;
        let resp = ui.interact(seg, base_id.with(("segment", i, *label)), egui::Sense::click());
        resp.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::Button, true, is_sel, *a11y_label));
        if is_sel {
            ui.painter().rect_filled(seg.shrink(1.0), egui::CornerRadius::same(CORNER), p.header);
            ui.painter().rect_stroke(
                seg.shrink(1.0),
                egui::CornerRadius::same(CORNER),
                Stroke::new(1.0_f32, p.border_subtle),
                egui::StrokeKind::Inside,
            );
        } else if resp.hovered() {
            ui.painter().rect_filled(seg.shrink(1.0), egui::CornerRadius::same(CORNER), p.hover);
        }
        let ink = if is_sel { p.strong } else { p.text };
        let galley = ui.painter().layout_no_wrap((*label).to_string(), FontId::proportional(FONT_UI), ink);
        let pos = egui::Align2::CENTER_CENTER.anchor_size(seg.center(), galley.size()).min;
        let clip = seg.shrink2(egui::vec2(2.0, 0.0)).intersect(ui.clip_rect());
        if clip.is_positive() {
            ui.painter().with_clip_rect(clip).galley(pos, galley, ink);
        }
        if resp.clicked() {
            *sel = i as u8;
        }
    }
}

/// A chip in the command bar -- the project, the listener -- as a dot of `colour`, a label,
/// and the raised surface behind both. Clickable, so every chip can lead somewhere; `menu`
/// adds a small downward chevron after the label for a chip that opens a menu, and `open`
/// keeps it lit while that menu is showing.
pub fn bar_chip(ui: &mut Ui, p: &Palette, text: &str, colour: Option<Color32>, menu: bool, open: bool) -> egui::Response {
    bar_chip_max_w(ui, p, text, f32::INFINITY, colour, menu, open)
}

/// Like [`bar_chip`], but caps the chip width and truncates the label with an ellipsis so a
/// long project name cannot shove trailing command-bar controls off-screen.
pub fn bar_chip_max_w(
    ui: &mut Ui,
    p: &Palette,
    text: &str,
    max_w: f32,
    colour: Option<Color32>,
    menu: bool,
    open: bool,
) -> egui::Response {
    const INSET: f32 = 9.0;
    const DOT: f32 = 14.0;
    const CHEVRON: f32 = 14.0;
    let dot = if colour.is_some() { DOT } else { 0.0 };
    let chevron = if menu { CHEVRON } else { 0.0 };
    let fixed = INSET + dot + chevron + INSET;
    let avail_text = (max_w - fixed).max(20.0);
    let mut job = egui::text::LayoutJob::single_section(
        text.to_string(),
        egui::TextFormat { font_id: FontId::proportional(FONT_UI), color: p.text, ..Default::default() },
    );
    if max_w.is_finite() {
        job.wrap = egui::text::TextWrapping {
            max_width: avail_text,
            max_rows: 1,
            break_anywhere: true,
            overflow_character: Some('\u{2026}'),
        };
    } else {
        job.wrap = egui::text::TextWrapping::no_max_width();
    }
    let galley = ui.painter().layout_job(job);
    let w = (fixed + galley.size().x).min(max_w.max(fixed));
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, TOOLBAR_H), egui::Sense::click());
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, text));
    let fill = if resp.hovered() || open { p.hover } else { p.header };
    let border = if open { p.border_focus } else { p.border_subtle };
    ui.painter().rect_filled(rect, egui::CornerRadius::same(CORNER), fill);
    ui.painter().rect_stroke(
        rect,
        egui::CornerRadius::same(CORNER),
        Stroke::new(1.0_f32, border),
        egui::StrokeKind::Inside,
    );
    let mid = rect.center().y;
    let mut x = rect.left() + INSET;
    if let Some(c0) = colour {
        ui.painter().circle_filled(egui::pos2(x + 3.5, mid), 3.5, c0);
        x += dot;
    }
    let gw = galley.size().x;
    ui.painter().galley(egui::Align2::LEFT_CENTER.anchor_size(egui::pos2(x, mid), galley.size()).min, galley, p.text);
    if menu {
        paint_chevron_down(ui.painter(), egui::pos2(x + gw + CHEVRON / 2.0 + 1.0, mid), p.disabled);
    }
    resp
}

/// A small downward chevron, saying a control opens a menu below it.
pub fn paint_chevron_down(painter: &egui::Painter, centre: egui::Pos2, col: Color32) {
    let c0 = centre.round() + egui::vec2(0.5, 0.0);
    painter.add(egui::Shape::line(
        vec![c0 + egui::vec2(-3.5, -1.75), c0 + egui::vec2(0.0, 1.75), c0 + egui::vec2(3.5, -1.75)],
        Stroke::new(1.5_f32, col),
    ));
}

/// Which edge of its anchor a [`bar_popup`] lines up with.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PopupEdge {
    /// Hangs down from the anchor's left edge, for a control near the left of the window.
    Left,
    /// Hangs down from the anchor's right edge, so a control at the right of the window opens
    /// inward instead of off the screen.
    Right,
}

/// A single-level menu dropped from a command-bar control.
///
/// Click the anchor to open it and click it again to close it; a click anywhere outside the
/// anchor and the menu, or Escape, closes it too. There is no hover behaviour at all, which is
/// the point: a menu that opens on hover can be left open over the work by a pointer that
/// wandered off it, and this one cannot. Items close it with [`close_bar_popup`].
pub fn bar_popup(ui: &Ui, id: egui::Id, anchor: &egui::Response, edge: PopupEdge, add: impl FnOnce(&mut Ui)) {
    if anchor.clicked() {
        ui.memory_mut(|m| m.toggle_popup(id));
    }
    if !ui.memory(|m| m.is_popup_open(id)) {
        return;
    }
    let (pos, pivot) = match edge {
        PopupEdge::Left => (anchor.rect.left_bottom(), egui::Align2::LEFT_TOP),
        PopupEdge::Right => (anchor.rect.right_bottom(), egui::Align2::RIGHT_TOP),
    };
    let area = egui::Area::new(id)
        .kind(egui::UiKind::Popup)
        .order(egui::Order::Foreground)
        .fixed_pos(pos + egui::vec2(0.0, 4.0))
        .pivot(pivot)
        .constrain(true)
        .show(ui.ctx(), |ui| {
            egui::Frame::popup(ui.style()).show(ui, |ui| {
                ui.with_layout(egui::Layout::top_down_justified(egui::Align::LEFT), |ui| {
                    ui.set_min_width(220.0);
                    add(ui);
                });
            });
        });
    let outside = anchor.clicked_elsewhere() && area.response.clicked_elsewhere();
    let esc = ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape));
    if outside || esc {
        ui.memory_mut(|m| m.close_popup());
    }
}

/// Close whichever [`bar_popup`] is showing, for an item that has done what it was chosen for.
pub fn close_bar_popup(ui: &Ui) {
    ui.memory_mut(|m| m.close_popup());
}

/// A flat section header inside a [`bar_popup`]: a small dimmed caption, with room above it
/// unless it opens the menu. It stands in for what used to be a submenu.
pub fn menu_section(ui: &mut Ui, p: &Palette, title: &str, first: bool) {
    if !first {
        ui.add_space(4.0);
        ui.separator();
    }
    ui.add_space(2.0);
    ui.label(RichText::new(title).size(FONT_CAPTION).color(p.disabled));
}
