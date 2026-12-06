//! The workstation shell: the command bar, the navigation rail, the status bar, the bottom
//! drawer, the card the open tool is drawn in, and the project dialogs; plus shared row
//! helpers.
//!
//! The shell is one strip across the top and one rail down the left. Tools are chosen on the
//! rail, grouped, with the accent as a bar down the open row; the views *within* a tool are
//! chosen on a segmented bar in its own card header, and only the four tools that have more
//! than one view draw one. The work itself sits on the canvas as an inset card rather than
//! running flush to the window's edges.
//!
//! Nothing here switches tools by hand: the rail asks [`crate::hotkeys::perform`] for the same
//! `GoTo` action a shortcut would, so the rail, the shortcuts, the View menu and the command
//! palette cannot drift apart.

use crate::state::{App, DrawerTab, ProjectDialog, Tab};
use crate::theme::{self, bold, Palette};
use eframe::egui;
use egui::{Color32, FontId, RichText, Ui};

/// How much of the navigation rail the window has room for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RailMode {
    /// A column wide enough for group captions and a label beside every icon.
    Labels,
    /// A narrow column of icons, each naming its tool on hover.
    Icons,
    /// No column at all: the rail opens over the work from the handle on the command bar.
    Overlay,
}

/// Which rail the window can carry, from its width and the user's own say.
///
/// Width has the final word. `rail_collapsed` can narrow a rail that would otherwise show
/// labels, but it cannot widen one on a window with no room for it, and on a narrow window
/// the rail becomes an overlay whatever either of them holds.
pub fn rail_mode(app: &App, ctx: &egui::Context) -> RailMode {
    let w = ctx.screen_rect().width();
    if w < theme::RAIL_OVERLAY_MAX {
        RailMode::Overlay
    } else if app.rail_collapsed || w < theme::RAIL_LABELS_MIN {
        RailMode::Icons
    } else {
        RailMode::Labels
    }
}

pub fn frame(app: &mut App, ctx: &egui::Context) {
    let eff_theme = app.eff().theme;
    if ctx.style().visuals.dark_mode != eff_theme.is_dark() {
        theme::apply_theme(ctx, eff_theme);
    }
    let p = app.p();
    crate::editor::set_font_size(ctx, app.settings.editor_font_size);
    crate::editor::set_default_view_mode(ctx, app.settings.default_message_view);
    crate::editor::set_display_limit(ctx, app.settings.display_limit_kib.saturating_mul(1024));
    // another tab or sub-tab: the Auto-Decoder starts empty there
    crate::editor::decoder_context(ctx, "view", format!("{}/{}/{}", app.tab.label(), app.proxy_sub, app.target_sub));
    let mode = rail_mode(app, ctx);
    // a window that has grown back out of overlay territory has no handle to close the overlay
    // with, so it is dropped rather than left hanging over a rail that is on screen anyway
    if mode != RailMode::Overlay {
        app.rail_overlay = false;
    }
    command_bar(app, ctx, &p, mode);
    crate::hotkeys::handle(app, ctx);
    status_bar(app, ctx, &p);
    drawer(app, ctx, &p);
    if mode != RailMode::Overlay {
        rail(app, ctx, &p, mode);
    }
    crate::ui_dash::windows(app, ctx, &p);
    crate::windows::show(app, ctx, &p);
    crate::ui_tools::attack_window(app, ctx, &p);
    project_dialog(app, ctx, &p);
    new_project_dialog(app, ctx, &p);
    exit_dialog(app, ctx, &p);
    // the canvas, with the open tool on it as a card inset from every edge
    let gutter = egui::Margin::same(theme::CARD_GUTTER);
    egui::CentralPanel::default()
        .frame(egui::Frame::new().fill(p.deep).inner_margin(gutter))
        .show(ctx, |ui| {
            theme::tool_card(&p).show(ui, |ui| {
                ui.set_min_size(ui.available_size());
                tool_body(app, ui, &p);
            });
        });
    // last, so it covers the card and its own scrim catches the clicks meant for neither
    rail_overlay(app, ctx, &p);
}

/// Draw whichever tool is open. Every arm is the tool exactly as it was: the shell decides
/// where the body goes and what frames it, never what is in it.
fn tool_body(app: &mut App, ui: &mut Ui, p: &Palette) {
    match app.tab {
        Tab::Dashboard => crate::ui_dash::dashboard(app, ui, p),
        Tab::Target => crate::ui_tools::target(app, ui, p),
        Tab::Proxy => crate::ui_proxy::proxy(app, ui, p),
        Tab::Intruder => crate::ui_tools::intruder(app, ui, p),
        Tab::Repeater => crate::ui_tools::repeater(app, ui, p),
        Tab::Interactor => crate::ui_tools::interactor(app, ui, p),
        Tab::Sequencer => crate::ui_sequencer::sequencer(app, ui, p),
        Tab::Decoder => crate::ui_tools::decoder(app, ui, p),
        Tab::Comparer => crate::ui_comparer::comparer(app, ui, p),
        Tab::Logger => crate::ui_tools::logger(app, ui, p),
        Tab::Organizer => crate::ui_organizer::organizer(app, ui, p),
        Tab::Automation => crate::ui_automation::automation(app, ui, p),
    }
}

/// The one strip above the work: the app's mark, the open project, the command search, and the
/// three controls that are not a tool (settings, browser, overflow).
///
/// This replaced two stacked full-width strips -- a row of menu titles over a row of twelve
/// tabs -- which is most of what made the old shell's silhouette someone else's.
fn command_bar(app: &mut App, ctx: &egui::Context, p: &Palette, mode: RailMode) {
    egui::TopBottomPanel::top("command_bar")
        .exact_height(theme::COMMAND_BAR_H)
        .frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin { left: 8, right: 8, top: 0, bottom: 0 }))
        .show_separator_line(false)
        .show(ctx, |ui| {
            ui.horizontal_centered(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                // on a window too narrow for a rail of its own, this is the way to the tools
                if mode == RailMode::Overlay {
                    let (r, resp) = ui.allocate_exact_size(egui::vec2(theme::TOOLBAR_H, theme::TOOLBAR_H), egui::Sense::click());
                    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, "Tools"));
                    if resp.hovered() {
                        ui.painter().rect_filled(r, egui::CornerRadius::same(theme::CORNER), p.hover);
                    }
                    theme::paint_rail_handle(ui.painter(), r.center(), p.text);
                    if resp.on_hover_text("Tools").clicked() {
                        app.rail_overlay = !app.rail_overlay;
                    }
                }
                let (mark, _) = ui.allocate_exact_size(egui::vec2(20.0, 20.0), egui::Sense::hover());
                theme::paint_app_mark(ui.painter(), mark, p);
                // the wordmark is painted on the bar's centreline, like every chip after it,
                // rather than left to a label's line box
                let word = ui.painter().layout_no_wrap("ForgeProxy".into(), FontId::new(theme::FONT_UI, egui::FontFamily::Name("bold".into())), p.strong);
                let (wr, _) = ui.allocate_exact_size(egui::vec2(word.size().x, theme::TOOLBAR_H), egui::Sense::hover());
                ui.painter().galley(egui::Align2::LEFT_CENTER.anchor_size(wr.left_center(), word.size()).min, word, p.strong);

                // the open project, as the chip that also opens the Project menu
                ui.add_space(2.0);
                let project = match (&app.project_path, app.project_name.is_empty()) {
                    (Some(_), false) => app.project_name.clone(),
                    (Some(path), true) => short_name(path),
                    (None, _) => "Temporary project".to_string(),
                };
                project_chip(app, ui, p, &project);

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let icon = |ui: &mut Ui, name: &str| -> (egui::Rect, egui::Response) {
                        let (r, resp) = ui.allocate_exact_size(egui::vec2(theme::TOOLBAR_H, theme::TOOLBAR_H), egui::Sense::click());
                        resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, name));
                        if resp.hovered() {
                            ui.painter().rect_filled(r, egui::CornerRadius::same(theme::CORNER), p.hover);
                        }
                        (r, resp)
                    };
                    overflow_menu(app, ui, p);
                    let (g, gs) = icon(ui, "Settings");
                    theme::paint_gear(ui.painter(), g.center(), 7.0, p.text);
                    if gs.on_hover_text("Settings").clicked() {
                        app.show_settings = true;
                    }
                    let (b, bs) = icon(ui, "Open browser");
                    theme::paint_globe(ui.painter(), b.center(), 7.5, p.text);
                    if bs.on_hover_text("Open browser").clicked() {
                        crate::ui_proxy::open_browser(app);
                    }
                    theme::chrome_divider(ui, p);
                    // the search affordance: the command palette is the fastest way to any of
                    // the twelve tools and every action, so it is said out loud rather than
                    // left to the shortcut
                    search_chip(app, ui, p);
                });
            });
        });
}

/// The band inside the search chip the placeholder may be drawn in: after the search icon, and
/// stopping short of whatever sits at the right end -- the key badge when there is room for one,
/// otherwise just the padding. Never wider than the chip, however narrow the chip gets.
fn chip_text_band(rect: egui::Rect, right_reserved: f32) -> egui::Rect {
    let left = (rect.left() + 26.0).min(rect.right());
    let right = (rect.right() - 8.0 - right_reserved).max(left);
    egui::Rect::from_min_max(egui::pos2(left, rect.top()), egui::pos2(right, rect.bottom()))
}

/// "Search or run a command   Ctrl+K" ("Cmd+K" on macOS): opens the command palette.
fn search_chip(app: &mut App, ui: &mut Ui, p: &Palette) {
    let width = (ui.available_width() - 8.0).clamp(0.0, 300.0);
    if width < 60.0 {
        return;
    }
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(width, theme::TOOLBAR_H), egui::Sense::click());
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, "Search or run a command"));
    ui.painter().rect_filled(rect, egui::CornerRadius::same(theme::CORNER), p.bg_input);
    ui.painter().rect_stroke(
        rect,
        egui::CornerRadius::same(theme::CORNER),
        egui::Stroke::new(1.0_f32, if resp.hovered() { p.border_focus } else { p.border_subtle }),
        egui::StrokeKind::Inside,
    );
    let mid = rect.center().y;
    theme::paint_search(ui.painter(), egui::pos2(rect.left() + 13.0, mid), 5.5, p.disabled);
    let galley = ui.painter().layout_no_wrap("Search or run a command".into(), FontId::proportional(theme::FONT_UI), p.disabled);
    let label_w = galley.size().x;
    // the shortcut as a key badge, 8px in from the right edge and on the pill's centreline
    let chord = crate::hotkeys::command_chord("K");
    let keys = ui.painter().layout_no_wrap(chord.clone(), FontId::proportional(theme::FONT_CAPTION), p.text);
    let badge_w = keys.size().x + 10.0;
    let badge_fits = rect.width() > 26.0 + label_w + badge_w + 16.0;
    // Clipped to the chip: a window narrow enough that the words no longer fit shows fewer of
    // them, rather than painting them out over the icons to the right of the chip.
    let band = chip_text_band(rect, if badge_fits { badge_w + 8.0 } else { 0.0 });
    ui.painter()
        .with_clip_rect(band.intersect(ui.clip_rect()))
        .galley(egui::Align2::LEFT_CENTER.anchor_size(egui::pos2(rect.left() + 26.0, mid), galley.size()).min, galley, p.disabled);
    if badge_fits {
        let badge = egui::Rect::from_min_max(
            egui::pos2(rect.right() - 8.0 - badge_w, mid - 8.0),
            egui::pos2(rect.right() - 8.0, mid + 8.0),
        );
        ui.painter().rect_filled(badge, egui::CornerRadius::same(2), p.header);
        ui.painter().galley(egui::Align2::CENTER_CENTER.anchor_size(badge.center(), keys.size()).min, keys, p.text);
    }
    if resp.on_hover_text(format!("Search or run a command ({chord})")).clicked() {
        app.show_palette = true;
        app.palette_query.clear();
    }
}

/// The chip naming the open project, which opens the Project menu.
fn project_chip(app: &mut App, ui: &mut Ui, p: &Palette, project: &str) {
    let saved = app.project_path.is_some();
    let colour = if saved { p.success } else { p.warning };
    let hint = if saved {
        "The open project. Click for the Project menu."
    } else {
        "Nothing is being saved to disk. Click for the Project menu."
    };
    let id = ui.make_persistent_id("project_menu");
    let open = ui.memory(|m| m.is_popup_open(id));
    let resp = theme::bar_chip(ui, p, project, Some(colour), true, open).on_hover_text(hint);
    theme::bar_popup(ui, id, &resp, theme::PopupEdge::Left, |ui| crate::menus::project_items(app, ui));
}

/// The `...` overflow: every menu the old strip of titles used to hold, as one flat popup.
///
/// The dots are drawn rather than set as text. The interface font is not guaranteed to carry
/// an ellipsis glyph, and the one control that reaches every menu must not depend on a font
/// fallback to be visible at all.
fn overflow_menu(app: &mut App, ui: &mut Ui, p: &Palette) {
    let id = ui.make_persistent_id("overflow_menu");
    let open = ui.memory(|m| m.is_popup_open(id));
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(theme::TOOLBAR_H, theme::TOOLBAR_H), egui::Sense::click());
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, "Menus"));
    if resp.hovered() || open {
        ui.painter().rect_filled(rect, egui::CornerRadius::same(theme::CORNER), p.hover);
    }
    theme::paint_overflow(ui.painter(), rect.center(), p.text);
    let resp = resp.on_hover_text("Menus");
    theme::bar_popup(ui, id, &resp, theme::PopupEdge::Right, |ui| crate::menus::overflow(app, ui));
}

/// The last component of a path, for naming a project that has no name of its own.
fn short_name(path: &str) -> String {
    std::path::Path::new(path)
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string())
}

/// The navigation rail: the Dashboard on its own, then the three groups of tools.
///
/// Every row goes through [`crate::hotkeys::perform`], so the rail cannot disagree with the
/// shortcuts about what switching to a tool means.
fn rail(app: &mut App, ctx: &egui::Context, p: &Palette, mode: RailMode) {
    let collapsed = mode == RailMode::Icons;
    let width = if collapsed { theme::RAIL_W_COLLAPSED } else { theme::RAIL_W };
    egui::SidePanel::left("rail")
        .resizable(false)
        .exact_width(width)
        .frame(egui::Frame::new().fill(p.deep).inner_margin(egui::Margin { left: 0, right: 0, top: 6, bottom: 6 }))
        .show_separator_line(false)
        .show(ctx, |ui| rail_contents(app, ui, p, collapsed));
}

/// The rail's rows, drawn the same whether the rail is a column of its own or an overlay.
fn rail_contents(app: &mut App, ui: &mut Ui, p: &Palette, collapsed: bool) {
    ui.spacing_mut().item_spacing.y = 1.0;
    let keys = crate::hotkeys::bindings(&app.settings.hotkeys);
    let shortcut_for = |tab: Tab| -> String {
        keys.iter()
            .find(|(a, _)| a.action == crate::hotkeys::Action::GoTo(tab))
            .map(|(_, b)| b.label())
            .unwrap_or_default()
    };
    let mut go: Option<Tab> = None;
    // the Dashboard is pinned above the groups: it is where a session starts, and it belongs
    // to none of them
    let open = app.tab == Tab::Dashboard;
    if theme::rail_item(ui, p, Tab::Dashboard.icon(), Tab::Dashboard.label(), &shortcut_for(Tab::Dashboard), open, collapsed).clicked() {
        go = Some(Tab::Dashboard);
    }
    for (caption, tabs) in Tab::GROUPS {
        // collapsed there is no room to write the caption, so the group becomes a rule: the
        // grouping still reads, which is the whole point of having one
        if collapsed {
            theme::rail_rule(ui, p);
        } else {
            theme::rail_caption(ui, p, caption);
        }
        for tab in tabs {
            let open = app.tab == *tab;
            if theme::rail_item(ui, p, tab.icon(), tab.label(), &shortcut_for(*tab), open, collapsed).clicked() {
                go = Some(*tab);
            }
        }
    }
    // the collapse control sits at the foot of the rail, out of the way of the tools
    ui.with_layout(egui::Layout::bottom_up(egui::Align::Center), |ui| {
        if theme::rail_footer_button(ui, p, collapsed).clicked() {
            app.rail_collapsed = !app.rail_collapsed;
        }
    });
    if let Some(tab) = go {
        crate::hotkeys::perform(app, crate::hotkeys::Action::GoTo(tab));
        // an overlay has done its job the moment a tool is chosen
        app.rail_overlay = false;
    }
}

/// The rail as an overlay, for a window with no room for a column of its own: a scrim over the
/// work and the rail's own rows on top of it. Clicking the scrim, or pressing Escape, closes it.
fn rail_overlay(app: &mut App, ctx: &egui::Context, p: &Palette) {
    if !app.rail_overlay {
        return;
    }
    if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        app.rail_overlay = false;
        return;
    }
    let screen = ctx.screen_rect();
    let body = egui::Rect::from_min_max(egui::pos2(screen.left(), screen.top() + theme::COMMAND_BAR_H), screen.max);
    egui::Area::new(egui::Id::new("rail_scrim"))
        .order(egui::Order::Middle)
        .fixed_pos(body.min)
        .show(ctx, |ui| {
            let resp = ui.allocate_rect(body, egui::Sense::click());
            ui.painter().rect_filled(body, 0.0, p.scrim);
            if resp.clicked() {
                app.rail_overlay = false;
            }
        });
    egui::Area::new(egui::Id::new("rail_overlay"))
        .order(egui::Order::Foreground)
        .fixed_pos(body.min)
        .show(ctx, |ui| {
            egui::Frame::new()
                .fill(p.deep)
                .stroke(egui::Stroke::new(1.0_f32, p.border_subtle))
                .shadow(ui.visuals().popup_shadow)
                .inner_margin(egui::Margin { left: 0, right: 0, top: 6, bottom: 6 })
                .show(ui, |ui| {
                    ui.set_width(theme::RAIL_W);
                    ui.set_height((body.height() - 12.0).max(0.0));
                    rail_contents(app, ui, p, false);
                });
        });
}

fn status_bar(app: &mut App, ctx: &egui::Context, p: &Palette) {
    use std::sync::atomic::Ordering;
    egui::TopBottomPanel::bottom("status")
        .frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin::symmetric(8, 3)))
        .show(ctx, |ui| {
            ui.horizontal_centered(|ui| {
                // each pill opens its drawer tab, or closes the drawer if that tab is showing
                for (tab, name) in [(DrawerTab::EventLog, "Event log"), (DrawerTab::AllIssues, "All issues")] {
                    let open = app.drawer == Some(tab);
                    let colour = if open { p.accent } else { p.disabled };
                    let hint = if open { format!("Hide {name}") } else { format!("Show {name}") };
                    if theme::status_pill(ui, p, name, colour).on_hover_text(hint).clicked() {
                        app.drawer = if open { None } else { Some(tab) };
                    }
                }
                theme::chrome_divider(ui, p);

                // the listener, which is the one thing worth seeing at a glance from anywhere
                let (running, intercept) =
                    (app.proxy.running.load(Ordering::SeqCst), app.proxy.intercept.load(Ordering::SeqCst));
                let (badge, colour, hint) = match (running, intercept) {
                    (false, _) => ("Listener off".to_string(), p.error, "Proxy listener stopped. Start it in Proxy > Intercept.".to_string()),
                    (true, true) => (format!("Intercepting :{}", app.proxy_port), p.warning, "Holding requests for review in Proxy > Intercept.".to_string()),
                    (true, false) => (format!("Listening :{}", app.proxy_port), p.success, "Passing and recording traffic.".to_string()),
                };
                if theme::status_pill(ui, p, &badge, colour).on_hover_text(hint).clicked() {
                    app.tab = Tab::Proxy;
                }
                theme::chrome_divider(ui, p);

                let mem = memory_text();
                let mem_w = ui.painter().layout_no_wrap(mem.clone(), FontId::monospace(theme::FONT_CAPTION), p.disabled).size().x + 12.0;

                // the project this work belongs to, shortened from the left so the file shows
                let project = match &app.project_path {
                    Some(path) => path.clone(),
                    None => "Temporary project".to_string(),
                };
                if ui.available_width() > mem_w + 60.0 {
                    ui.label(RichText::new(ellipsize_left(&project, 44)).size(theme::FONT_CAPTION).color(p.disabled))
                        .on_hover_text(&project);
                }

                if !app.project_msg.is_empty() {
                    let room = (ui.available_width() - mem_w - 18.0).max(0.0);
                    if room > 40.0 {
                        theme::chrome_divider(ui, p);
                        ui.allocate_ui_with_layout(egui::vec2(room, 18.0), egui::Layout::left_to_right(egui::Align::Center), |ui| {
                            ui.add(egui::Label::new(RichText::new(&app.project_msg).size(theme::FONT_CAPTION).color(p.text)).truncate())
                                .on_hover_text(&app.project_msg);
                        });
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    // monospace, so the figure does not jiggle as it changes
                    ui.label(RichText::new(mem).size(theme::FONT_CAPTION).monospace().color(p.disabled));
                });
            });
        });
}

/// Keep the last `max` characters of a path, with a leading ellipsis when it was longer: the
/// end of a path says which project this is, the start rarely does.
fn ellipsize_left(text: &str, max: usize) -> String {
    let n = text.chars().count();
    if n <= max {
        return text.to_string();
    }
    let tail: String = text.chars().skip(n - max).collect();
    format!("\u{2026}{tail}")
}

/// The bottom drawer: Event log and All issues, docked above the status bar, resizable by
/// dragging its top edge.
fn drawer(app: &mut App, ctx: &egui::Context, p: &Palette) {
    let Some(mut tab) = app.drawer else { return };
    let mut close = false;
    egui::TopBottomPanel::bottom("drawer")
        .resizable(true)
        .default_height(180.0)
        .height_range(120.0..=350.0)
        .frame(egui::Frame::new().fill(p.panel).stroke(egui::Stroke::new(1.0_f32, p.border_subtle)).inner_margin(egui::Margin::symmetric(10, 4)))
        .show(ctx, |ui| {
            ui.set_min_height(ui.max_rect().height());
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                theme::underline_tabs(ui, p, &[(DrawerTab::EventLog, "Event log"), (DrawerTab::AllIssues, "All issues")], &mut tab, theme::TOOLBAR_H);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let (xr, xs) = ui.allocate_exact_size(egui::vec2(theme::TOOLBAR_H, theme::TOOLBAR_H), egui::Sense::click());
                    xs.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, "Close"));
                    if xs.hovered() {
                        ui.painter().rect_filled(xr, egui::CornerRadius::same(p.corner), p.hover);
                    }
                    ui.painter().text(xr.center(), egui::Align2::CENTER_CENTER, "×", FontId::proportional(theme::FONT_TITLE), if xs.hovered() { p.strong } else { p.text });
                    if xs.on_hover_text("Close").clicked() {
                        close = true;
                    }
                    if tab == DrawerTab::EventLog {
                        ui.add_space(6.0);
                        let n = app.proxy.events.lock().unwrap_or_else(|e| e.into_inner()).len();
                        if theme::plain_button(ui, p, "Clear", n > 0).clicked() {
                            app.proxy.events.lock().unwrap_or_else(|e| e.into_inner()).clear();
                        }
                    }
                });
            });
            ui.add_space(4.0);
            match tab {
                DrawerTab::EventLog => event_log(app, ui, p),
                DrawerTab::AllIssues => crate::ui_dash::issues_view(app, ui, p, None),
            }
        });
    app.drawer = if close { None } else { Some(tab) };
}

fn event_log(app: &mut App, ui: &mut Ui, p: &Palette) {
    let count = app.proxy.events.lock().unwrap_or_else(|e| e.into_inner()).len();
    if count == 0 {
        let _ = theme::empty_state_card(ui, None, "No events yet", "Listener starts, browser launches and connection errors appear here.", None);
        return;
    }
    // (minimum width, share of the spare width): Time, Level, Message
    const COLS: [(f32, f32); 3] = [(80.0, 0.0), (60.0, 0.0), (200.0, 1.0)];
    // a little under the space left: asking for all of it (plus the well's border) would
    // grow the resizable drawer every frame
    let h = (ui.available_height() - 6.0).max(40.0);
    theme::fitted_table(ui, p, "event_log_table", h, &COLS, |ui, w| {
        theme::table_header(ui, p, &[("Time (UTC)", w[0]), ("Level", w[1]), ("Message", w[2])]);
        // only the rows in view are copied out of the log and drawn (it holds up to 10,000)
        egui::ScrollArea::vertical().id_salt("event_rows").auto_shrink([false, false]).stick_to_bottom(true).show_rows(ui, theme::ROW_HEIGHT, count, |ui, range| {
            let first = range.start;
            let events: Vec<crate::proxy::Event> = {
                let log = app.proxy.events.lock().unwrap_or_else(|e| e.into_inner());
                let end = range.end.min(log.len());
                log.range(first.min(end)..end).cloned().collect()
            };
            for (k, e) in events.iter().enumerate() {
                let i = first + k;
                let level_col = match e.level { crate::proxy::Level::Error => p.high, crate::proxy::Level::Warning => p.medium, crate::proxy::Level::Info => p.text };
                let cells = [(e.time.clone(), w[0], Some(p.disabled)), (e.level.label().to_string(), w[1], Some(level_col)), (e.message.clone(), w[2], None)];
                let _ = theme::table_row(ui, p, &cells, false, i % 2 == 1);
            }
        });
    });
}

/// "Memory: <this process> of <total RAM>", read from /proc on Linux and throttled so
/// idle frames do not re-read procfs 60 times a second.
fn memory_text() -> String {
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    static TOTAL_KB: OnceLock<Option<f64>> = OnceLock::new();
    static CACHE: OnceLock<Mutex<(Instant, String)>> = OnceLock::new();

    let cache = CACHE.get_or_init(|| {
        Mutex::new((Instant::now() - Duration::from_secs(10), String::new()))
    });
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    if !guard.1.is_empty() && guard.0.elapsed() < Duration::from_secs(2) {
        return guard.1.clone();
    }
    let total_kb = *TOTAL_KB.get_or_init(|| {
        std::fs::read_to_string("/proc/meminfo").ok().and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("MemTotal:"))
                .and_then(|l| l.split_whitespace().nth(1)?.parse::<f64>().ok())
        })
    });
    let rss_kb = std::fs::read_to_string("/proc/self/status").ok().and_then(|s| {
        s.lines()
            .find(|l| l.starts_with("VmRSS:"))
            .and_then(|l| l.split_whitespace().nth(1)?.parse::<f64>().ok())
    });
    let text = match (rss_kb, total_kb) {
        (Some(r), Some(t)) => format!("Memory: {:.1}MB of {:.2}GB", r / 1024.0, t / 1024.0 / 1024.0),
        _ => "Memory: -".into(),
    };
    *guard = (Instant::now(), text.clone());
    text
}

/// "Save Project Before Exiting?": shown when the window is closed on a temporary project
/// that has data in it.
fn exit_dialog(app: &mut App, ctx: &egui::Context, p: &Palette) {
    if !app.show_exit_save_dialog {
        return;
    }
    let modal = egui::Modal::new(egui::Id::new("exit_save_dialog")).show(ctx, |ui| {
        ui.set_width(theme::modal_width(ctx, 440.0));
        ui.label(bold("Save Project Before Exiting?", theme::FONT_TITLE).color(p.strong));
        ui.add_space(8.0);
        ui.add(egui::Label::new(RichText::new("You are currently running on a temporary in-memory project. All captured HTTP history, Repeater tabs, and session state will be lost.").color(p.text)).wrap());
        ui.add_space(14.0);
        let mut choice = None;
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if theme::primary_button(ui, p, "Save Project").clicked() { choice = Some(ExitChoice::Save); }
            if theme::plain_button(ui, p, "Discard & Exit", true).clicked() { choice = Some(ExitChoice::Discard); }
            if theme::plain_button(ui, p, "Cancel", true).clicked() { choice = Some(ExitChoice::Cancel); }
        });
        choice
    });
    let choice = modal.inner.or_else(|| modal.should_close().then_some(ExitChoice::Cancel));
    match choice {
        Some(ExitChoice::Save) => {
            // the usual "Save project as" dialog; App::handle_close exits once it has saved
            app.show_exit_save_dialog = false;
            app.exit_after_save = true;
            open_project_dialog(app, ProjectDialog::SaveAs);
        }
        Some(ExitChoice::Discard) => {
            app.show_exit_save_dialog = false;
            app.force_exit = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        Some(ExitChoice::Cancel) => app.show_exit_save_dialog = false,
        None => {}
    }
}

#[derive(Clone, Copy)]
enum ExitChoice { Save, Discard, Cancel }

/// Opens a Project menu dialog with its path field pre-filled.
pub fn open_project_dialog(app: &mut App, d: ProjectDialog) {
    app.project_file = match d {
        ProjectDialog::New => String::new(),
        _ => app.project_path.clone().unwrap_or_else(|| crate::project::default_path(&app.project_name)),
    };
    if d == ProjectDialog::New {
        app.project_name.clear();
    }
    app.project_msg.clear();
    app.project_dialog = Some(d);
}

// ---- native file dialogs -------------------------------------------------------------------

/// A native dialog starting where the current project file is (else in Documents), with the
/// project's file name suggested.
fn native_dialog(app: &App) -> rfd::FileDialog {
    let current = app.project_path.as_deref().map(std::path::Path::new);
    let dir = current.and_then(|p| p.parent()).filter(|d| d.is_dir()).map(|d| d.to_path_buf()).unwrap_or_else(crate::paths::documents_dir);
    let name = current.and_then(|p| p.file_name()).map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| crate::project::default_file_name(&app.project_name));
    rfd::FileDialog::new().set_directory(dir).set_file_name(name)
}

/// The native "open" dialog: a project file (.forge, or .json) chosen by the user.
fn native_pick(app: &App) -> Option<String> {
    native_dialog(app)
        .add_filter("ForgeProxy Project", &["forge", "json"])
        .add_filter("All files", &["*"])
        .pick_file()
        .map(|p| p.display().to_string())
}

/// The native "save" dialog: where to save the project (.forge added when no extension).
fn native_save(app: &App) -> Option<String> {
    native_dialog(app)
        .add_filter("ForgeProxy Project", &[crate::project::EXTENSION])
        .save_file()
        .map(|p| crate::project::with_extension(p).display().to_string())
}

/// A dialog that closed (with nothing chosen) faster than anyone could cancel one most
/// likely couldn't be shown at all (no file-dialog portal on Linux, say).
fn dialog_failed(started: std::time::Instant) -> bool {
    started.elapsed() < std::time::Duration::from_millis(300)
}

/// Project > Open project...: the native dialog, then the file is opened straight away. If
/// it fails to open, or no native dialog could be shown, the in-app dialog takes over (with
/// the path and the error).
pub fn open_project_native(app: &mut App) {
    let started = std::time::Instant::now();
    match native_pick(app) {
        Some(path) => {
            app.project_file = path;
            app.project_dialog = Some(ProjectDialog::Open);
            submit_project_dialog(app, ProjectDialog::Open);
        }
        None if dialog_failed(started) => open_project_dialog(app, ProjectDialog::Open),
        None => {}
    }
}

/// Project > Load configuration file...: the native dialog (JSON configuration, or a
/// project file), then its scope and rules are applied at once. A file that won't load
/// opens the in-app dialog with the error.
pub fn load_config_native(app: &mut App) {
    let started = std::time::Instant::now();
    let picked = native_dialog(app)
        .add_filter("JSON Configuration", &["json"])
        .add_filter("ForgeProxy Project", &[crate::project::EXTENSION])
        .pick_file()
        .map(|p| p.display().to_string());
    match picked {
        Some(path) => {
            app.project_file = path;
            app.project_dialog = Some(ProjectDialog::LoadConfig);
            submit_project_dialog(app, ProjectDialog::LoadConfig);
        }
        None if dialog_failed(started) => open_project_dialog(app, ProjectDialog::LoadConfig),
        None => {}
    }
}

/// "New project" > "Save new project as...": choose its file, then start the empty project
/// there (named after the file). Cancelling keeps the current project as it is.
fn new_project_native(app: &mut App) {
    let started = std::time::Instant::now();
    // suggest a fresh name, not the current project's file
    let dialog = rfd::FileDialog::new()
        .set_directory(crate::paths::documents_dir())
        .set_file_name(crate::project::default_file_name(""))
        .add_filter("ForgeProxy Project", &[crate::project::EXTENSION]);
    match dialog.save_file() {
        Some(path) => {
            let path = crate::project::with_extension(path);
            let name = path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
            app.project_file = path.display().to_string();
            app.project_name = name;
            app.project_dialog = Some(ProjectDialog::New);
            submit_project_dialog(app, ProjectDialog::New);
        }
        None if dialog_failed(started) => open_project_dialog(app, ProjectDialog::New),
        None => {}
    }
}

/// Project > New project...: asks how to start (warning first when the current project has
/// data in it): a new project file, or a clean temporary project.
fn new_project_dialog(app: &mut App, ctx: &egui::Context, p: &Palette) {
    if !app.show_new_project_dialog {
        return;
    }
    let has_data = app.has_project_data();
    let modal = egui::Modal::new(egui::Id::new("new_project_dialog")).show(ctx, |ui| {
        ui.set_width(theme::modal_width(ctx, 460.0));
        ui.label(bold("New project", theme::FONT_TITLE).color(p.strong));
        ui.add_space(8.0);
        let text = match (&app.project_path, has_data) {
            (None, true) => "The current temporary project has data in it (HTTP history, Repeater, scope or other work). Starting a new project discards it.".to_string(),
            (Some(path), true) => format!("Changes to {path} since it was last saved will be lost. Use Project > Save project first to keep them."),
            (_, false) => "Save the new project to a file, or start a temporary project in memory.".to_string(),
        };
        ui.add(egui::Label::new(RichText::new(text).color(if has_data { p.medium } else { p.text })).wrap());
        ui.add_space(14.0);
        let mut choice = None;
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if theme::primary_button(ui, p, "Save new project as...").clicked() { choice = Some(NewChoice::File); }
            if theme::plain_button(ui, p, "New temporary project", true).clicked() { choice = Some(NewChoice::Temporary); }
            if theme::plain_button(ui, p, "Cancel", true).clicked() { choice = Some(NewChoice::Cancel); }
        });
        choice
    });
    let choice = modal.inner.or_else(|| modal.should_close().then_some(NewChoice::Cancel));
    match choice {
        Some(NewChoice::File) => {
            app.show_new_project_dialog = false;
            new_project_native(app);
        }
        Some(NewChoice::Temporary) => {
            app.show_new_project_dialog = false;
            crate::project_app::reset(app);
            crate::proxy::log(&app.proxy.events, "Started a new temporary project");
        }
        Some(NewChoice::Cancel) => app.show_new_project_dialog = false,
        None => {}
    }
}

#[derive(Clone, Copy)]
enum NewChoice { File, Temporary, Cancel }

/// Project > Save project as...: the native dialog, then the project is saved there (with
/// the same fallback as `open_project_native`).
pub fn save_project_as_native(app: &mut App) {
    let started = std::time::Instant::now();
    match native_save(app) {
        Some(path) => {
            app.project_file = path;
            app.project_dialog = Some(ProjectDialog::SaveAs);
            submit_project_dialog(app, ProjectDialog::SaveAs);
        }
        None if dialog_failed(started) => open_project_dialog(app, ProjectDialog::SaveAs),
        None => {}
    }
}

/// Save to the current project file, or ask for one if the project is temporary.
pub fn save_project(app: &mut App) {
    match app.project_path.clone() {
        Some(path) => {
            app.project_msg = match crate::project_app::save(app, &path) {
                Ok(()) => format!("Saved to {path}"),
                Err(e) => format!("Couldn't save: {e}"),
            };
        }
        // a temporary project: the same native picker as "Save project as..."
        None => save_project_as_native(app),
    }
}

fn project_dialog(app: &mut App, ctx: &egui::Context, p: &Palette) {
    let Some(d) = app.project_dialog else { return };
    let (title, action) = match d {
        ProjectDialog::New => ("New project on disk", "Create"),
        ProjectDialog::Open => ("Open project", "Open"),
        ProjectDialog::SaveAs => ("Save project as", "Save"),
        ProjectDialog::LoadConfig => ("Load configuration file", "Load"),
    };
    let mut open = true;
    let mut submit = false;
    let mut cancel = false;
    let dlg_w = theme::modal_width(ctx, 520.0);
    egui::Window::new(bold(title, theme::FONT_TITLE).color(p.strong))
        .id(egui::Id::new("project_dialog_window"))
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .fixed_size(egui::vec2(dlg_w, 0.0))
        .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
        .show(ctx, |ui| {
            let field_w = (dlg_w - 80.0).max(160.0);
            egui::Grid::new("project_dialog").num_columns(2).spacing([8.0, 8.0]).show(ui, |ui| {
                if matches!(d, ProjectDialog::New | ProjectDialog::SaveAs) {
                    theme::grid_label(ui, p, "Name:");
                    let r = ui.add(egui::TextEdit::singleline(&mut app.project_name).desired_width(field_w));
                    if r.changed() && d == ProjectDialog::New {
                        app.project_file = crate::project::default_path(&app.project_name);
                    }
                    ui.end_row();
                }
                theme::grid_label(ui, p, "File:");
                ui.horizontal(|ui| {
                    let r = ui.add(egui::TextEdit::singleline(&mut app.project_file).desired_width((field_w - 86.0).max(100.0)));
                    if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        submit = true;
                    }
                    if theme::plain_button(ui, p, "Browse...", true).on_hover_text("Choose the file in your system's file dialog").clicked() {
                        let chosen = match d {
                            ProjectDialog::New | ProjectDialog::SaveAs => native_save(app),
                            ProjectDialog::Open | ProjectDialog::LoadConfig => native_pick(app),
                        };
                        if let Some(path) = chosen {
                            app.project_file = path;
                            app.project_msg.clear();
                        }
                    }
                });
                ui.end_row();
            });
            if d == ProjectDialog::LoadConfig {
                ui.label(RichText::new("Applies only scope and match-and-replace rules from the file.").size(theme::FONT_CAPTION).color(p.disabled));
            }
            if !app.project_msg.is_empty() {
                ui.add_space(4.0);
                ui.add(egui::Label::new(RichText::new(&app.project_msg).color(p.error)).wrap());
            }
            ui.add_space(10.0);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if theme::primary_button(ui, p, action).clicked() { submit = true; }
                if theme::plain_button(ui, p, "Cancel", true).clicked() { cancel = true; }
            });
        });
    if submit {
        submit_project_dialog(app, d);
    }
    if !open || cancel {
        app.project_dialog = None;
        app.project_msg.clear();
    }
}

fn submit_project_dialog(app: &mut App, d: ProjectDialog) {
    app.project_msg.clear();
    let path = app.project_file.trim().to_string();
    if path.is_empty() {
        app.project_msg = "Enter a file path.".into();
        return;
    }
    let result = match d {
        ProjectDialog::New => {
            // Write the fresh empty project BEFORE resetting the active one, so a failed save
            // (bad path, permission error, disk full) never wipes the user's current work.
            let name = app.project_name.clone();
            let fresh = crate::project::ProjectFile::fresh(&name);
            crate::project::create(&fresh, &path)
                .and_then(|()| {
                    crate::project_app::reset(app);
                    crate::project_app::open(app, &path)
                })
                .map(|()| {
                    app.project_name = name;
                    format!("Saved to {path}")
                })
                .map_err(|e| format!("Couldn't save: {e}"))
        }
        ProjectDialog::SaveAs => {
            crate::project_app::save(app, &path).map(|()| format!("Saved to {path}")).map_err(|e| format!("Couldn't save: {e}"))
        }
        ProjectDialog::Open => crate::project_app::open(app, &path).map(|()| format!("Opened {path}")),
        ProjectDialog::LoadConfig => crate::project::read(&path).map(|f| {
            crate::project_app::apply_settings(app, &f);
            format!("Loaded configuration from {path}")
        }),
    };
    match result {
        Ok(msg) => {
            crate::proxy::log(&app.proxy.events, msg.clone());
            if d != ProjectDialog::LoadConfig {
                app.project_path = Some(path);
            }
            app.project_dialog = None;
            app.project_msg = msg;
        }
        Err(e) => app.project_msg = e,
    }
}

/// A tool's second level, as a compact segmented bar in its card header.
///
/// Only the four tools with more than one view call this (see [`Tab::sub_views`]); the other
/// eight draw nothing here and their bodies get that height instead. It is deliberately a
/// different control from the rail: the rail chooses the tool, this chooses the view inside
/// it, and when both were an accent underline the two levels read as one.
pub fn sub_tabs(ui: &mut Ui, p: &Palette, labels: &[&str], sel: &mut u8) {
    ui.horizontal(|ui| theme::segmented(ui, p, labels, sel));
}

pub fn method_color(p: &Palette, m: &str) -> Color32 {
    match m { "GET" | "OPTIONS" => p.get, "POST" => p.post, _ => p.other_method }
}

/// The colour a response's status is written in: a class at a glance, from the palette's own
/// status tokens, so it reads in either theme. A row with no status to show -- a request still
/// in flight, a connection that failed -- is left in the ordinary text colour.
pub fn status_color(p: &Palette, status: &str) -> Color32 {
    match crate::http::status_code(status) {
        Some(200..=299) => p.success,
        Some(300..=399) => p.badge_info,
        Some(400..=499) => p.warning,
        Some(500..=599) => p.error,
        _ => p.text,
    }
}

/// The colour an out-of-band interaction's protocol is written in. A relay may report any
/// protocol at all, so anything not named here is drawn in the neutral colour the tables use
/// for a method they do not know either -- readable, and plainly not one of the named ones.
pub fn protocol_color(p: &Palette, protocol: &str) -> Color32 {
    match crate::interactor::normalize_protocol(protocol).as_str() {
        // a name lookup is the one almost every payload fires first
        "DNS" => p.get,
        "HTTP" | "HTTPS" => p.post,
        "SMTP" | "SMTPS" => p.medium,
        "LDAP" => p.link,
        "FTP" | "FTPS" => p.info,
        "SMB" => p.low,
        _ => p.other_method,
    }
}

#[cfg(test)]
mod window_tests {
    use crate::state::{App, Tab};
    use crate::test_utils::{assert_table, MockAppBuilder};
    use eframe::egui;

    const VIEWPORT: egui::Vec2 = egui::vec2(1400.0, 900.0);

    /// Which border of a window is being dragged.
    #[derive(Clone, Copy, Debug)]
    enum Edge {
        Left,
        Right,
        Top,
        Bottom,
    }

    impl Edge {
        /// A point on this border of `rect`, halfway along it.
        fn grip(self, rect: egui::Rect) -> egui::Pos2 {
            match self {
                Edge::Left => egui::pos2(rect.left(), rect.center().y),
                Edge::Right => egui::pos2(rect.right(), rect.center().y),
                Edge::Top => egui::pos2(rect.center().x, rect.top()),
                Edge::Bottom => egui::pos2(rect.center().x, rect.bottom()),
            }
        }

        /// Dragging this border inwards by `d`, which shrinks the window.
        fn inwards(self, d: f32) -> egui::Vec2 {
            match self {
                Edge::Left => egui::vec2(d, 0.0),
                Edge::Right => egui::vec2(-d, 0.0),
                Edge::Top => egui::vec2(0.0, d),
                Edge::Bottom => egui::vec2(0.0, -d),
            }
        }
    }

    /// One frame of the whole app with these input events.
    fn frame(ctx: &egui::Context, app: &mut App, events: Vec<egui::Event>) {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, VIEWPORT)),
            events,
            ..Default::default()
        };
        let _ = ctx.run(input, |ctx| crate::ui_core::frame(app, ctx));
    }

    /// Where the window `id` is drawn, as of the last frame.
    fn window_rect(ctx: &egui::Context, id: egui::Id) -> egui::Rect {
        egui::AreaState::load(ctx, id).map(|s| s.rect()).unwrap_or_else(|| panic!("no window {id:?} on screen"))
    }

    /// Run frames until the window has reached the size it is going to keep, and give back
    /// that size.
    ///
    /// A comparison window works its word diff out on a worker thread and shows a short
    /// placeholder body until the result lands, so the first frame is not the size the window
    /// will settle at. Measuring then races that worker: under load the body arrives partway
    /// through a drag and the window grows, which reads as a drag that resized a window it
    /// should only have moved. Waiting on the work itself, rather than on a count of frames or
    /// a stretch of wall clock, makes every one of these drags measure the same thing whatever
    /// else the machine is busy with.
    fn settle(ctx: &egui::Context, app: &mut App, id: egui::Id) -> egui::Rect {
        let mut last = None;
        for _ in 0..2000 {
            frame(ctx, app, vec![]);
            // a comparison still being computed will change the body's height when it arrives,
            // so there is no point reading a size yet
            if app.comparer_active_diff.as_ref().is_some_and(|d| d.words_job.is_some()) {
                std::thread::yield_now();
                continue;
            }
            let now = egui::AreaState::load(ctx, id).map(|s| s.rect());
            // the same size twice over means nothing is still growing into place
            if now.is_some() && now == last {
                return now.expect("the window is on screen");
            }
            last = now;
        }
        panic!("the window {id:?} never settled at one size");
    }

    /// Press `edge`, drag it by `delta` and let go, a frame at a time as a hand would.
    fn drag_edge(ctx: &egui::Context, app: &mut App, id: egui::Id, edge: Edge, delta: egui::Vec2) -> egui::Rect {
        let from = edge.grip(settle(ctx, app, id));
        let button = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        frame(ctx, app, vec![egui::Event::PointerMoved(from)]);
        frame(ctx, app, vec![button(from, true)]);
        // in steps, so the drag reads as a drag rather than a jump
        for step in 1..=4 {
            let to = from + delta * (step as f32 / 4.0);
            frame(ctx, app, vec![egui::Event::PointerMoved(to)]);
        }
        frame(ctx, app, vec![button(from + delta, false)]);
        frame(ctx, app, vec![]);
        window_rect(ctx, id)
    }

    /// The app with one of the resizable windows open.
    fn app_with(window: &str) -> (egui::Context, App) {
        let (ctx, mut app) = MockAppBuilder::new().with_light_theme(true).build_with_ctx();
        match window {
            "intruder_attack" => {
                app.tab = Tab::Intruder;
                app.show_attack = true;
                app.int_total = 3;
                // an attack window is only ever open with results in it
                app.int_results = (1..=3)
                    .map(|request| crate::state::IntResult {
                        request,
                        payload: format!("value-{request}"),
                        status: "200 OK".into(),
                        length: 128,
                        error: String::new(),
                        history_id: request,
                        ..Default::default()
                    })
                    .collect();
            }
            "comparer_diff" => {
                app.tab = Tab::Comparer;
                let item = |id: usize, text: &str| crate::comparer::ComparerItem::from_text(id, format!("Item {id}"), text);
                app.comparer_active_diff = Some(crate::comparer::DiffView::new(
                    item(1, "GET /api/v1/users HTTP/1.1\nHost: shop.internal\n\n"),
                    item(2, "GET /api/v1/users/42?role=admin HTTP/1.1\nHost: shop.internal\n\n"),
                    crate::comparer::DiffMode::Words,
                ));
            }
            "settings_window" => app.show_settings = true,
            other => panic!("no such window: {other}"),
        }
        (ctx, app)
    }


    /// Any border dragged all the way in, past the size the window can shrink to, and then
    /// dragged straight back out past the edge of the screen must leave the window on the
    /// screen at every frame of both halves of that drag -- and must still have shrunk the
    /// window on the way in and grown it again on the way out.
    ///
    /// Both halves have their own way of going wrong. On the way in, the size stops following
    /// the pointer at the window's own floor while the position carries on, so the far border
    /// is pushed out of the far side of the screen. On the way out, a window is held back only
    /// by a cap egui works out from the screen, and that one is the size of the contents, with
    /// the frame's margins and the title bar still to be added outside it -- so a border
    /// dragged past the edge of the screen leaves the window larger than the display.
    #[test]
    fn a_window_dragged_in_to_its_minimum_and_back_out_stays_on_screen_matrix() {
        /// How far each step of the drag moves the pointer.
        const STEP: f32 = 25.0;
        /// How close to the opposite border the inward drag goes, and how far past the edge
        /// of the screen the outward drag carries on.
        const STOP_SHORT: f32 = 20.0;
        const OVERSHOOT: f32 = 40.0;
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, VIEWPORT);
        let windows = ["intruder_attack", "comparer_diff", "settings_window"];
        assert_table!(windows, |idx, name| {
            for edge in [Edge::Left, Edge::Top, Edge::Right, Edge::Bottom] {
                let (ctx, mut app) = app_with(name);
                let id = egui::Id::new(name);
                let start = settle(&ctx, &mut app, id);
                let grip = edge.grip(start);
                let vertical = matches!(edge, Edge::Top | Edge::Bottom);
                // the one coordinate the drag moves along, and a pointer position on it
                let along = |p: egui::Pos2| if vertical { p.y } else { p.x };
                let at = |v: f32| if vertical { egui::pos2(grip.x, v) } else { egui::pos2(v, grip.y) };
                // which way along it is inwards, towards the border opposite
                let inwards = if matches!(edge, Edge::Left | Edge::Top) { 1.0 } else { -1.0 };

                // all the way in to the opposite border, which is far past the size the
                // window can shrink to, then all the way back out past the edge of the screen
                let far = if inwards > 0.0 { along(start.max) } else { along(start.min) };
                let inward_to = far - inwards * STOP_SHORT;
                let outward_to = if inwards > 0.0 { -OVERSHOOT } else { along(screen.max) + OVERSHOOT };
                let mut path = Vec::new();
                let mut cursor = along(grip);
                // a step of the drag, stopping exactly on the far end rather than past it
                let advance = |cursor: f32, to: f32| {
                    if (to - cursor).abs() < STEP { to } else { cursor + STEP * (to - cursor).signum() }
                };
                while cursor != inward_to {
                    cursor = advance(cursor, inward_to);
                    path.push(cursor);
                }
                let shrinking = path.len();
                while cursor != outward_to {
                    cursor = advance(cursor, outward_to);
                    path.push(cursor);
                }

                let button = |pos, pressed| egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                };
                let check = |ctx: &egui::Context, what: &str| -> egui::Rect {
                    let now = window_rect(ctx, id);
                    let case = format!("case #{idx} ({name}, {edge:?} edge), {what}");
                    assert!(
                        now.width() <= screen.width(),
                        "{case}: {}px wide on a {}px screen ({now:?})",
                        now.width(), screen.width()
                    );
                    assert!(
                        now.height() <= screen.height(),
                        "{case}: {}px tall on a {}px screen ({now:?})",
                        now.height(), screen.height()
                    );
                    assert!(
                        screen.contains_rect(now),
                        "{case}: the window is off the screen ({now:?} is not inside {screen:?})"
                    );
                    now
                };
                // the side the drag is pulling on, which is the one that should be changing
                let span = |r: egui::Rect| if vertical { r.height() } else { r.width() };

                frame(&ctx, &mut app, vec![egui::Event::PointerMoved(grip)]);
                frame(&ctx, &mut app, vec![button(grip, true)]);
                let mut shrunk = start;
                for (step, &to) in path.iter().enumerate() {
                    frame(&ctx, &mut app, vec![egui::Event::PointerMoved(at(to))]);
                    let half = if step < shrinking { "shrinking" } else { "expanding" };
                    let now = check(&ctx, &format!("{half}, pointer at {to}"));
                    if step + 1 == shrinking {
                        shrunk = now;
                    }
                }
                frame(&ctx, &mut app, vec![button(at(cursor), false)]);
                check(&ctx, "the moment the border is let go");
                frame(&ctx, &mut app, vec![]);
                let grown = check(&ctx, "the frame after the border is let go");

                // and holding the window still where a drag asks for a size it cannot be
                // drawn at must not hold it still anywhere else: it shrank, and it grew again
                let case = format!("case #{idx} ({name}, {edge:?} edge)");
                assert!(
                    span(shrunk) <= span(start) / 2.0,
                    "{case}: dragged all the way in and still {} of its {} ({shrunk:?})",
                    span(shrunk), span(start)
                );
                assert!(
                    span(grown) >= span(shrunk) + 200.0,
                    "{case}: dragged back out from {} and only reached {} ({grown:?})",
                    span(shrunk), span(grown)
                );
            }
        });
    }

    /// The title bar moves the whole window: both edges travel the same way and the size is
    /// left alone. Nothing put in the way of a border drag may cost the window that.
    #[test]
    fn the_title_bar_still_moves_the_whole_window_matrix() {
        let windows = ["intruder_attack", "comparer_diff", "settings_window"];
        assert_table!(windows, |idx, name| {
            let (ctx, mut app) = app_with(name);
            let id = egui::Id::new(name);
            let before = settle(&ctx, &mut app, id);
            // a point on the title bar, clear of the close button and of either border
            let grip = egui::pos2(before.center().x, before.top() + 12.0);
            let button = |pos, pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            frame(&ctx, &mut app, vec![egui::Event::PointerMoved(grip)]);
            frame(&ctx, &mut app, vec![button(grip, true)]);
            let shift = egui::vec2(40.0, 25.0);
            for step in 1..=4 {
                frame(&ctx, &mut app, vec![egui::Event::PointerMoved(grip + shift * (step as f32 / 4.0))]);
            }
            frame(&ctx, &mut app, vec![button(grip + shift, false)]);
            frame(&ctx, &mut app, vec![]);
            let after = window_rect(&ctx, id);
            assert!(
                (after.min - before.min).length() > 20.0,
                "case #{idx} ({name}): the window moved with the title bar ({before:?} -> {after:?})"
            );
            assert!(
                (after.size() - before.size()).length() <= 1.0,
                "case #{idx} ({name}): and kept its size ({before:?} -> {after:?})"
            );
        });
    }

    /// A window has to be able to shrink to its own small minimum. egui will not let a window
    /// become narrower than the widest child that cannot scroll, so a toolbar or a pane laid
    /// out at its natural width silently pins the window open -- and then dragging the left or
    /// top border pushes the window sideways instead of resizing it.
    #[test]
    fn every_resizable_window_shrinks_to_its_own_minimum_matrix() {
        /// What the windows are asked to shrink to, and the slack allowed for frame chrome.
        const SMALL: egui::Vec2 = egui::vec2(380.0, 280.0);
        const SLACK: f32 = 60.0;
        let windows = ["intruder_attack", "comparer_diff", "settings_window"];
        assert_table!(windows, |idx, name| {
            let (ctx, mut app) = app_with(name);
            let id = egui::Id::new(name);
            let before = settle(&ctx, &mut app, id);
            let narrow = drag_edge(&ctx, &mut app, id, Edge::Right, egui::vec2(SMALL.x - before.width(), 0.0));
            assert!(
                narrow.width() <= SMALL.x + SLACK,
                "case #{idx} ({name}): {}px wide after being dragged in to {}px -- something inside is holding it open",
                narrow.width(), SMALL.x
            );
            let short = drag_edge(&ctx, &mut app, id, Edge::Bottom, egui::vec2(0.0, SMALL.y - narrow.height()));
            assert!(
                short.height() <= SMALL.y + SLACK,
                "case #{idx} ({name}): {}px tall after being dragged in to {}px",
                short.height(), SMALL.y
            );
        });
    }

    /// Every resizable window has to resize from the border the pointer takes hold of, and
    /// only from that border: dragging the right edge moves the right edge and leaves the
    /// top-left corner where it was, and dragging the left or top edge moves that edge and
    /// leaves the opposite corner where it was. A window pinned to a wide child widget, or
    /// held by an anchor, fails this by sliding the whole window instead.
    #[test]
    fn every_resizable_window_resizes_from_the_edge_that_is_dragged_matrix() {
        let windows = ["intruder_attack", "comparer_diff", "settings_window"];
        assert_table!(windows, |idx, name| {
            for edge in [Edge::Right, Edge::Bottom, Edge::Left, Edge::Top] {
                let (ctx, mut app) = app_with(name);
                let id = egui::Id::new(name);
                let before = settle(&ctx, &mut app, id);
                let after = drag_edge(&ctx, &mut app, id, edge, edge.inwards(60.0));
                let what = format!("case #{idx} ({name}, {edge:?} edge)");
                let moved = |a: f32, b: f32| (a - b).abs() > 1.0;
                match edge {
                    Edge::Right => {
                        assert!(moved(after.max.x, before.max.x), "{what}: the right edge moved ({before:?} -> {after:?})");
                        assert!(!moved(after.min.x, before.min.x), "{what}: the left edge stayed ({before:?} -> {after:?})");
                        assert!(!moved(after.min.y, before.min.y), "{what}: the top stayed");
                    }
                    Edge::Left => {
                        assert!(moved(after.min.x, before.min.x), "{what}: the left edge moved ({before:?} -> {after:?})");
                        assert!(!moved(after.max.x, before.max.x), "{what}: the right edge stayed ({before:?} -> {after:?})");
                        assert!(!moved(after.max.y, before.max.y), "{what}: the bottom stayed");
                    }
                    Edge::Top => {
                        assert!(moved(after.min.y, before.min.y), "{what}: the top moved ({before:?} -> {after:?})");
                        assert!(!moved(after.max.y, before.max.y), "{what}: the bottom stayed ({before:?} -> {after:?})");
                        assert!(!moved(after.max.x, before.max.x), "{what}: the right edge stayed");
                    }
                    Edge::Bottom => {
                        assert!(moved(after.max.y, before.max.y), "{what}: the bottom moved ({before:?} -> {after:?})");
                        assert!(!moved(after.min.y, before.min.y), "{what}: the top stayed ({before:?} -> {after:?})");
                        assert!(!moved(after.min.x, before.min.x), "{what}: the left edge stayed");
                    }
                }
            }
        });
    }

}

#[cfg(test)]
mod search_chip_tests {
    use super::*;
    use crate::test_utils::assert_table;

    /// The placeholder is confined to the chip, whatever the window is narrowed to.
    ///
    /// It used to be painted with no clip at all, so once the chip stopped shrinking the words
    /// ran out past its right edge and the globe and gear icons were drawn on top of them --
    /// between roughly 700 and 760 pixels of window width.
    #[test]
    fn the_placeholder_band_never_reaches_past_the_chip() {
        let cases = [
            ("roomy, with the key badge", 300.0, 44.0),
            ("roomy, no badge", 300.0, 0.0),
            ("narrow", 90.0, 0.0),
            ("narrower than its own padding", 24.0, 0.0),
            ("narrower than the badge it reserves", 30.0, 44.0),
        ];
        assert_table!(cases, |(name, width, reserved)| {
            let rect = egui::Rect::from_min_size(egui::pos2(100.0, 10.0), egui::vec2(width, 26.0));
            let band = chip_text_band(rect, reserved);
            assert!(band.right() <= rect.right(), "{name}: the band stays inside the chip");
            assert!(band.left() >= rect.left(), "{name}: and does not start before it");
            assert!(band.width() >= 0.0, "{name}: a band is never negative");
            if reserved > 0.0 && width > 100.0 {
                assert!(band.right() <= rect.right() - reserved, "{name}: the key badge keeps its room");
            }
        });
    }
}

#[cfg(test)]
mod chrome_tests {
    use crate::state::{App, Tab};
    use crate::test_utils::{assert_table, MockAppBuilder};
    use eframe::egui;

    fn frame(ctx: &egui::Context, app: &mut App) -> Option<egui::accesskit::TreeUpdate> {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1500.0, 950.0))),
            ..Default::default()
        };
        ctx.run(input, |ctx| crate::ui_core::frame(app, ctx)).platform_output.accesskit_update
    }

    /// One frame with input events.
    fn events(ctx: &egui::Context, app: &mut App, evts: Vec<egui::Event>) {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1500.0, 950.0))),
            events: evts,
            ..Default::default()
        };
        let _ = ctx.run(input, |ctx| crate::ui_core::frame(app, ctx));
    }

    fn labels(update: &Option<egui::accesskit::TreeUpdate>) -> Vec<String> {
        update
            .as_ref()
            .expect("accesskit output")
            .nodes
            .iter()
            .filter_map(|(_, n)| n.label().or_else(|| n.value()).map(|s| s.to_string()))
            .collect()
    }

    /// Every tool draws, on the shared chrome and the shared table and pane primitives. This is
    /// the net under a change to any of them: a palette token, a row height or a header strip
    /// that one tab disagrees with shows up here as a panic rather than in a screenshot.
    #[test]
    fn every_tool_tab_draws_matrix() {
        assert_table!(Tab::ALL, |idx, tab| {
            let (ctx, mut app) = MockAppBuilder::new().with_tab(tab).build_with_ctx();
            ctx.enable_accesskit();
            // twice: the second frame is the one that reads back the first frame's responses,
            // which is where a hover shade or a settled pane height is decided
            frame(&ctx, &mut app);
            let seen = labels(&frame(&ctx, &mut app));
            assert!(!seen.is_empty(), "case #{idx} ({}): the tab drew nothing", tab.label());
            // the chrome is there whichever tool is open
            for want in ["Event log", "All issues"] {
                assert!(seen.iter().any(|l| l == want), "case #{idx} ({}): the status bar kept {want:?}", tab.label());
            }
        });
    }

    /// A tool's explanation lives behind the `?` on its header strip, not in a paragraph under
    /// the title: the words are still reachable, but they cost no height.
    #[test]
    fn a_tool_header_is_one_strip_with_its_words_behind_the_question_mark() {
        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Interactor).build_with_ctx();
        ctx.enable_accesskit();
        frame(&ctx, &mut app);
        let seen = labels(&frame(&ctx, &mut app));
        assert!(seen.iter().any(|l| l == "Interactor"), "the tool is named");
        // the sentence that used to sit under the title is no longer laid out as a label
        assert!(
            !seen.iter().any(|l| l.starts_with("Test whether an application can be made")),
            "the description is no longer a paragraph on the page: {seen:?}"
        );
    }

    /// The listener badge says what the proxy is actually doing, and changes when it changes.
    #[test]
    fn the_status_bar_badge_follows_the_listener_matrix() {
        use std::sync::atomic::Ordering;
        let cases: [(&str, bool, bool, &str); 3] = [
            ("not running", false, false, "Listener off"),
            ("passing traffic", true, false, "Listening :8080"),
            ("holding requests", true, true, "Intercepting :8080"),
        ];
        assert_table!(cases, |idx, (what, running, intercept, want)| {
            let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Dashboard).build_with_ctx();
            ctx.enable_accesskit();
            app.proxy_port = "8080".into();
            app.proxy.running.store(running, Ordering::SeqCst);
            app.proxy.intercept.store(intercept, Ordering::SeqCst);
            frame(&ctx, &mut app);
            let seen = labels(&frame(&ctx, &mut app));
            assert!(seen.iter().any(|l| l == want), "case #{idx} ({what}): expected {want:?} in {seen:?}");
        });
    }

    /// Where the one widget labelled `want` is drawn.
    fn find(update: &Option<egui::accesskit::TreeUpdate>, want: &str) -> egui::Rect {
        let nodes = &update.as_ref().expect("accesskit output").nodes;
        let found = nodes
            .iter()
            .filter(|(_, n)| n.label().as_deref() == Some(want) || n.value().as_deref() == Some(want))
            .find_map(|(_, n)| n.bounds());
        let b = found.unwrap_or_else(|| panic!("no widget labelled {want:?}"));
        egui::Rect::from_min_max(egui::pos2(b.x0 as f32, b.y0 as f32), egui::pos2(b.x1 as f32, b.y1 as f32))
    }

    fn panel_rect(ctx: &egui::Context, id: &str) -> egui::Rect {
        egui::containers::panel::PanelState::load(ctx, egui::Id::new(id))
            .map(|s| s.rect)
            .unwrap_or_else(|| panic!("no panel {id:?} on screen"))
    }

    /// The issue listing's header spans the tab above a split that is fixed: the listing is
    /// wide enough for all three of its columns and its border is not a handle, so there is
    /// nothing to drag the Name column narrower than the names in it.
    #[test]
    fn the_issue_listing_header_spans_the_tab_above_a_split_that_cannot_be_dragged() {
        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Target).build_with_ctx();
        ctx.enable_accesskit();
        app.target_sub = 2;
        frame(&ctx, &mut app);
        let seen = labels(&frame(&ctx, &mut app));
        assert!(seen.iter().any(|l| l == "Issue definitions"), "the header is drawn: {seen:?}");
        assert!(
            !seen.iter().any(|l| l.starts_with("This listing contains")),
            "and its sentence is behind the ? rather than a second line: {seen:?}"
        );

        let header = panel_rect(&ctx, "issues_header");
        let list = panel_rect(&ctx, "issuelist");
        // the header spans the whole tab, not just the column the table sits in
        assert!(
            header.width() > list.width() * 1.5,
            "the header spans the tab, not one side of the split (header {:.0}, list {:.0})",
            header.width(),
            list.width()
        );
        // and the split begins strictly under it, so the divider never has the header to drag
        assert!(
            list.top() >= header.bottom() - 0.5,
            "the split starts below the header (header {header:?}, list {list:?})"
        );
        assert!(header.height() > 10.0 && header.height() < 60.0, "the header is one compact strip: {header:?}");

        // all three columns fit, so there is a Name column worth reading
        assert!(list.width() >= 540.0, "the listing is wide enough for its three columns: {:.0}", list.width());

        // the first definition is drawn, whole, inside the listing and below the header
        let row = find(&frame(&ctx, &mut app), "SQL injection (High)");
        assert!(row.top() >= header.bottom() - 0.5, "the first row is not under the header ({row:?})");
        assert!(row.right() <= list.right() + 0.5, "nor past the edge of the listing ({row:?})");
        assert!(row.width() > 400.0, "and it has the width of the listing to write in: {:.0}", row.width());

        // the border is not a divider: dragging across it changes nothing
        let grip = egui::pos2(list.right(), list.center().y);
        let button = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        events(&ctx, &mut app, vec![egui::Event::PointerMoved(grip)]);
        events(&ctx, &mut app, vec![button(grip, true)]);
        for step in 1..=4 {
            let to = egui::pos2(grip.x - 30.0 * step as f32, grip.y);
            events(&ctx, &mut app, vec![egui::Event::PointerMoved(to)]);
        }
        events(&ctx, &mut app, vec![button(egui::pos2(grip.x - 120.0, grip.y), false)]);
        frame(&ctx, &mut app);

        let (header_after, list_after) = (panel_rect(&ctx, "issues_header"), panel_rect(&ctx, "issuelist"));
        assert!(
            (list_after.width() - list.width()).abs() < 0.5,
            "the listing kept its width through the drag ({:.0} -> {:.0})",
            list.width(),
            list_after.width()
        );
        assert!(
            (header_after.height() - header.height()).abs() < 0.5 && (header_after.top() - header.top()).abs() < 0.5,
            "and the header was left alone ({header:?} -> {header_after:?})"
        );
        assert!(list_after.top() >= header_after.bottom() - 0.5, "the first row stays whole after the drag");
    }

    /// A window too narrow for the listing at its full width gives it less rather than taking
    /// the definition pane's room away entirely -- and never a width below zero, which is what
    /// a squeezed layout hands an unguarded `set_width`.
    #[test]
    fn the_issue_listing_gives_way_on_a_narrow_window_matrix() {
        let widths: [f32; 4] = [1500.0, 820.0, 520.0, 360.0];
        assert_table!(widths, |idx, width| {
            let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Target).build_with_ctx();
            ctx.enable_accesskit();
            app.target_sub = 2;
            let input = |events: Vec<egui::Event>| egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(width, 900.0))),
                events,
                ..Default::default()
            };
            for _ in 0..2 {
                let _ = ctx.run(input(vec![]), |ctx| crate::ui_core::frame(&mut app, ctx));
            }
            let list = panel_rect(&ctx, "issuelist");
            assert!(list.width() > 0.0, "case #{idx} (window {width}): the listing has a width at all");
            assert!(list.width() <= 560.5, "case #{idx} (window {width}): and never more than its fixed width");
            // whatever is left over is the definition's, and it is never nothing
            let left_over = width - list.width();
            assert!(left_over >= 60.0, "case #{idx} (window {width}): the definition keeps room ({left_over:.0})");
        });
    }


    /// The shell is one strip of chrome above the work, not two.
    ///
    /// What this replaced was a row of menu titles stacked directly on a row of twelve tabs,
    /// both running the full width of the window -- the single thing that most made the outer
    /// shell look like something else's. The test is on the geometry rather than on the names:
    /// everything above the tool card has to fit in one bar's height, and the tools have to be
    /// somewhere else entirely, which here means to the left of the card.
    #[test]
    fn the_chrome_above_the_work_is_one_bar_and_the_tools_are_on_the_rail() {
        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Proxy).build_with_ctx();
        ctx.enable_accesskit();
        frame(&ctx, &mut app);
        let update = frame(&ctx, &mut app);

        // one top strip, and no second one stacked under it
        let bar = panel_rect(&ctx, "command_bar");
        assert!(
            bar.height() <= crate::theme::COMMAND_BAR_H + 0.5,
            "the chrome above the work is one bar: {:.0}px tall",
            bar.height()
        );
        assert!(bar.left() <= 0.5, "and it spans the window: {bar:?}");

        // the tools are a rail down the left, which starts under that bar and not beside it
        let rail = panel_rect(&ctx, "rail");
        assert!(
            rail.top() >= bar.bottom() - 0.5,
            "the rail starts below the command bar (bar {bar:?}, rail {rail:?})"
        );
        assert!(
            rail.height() > bar.height() * 4.0,
            "the rail is a column, not another strip (rail {:.0} tall, bar {:.0})",
            rail.height(),
            bar.height()
        );
        assert!(
            (rail.width() - crate::theme::RAIL_W).abs() < 0.5,
            "at this width it is the rail with labels: {:.0}px",
            rail.width()
        );

        // every one of the twelve tools is named on it, each inside the rail's own column
        let nodes = &update.as_ref().expect("accesskit output").nodes;
        let box_of = |want: &str| -> egui::Rect {
            let b = nodes
                .iter()
                .filter(|(_, n)| n.label().as_deref() == Some(want))
                .filter_map(|(_, n)| n.bounds())
                .next()
                .unwrap_or_else(|| panic!("nothing labelled {want:?}"));
            egui::Rect::from_min_max(egui::pos2(b.x0 as f32, b.y0 as f32), egui::pos2(b.x1 as f32, b.y1 as f32))
        };
        for tab in Tab::ALL {
            let row = box_of(tab.label());
            assert!(
                row.right() <= rail.right() + 0.5 && row.top() >= rail.top() - 0.5,
                "{} is a row on the rail, not chrome somewhere else ({row:?} against {rail:?})",
                tab.label()
            );
        }

        // the work sits to the right of the rail and below the bar, inset from both
        let card = ctx.available_rect();
        assert!(card.left() >= rail.right() - 0.5, "the work starts after the rail ({card:?})");
        assert!(card.top() >= bar.bottom() - 0.5, "and below the bar ({card:?})");
    }

    /// The rail groups the twelve tools, and the grouping accounts for every one of them
    /// exactly once: the Dashboard pinned on its own, then the three named groups.
    #[test]
    fn the_rail_grouping_covers_every_tool_exactly_once() {
        let mut seen = vec![Tab::Dashboard];
        for (caption, tabs) in Tab::GROUPS {
            assert!(!caption.is_empty(), "every group is named");
            for tab in tabs {
                assert!(!seen.contains(tab), "{} is in more than one group", tab.label());
                seen.push(*tab);
            }
        }
        for tab in Tab::ALL {
            assert!(seen.contains(&tab), "{} is on the rail somewhere", tab.label());
        }
        assert_eq!(seen.len(), Tab::ALL.len(), "and nothing is on it that is not a tool: {seen:?}");
        // the Dashboard is pinned above the groups rather than filed into one of them
        for (_, tabs) in Tab::GROUPS {
            assert!(!tabs.contains(&Tab::Dashboard), "the Dashboard is not in a group");
        }
    }

    /// Choosing a tool on the rail goes through the same dispatch a shortcut does, and lands on
    /// that tool. If the rail ever assigned `app.tab` for itself this would still pass -- so the
    /// test that matters is the one below it, on the shortcut labels the rail reads back.
    #[test]
    fn clicking_a_rail_row_opens_that_tool_matrix() {
        assert_table!(Tab::ALL, |idx, tab| {
            let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Dashboard).build_with_ctx();
            ctx.enable_accesskit();
            frame(&ctx, &mut app);
            let update = frame(&ctx, &mut app);
            let nodes = &update.as_ref().expect("accesskit output").nodes;
            let b = nodes
                .iter()
                .filter(|(_, n)| n.label().as_deref() == Some(tab.label()))
                .filter_map(|(_, n)| n.bounds())
                .next()
                .unwrap_or_else(|| panic!("case #{idx}: no rail row for {}", tab.label()));
            let centre = egui::pos2(((b.x0 + b.x1) / 2.0) as f32, ((b.y0 + b.y1) / 2.0) as f32);
            let button = |pressed| egui::Event::PointerButton {
                pos: centre,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            events(&ctx, &mut app, vec![egui::Event::PointerMoved(centre)]);
            events(&ctx, &mut app, vec![button(true)]);
            events(&ctx, &mut app, vec![button(false)]);
            assert_eq!(app.tab, tab, "case #{idx}: the rail opened {}", tab.label());
        });
    }

    /// The rail answers the window's width: labels on a wide one, icons on a middling one, and
    /// an overlay on one too narrow for a column at all -- where the rail takes no width from
    /// the work and is reached from the handle on the command bar instead.
    ///
    /// The old tab strip had none of this. Twelve labels came to around 950px and the strip had
    /// no scroll and no overflow, so under about 1020px the tabs ran under the icons on its
    /// right and were simply clipped -- invisible at the default window size, broken on half a
    /// screen.
    #[test]
    fn the_rail_follows_the_window_width_matrix() {
        struct Case {
            name: &'static str,
            width: f32,
            collapsed: bool,
            want: crate::ui_core::RailMode,
        }
        let cases = [
            Case { name: "a wide window", width: 1460.0, collapsed: false, want: crate::ui_core::RailMode::Labels },
            Case { name: "and collapsed by hand", width: 1460.0, collapsed: true, want: crate::ui_core::RailMode::Icons },
            Case { name: "too narrow for labels", width: 1000.0, collapsed: false, want: crate::ui_core::RailMode::Icons },
            Case { name: "and collapsing it changes nothing", width: 1000.0, collapsed: true, want: crate::ui_core::RailMode::Icons },
            Case { name: "too narrow for a column", width: 700.0, collapsed: false, want: crate::ui_core::RailMode::Overlay },
            Case { name: "narrow and collapsed", width: 700.0, collapsed: true, want: crate::ui_core::RailMode::Overlay },
        ];
        assert_table!(cases, |idx, case| {
            let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Proxy).build_with_ctx();
            ctx.enable_accesskit();
            app.rail_collapsed = case.collapsed;
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(case.width, 900.0))),
                ..Default::default()
            };
            for _ in 0..2 {
                let _ = ctx.run(input.clone(), |ctx| crate::ui_core::frame(&mut app, ctx));
            }
            let what = format!("case #{idx} ({}, {}px)", case.name, case.width);
            assert_eq!(crate::ui_core::rail_mode(&app, &ctx), case.want, "{what}");

            match case.want {
                crate::ui_core::RailMode::Labels => {
                    let r = panel_rect(&ctx, "rail");
                    assert!((r.width() - crate::theme::RAIL_W).abs() < 0.5, "{what}: {:.0}px wide", r.width());
                }
                crate::ui_core::RailMode::Icons => {
                    let r = panel_rect(&ctx, "rail");
                    assert!(
                        (r.width() - crate::theme::RAIL_W_COLLAPSED).abs() < 0.5,
                        "{what}: {:.0}px wide",
                        r.width()
                    );
                }
                crate::ui_core::RailMode::Overlay => {
                    // no column: the work has the window's whole width, bar the card's gutter
                    assert!(
                        crate::ui_core::rail_mode(&app, &ctx) == crate::ui_core::RailMode::Overlay,
                        "{what}: the rail is an overlay"
                    );
                    let work = ctx.available_rect();
                    assert!(
                        work.left() < crate::theme::RAIL_W_COLLAPSED,
                        "{what}: the rail takes no width from the work (work starts at {:.0})",
                        work.left()
                    );
                }
            }
            // whatever the rail is doing, nothing is ever clipped off the right of the window
            let bar = panel_rect(&ctx, "command_bar");
            assert!(bar.right() <= case.width + 0.5, "{what}: the bar fits the window ({bar:?})");
        });
    }

    /// Only the four tools with more than one view draw a segmented bar in their card header.
    /// The other eight draw none at all, which is the whole point: that height goes to the work.
    #[test]
    fn only_the_tools_with_sub_views_draw_a_segmented_bar_matrix() {
        assert_table!(Tab::ALL, |idx, tab| {
            let (ctx, mut app) = MockAppBuilder::new().with_tab(tab).build_with_ctx();
            ctx.enable_accesskit();
            frame(&ctx, &mut app);
            let seen = labels(&frame(&ctx, &mut app));
            let views = tab.sub_views();
            if views.is_empty() {
                continue;
            }
            for view in views {
                assert!(
                    seen.iter().any(|l| l == view),
                    "case #{idx} ({}): the segmented bar offers {view:?} in {seen:?}",
                    tab.label()
                );
            }
        });

        // and the four are the four they are meant to be
        let with: Vec<&str> = Tab::ALL.iter().filter(|t| !t.sub_views().is_empty()).map(|t| t.label()).collect();
        assert_eq!(with, vec!["Target", "Proxy", "Sequencer", "Decoder"], "which tools have a second level");
        // the Dashboard's own `task_sub` belongs to a scan card inside the body, not to the tool
        assert!(Tab::Dashboard.sub_views().is_empty(), "the Dashboard's card header carries no bar");
    }

    /// Every tool draws under both themes. The palette is swapped underneath a live app rather
    /// than only at startup, which is what the View menu's theme switch does, so anything that
    /// cached a colour or a measurement from the other theme shows up here.
    #[test]
    fn every_tool_tab_draws_under_both_themes_matrix() {
        assert_table!(Tab::ALL, |idx, tab| {
            for look in [crate::theme::ThemeMode::DarkWorkstation, crate::theme::ThemeMode::LightWorkstation] {
                let (ctx, mut app) = MockAppBuilder::new()
                    .with_tab(tab)
                    .with_light_theme(look == crate::theme::ThemeMode::LightWorkstation)
                    .build_with_ctx();
                ctx.enable_accesskit();
                app.set_theme(look);
                crate::theme::apply_theme(&ctx, look);
                frame(&ctx, &mut app);
                let seen = labels(&frame(&ctx, &mut app));
                assert!(!seen.is_empty(), "case #{idx} ({}, {look:?}): the tab drew nothing", tab.label());
                assert!(
                    seen.iter().any(|l| l == "Event log"),
                    "case #{idx} ({}, {look:?}): the chrome drew too",
                    tab.label()
                );
                // the visuals really are the ones asked for, not left over from the other theme
                assert_eq!(
                    ctx.style().visuals.dark_mode,
                    look == crate::theme::ThemeMode::DarkWorkstation,
                    "case #{idx} ({}, {look:?}): the theme took effect",
                    tab.label()
                );
            }
        });
    }

    /// Switching theme on a running app repaints every tab in the new palette, with no stale
    /// surface left behind from the one before.
    #[test]
    fn switching_theme_on_a_live_app_takes_effect_everywhere() {
        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Proxy).build_with_ctx();
        ctx.enable_accesskit();
        for tab in Tab::ALL {
            app.tab = tab;
            for look in [crate::theme::ThemeMode::LightWorkstation, crate::theme::ThemeMode::DarkWorkstation, crate::theme::ThemeMode::LightWorkstation] {
                app.set_theme(look);
                crate::theme::apply_theme(&ctx, look);
                frame(&ctx, &mut app);
                let v = &ctx.style().visuals;
                let p = crate::theme::palette(look);
                assert_eq!(v.panel_fill, p.panel, "{:?} on {look:?}: the panel surface", tab.label());
                assert_eq!(v.extreme_bg_color, p.bg_input, "{:?} on {look:?}: the recessed surface", tab.label());
                assert_eq!(v.override_text_color, Some(p.text), "{:?} on {look:?}: the text colour", tab.label());
            }
        }
    }

    /// Put some recorded traffic in the store, as every one of these panes needs.
    fn with_traffic(app: &mut App) {
        for (i, path) in ["/", "/cart", "/pay"].iter().enumerate() {
            let id = i + 1;
            app.history.push(crate::http::HttpEntry {
                row: crate::http::EntryRow {
                    id,
                    tool: "Proxy".into(),
                    method: "GET".into(),
                    host: "shop.test".into(),
                    path: (*path).into(),
                    status: "200 OK".into(),
                    length: 2,
                    mime: "text/html".into(),
                    url: format!("http://shop.test{path}"),
                    truncated: false,
                    time: 0,
                    elapsed_ms: 1,
                    graphql: String::new(),
                    ..Default::default()
                },
                request: format!("GET {path} HTTP/1.1\nHost: shop.test\n\n").into(),
                response: "HTTP/1.1 200 OK\ncontent-length: 2\n\nok".into(),
            });
        }
        *app.next_id.lock().unwrap() = 3;
    }

    /// Drag a bottom pane's splitter by `dy` and give back the height it was left at, having
    /// let five idle frames pass -- which is where a pane that does not hold its height snaps
    /// back to its default, or walks off on its own.
    fn drag_bottom_splitter(ctx: &egui::Context, app: &mut App, id: &str, dy: f32) -> (f32, f32) {
        let before = panel_rect(ctx, id).height();
        let r = panel_rect(ctx, id);
        let grip = egui::pos2(r.center().x, r.top());
        let button = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        events(ctx, app, vec![egui::Event::PointerMoved(grip)]);
        events(ctx, app, vec![button(grip, true)]);
        // in steps, so it reads as a drag and not as a jump
        for step in 1..=4 {
            let to = egui::pos2(grip.x, grip.y + dy * (step as f32 / 4.0));
            events(ctx, app, vec![egui::Event::PointerMoved(to)]);
        }
        events(ctx, app, vec![button(egui::pos2(grip.x, grip.y + dy), false)]);
        let released = panel_rect(ctx, id).height();
        for _ in 0..5 {
            frame(ctx, app);
        }
        (before, released)
    }

    /// Every bottom detail pane keeps the height it was dragged to, in both directions, once
    /// the pointer is let go.
    ///
    /// The pane's own contents are what used to decide this. A panel keeps the height of what
    /// is inside it, so message viewers given the run of the place asked for a little more
    /// room every frame and the panel grew to match -- and because the pane's ceiling was
    /// worked out from the height still unspent in its container, the ceiling rose along with
    /// it. The pane walked down the screen on its own after the pointer was released.
    #[test]
    fn every_bottom_detail_pane_keeps_the_height_it_was_dragged_to_matrix() {
        struct Case {
            name: &'static str,
            panel: &'static str,
            open: fn(&mut App),
        }
        let cases = [
            Case {
                name: "the site map's request and response",
                panel: "site_map_detail",
                open: |app| {
                    app.tab = Tab::Target;
                    app.target_sub = 0;
                    with_traffic(app);
                    crate::actions::sync_site_map(app);
                    app.target_selected_node = app.site_map.roots.keys().next().cloned();
                    app.target_selected_history_id = Some(2);
                },
            },
            Case {
                name: "the Organizer's message",
                panel: "org_detail",
                open: |app| {
                    app.tab = Tab::Organizer;
                    let request = "GET /cart HTTP/1.1\nHost: shop.test\n\n";
                    crate::actions::send_to_organizer(app, "http://shop.test/cart", request, "HTTP/1.1 200 OK\n\nok");
                    app.tab = Tab::Organizer;
                    app.org_sel = Some(1);
                },
            },
        ];
        assert_table!(cases, |idx, case| {
            for (direction, dy) in [("shrinking it", 120.0_f32), ("growing it", -120.0)] {
                let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Dashboard).build_with_ctx();
                ctx.enable_accesskit();
                (case.open)(&mut app);
                frame(&ctx, &mut app);
                frame(&ctx, &mut app);

                let what = format!("case #{idx} ({}, {direction})", case.name);
                let (before, released) = drag_bottom_splitter(&ctx, &mut app, case.panel, dy);
                let settled = panel_rect(&ctx, case.panel).height();

                // it moved the way it was dragged, and by something like the distance asked for
                if dy > 0.0 {
                    assert!(released < before - 60.0, "{what}: the drag shrank it ({before} -> {released})");
                } else {
                    assert!(released > before + 60.0, "{what}: the drag grew it ({before} -> {released})");
                }
                // and five idle frames later it is exactly where it was left: no snapping back
                // to the default, and no drifting on from it
                assert!(
                    (settled - released).abs() < 0.5,
                    "{what}: it did not hold ({released} on release, {settled} five frames later)"
                );
                assert!(
                    (settled - before).abs() > 50.0,
                    "{what}: it snapped back to where it started ({before} -> {settled})"
                );
            }
        });
    }

    fn panel_rect_id(ctx: &egui::Context, id: egui::Id) -> egui::Rect {
        egui::containers::panel::PanelState::load(ctx, id)
            .map(|s| s.rect)
            .unwrap_or_else(|| panic!("no panel {id:?} on screen"))
    }

    /// Closing the Inspector (or letting idle frames pass with Inspector hidden) must never
    /// cause a bottom request/response detail pane to walk down or up on its own.
    #[test]
    fn closing_inspector_and_idle_frames_do_not_drift_bottom_detail_panes() {
        struct Case {
            name: &'static str,
            panel_id: fn() -> egui::Id,
            open: fn(&mut App),
        }
        let cases = [
            Case {
                name: "Proxy HTTP history",
                panel_id: || egui::Id::new(("traffic_detail", crate::ui_tools::View::ProxyHistory as u8)),
                open: |app| {
                    app.tab = Tab::Proxy;
                    app.proxy_sub = 1;
                    with_traffic(app);
                    app.history_sel = Some(1);
                },
            },
            Case {
                name: "Logger",
                panel_id: || egui::Id::new(("traffic_detail", crate::ui_tools::View::Logger as u8)),
                open: |app| {
                    app.tab = Tab::Logger;
                    with_traffic(app);
                    app.history_sel = Some(1);
                },
            },
            Case {
                name: "Target Site map",
                panel_id: || egui::Id::new("site_map_detail"),
                open: |app| {
                    app.tab = Tab::Target;
                    app.target_sub = 0;
                    with_traffic(app);
                    crate::actions::sync_site_map(app);
                    app.target_selected_node = app.site_map.roots.keys().next().cloned();
                    app.target_selected_history_id = Some(2);
                },
            },
            Case {
                name: "Organizer",
                panel_id: || egui::Id::new("org_detail"),
                open: |app| {
                    app.tab = Tab::Organizer;
                    let request = "GET /cart HTTP/1.1\nHost: shop.test\n\n";
                    crate::actions::send_to_organizer(app, "http://shop.test/cart", request, "HTTP/1.1 200 OK\n\nok");
                    app.tab = Tab::Organizer;
                    app.org_sel = Some(1);
                },
            },
            Case {
                name: "Proxy WebSockets history",
                panel_id: || egui::Id::new("ws_detail"),
                open: |app| {
                    app.tab = Tab::Proxy;
                    app.proxy_sub = 2;
                    app.proxy.ws_messages.lock().unwrap().push(crate::websocket::WsMessage {
                        id: 1,
                        entry_id: 1,
                        time: 0,
                        host: "shop.test".into(),
                        path: "/ws".into(),
                        direction: crate::websocket::Direction::ClientToServer,
                        opcode: crate::websocket::Opcode::Text,
                        length: 5,
                        frames: 1,
                        compressed: false,
                        truncated: false,
                        payload: "hello".into(),
                    }.into());
                    app.ws_sel = Some(1);
                },
            },
            Case {
                name: "Target Discovery",
                panel_id: || egui::Id::new("disc_detail"),
                open: |app| {
                    app.tab = Tab::Target;
                    app.target_sub = 3;
                    with_traffic(app);
                    app.disc_hits.push(crate::discovery::DiscoveryHit {
                        url: "http://shop.test/".into(),
                        status: "200 OK".into(),
                        status_code: 200,
                        length: 2,
                        mime: "text/html".into(),
                        is_dir: false,
                        depth: 0,
                        history_id: 1,
                    });
                    app.disc_sel = Some(1);
                },
            },
            Case {
                name: "Bottom drawer (Event log)",
                panel_id: || egui::Id::new("drawer"),
                open: |app| {
                    app.drawer = Some(crate::state::DrawerTab::EventLog);
                },
            },
        ];
        let mut failures = Vec::new();
        for case in cases {
            let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Dashboard).build_with_ctx();
            ctx.enable_accesskit();
            (case.open)(&mut app);
            app.inspector.show_inspector = true;
            frame(&ctx, &mut app);
            frame(&ctx, &mut app);
            let id = (case.panel_id)();
            let open_h = panel_rect_id(&ctx, id).height();

            // Close Inspector and let 12 idle frames run.
            app.inspector.show_inspector = false;
            frame(&ctx, &mut app);
            let after_close = panel_rect_id(&ctx, id).height();
            for _ in 0..12 {
                frame(&ctx, &mut app);
            }
            let settled = panel_rect_id(&ctx, id).height();
            if (after_close - open_h).abs() >= 0.5 || (settled - open_h).abs() >= 0.5 {
                failures.push(format!(
                    "{}: open={open_h}, frame1={after_close}, frame13={settled}",
                    case.name,
                ));
            }
        }
        assert!(failures.is_empty(), "bottom panes drifted:\n{}", failures.join("\n"));

        // Also verify Proxy HTTP history holds its height after dragging both ways with Inspector closed.
        for (direction, dy) in [("shrinking", 90.0_f32), ("growing", -90.0)] {
            let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Proxy).build_with_ctx();
            ctx.enable_accesskit();
            app.proxy_sub = 1;
            with_traffic(&mut app);
            app.history_sel = Some(1);
            app.inspector.show_inspector = false;
            frame(&ctx, &mut app);
            frame(&ctx, &mut app);
            let id = egui::Id::new(("traffic_detail", crate::ui_tools::View::ProxyHistory as u8));
            let r = panel_rect_id(&ctx, id);
            let before = r.height();
            let grip = egui::pos2(r.center().x, r.top());
            let button = |pos, pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            events(&ctx, &mut app, vec![egui::Event::PointerMoved(grip)]);
            events(&ctx, &mut app, vec![button(grip, true)]);
            for step in 1..=4 {
                let to = egui::pos2(grip.x, grip.y + dy * (step as f32 / 4.0));
                events(&ctx, &mut app, vec![egui::Event::PointerMoved(to)]);
            }
            events(&ctx, &mut app, vec![button(egui::pos2(grip.x, grip.y + dy), false)]);
            let released = panel_rect_id(&ctx, id).height();
            for _ in 0..8 {
                frame(&ctx, &mut app);
            }
            let settled = panel_rect_id(&ctx, id).height();
            if dy > 0.0 {
                assert!(released < before - 50.0, "Proxy history ({direction}): did not shrink ({before} -> {released})");
            } else {
                assert!(released > before + 50.0, "Proxy history ({direction}): did not grow ({before} -> {released})");
            }
            assert!(
                (settled - released).abs() < 0.5,
                "Proxy history ({direction}): drifted after release ({released} -> {settled})"
            );
        }
    }

    /// Press and release the primary button at `at`, a frame each, with the pointer moved
    /// there first.
    fn click_at(ctx: &egui::Context, app: &mut App, at: egui::Pos2) {
        let button = |pressed| egui::Event::PointerButton { pos: at, button: egui::PointerButton::Primary, pressed, modifiers: egui::Modifiers::NONE };
        events(ctx, app, vec![egui::Event::PointerMoved(at)]);
        events(ctx, app, vec![button(true)]);
        events(ctx, app, vec![button(false)]);
    }

    /// Where the widget labelled `want` is drawn inside the command bar (the status bar names
    /// the project too).
    fn find_on_bar(ctx: &egui::Context, update: &Option<egui::accesskit::TreeUpdate>, want: &str) -> egui::Rect {
        let bar = panel_rect(ctx, "command_bar");
        let nodes = &update.as_ref().expect("accesskit output").nodes;
        nodes
            .iter()
            .filter(|(_, n)| n.label().as_deref() == Some(want))
            .filter_map(|(_, n)| n.bounds())
            .map(|b| egui::Rect::from_min_max(egui::pos2(b.x0 as f32, b.y0 as f32), egui::pos2(b.x1 as f32, b.y1 as f32)))
            .find(|r| bar.contains(r.center()))
            .unwrap_or_else(|| panic!("no widget labelled {want:?} on the command bar"))
    }

    fn has(update: &Option<egui::accesskit::TreeUpdate>, want: &str) -> bool {
        labels(update).iter().any(|l| l == want)
    }

    /// Both command-bar menus open on a click and only on a click, and close again on a second
    /// click, a click outside, or Escape. The overflow used to hold its groups as submenus
    /// that opened on hover, and one could be left open over the work; nothing in either menu
    /// opens on hover now.
    #[test]
    fn the_command_bar_menus_open_on_click_and_close_outside_or_on_escape_matrix() {
        struct Case {
            name: &'static str,
            anchor: &'static str,
            item: &'static str,
        }
        let cases = [
            Case { name: "overflow", anchor: "Menus", item: "Exit" },
            Case { name: "project chip", anchor: "Temporary project", item: "Save project" },
        ];
        assert_table!(cases, |idx, case| {
            let what = format!("case #{idx} ({})", case.name);
            let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Proxy).build_with_ctx();
            ctx.enable_accesskit();
            frame(&ctx, &mut app);
            let update = frame(&ctx, &mut app);
            let anchor = find_on_bar(&ctx, &update, case.anchor).center();

            // hovering alone opens nothing
            events(&ctx, &mut app, vec![egui::Event::PointerMoved(anchor)]);
            for _ in 0..3 {
                events(&ctx, &mut app, vec![]);
            }
            assert!(!has(&frame(&ctx, &mut app), case.item), "{what}: hovering opened the menu");

            // a click opens it, and a second click on the anchor closes it
            click_at(&ctx, &mut app, anchor);
            assert!(has(&frame(&ctx, &mut app), case.item), "{what}: a click opened it");
            click_at(&ctx, &mut app, anchor);
            assert!(!has(&frame(&ctx, &mut app), case.item), "{what}: a second click closed it");

            // a click on the work closes it
            click_at(&ctx, &mut app, anchor);
            assert!(has(&frame(&ctx, &mut app), case.item), "{what}: reopened");
            click_at(&ctx, &mut app, egui::pos2(900.0, 700.0));
            assert!(!has(&frame(&ctx, &mut app), case.item), "{what}: a click outside closed it");

            // and so does Escape
            click_at(&ctx, &mut app, anchor);
            assert!(has(&frame(&ctx, &mut app), case.item), "{what}: reopened again");
            let esc = |pressed| egui::Event::Key { key: egui::Key::Escape, physical_key: None, pressed, repeat: false, modifiers: egui::Modifiers::NONE };
            events(&ctx, &mut app, vec![esc(true), esc(false)]);
            assert!(!has(&frame(&ctx, &mut app), case.item), "{what}: Escape closed it");
        });
    }

    /// The overflow is one level deep: its groups are captions over their items, so every item
    /// is on show the moment it opens. It repeats nothing the bar already has a control for.
    #[test]
    fn the_overflow_is_flat_and_repeats_nothing_on_the_bar() {
        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Proxy).build_with_ctx();
        ctx.enable_accesskit();
        frame(&ctx, &mut app);
        let closed = labels(&frame(&ctx, &mut app));
        let anchor = find(&frame(&ctx, &mut app), "Menus").center();
        click_at(&ctx, &mut app, anchor);
        let open = labels(&frame(&ctx, &mut app));
        // items of every group, without hovering anything
        let inspector = format!("Inspector panel   {}", crate::hotkeys::command_chord("Shift+N"));
        let about = crate::menus::about_line();
        for want in ["Light theme", inspector.as_str(), "Keyboard shortcuts", about.as_str(), "Exit"] {
            assert!(open.iter().any(|l| l == want), "{want:?} shows as soon as the menu opens: {open:?}");
        }
        // it is global: nothing that belongs to one tool, and nothing the rail or the status
        // bar already offers
        for gone in ["Start attack", "Follow redirections", "Collapse navigation rail", "Expand navigation rail"] {
            assert!(!open.iter().any(|l| l == gone), "the overflow still offers {gone:?}");
        }
        let event_log = |seen: &[String]| seen.iter().filter(|l| *l == "Event log").count();
        assert_eq!(event_log(&open), event_log(&closed), "the overflow repeats the Event log");
        // the bar's own controls each appear once, open or not
        for bar_control in ["Settings", "Open browser", "Search or run a command"] {
            let count = |seen: &[String]| seen.iter().filter(|l| *l == bar_control).count();
            assert_eq!(count(&open), count(&closed), "the overflow repeats {bar_control:?}");
        }
        // and the project's items belong to the project chip alone
        assert!(!open.iter().any(|l| l == "Save project"), "the overflow repeats the Project menu");
    }

    /// The command bar's controls share its centreline: the project chip, the search pill and
    /// the buttons at the right are each one toolbar height, centred on the bar.
    #[test]
    fn the_command_bar_controls_share_one_centreline() {
        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Proxy).build_with_ctx();
        ctx.enable_accesskit();
        frame(&ctx, &mut app);
        let update = frame(&ctx, &mut app);
        let bar = panel_rect(&ctx, "command_bar");
        for want in ["Temporary project", "Search or run a command", "Open browser", "Settings", "Menus"] {
            let r = find_on_bar(&ctx, &update, want);
            assert!(
                (r.center().y - bar.center().y).abs() < 0.75,
                "{want:?} is centred on the bar ({:.1} against {:.1})",
                r.center().y,
                bar.center().y
            );
            assert!(
                (r.height() - crate::theme::TOOLBAR_H).abs() < 0.5,
                "{want:?} is one toolbar height: {:.1}",
                r.height()
            );
        }
    }

    /// The control at the foot of the rail spans the rail's width, so the whole footer is a
    /// target and not just the chevrons in it.
    #[test]
    fn the_rail_footer_spans_the_rail() {
        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Proxy).build_with_ctx();
        ctx.enable_accesskit();
        frame(&ctx, &mut app);
        let update = frame(&ctx, &mut app);
        let rail = panel_rect(&ctx, "rail");
        let footer = find(&update, "Collapse the rail to icons");
        assert!((footer.width() - rail.width()).abs() < 0.5, "footer {footer:?} against rail {rail:?}");
        assert!(rail.bottom() - footer.bottom() < 8.0, "and it sits at the foot: {footer:?} in {rail:?}");
        click_at(&ctx, &mut app, footer.center());
        assert!(app.rail_collapsed, "clicking it collapses the rail");
    }

    /// Every interaction-gated window, modal, and state-revealed pane renders cleanly in both
    /// Dark and Light themes without panicking, and key layout regressions stay fixed:
    /// - Automation console empty state sits below the console tabs (never overlapping them).
    /// - Organizer inline collection creation does not steal focus back once opened.
    /// - Sequencer Analysis exposes the Detailed FIPS report and concise ASCII-text status.
    #[test]
    fn interaction_gated_surfaces_render_cleanly_in_both_themes() {
        use crate::state::{ProjectDialog, SettingsPage};
        use crate::theme::ThemeMode;
        use crate::tooling::{AutomationBundle, ConflictPolicy, ExternalTool};

        for look in [ThemeMode::DarkWorkstation, ThemeMode::LightWorkstation] {
            // 1. All modals & floating windows
            let (ctx, mut app) = MockAppBuilder::new()
                .with_tab(Tab::Dashboard)
                .with_light_theme(look == ThemeMode::LightWorkstation)
                .build_with_ctx();
            ctx.enable_accesskit();
            app.set_theme(look);
            crate::theme::apply_theme(&ctx, look);

            app.show_palette = true;
            frame(&ctx, &mut app);
            app.show_palette = false;

            app.show_new_scan = true;
            frame(&ctx, &mut app);
            app.show_new_scan = false;

            app.show_new_project_dialog = true;
            frame(&ctx, &mut app);
            app.show_new_project_dialog = false;

            for kind in [ProjectDialog::New, ProjectDialog::Open, ProjectDialog::SaveAs, ProjectDialog::LoadConfig] {
                app.project_dialog = Some(kind);
                frame(&ctx, &mut app);
            }
            app.project_dialog = None;

            app.show_exit_save_dialog = true;
            frame(&ctx, &mut app);
            app.show_exit_save_dialog = false;

            // Settings window across every page + CA regenerate confirmation modal
            app.show_settings = true;
            for page in [
                SettingsPage::Proxy,
                SettingsPage::Scanner,
                SettingsPage::Intruder,
                SettingsPage::Repeater,
                SettingsPage::Sequencer,
                SettingsPage::Interactor,
                SettingsPage::ExternalTools,
                SettingsPage::NetworkConnections,
                SettingsPage::NetworkTls,
                SettingsPage::Display,
                SettingsPage::Hotkeys,
            ] {
                app.settings_page = page;
                frame(&ctx, &mut app);
            }
            app.settings_page = SettingsPage::Proxy;
            app.ca_confirm_regenerate = true;
            frame(&ctx, &mut app);
            app.ca_confirm_regenerate = false;
            app.show_settings = false;

            // Decoder + JWT inspector subviews
            app.tab = Tab::Decoder;
            app.dec_view = 0;
            frame(&ctx, &mut app);
            app.dec_view = 1;
            frame(&ctx, &mut app);
            app.dec_view = 0;

            // Intruder attack window
            app.tab = Tab::Intruder;
            app.show_attack = true;
            frame(&ctx, &mut app);
            app.show_attack = false;

            // Comparer diff window (Words & Bytes)
            app.tab = Tab::Comparer;
            crate::ui_comparer::add_text(&mut app, "A", "GET /a HTTP/1.1\r\nHost: x\r\n\r\n");
            crate::ui_comparer::add_text(&mut app, "B", "POST /b HTTP/1.1\r\nHost: x\r\n\r\n");
            app.comparer_sel_a = Some(0);
            app.comparer_sel_b = Some(1);
            crate::ui_comparer::compare_selected(&mut app, crate::comparer::DiffMode::Words);
            frame(&ctx, &mut app);
            crate::ui_comparer::compare_selected(&mut app, crate::comparer::DiffMode::Bytes);
            frame(&ctx, &mut app);
            app.comparer_active_diff = None;

            // Automation import preview modal + console empty state non-overlap with tabs
            app.tab = Tab::Automation;
            app.automation_import = Some(crate::ui_automation::ImportPreview {
                path: "/tmp/bundle.json".into(),
                bundle: AutomationBundle {
                    format_version: crate::tooling::BUNDLE_FORMAT_VERSION,
                    name: "Bundle".into(),
                    description: "Check".into(),
                    author: "Tester".into(),
                    tools: vec![ExternalTool { name: "T1".into(), command: "echo".into(), ..Default::default() }],
                    plans: vec![],
                },
                policy: ConflictPolicy::default(),
            });
            frame(&ctx, &mut app);
            app.automation_import = None;

            frame(&ctx, &mut app);
            let auto_update = frame(&ctx, &mut app);
            let tab_rect = find(&auto_update, "Standard output");
            let empty_rect = find(&auto_update, "No run selected — run a program or pipeline to view its output.");
            assert!(
                empty_rect.top() >= tab_rect.bottom() - 1.0,
                "{look:?}: Automation empty notice ({empty_rect:?}) overlapped console tabs ({tab_rect:?})"
            );

            // Sequencer Analysis tab with sufficient tokens for Detailed FIPS report
            app.tab = Tab::Sequencer;
            app.seq_sub = 2;
            app.seq_samples = (0..crate::sequencer::MIN_TOKENS)
                .map(|i| format!("tok!{i:04}#xyz"))
                .collect();
            app.seq_analysis = crate::sequencer::analyze_tokens_with_format(&app.seq_samples, app.seq_format);
            frame(&ctx, &mut app);
            let seq_update = frame(&ctx, &mut app);
            let seq_labels = labels(&seq_update);
            assert!(
                seq_labels.iter().any(|l| l == "N/A (ASCII text)"),
                "{look:?}: concise ASCII FIPS scorecard missing: {seq_labels:?}"
            );
            assert!(
                seq_labels.iter().any(|l| l == "Detailed FIPS report"),
                "{look:?}: Detailed FIPS report header missing: {seq_labels:?}"
            );

            // Organizer inline collection input focuses once and does not steal focus when user blurs it
            app.tab = Tab::Organizer;
            app.org_new_collection = Some("Auth".into());
            frame(&ctx, &mut app); // opens & focuses
            ctx.memory_mut(|m| m.surrender_focus(egui::Id::new("org_new_collection_input")));
            // Clear all focus and ensure the next frame does NOT re-grab focus
            if let Some(fid) = ctx.memory(|m| m.focused()) {
                ctx.memory_mut(|m| m.surrender_focus(fid));
            }
            frame(&ctx, &mut app);
            assert!(
                ctx.memory(|m| m.focused()).is_none(),
                "{look:?}: Organizer new-collection input stole focus back after blur"
            );
        }
    }

}

#[cfg(test)]
mod kittest_ui_tests {
    use crate::state::{App, DrawerTab, ProjectDialog, SettingsPage, Tab};
    use crate::theme::{self, ThemeMode};
    use eframe::egui;
    use egui_kittest::kittest::{Node, Queryable};
    use egui_kittest::Harness;

    const WIDE: egui::Vec2 = egui::vec2(1460.0, 900.0);
    const MEDIUM: egui::Vec2 = egui::vec2(1024.0, 720.0);
    const NARROW: egui::Vec2 = egui::vec2(680.0, 560.0);

    /// Build a headless `egui_kittest::Harness` running the real `eframe::App` implementation
    /// without binding a live proxy socket or triggering screenshot auto-repaints.
    fn build_harness(tab: Tab, mode: ThemeMode, size: egui::Vec2) -> Harness<'static, App> {
        let light = mode == ThemeMode::LightWorkstation;
        let mut harness = Harness::builder()
            .with_size(size)
            .with_max_steps(8)
            .build_eframe(move |cc| {
                // `Some("/dev/null")` suppresses starting the live proxy listener in `App::new`.
                let mut app = App::new(cc, Some("/dev/null".into()), Some(tab), light);
                // Clear `shot_path` afterwards so `App::update` does not request infinite repaints.
                app.shot_path = None;
                app.set_theme(mode);
                theme::apply_theme(&cc.egui_ctx, mode);
                app
            });
        harness.run_steps(2);
        harness
    }

    /// Seed an `App` with representative traffic, collections, comparer items, sequencer samples,
    /// event logs, and external tools so real tables, split panes, and scroll areas are active.
    fn populate_realistic_app(app: &mut App) {
        let prev_tab = app.tab;
        {
            for (i, (method, path, status)) in [
                ("GET", "/", "200 OK"),
                ("POST", "/api/v1/login", "200 OK"),
                ("GET", "/api/v1/orders?limit=25&offset=0", "404 Not Found"),
                ("DELETE", "/api/v1/sessions/42", "500 Internal Server Error"),
            ]
            .into_iter()
            .enumerate()
            {
                let id = i + 1;
                app.history.push(crate::http::HttpEntry {
                    row: crate::http::EntryRow {
                        id,
                        tool: "Proxy".into(),
                        method: method.into(),
                        host: "app.example.test".into(),
                        path: path.into(),
                        status: status.into(),
                        length: 64,
                        mime: "application/json".into(),
                        url: format!("http://app.example.test{path}"),
                        truncated: false,
                        time: 1_700_000_000 + i as u64,
                        elapsed_ms: 12 + i as u64,
                        graphql: String::new(),
                        ..Default::default()
                    },
                    request: format!("{method} {path} HTTP/1.1\r\nHost: app.example.test\r\n\r\n").into(),
                    response: format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\n\r\n{{\"ok\":true}}").into(),
                });
            }
        }
        *app.next_id.lock().unwrap_or_else(|e| e.into_inner()) = 4;
        crate::actions::sync_site_map(app);
        app.target_selected_node = app.site_map.roots.keys().next().cloned();
        app.target_selected_history_id = Some(2);

        app.add_repeater_tab("GET", "http://app.example.test/api/v1/orders", "GET /api/v1/orders HTTP/1.1\r\nHost: app.example.test\r\n\r\n");
        crate::actions::send_to_organizer(
            app,
            "http://app.example.test/api/v1/login",
            "POST /api/v1/login HTTP/1.1\r\nHost: app.example.test\r\n\r\nuser=alice",
            "HTTP/1.1 200 OK\r\n\r\n{\"token\":\"abc\"}",
        );
        app.org_sel = Some(1);

        crate::ui_comparer::add_text(app, "Before", "GET /v1/a HTTP/1.1\r\nHost: app.example.test\r\n\r\n");
        crate::ui_comparer::add_text(app, "After", "GET /v1/b HTTP/1.1\r\nHost: app.example.test\r\n\r\n");
        app.comparer_sel_a = Some(0);
        app.comparer_sel_b = Some(1);

        app.seq_samples = (0..crate::sequencer::MIN_TOKENS)
            .map(|i| format!("sess_{i:04}_xyz"))
            .collect();
        app.seq_analysis = crate::sequencer::analyze_tokens_with_format(&app.seq_samples, app.seq_format);

        crate::proxy::log(&app.proxy.events, "Listener started on 127.0.0.1:8080");
        app.settings.external_tools.push(crate::tooling::ExternalTool {
            name: "Echo".into(),
            command: "echo".into(),
            args: "hello".into(),
            ..Default::default()
        });
        app.tab = prev_tab;
    }

    fn rect_from_node(node: &Node<'_>) -> Option<egui::Rect> {
        node.raw_bounds().map(|b| {
            egui::Rect::from_min_max(
                egui::pos2(b.x0 as f32, b.y0 as f32),
                egui::pos2(b.x1 as f32, b.y1 as f32),
            )
        })
    }

    fn panel_rect(ctx: &egui::Context, id: &str) -> egui::Rect {
        egui::containers::panel::PanelState::load(ctx, egui::Id::new(id))
            .map(|s| s.rect)
            .unwrap_or_else(|| panic!("expected panel {id:?} to be present"))
    }

    fn area_rect(ctx: &egui::Context, id: &str) -> egui::Rect {
        egui::AreaState::load(ctx, egui::Id::new(id))
            .map(|s| s.rect())
            .unwrap_or_else(|| panic!("expected area {id:?} to be present"))
    }

    fn is_finite_rect(r: egui::Rect) -> bool {
        r.min.x.is_finite() && r.min.y.is_finite() && r.max.x.is_finite() && r.max.y.is_finite()
    }

    /// Check that no two sibling rectangles overlap in their interior (allowing 0.5px for shared hairlines).
    fn assert_no_overlap(named: &[(&str, egui::Rect)], context: &str) {
        for (i, (name_a, a)) in named.iter().enumerate() {
            for (name_b, b) in named.iter().skip(i + 1) {
                let inter = a.intersect(*b);
                let overlap = inter.is_positive() && inter.width() > 0.5 && inter.height() > 0.5;
                assert!(
                    !overlap,
                    "{context}: {name_a:?} ({a:?}) overlaps {name_b:?} ({b:?}) by {:.1}x{:.1}",
                    inter.width(),
                    inter.height()
                );
            }
        }
    }

    /// Walk every visible node in the AccessKit tree and verify that active controls never
    /// degenerate to NaN, negative, or zero-clamped sizes.
    fn assert_active_nodes_valid_geometry(harness: &Harness<'_, App>, screen: egui::Vec2, context: &str) {
        use egui::accesskit::Role;

        let mut stack = vec![harness.node()];
        let mut active_controls = 0usize;
        while let Some(node) = stack.pop() {
            for child in node.query_all(egui_kittest::kittest::by().recursive(false)) {
                stack.push(child);
            }
            if node.is_hidden() {
                continue;
            }
            let Some(rect) = rect_from_node(&node) else {
                continue;
            };
            assert!(
                is_finite_rect(rect),
                "{context}: non-finite rect {rect:?} on node {:?} ({:?})",
                node.role(),
                node.label()
            );
            assert!(
                rect.width() >= 0.0 && rect.height() >= 0.0,
                "{context}: negative size {rect:?} on node {:?} ({:?})",
                node.role(),
                node.label()
            );
            let is_interactive = matches!(
                node.role(),
                Role::Button
                    | Role::TextInput
                    | Role::MultilineTextInput
                    | Role::CheckBox
                    | Role::RadioButton
                    | Role::ComboBox
                    | Role::Tab
                    | Role::MenuItem
                    | Role::Slider
                    | Role::Link
            );
            if is_interactive && !node.is_disabled() {
                active_controls += 1;
                assert!(
                    rect.width() >= 4.0 && rect.height() >= 4.0,
                    "{context}: zero/tiny active control {:?} ({:?}) has rect {rect:?}",
                    node.role(),
                    node.label()
                );
                // Guard against absurd runaway coordinates
                assert!(
                    rect.min.x >= -screen.x * 2.0
                        && rect.min.y >= -screen.y * 2.0
                        && rect.max.x <= screen.x * 4.0
                        && rect.max.y <= screen.y * 4.0,
                    "{context}: runaway bounds {rect:?} on {:?} ({:?}) for screen {screen:?}",
                    node.role(),
                    node.label()
                );
            }
        }
        assert!(active_controls > 0, "{context}: expected at least one active control");
    }

    /// Recursively inspect painted shapes to ensure no clip rect is inverted/non-finite and no
    /// text galley produces non-finite bounds.
    fn assert_shapes_valid(harness: &Harness<'_, App>, context: &str) {
        fn check_shape(shape: &egui::Shape, context: &str) {
            match shape {
                egui::Shape::Vec(v) => {
                    for s in v {
                        check_shape(s, context);
                    }
                }
                egui::Shape::Text(t) => {
                    assert!(
                        t.pos.x.is_finite() && t.pos.y.is_finite(),
                        "{context}: non-finite text position {:?} for {:?}",
                        t.pos,
                        t.galley.text()
                    );
                    if !t.galley.text().is_empty() && t.galley.mesh_bounds.is_positive() {
                        let b = t.visual_bounding_rect();
                        assert!(
                            is_finite_rect(b),
                            "{context}: non-finite text bounds {b:?} for {:?}",
                            t.galley.text()
                        );
                    }
                }
                _ => {}
            }
        }
        for clipped in &harness.output().shapes {
            let clip = clipped.clip_rect;
            assert!(is_finite_rect(clip), "{context}: non-finite clip rect {clip:?}");
            // Note: ScrollArea culls off-viewport shapes by intersecting their clip_rect with
            // the viewport, producing an empty rect (`!clip.is_positive()`). Only visible shapes
            // need positive clip rects and finite text bounds.
            if clip.is_positive() {
                check_shape(&clipped.shape, context);
            }
        }
    }

    /// Verify the outer workstation shell (`command_bar`, `status`, `rail`, central card) stays
    /// within the viewport with positive sizes and non-overlapping command bar controls.
    fn assert_shell_geometry(harness: &Harness<'_, App>, screen: egui::Vec2, context: &str) {
        let viewport = egui::Rect::from_min_size(egui::Pos2::ZERO, screen);
        let bar = panel_rect(&harness.ctx, "command_bar");
        let status = panel_rect(&harness.ctx, "status");
        let work = harness.ctx.available_rect();

        assert!(bar.width() > 0.0 && bar.height() > 0.0, "{context}: command_bar has empty rect {bar:?}");
        assert!(status.width() > 0.0 && status.height() > 0.0, "{context}: status bar has empty rect {status:?}");
        assert!(work.width() > 0.0 && work.height() > 0.0, "{context}: work area has empty rect {work:?}");
        assert!(bar.right() <= viewport.right() + 0.5, "{context}: command_bar overflows right ({bar:?})");
        assert!(status.bottom() <= viewport.bottom() + 0.5, "{context}: status overflows bottom ({status:?})");
        assert!(bar.bottom() <= status.top() + 0.5, "{context}: command_bar overlaps status");

        let mode = crate::ui_core::rail_mode(harness.state(), &harness.ctx);
        if mode != crate::ui_core::RailMode::Overlay {
            let rail = panel_rect(&harness.ctx, "rail");
            assert!(rail.width() > 0.0 && rail.height() > 0.0, "{context}: rail empty {rail:?}");
            assert!(rail.top() >= bar.bottom() - 0.5, "{context}: rail overlaps command_bar");
            assert!(rail.bottom() <= status.top() + 0.5, "{context}: rail overlaps status bar");
            assert!(work.left() >= rail.right() - 0.5, "{context}: work overlaps rail");
        }

        // Collect all buttons living on the command bar and assert they fit inside and don't overlap.
        let mut bar_controls: Vec<(String, egui::Rect)> = Vec::new();
        for node in harness.query_all_by_role(egui::accesskit::Role::Button) {
            if let Some(r) = rect_from_node(&node) {
                if bar.contains(r.center()) {
                    assert!(
                        r.left() >= bar.left() - 0.5 && r.right() <= bar.right() + 0.5,
                        "{context}: command bar control {:?} ({r:?}) clips outside bar ({bar:?})",
                        node.label()
                    );
                    bar_controls.push((node.label().unwrap_or_default().to_string(), r));
                }
            }
        }
        let pairs: Vec<(&str, egui::Rect)> = bar_controls.iter().map(|(s, r)| (s.as_str(), *r)).collect();
        assert_no_overlap(&pairs, &format!("{context} command_bar"));
    }

    fn luminance(col: egui::Color32) -> f64 {
        let ch = |v: u8| {
            let v = f64::from(v) / 255.0;
            if v <= 0.03928 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) }
        };
        0.2126 * ch(col.r()) + 0.7152 * ch(col.g()) + 0.0722 * ch(col.b())
    }

    fn contrast(fg: egui::Color32, bg: egui::Color32) -> f64 {
        let (a, b) = (luminance(fg), luminance(bg));
        let (hi, lo) = if a > b { (a, b) } else { (b, a) };
        (hi + 0.05) / (lo + 0.05)
    }

    /// `method_color`, `status_color`, and `protocol_color` maintain legible contrast on table
    /// rows (plain, striped, and selected) in both Dark Workstation and Light Workstation.
    #[test]
    fn ui_core_color_helpers_meet_contrast_in_both_themes() {
        let mut bad = Vec::new();
        for mode in ThemeMode::ALL {
            let p = theme::palette(mode);
            let surfaces = [("row_bg", p.row_bg), ("row_stripe", p.row_stripe), ("selection", p.selection)];
            for method in ["GET", "OPTIONS", "POST", "PUT", "DELETE", "PATCH"] {
                let fg = crate::ui_core::method_color(&p, method);
                for (sname, bg) in surfaces {
                    let r = contrast(fg, bg);
                    if r < 3.0 {
                        bad.push(format!("{mode:?}: method {method} on {sname} is {r:.2}:1 (needs 3.0)"));
                    }
                }
            }
            for status in ["200 OK", "302 Found", "404 Not Found", "500 Internal Server Error", ""] {
                let fg = crate::ui_core::status_color(&p, status);
                for (sname, bg) in surfaces {
                    let r = contrast(fg, bg);
                    if r < 3.0 {
                        bad.push(format!("{mode:?}: status {status:?} on {sname} is {r:.2}:1 (needs 3.0)"));
                    }
                }
            }
            for proto in ["DNS", "HTTP", "HTTPS", "SMTP", "LDAP", "FTP", "SMB", "UNKNOWN"] {
                let fg = crate::ui_core::protocol_color(&p, proto);
                for (sname, bg) in surfaces {
                    let r = contrast(fg, bg);
                    if r < 3.0 {
                        bad.push(format!("{mode:?}: protocol {proto} on {sname} is {r:.2}:1 (needs 3.0)"));
                    }
                }
            }
        }
        assert!(bad.is_empty(), "{} color helper contrast shortfalls:\n  {}", bad.len(), bad.join("\n  "));
    }

    /// Every real tool tab and sub-view with populated data maintains positive geometry, valid
    /// clip rects, and non-overlapping chrome/sub-view controls across narrow, medium, and wide
    /// viewports in both Dark and Light Workstation.
    #[test]
    fn all_views_and_sub_views_geometry_invariants_across_viewports_and_themes() {
        for mode in ThemeMode::ALL {
            for (vp_name, size) in [("narrow", NARROW), ("medium", MEDIUM), ("wide", WIDE)] {
                let mut harness = build_harness(Tab::Dashboard, mode, size);
                populate_realistic_app(harness.state_mut());
                harness.run_steps(2);

                for tab in Tab::ALL {
                    let sub_count = tab.sub_views().len().max(1);
                    for sub in 0..sub_count {
                        {
                            let app = harness.state_mut();
                            app.tab = tab;
                            match tab {
                                Tab::Target => app.target_sub = sub as u8,
                                Tab::Proxy => app.proxy_sub = sub as u8,
                                Tab::Sequencer => app.seq_sub = sub as u8,
                                Tab::Decoder => app.dec_view = sub as u8,
                                _ => {}
                            }
                        }
                        harness.run_steps(2);

                        let ctx_label = format!("{mode:?}/{vp_name}/{}/sub={sub}", tab.label());
                        assert_shell_geometry(&harness, size, &ctx_label);
                        assert_active_nodes_valid_geometry(&harness, size, &ctx_label);
                        assert_shapes_valid(&harness, &ctx_label);

                        // Check segmented sub-view bars fit inside viewport and never overlap
                        let sub_views = tab.sub_views();
                        if !sub_views.is_empty() {
                            let mut seg_rects = Vec::new();
                            for &label in sub_views {
                                let node = harness
                                    .query_all_by_role_and_label(egui::accesskit::Role::Button, label)
                                    .next()
                                    .unwrap_or_else(|| panic!("{ctx_label}: missing sub-view button {label:?}"));
                                let r = rect_from_node(&node)
                                    .unwrap_or_else(|| panic!("{ctx_label}: sub-view {label:?} has no bounds"));
                                assert!(
                                    r.width() >= 20.0 && r.height() >= 14.0,
                                    "{ctx_label}: sub-view {label:?} collapsed ({r:?})"
                                );
                                assert!(
                                    r.right() <= size.x + 0.5 && r.left() >= -0.5,
                                    "{ctx_label}: sub-view {label:?} ({r:?}) clipped outside viewport width {}",
                                    size.x
                                );
                                seg_rects.push((label, r));
                            }
                            assert_no_overlap(&seg_rects, &format!("{ctx_label} segmented bar"));
                        }

                        // Check key internal split panes stay positive & within viewport
                        match (tab, sub) {
                            (Tab::Dashboard, _) => {
                                let tasks = panel_rect(&harness.ctx, "tasks");
                                assert!(
                                    tasks.width() >= 100.0 && tasks.height() >= 100.0 && tasks.right() <= size.x + 0.5,
                                    "{ctx_label}: tasks pane degenerate ({tasks:?})"
                                );
                            }
                            (Tab::Target, 2) => {
                                let header = panel_rect(&harness.ctx, "issues_header");
                                let list = panel_rect(&harness.ctx, "issuelist");
                                assert!(
                                    header.width() > 0.0 && header.height() > 0.0 && list.width() > 0.0 && list.height() > 0.0,
                                    "{ctx_label}: issue definitions panes degenerate (header={header:?}, list={list:?})"
                                );
                                assert!(
                                    list.top() >= header.bottom() - 0.5,
                                    "{ctx_label}: issuelist overlaps issues_header"
                                );
                            }
                            (Tab::Organizer, _) => {
                                let cols = panel_rect(&harness.ctx, "org_collections");
                                assert!(
                                    cols.width() >= 100.0 && cols.height() >= 100.0 && cols.right() <= size.x + 0.5,
                                    "{ctx_label}: org_collections pane degenerate ({cols:?})"
                                );
                            }
                            (Tab::Automation, _) => {
                                let side = panel_rect(&harness.ctx, "automation_sidebar");
                                let console = panel_rect(&harness.ctx, "automation_console");
                                assert!(
                                    side.width() >= 80.0 && side.height() >= 80.0,
                                    "{ctx_label}: automation_sidebar degenerate ({side:?})"
                                );
                                assert!(
                                    console.width() >= 80.0 && console.height() >= 80.0,
                                    "{ctx_label}: automation_console degenerate ({console:?})"
                                );
                                // Console empty state never overlaps the console tabs
                                let tab_node = harness.get_by_label("Standard output");
                                let empty_node = harness.get_by_label(
                                    "No run selected — run a program or pipeline to view its output.",
                                );
                                let tab_r = rect_from_node(&tab_node).unwrap();
                                let empty_r = rect_from_node(&empty_node).unwrap();
                                assert!(
                                    empty_r.top() >= tab_r.bottom() - 1.0,
                                    "{ctx_label}: automation empty state ({empty_r:?}) overlaps console tab ({tab_r:?})"
                                );
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }

    /// Clicking through the command bar menus (`Menus` overflow and `Temporary project` chip)
    /// opens non-overlapping popups inside the viewport, updates theme/settings/navigation state
    /// accurately, and closes the popups after selection.
    #[test]
    fn command_bar_menus_theme_toggle_and_navigation_interactions() {
        let mut harness = build_harness(Tab::Proxy, ThemeMode::DarkWorkstation, WIDE);
        let viewport = egui::Rect::from_min_size(egui::Pos2::ZERO, WIDE);

        // 1. Open overflow menu -> verify items fit viewport & don't overlap -> toggle Light theme
        harness.get_by_label("Menus").simulate_click();
        harness.run_steps(2);
        let mut menu_items = Vec::new();
        for label in ["Light theme", "Keyboard shortcuts", "Exit"] {
            let n = harness.get_by_label(label);
            let r = rect_from_node(&n).unwrap();
            assert!(viewport.contains_rect(r), "overflow item {label:?} ({r:?}) outside viewport");
            menu_items.push((label, r));
        }
        assert_no_overlap(&menu_items, "overflow menu");

        harness.get_by_label("Light theme").simulate_click();
        harness.run_steps(2);
        assert_eq!(harness.state().eff().theme, ThemeMode::LightWorkstation, "Light theme applied");
        assert!(!harness.ctx.style().visuals.dark_mode, "egui dark_mode updated to light");
        assert_eq!(harness.ctx.style().visuals.panel_fill, theme::LIGHT_WORKSTATION.panel);
        assert!(harness.query_by_label("Exit").is_none(), "overflow closed after selecting Light theme");

        // 2. Reopen overflow -> Dark theme is now offered -> toggle back to Dark Workstation
        harness.get_by_label("Menus").simulate_click();
        harness.run_steps(2);
        harness.get_by_label("Dark theme").simulate_click();
        harness.run_steps(2);
        assert_eq!(harness.state().eff().theme, ThemeMode::DarkWorkstation, "Dark theme restored");
        assert!(harness.ctx.style().visuals.dark_mode, "egui dark_mode updated to dark");
        assert_eq!(harness.ctx.style().visuals.panel_fill, theme::DARK_WORKSTATION.panel);

        // 3. Overflow -> Keyboard shortcuts opens Settings on Hotkeys page
        harness.get_by_label("Menus").simulate_click();
        harness.run_steps(2);
        harness.get_by_label("Keyboard shortcuts").simulate_click();
        harness.run_steps(2);
        assert!(harness.state().show_settings, "Settings opened");
        assert_eq!(harness.state().settings_page, SettingsPage::Hotkeys, "Hotkeys page selected");
        harness.state_mut().show_settings = false;
        harness.run_steps(2);

        // 4. Project chip menu -> Scope navigates to Target > Scope
        let chip = harness
            .query_all_by_role_and_label(egui::accesskit::Role::Button, "Temporary project")
            .next()
            .expect("project chip");
        chip.simulate_click();
        harness.run_steps(2);
        let mut proj_items = Vec::new();
        for label in ["New project...", "Save project", "Scope"] {
            let r = rect_from_node(&harness.get_by_label(label)).unwrap();
            assert!(viewport.contains_rect(r), "project menu item {label:?} outside viewport");
            proj_items.push((label, r));
        }
        assert_no_overlap(&proj_items, "project menu");

        harness.get_by_label("Scope").simulate_click();
        harness.run_steps(2);
        assert_eq!(harness.state().tab, Tab::Target, "Scope navigated to Target");
        assert_eq!(harness.state().target_sub, 1, "Scope selected sub-view 1");
        assert!(harness.query_by_label("New project...").is_none(), "project menu closed");

        // 5. Project chip -> New project... opens modal
        let chip = harness
            .query_all_by_role_and_label(egui::accesskit::Role::Button, "Temporary project")
            .next()
            .expect("project chip");
        chip.simulate_click();
        harness.run_steps(2);
        harness.get_by_label("New project...").simulate_click();
        harness.run_steps(2);
        assert!(harness.state().show_new_project_dialog, "New project dialog opened");
    }

    /// Real clicking on rail items, segmented sub-views, and the narrow-viewport overlay rail
    /// updates tab/sub-view/overlay state and maintains clean geometry.
    #[test]
    fn rail_overlay_and_tab_switching_interactions_on_narrow_and_wide_viewports() {
        // Wide viewport: click rail items and segmented sub-views
        let mut harness = build_harness(Tab::Proxy, ThemeMode::DarkWorkstation, WIDE);
        for (idx, &label) in Tab::Proxy.sub_views().iter().enumerate().skip(1) {
            harness.get_by_role_and_label(egui::accesskit::Role::Button, label).simulate_click();
            harness.run_steps(2);
            assert_eq!(harness.state().proxy_sub, idx as u8, "Proxy sub-view switched to {label}");
        }

        harness.get_by_role_and_label(egui::accesskit::Role::Button, "Decoder").simulate_click();
        harness.run_steps(2);
        assert_eq!(harness.state().tab, Tab::Decoder, "Rail switched to Decoder");
        harness.get_by_role_and_label(egui::accesskit::Role::Button, "JWT Inspector").simulate_click();
        harness.run_steps(2);
        assert_eq!(harness.state().dec_view, 1, "Decoder switched to JWT Inspector");

        // Narrow viewport: rail collapses into Overlay mode reachable via the Tools handle
        let narrow = egui::vec2(700.0, 600.0);
        harness.set_size(narrow);
        harness.run_steps(2);
        assert_eq!(crate::ui_core::rail_mode(harness.state(), &harness.ctx), crate::ui_core::RailMode::Overlay);
        assert!(!harness.state().rail_overlay);

        harness.get_by_role_and_label(egui::accesskit::Role::Button, "Tools").simulate_click();
        harness.run_steps(2);
        assert!(harness.state().rail_overlay, "Tools handle opened rail overlay");
        let overlay = area_rect(&harness.ctx, "rail_overlay");
        assert!(
            overlay.width() >= theme::RAIL_W - 1.0 && overlay.right() <= narrow.x + 0.5 && overlay.bottom() <= narrow.y + 0.5,
            "rail overlay fits narrow viewport: {overlay:?}"
        );

        // Clicking a tool inside the overlay navigates and dismisses the overlay
        harness.get_by_role_and_label(egui::accesskit::Role::Button, "Repeater").simulate_click();
        harness.run_steps(2);
        assert_eq!(harness.state().tab, Tab::Repeater, "overlay navigated to Repeater");
        assert!(!harness.state().rail_overlay, "overlay closed after choosing a tool");

        // Reopen overlay and press Escape to dismiss
        harness.get_by_role_and_label(egui::accesskit::Role::Button, "Tools").simulate_click();
        harness.run_steps(2);
        assert!(harness.state().rail_overlay);
        harness.press_key(egui::Key::Escape);
        harness.run_steps(2);
        assert!(!harness.state().rail_overlay, "Escape dismissed rail overlay");

        // Reopen overlay and widen viewport -> overlay auto-closes when fixed rail returns
        harness.get_by_role_and_label(egui::accesskit::Role::Button, "Tools").simulate_click();
        harness.run_steps(2);
        assert!(harness.state().rail_overlay);
        harness.set_size(WIDE);
        harness.run_steps(2);
        assert!(!harness.state().rail_overlay, "widening out of Overlay mode clears rail_overlay");

        // Narrower-than-natural viewport: Proxy's 5-tab segmented bar scales cleanly inside the
        // viewport without clipping past the right edge or overlapping adjacent segments.
        let compact = egui::vec2(460.0, 520.0);
        harness.state_mut().tab = Tab::Proxy;
        harness.set_size(compact);
        harness.run_steps(2);
        let mut segs = Vec::new();
        for &label in Tab::Proxy.sub_views() {
            let n = harness.get_by_role_and_label(egui::accesskit::Role::Button, label);
            let r = rect_from_node(&n).unwrap();
            assert!(
                r.width() >= 20.0 && r.height() >= 14.0 && r.left() >= -0.5 && r.right() <= compact.x + 0.5,
                "compact Proxy sub-view {label:?} ({r:?}) must stay inside {compact:?}"
            );
            segs.push((label, r));
        }
        assert_no_overlap(&segs, "compact Proxy segmented bar");
    }

    /// Modals, floating windows, and the bottom drawer open cleanly, keep all controls inside
    /// narrow and wide viewports without overlap, and update app state accurately on interaction.
    #[test]
    fn modals_drawers_and_floating_windows_geometry_and_state_lifecycle() {
        for (vp_name, size) in [("narrow", NARROW), ("wide", WIDE)] {
            let viewport = egui::Rect::from_min_size(egui::Pos2::ZERO, size);
            let mut harness = build_harness(Tab::Dashboard, ThemeMode::LightWorkstation, size);
            populate_realistic_app(harness.state_mut());
            harness.run_steps(2);

            // 1. Bottom drawer: Event log -> switch to All issues -> Close
            harness.get_by_role_and_label(egui::accesskit::Role::Button, "Event log").simulate_click();
            harness.run_steps(2);
            assert_eq!(harness.state().drawer, Some(DrawerTab::EventLog), "{vp_name}: Event log drawer opened");
            let drawer = panel_rect(&harness.ctx, "drawer");
            let status = panel_rect(&harness.ctx, "status");
            assert!(drawer.height() >= 100.0 && drawer.width() > 0.0, "{vp_name}: drawer has positive size {drawer:?}");
            assert!(drawer.bottom() <= status.top() + 0.5, "{vp_name}: drawer sits above status bar");

            // Click the "All issues" tab inside the drawer
            let drawer_all_issues = harness
                .query_all_by_role_and_label(egui::accesskit::Role::Button, "All issues")
                .find(|n| rect_from_node(n).is_some_and(|r| drawer.contains(r.center())))
                .unwrap_or_else(|| panic!("{vp_name}: All issues tab missing in drawer"));
            drawer_all_issues.simulate_click();
            harness.run_steps(2);
            assert_eq!(harness.state().drawer, Some(DrawerTab::AllIssues), "{vp_name}: switched drawer tab");

            harness.get_by_role_and_label(egui::accesskit::Role::Button, "Close").simulate_click();
            harness.run_steps(2);
            assert_eq!(harness.state().drawer, None, "{vp_name}: drawer closed");

            // 2. Command palette: open via state/button, verify bounds, close via Escape
            harness.state_mut().show_palette = true;
            harness.run_steps(2);
            let pal = area_rect(&harness.ctx, "command_palette");
            assert!(
                pal.width() >= 250.0 && pal.height() >= 60.0 && viewport.contains_rect(pal.shrink(1.0)),
                "{vp_name}: command palette fits viewport ({pal:?} in {viewport:?})"
            );
            harness.press_key(egui::Key::Escape);
            harness.run_steps(2);
            assert!(!harness.state().show_palette, "{vp_name}: Escape closed command palette");

            // 3. New scan modal: open via Dashboard button -> check OK/Cancel -> Cancel closes
            harness.get_by_role_and_label(egui::accesskit::Role::Button, "New scan").simulate_click();
            harness.run();
            assert!(harness.state().show_new_scan, "{vp_name}: New scan opened");
            let scan_rect = area_rect(&harness.ctx, "new_scan_dialog");
            assert!(
                viewport.contains_rect(scan_rect.shrink(1.0)),
                "{vp_name}: New scan modal fits viewport ({scan_rect:?})"
            );
            let ok_r = rect_from_node(&harness.get_by_role_and_label(egui::accesskit::Role::Button, "OK")).unwrap();
            let cancel_r = rect_from_node(&harness.get_by_role_and_label(egui::accesskit::Role::Button, "Cancel")).unwrap();
            assert_no_overlap(&[("OK", ok_r), ("Cancel", cancel_r)], &format!("{vp_name} new_scan"));
            harness.get_by_role_and_label(egui::accesskit::Role::Button, "Cancel").simulate_click();
            harness.run();
            assert!(!harness.state().show_new_scan, "{vp_name}: Cancel closed New scan");

            // 4. New project modal: check footer buttons & Cancel closes
            harness.state_mut().show_new_project_dialog = true;
            harness.run();
            let new_btns: Vec<(&str, egui::Rect)> = ["Save new project as...", "New temporary project", "Cancel"]
                .into_iter()
                .map(|l| (l, rect_from_node(&harness.get_by_role_and_label(egui::accesskit::Role::Button, l)).unwrap()))
                .collect();
            for (l, r) in &new_btns {
                assert!(viewport.contains_rect(*r), "{vp_name}: New project button {l:?} ({r:?}) outside viewport");
            }
            assert_no_overlap(&new_btns, &format!("{vp_name} new_project_dialog"));
            harness.get_by_role_and_label(egui::accesskit::Role::Button, "Cancel").simulate_click();
            harness.run();
            assert!(!harness.state().show_new_project_dialog, "{vp_name}: Cancel closed New project");

            // 5. Exit save modal -> Save Project transitions to ProjectDialog::SaveAs -> Cancel closes
            harness.state_mut().show_exit_save_dialog = true;
            harness.run();
            let exit_btns: Vec<(&str, egui::Rect)> = ["Save Project", "Discard & Exit", "Cancel"]
                .into_iter()
                .map(|l| (l, rect_from_node(&harness.get_by_role_and_label(egui::accesskit::Role::Button, l)).unwrap()))
                .collect();
            for (l, r) in &exit_btns {
                assert!(viewport.contains_rect(*r), "{vp_name}: Exit button {l:?} ({r:?}) outside viewport");
            }
            assert_no_overlap(&exit_btns, &format!("{vp_name} exit_save_dialog"));
            harness.get_by_role_and_label(egui::accesskit::Role::Button, "Save Project").simulate_click();
            harness.run();
            assert!(!harness.state().show_exit_save_dialog, "{vp_name}: Exit modal closed");
            assert!(harness.state().exit_after_save, "{vp_name}: exit_after_save set");
            assert!(
                matches!(harness.state().project_dialog, Some(ProjectDialog::SaveAs)),
                "{vp_name}: transitioned to SaveAs"
            );
            let proj_rect = area_rect(&harness.ctx, "project_dialog_window");
            assert!(viewport.contains_rect(proj_rect.shrink(1.0)), "{vp_name}: ProjectDialog fits viewport ({proj_rect:?})");
            harness.get_by_role_and_label(egui::accesskit::Role::Button, "Cancel").simulate_click();
            harness.run();
            assert!(harness.state().project_dialog.is_none(), "{vp_name}: Cancel closed ProjectDialog");
            harness.state_mut().exit_after_save = false;

            // 6. Settings window: open via gear -> switch to Display -> scroll to Theme -> toggle Dark Workstation -> CA modal
            harness.get_by_role_and_label(egui::accesskit::Role::Button, "Settings").simulate_click();
            harness.run();
            assert!(harness.state().show_settings, "{vp_name}: Settings opened");
            let sw = area_rect(&harness.ctx, "settings_window");
            assert!(
                sw.width() >= 260.0 && sw.height() >= 200.0 && viewport.contains_rect(sw.shrink(1.0)),
                "{vp_name}: Settings window fits viewport ({sw:?})"
            );
            harness.state_mut().settings_page = SettingsPage::Display;
            // Scroll the Theme card into view on short/narrow viewports before clicking it
            harness.state_mut().settings_focus = Some("Theme");
            harness.run();
            let dark_radio = harness.get_by_role_and_label(egui::accesskit::Role::RadioButton, "Dark Workstation");
            let dark_r = rect_from_node(&dark_radio).unwrap();
            assert!(
                sw.contains(dark_r.center()),
                "{vp_name}: Theme radio ({dark_r:?}) should be scrolled inside Settings ({sw:?})"
            );
            dark_radio.simulate_click();
            harness.run();
            assert_eq!(harness.state().eff().theme, ThemeMode::DarkWorkstation, "{vp_name}: Display radio switched theme");
            assert!(harness.ctx.style().visuals.dark_mode);

            // CA regenerate confirmation modal inside Settings > Proxy
            harness.state_mut().settings_page = SettingsPage::Proxy;
            harness.state_mut().ca_confirm_regenerate = true;
            harness.run();
            let ca_btns: Vec<(&str, egui::Rect)> = ["Regenerate", "Cancel"]
                .into_iter()
                .map(|l| (l, rect_from_node(&harness.get_by_role_and_label(egui::accesskit::Role::Button, l)).unwrap()))
                .collect();
            assert_no_overlap(&ca_btns, &format!("{vp_name} ca_regenerate_confirm"));
            harness.get_by_role_and_label(egui::accesskit::Role::Button, "Cancel").simulate_click();
            harness.run();
            assert!(!harness.state().ca_confirm_regenerate, "{vp_name}: Cancel closed CA modal");
            harness.state_mut().show_settings = false;
            harness.run();

            // 7. Automation console tabs & ImportPreview modal
            harness.state_mut().tab = Tab::Automation;
            harness.run();
            harness.get_by_role_and_label(egui::accesskit::Role::Button, "Standard error").simulate_click();
            harness.run();
            assert_eq!(harness.state().automation_console, crate::ui_automation::ConsoleTab::Stderr);
            harness.state_mut().automation_import = Some(crate::ui_automation::ImportPreview {
                path: "/tmp/example-bundle.json".into(),
                bundle: crate::tooling::AutomationBundle {
                    format_version: crate::tooling::BUNDLE_FORMAT_VERSION,
                    name: "Test bundle".into(),
                    description: "Geometry test".into(),
                    author: "Tester".into(),
                    tools: vec![crate::tooling::ExternalTool {
                        name: "Probe".into(),
                        command: "echo".into(),
                        ..Default::default()
                    }],
                    plans: vec![],
                },
                policy: crate::tooling::ConflictPolicy::default(),
            });
            harness.run();
            assert_active_nodes_valid_geometry(&harness, size, &format!("{vp_name} automation_import_preview"));
            // Automation's console also renders a disabled "Cancel" button when idle; click the modal's enabled one.
            harness
                .query_all_by_role_and_label(egui::accesskit::Role::Button, "Cancel")
                .find(|n| !n.is_disabled())
                .unwrap_or_else(|| panic!("{vp_name}: enabled ImportPreview Cancel button missing"))
                .simulate_click();
            harness.run();
            assert!(harness.state().automation_import.is_none(), "{vp_name}: Cancel closed ImportPreview");

            // 8. Organizer inline collection creation
            harness.state_mut().tab = Tab::Organizer;
            harness.run();
            harness.get_by_role_and_label(egui::accesskit::Role::Button, "+ New collection").simulate_click();
            harness.run();
            assert!(harness.state().org_new_collection.is_some(), "{vp_name}: inline collection editor opened");
            let add_r = rect_from_node(&harness.get_by_role_and_label(egui::accesskit::Role::Button, "Add")).unwrap();
            let cancel_r = rect_from_node(&harness.get_by_role_and_label(egui::accesskit::Role::Button, "Cancel")).unwrap();
            assert_no_overlap(&[("Add", add_r), ("Cancel", cancel_r)], &format!("{vp_name} org_new_collection"));
            harness.get_by_role_and_label(egui::accesskit::Role::Button, "Cancel").simulate_click();
            harness.run();
            assert!(harness.state().org_new_collection.is_none(), "{vp_name}: Cancel closed inline collection editor");
        }
    }
}
