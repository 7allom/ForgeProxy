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
    } else if app.global.rail_collapsed || w < theme::RAIL_LABELS_MIN {
        RailMode::Icons
    } else {
        RailMode::Labels
    }
}

pub fn frame(app: &mut App, ctx: &egui::Context) {
    app.sync_eff_cache();
    let eff_theme = app.eff().theme;
    if ctx.style().visuals.dark_mode != eff_theme.is_dark() {
        theme::apply_theme(ctx, eff_theme);
    }
    let p = app.p();
    crate::editor::set_font_size(ctx, app.global.settings.editor_font_size);
    crate::editor::set_default_view_mode(ctx, app.global.settings.default_message_view);
    crate::editor::set_display_limit(ctx, app.global.settings.display_limit_kib.saturating_mul(1024));
    // another tab or sub-tab: the Auto-Decoder starts empty there
    crate::editor::decoder_context(ctx, "view", format!("{}/{}/{}", app.global.tab.label(), app.proxy_sub, app.target_sub));
    let mode = rail_mode(app, ctx);
    // a window that has grown back out of overlay territory has no handle to close the overlay
    // with, so it is dropped rather than left hanging over a rail that is on screen anyway
    if mode != RailMode::Overlay {
        app.global.rail_overlay = false;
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
    crate::ui_automation::quick_launch_modal(app, ctx, &p);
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
    // if an Inspector Auto-Decoder card asked to open in the Decoder tab, route it now
    if let Some(text) = app.global.inspector.send_to_decoder.take() {
        crate::actions::send_text_to_decoder(app, text);
    }
    // transient notifications above the status bar, under any overlay rail
    theme::render_toasts(ctx, &p, &mut app.global.pending_toasts);
    // last, so it covers the card and its own scrim catches the clicks meant for neither
    rail_overlay(app, ctx, &p);
}

/// Draw whichever tool is open. Every arm is the tool exactly as it was: the shell decides
/// where the body goes and what frames it, never what is in it.
fn tool_body(app: &mut App, ui: &mut Ui, p: &Palette) {
    match app.global.tab {
        Tab::Dashboard => crate::ui_dash::dashboard(app, ui, p),
        Tab::Target => crate::ui_tools::target(app, ui, p),
        Tab::Proxy => crate::ui_proxy::proxy(app, ui, p),
        Tab::Intruder => crate::ui_tools::intruder(app, ui, p),
        Tab::Repeater => crate::ui_tools::repeater(app, ui, p),
        Tab::Interactor => crate::ui_tools::interactor(app, ui, p),
        Tab::Sequencer => crate::ui_sequencer::sequencer(app, ui, p),
        Tab::Decoder => crate::ui_tools::decoder(app, ui, p),
        Tab::Comparer => crate::ui_comparer::comparer(app, ui, p),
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
        .show_separator_line(true)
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
                        app.global.rail_overlay = !app.global.rail_overlay;
                    }
                }
                let (mark, _) = ui.allocate_exact_size(egui::vec2(22.0, 22.0), egui::Sense::hover());
                theme::paint_app_logo(ui, mark, p);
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
                        app.global.show_settings = true;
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
        app.global.show_palette = true;
        app.global.palette_query.clear();
    }
}

/// The chip naming the open project, which opens the Project menu.
fn project_chip(app: &mut App, ui: &mut Ui, p: &Palette, project: &str) {
    let saved = app.project_path.is_some();
    let unsaved_temp = app.has_unsaved_data();
    let colour = if saved { p.success } else { p.warning };
    let label = if unsaved_temp {
        format!("{project} *")
    } else {
        project.to_string()
    };
    let hint = if saved {
        "The open project. Click for the Project menu."
    } else if unsaved_temp {
        "Temporary project with unsaved session data. Click to save."
    } else {
        "Nothing is being saved to disk. Click for the Project menu."
    };
    let id = ui.make_persistent_id("project_menu");
    let open = ui.memory(|m| m.is_popup_open(id));
    let resp = theme::bar_chip(ui, p, &label, Some(colour), true, open).on_hover_text(hint);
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
    use std::sync::atomic::Ordering;
    ui.spacing_mut().item_spacing.y = 1.0;
    let keys = crate::hotkeys::bindings(&app.global.settings.hotkeys);
    let shortcut_for = |tab: Tab| -> String {
        keys.iter()
            .find(|(a, _)| a.action == crate::hotkeys::Action::GoTo(tab))
            .map(|(_, b)| b.display_label())
            .unwrap_or_default()
    };
    let held_count = app.global.proxy.held.lock().unwrap_or_else(|e| e.into_inner()).len();
    let proxy_armed = app.global.proxy.running.load(Ordering::SeqCst) && app.global.proxy.intercept.load(Ordering::SeqCst);
    let scan_running = app.tasks.iter().any(|t| matches!(t.kind, crate::state::TaskKind::Scan { .. }) && t.running);
    let (issue_count, issue_col) = findings_summary(app, p);
    let badge_for = |tab: Tab| -> Option<theme::RailBadge> {
        match tab {
            Tab::Dashboard if scan_running => Some(theme::RailBadge::Dot(p.accent)),
            Tab::Dashboard if issue_count > 0 => Some(theme::RailBadge::Count(issue_count, issue_col)),
            Tab::Proxy if held_count > 0 => Some(theme::RailBadge::Count(held_count, p.warning)),
            Tab::Proxy if proxy_armed => Some(theme::RailBadge::Dot(p.warning)),
            Tab::Target if issue_count > 0 => Some(theme::RailBadge::Count(issue_count, issue_col)),
            _ => None,
        }
    };
    let mut go: Option<Tab> = None;
    // the Dashboard is pinned above the groups: it is where a session starts, and it belongs
    // to none of them
    let open = app.global.tab == Tab::Dashboard;
    if theme::rail_item_badged(
        ui,
        p,
        theme::RailRow {
            icon: Tab::Dashboard.icon(),
            label: Tab::Dashboard.label(),
            shortcut: &shortcut_for(Tab::Dashboard),
            selected: open,
            collapsed,
            badge: badge_for(Tab::Dashboard),
        },
    )
    .clicked()
    {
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
            let open = app.global.tab == *tab;
            if theme::rail_item_badged(
                ui,
                p,
                theme::RailRow {
                    icon: tab.icon(),
                    label: tab.label(),
                    shortcut: &shortcut_for(*tab),
                    selected: open,
                    collapsed,
                    badge: badge_for(*tab),
                },
            )
            .clicked()
            {
                go = Some(*tab);
            }
        }
    }
    // the collapse control sits at the foot of the rail, out of the way of the tools
    ui.with_layout(egui::Layout::bottom_up(egui::Align::Center), |ui| {
        if theme::rail_footer_button(ui, p, collapsed).clicked() {
            app.global.rail_collapsed = !app.global.rail_collapsed;
        }
    });
    if let Some(tab) = go {
        crate::hotkeys::perform(app, crate::hotkeys::Action::GoTo(tab));
        // an overlay has done its job the moment a tool is chosen
        app.global.rail_overlay = false;
    }
}

/// The rail as an overlay, for a window with no room for a column of its own: a scrim over the
/// work and the rail's own rows on top of it. Clicking the scrim, or pressing Escape, closes it.
fn rail_overlay(app: &mut App, ctx: &egui::Context, p: &Palette) {
    if !app.global.rail_overlay {
        return;
    }
    if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        app.global.rail_overlay = false;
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
                app.global.rail_overlay = false;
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

/// Count deduplicated active findings across scan tasks and imports, picking the highest-severity colour.
fn findings_summary(app: &App, p: &Palette) -> (usize, Color32) {
    let mut count = 0usize;
    let mut max_sev = 0u8;
    for f in crate::ui_dash::deduped_project_findings(app) {
        if f.is_false_positive() {
            continue;
        }
        count += 1;
        let rank = match f.severity {
            crate::scan::Severity::Critical => 4,
            crate::scan::Severity::High => 3,
            crate::scan::Severity::Medium => 2,
            crate::scan::Severity::Low => 1,
            crate::scan::Severity::Info | crate::scan::Severity::FalsePositive => 0,
        };
        if rank > max_sev {
            max_sev = rank;
        }
    }
    let col = match max_sev {
        4 => p.critical,
        3 => p.high,
        2 => p.medium,
        1 => p.low,
        _ => p.badge_info,
    };
    (count, col)
}

fn status_bar(app: &mut App, ctx: &egui::Context, p: &Palette) {
    use std::sync::atomic::Ordering;
    let event_count = app.global.proxy.events.lock().unwrap_or_else(|e| e.into_inner()).len();
    let (issue_count, issue_col) = findings_summary(app, p);
    egui::TopBottomPanel::bottom("status")
        .frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin::symmetric(8, 3)))
        .show(ctx, |ui| {
            ui.horizontal_centered(|ui| {
                // each pill opens its drawer tab, or closes the drawer if that tab is showing
                let pills = [
                    (
                        DrawerTab::EventLog,
                        "Event log",
                        event_count,
                        if event_count > 0 { p.badge_info } else { p.disabled },
                    ),
                    (
                        DrawerTab::Findings,
                        "Findings",
                        issue_count,
                        if issue_count > 0 { issue_col } else { p.disabled },
                    ),
                ];
                for (tab, name, count, dot_col) in pills {
                    let open = app.global.drawer == Some(tab);
                    let colour = if open { p.accent } else { dot_col };
                    let hint = if open { format!("Hide {name}") } else { format!("Show {name}") };
                    if theme::status_pill_count(ui, p, name, count, colour).on_hover_text(hint).clicked() {
                        app.global.drawer = if open { None } else { Some(tab) };
                    }
                }
                {
                    let running = app.runs.running();
                    let total_runs = app.runs.snapshot().len();
                    let open = app.global.drawer == Some(DrawerTab::Runs);
                    let hint = if open {
                        "Hide Runs"
                    } else {
                        "Show external tool runs"
                    };
                    let clicked = if running > 0 {
                        let label = if running == 1 {
                            "1 tool running".to_string()
                        } else {
                            format!("{running} tools running")
                        };
                        let col = if open { p.accent } else { p.badge_info };
                        theme::status_pill(ui, p, &label, col).on_hover_text(hint).clicked()
                    } else {
                        let col = if open {
                            p.accent
                        } else if total_runs > 0 {
                            p.badge_info
                        } else {
                            p.disabled
                        };
                        theme::status_pill_count(ui, p, "Runs", total_runs, col)
                            .on_hover_text(hint)
                            .clicked()
                    };
                    if clicked {
                        app.global.drawer = if open { None } else { Some(DrawerTab::Runs) };
                    }
                }
                theme::chrome_divider(ui, p);

                // the listener, which is the one thing worth seeing at a glance from anywhere
                let (running, intercept) =
                    (app.global.proxy.running.load(Ordering::SeqCst), app.global.proxy.intercept.load(Ordering::SeqCst));
                let (badge, colour, hint) = match (running, intercept) {
                    (false, _) => ("Listener off".to_string(), p.error, "Proxy listener stopped. Start it in Proxy > Intercept.".to_string()),
                    (true, true) => (format!("Intercepting :{}", app.global.proxy_port), p.warning, "Holding requests for review in Proxy > Intercept.".to_string()),
                    (true, false) => (format!("Listening :{}", app.global.proxy_port), p.success, "Passing and recording traffic.".to_string()),
                };
                if theme::status_pill(ui, p, &badge, colour).on_hover_text(hint).clicked() {
                    app.global.tab = Tab::Proxy;
                }
                theme::chrome_divider(ui, p);

                let mem = memory_text();
                let mem_w = mem
                    .as_ref()
                    .map(|m| ui.painter().layout_no_wrap(m.clone(), FontId::monospace(theme::FONT_CAPTION), p.disabled).size().x + 12.0)
                    .unwrap_or(0.0);

                // when a saved project file is open, show its full path on disk (the top bar chip
                // already displays "Temporary project" or the short filename)
                if let Some(path) = &app.project_path {
                    if ui.available_width() > mem_w + 60.0 {
                        ui.label(RichText::new(ellipsize_left(path, 44)).size(theme::FONT_CAPTION).color(p.disabled))
                            .on_hover_text(path);
                    }
                }

                if !app.global.project_msg.is_empty() {
                    let room = (ui.available_width() - mem_w - 18.0).max(0.0);
                    if room > 40.0 {
                        theme::chrome_divider(ui, p);
                        let msg_col = if theme::infer_notice_kind(&app.global.project_msg) == theme::NoticeKind::Error {
                            p.error
                        } else {
                            p.text
                        };
                        ui.allocate_ui_with_layout(egui::vec2(room, 18.0), egui::Layout::left_to_right(egui::Align::Center), |ui| {
                            ui.add(egui::Label::new(RichText::new(&app.global.project_msg).size(theme::FONT_CAPTION).color(msg_col)).truncate())
                                .on_hover_text(&app.global.project_msg);
                        });
                    }
                }
                if let Some(mem) = mem {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        // monospace, so the figure does not jiggle as it changes
                        ui.label(RichText::new(mem).size(theme::FONT_CAPTION).monospace().color(p.disabled));
                    });
                }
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
    let Some(mut tab) = app.global.drawer else { return };
    if !ctx.wants_keyboard_input()
        && !ctx.memory(|m| m.any_popup_open())
        && !app.has_modal_or_overlay()
        && ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape))
    {
        app.global.drawer = None;
        return;
    }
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
                theme::underline_tabs(
                    ui,
                    p,
                    &[
                        (DrawerTab::EventLog, "Event log"),
                        (DrawerTab::Findings, "Findings"),
                        (DrawerTab::Runs, "Runs"),
                    ],
                    &mut tab,
                    theme::TOOLBAR_H,
                );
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
                        let n = app.global.proxy.events.lock().unwrap_or_else(|e| e.into_inner()).len();
                        if theme::plain_button(ui, p, "Clear", n > 0).clicked() {
                            app.global.proxy.events.lock().unwrap_or_else(|e| e.into_inner()).clear();
                        }
                    }
                });
            });
            ui.add_space(4.0);
            match tab {
                DrawerTab::EventLog => event_log(app, ui, p),
                DrawerTab::Findings => crate::ui_dash::findings_view(app, ui, p, crate::ui_dash::FindingsLayout::SideBySide),
                DrawerTab::Runs => crate::ui_automation::console_drawer(app, ui, p),
            }
        });
    app.global.drawer = if close { None } else { Some(tab) };
}

fn event_log(app: &mut App, ui: &mut Ui, p: &Palette) {
    let count = app.global.proxy.events.lock().unwrap_or_else(|e| e.into_inner()).len();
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
                let log = app.global.proxy.events.lock().unwrap_or_else(|e| e.into_inner());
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
/// idle frames do not re-read procfs 60 times a second. Returns `None` on platforms without
/// `/proc` so the status bar omits the readout instead of showing a permanent dash.
fn memory_text() -> Option<String> {
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    static TOTAL_KB: OnceLock<Option<f64>> = OnceLock::new();
    static CACHE: OnceLock<Mutex<(Option<Instant>, Option<String>)>> = OnceLock::new();

    let cache = CACHE.get_or_init(|| Mutex::new((None, None)));
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    if guard.0.is_some_and(|t| t.elapsed() < Duration::from_secs(2)) {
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
        (Some(r), Some(t)) => Some(format!("Memory: {:.1}MB of {:.2}GB", r / 1024.0, t / 1024.0 / 1024.0)),
        _ => None,
    };
    *guard = (Some(Instant::now()), text.clone());
    text
}

/// "Save Project Before Exiting?": shown when the window is closed on a temporary project
/// that has data in it.
fn exit_dialog(app: &mut App, ctx: &egui::Context, p: &Palette) {
    if !app.global.show_exit_save_dialog {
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
            app.global.show_exit_save_dialog = false;
            app.global.exit_after_save = true;
            open_project_dialog(app, ProjectDialog::SaveAs);
        }
        Some(ExitChoice::Discard) => {
            app.global.show_exit_save_dialog = false;
            app.global.force_exit = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        Some(ExitChoice::Cancel) => app.global.show_exit_save_dialog = false,
        None => {}
    }
}

#[derive(Clone, Copy)]
enum ExitChoice { Save, Discard, Cancel }

/// Opens a Project menu dialog with its path field pre-filled.
pub fn open_project_dialog(app: &mut App, d: ProjectDialog) {
    app.global.project_file = match d {
        ProjectDialog::New => String::new(),
        _ => app.project_path.clone().unwrap_or_else(|| crate::project::default_path(&app.project_name)),
    };
    if d == ProjectDialog::New {
        app.project_name.clear();
    }
    app.global.project_msg.clear();
    app.global.project_dialog = Some(d);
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
            app.global.project_file = path;
            app.global.project_dialog = Some(ProjectDialog::Open);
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
            app.global.project_file = path;
            app.global.project_dialog = Some(ProjectDialog::LoadConfig);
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
            app.global.project_file = path.display().to_string();
            app.project_name = name;
            app.global.project_dialog = Some(ProjectDialog::New);
            submit_project_dialog(app, ProjectDialog::New);
        }
        None if dialog_failed(started) => open_project_dialog(app, ProjectDialog::New),
        None => {}
    }
}

/// Project > New project...: asks how to start (warning first when the current project has
/// data in it): a new project file, or a clean temporary project.
fn new_project_dialog(app: &mut App, ctx: &egui::Context, p: &Palette) {
    if !app.global.show_new_project_dialog {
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
            app.global.show_new_project_dialog = false;
            new_project_native(app);
        }
        Some(NewChoice::Temporary) => {
            app.global.show_new_project_dialog = false;
            crate::project_app::reset(app);
            crate::proxy::log(&app.global.proxy.events, "Started a new temporary project");
        }
        Some(NewChoice::Cancel) => app.global.show_new_project_dialog = false,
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
            app.global.project_file = path;
            app.global.project_dialog = Some(ProjectDialog::SaveAs);
            submit_project_dialog(app, ProjectDialog::SaveAs);
        }
        None if dialog_failed(started) => open_project_dialog(app, ProjectDialog::SaveAs),
        None => {}
    }
}

/// Save to the current project file, or ask for one if the project is temporary.
pub fn save_project(app: &mut App) {
    match app.project_path.clone() {
        Some(path) => match crate::project_app::save(app, &path) {
            Ok(()) => {
                let msg = format!("Saved to {path}");
                app.global.project_msg = msg.clone();
                app.toast(theme::NoticeKind::Success, msg);
            }
            Err(e) => {
                let msg = format!("Couldn't save: {e}");
                app.global.project_msg = msg.clone();
                app.toast(theme::NoticeKind::Error, msg);
            }
        },
        // a temporary project: the same native picker as "Save project as..."
        None => save_project_as_native(app),
    }
}

fn project_dialog(app: &mut App, ctx: &egui::Context, p: &Palette) {
    let Some(d) = app.global.project_dialog else { return };
    let (title, action) = match d {
        ProjectDialog::New => ("New project on disk", "Create"),
        ProjectDialog::Open => ("Open project", "Open"),
        ProjectDialog::SaveAs => ("Save project as", "Save"),
        ProjectDialog::LoadConfig => ("Load configuration file", "Load"),
    };
    let mut submit = false;
    let mut cancel = false;
    let dlg_w = theme::modal_width(ctx, 520.0);
    let modal = egui::Modal::new(egui::Id::new("project_dialog_window")).show(ctx, |ui| {
        ui.set_width(dlg_w);
        ui.label(bold(title, theme::FONT_TITLE).color(p.strong));
        ui.add_space(10.0);
        let field_w = (dlg_w - 80.0).max(160.0);
        egui::Grid::new("project_dialog").num_columns(2).spacing([8.0, 8.0]).show(ui, |ui| {
            if matches!(d, ProjectDialog::New | ProjectDialog::SaveAs) {
                theme::grid_label(ui, p, "Name:");
                let r = ui.add(egui::TextEdit::singleline(&mut app.project_name).desired_width(field_w));
                if r.changed() && d == ProjectDialog::New {
                    app.global.project_file = crate::project::default_path(&app.project_name);
                }
                ui.end_row();
            }
            theme::grid_label(ui, p, "File:");
            ui.horizontal(|ui| {
                let r = ui.add(egui::TextEdit::singleline(&mut app.global.project_file).desired_width((field_w - 86.0).max(100.0)));
                if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    submit = true;
                }
                if theme::plain_button(ui, p, "Browse...", true).on_hover_text("Choose the file in your system's file dialog").clicked() {
                    let chosen = match d {
                        ProjectDialog::New | ProjectDialog::SaveAs => native_save(app),
                        ProjectDialog::Open | ProjectDialog::LoadConfig => native_pick(app),
                    };
                    if let Some(path) = chosen {
                        app.global.project_file = path;
                        app.global.project_msg.clear();
                    }
                }
            });
            ui.end_row();
        });
        if d == ProjectDialog::LoadConfig {
            ui.add_space(4.0);
            ui.label(RichText::new("Applies only scope and match-and-replace rules from the file.").size(theme::FONT_CAPTION).color(p.disabled));
        }
        if !app.global.project_msg.is_empty() {
            ui.add_space(4.0);
            ui.add(egui::Label::new(RichText::new(&app.global.project_msg).color(p.error)).wrap());
        }
        ui.add_space(12.0);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if theme::primary_button(ui, p, action).clicked() { submit = true; }
            if theme::plain_button(ui, p, "Cancel", true).clicked() { cancel = true; }
        });
    });
    if submit {
        submit_project_dialog(app, d);
    }
    if modal.should_close() || cancel {
        app.global.project_dialog = None;
        app.global.project_msg.clear();
    }
}

fn submit_project_dialog(app: &mut App, d: ProjectDialog) {
    app.global.project_msg.clear();
    let path = app.global.project_file.trim().to_string();
    if path.is_empty() {
        app.global.project_msg = "Enter a file path.".into();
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
            crate::proxy::log(&app.global.proxy.events, msg.clone());
            if d != ProjectDialog::LoadConfig {
                app.project_path = Some(path);
            }
            app.global.project_dialog = None;
            app.global.project_msg = msg.clone();
            app.toast(theme::NoticeKind::Success, msg);
        }
        Err(e) => {
            app.global.project_msg = e.clone();
            app.toast(theme::NoticeKind::Error, e);
        }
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
mod tests;
