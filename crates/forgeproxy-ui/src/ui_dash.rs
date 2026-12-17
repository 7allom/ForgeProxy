//! Dashboard (picture-8): task list, live passive crawl, scans started with "New scan",
//! their issues and reports, and the "All issues" window.

use crate::actions;
use crate::rules;
use crate::scan::{Finding, Severity};
use crate::state::{App, Tab, Task, TaskKind};
use crate::theme::{self, bold, EmptyIcon, Palette};
use crate::ui_core::sub_tabs;
use eframe::egui;
use egui::{Color32, RichText, Stroke, Ui};

fn sev_color(p: &Palette, s: Severity) -> Color32 {
    match s {
        Severity::High => p.high,
        Severity::Medium => p.medium,
        Severity::Low => p.low,
        Severity::Info => p.info,
        Severity::FalsePositive => p.disabled,
    }
}

pub fn dashboard(app: &mut App, ui: &mut Ui, p: &Palette) {
    let tasks_w = 256.0_f32.min((ui.available_width() * 0.34).max(170.0));
    egui::SidePanel::left("tasks").resizable(false).exact_width(tasks_w)
        .frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin { left: 4, right: 10, top: 4, bottom: 4 }))
        .show_separator_line(true)
        .show_inside(ui, |ui| {
            ui.label(bold("Tasks", theme::FONT_TITLE).color(p.strong));
            ui.add_space(6.0);
            if theme::primary_button(ui, p, "New scan").clicked() {
                app.show_new_scan = true;
            }
            ui.add_space(10.0);
            let mut remove_task: Option<usize> = None;
            egui::ScrollArea::vertical().id_salt("dash_tasks").auto_shrink([false, false]).show(ui, |ui| {
                for i in 0..app.tasks.len() {
                    if task_card(app, ui, p, i) {
                        remove_task = Some(i);
                    }
                    ui.add_space(6.0);
                }
            });
            if let Some(rm) = remove_task {
                if rm < app.tasks.len() && matches!(app.tasks[rm].kind, TaskKind::Scan { .. }) && !app.tasks[rm].running {
                    app.tasks.remove(rm);
                    if app.task_sel >= app.tasks.len() {
                        app.task_sel = app.tasks.len().saturating_sub(1);
                    } else if app.task_sel > rm {
                        app.task_sel -= 1;
                    }
                    app.task_sub = 0;
                    app.finding_sel = 0;
                }
            }
        });
    egui::CentralPanel::default().frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin { left: 10, right: 4, top: 4, bottom: 4 })).show_inside(ui, |ui| {
        let i = app.task_sel.min(app.tasks.len().saturating_sub(1));
        // the task without its log, which can run to thousands of lines and is drawn straight
        // from the task below rather than copied every frame
        let Some(task) = app.tasks.get(i).map(|t| Task { log: Vec::new(), ..t.clone() }) else { return };
        ui.horizontal(|ui| {
            let full_title = format!("{}. {}", i + 1, task.title());
            if task.running && task.stop.is_some() {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let stopping = task.stop.as_ref().is_some_and(|s| s.load(std::sync::atomic::Ordering::SeqCst));
                    let label = if stopping { "Stopping…" } else { "Stop" };
                    if theme::plain_button(ui, p, label, !stopping).on_hover_text("Stop this scan; what it has found so far is kept").clicked() {
                        app.tasks[i].request_stop();
                    }
                    if task.pause.is_some() && !stopping {
                        let paused = task.is_paused();
                        let plabel = if paused { "Resume" } else { "Pause" };
                        if theme::plain_button(ui, p, plabel, true).on_hover_text("Pause or resume this scan between requests").clicked() {
                            app.tasks[i].toggle_pause();
                        }
                    }
                    ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        ui.add(egui::Label::new(bold(&full_title, theme::FONT_TITLE).color(p.strong)).truncate())
                            .on_hover_text(&full_title);
                    });
                });
            } else {
                ui.add(egui::Label::new(bold(&full_title, theme::FONT_TITLE).color(p.strong)).truncate())
                    .on_hover_text(&full_title);
            }
        });
        ui.add_space(6.0);
        match task.kind {
            TaskKind::LiveCrawl => {
                let items: Vec<std::sync::Arc<crate::http::EntryRow>> = if task.capturing {
                    app.history.rows().iter().filter(|e| e.tool == "Proxy").cloned().collect()
                } else { Vec::new() };
                live_task(app, ui, p, &task, &items)
            }
            TaskKind::Scan { .. } => {
                sub_tabs(ui, p, &["Summary", "Findings", "Scan log"], &mut app.task_sub);
                ui.add_space(8.0);
                match app.task_sub {
                    1 => issues_view(app, ui, p, Some(i)),
                    2 => {
                        // only the rows in view are laid out, however long the log grows
                        let log = &app.tasks[i].log;
                        let row_h = ui.text_style_height(&egui::TextStyle::Body);
                        egui::ScrollArea::vertical().id_salt(("dash_task_log", task.id)).auto_shrink([false, false]).show_rows(ui, row_h, log.len(), |ui, rows| {
                            for line in &log[rows] {
                                ui.add(egui::Label::new(RichText::new(line).size(theme::FONT_UI).color(p.text)).truncate())
                                    .on_hover_text(line);
                            }
                        });
                    }
                    _ => {
                        let (depth, max_pages) = app
                            .scan_profiles
                            .get(app.active_scan_profile)
                            .map(|pr| (pr.depth, pr.max_pages))
                            .unwrap_or((app.settings.scan_depth, app.settings.scan_max_pages));
                        if let Some(sev) = scan_summary(ui, p, &task, depth, max_pages) {
                            app.report_filter.min_severity = sev;
                            app.task_sub = 1;
                            app.finding_sel = 0;
                        }
                    }
                }
            }
        }
    });
}

fn task_card(app: &mut App, ui: &mut Ui, p: &Palette, i: usize) -> bool {
    let sel = app.task_sel == i;
    let mut toggle_rect = None;
    let mut remove_rect = None;
    let mut remove_clicked = false;
    let fill = if sel { p.selection } else { p.deep };
    let border = if sel { p.accent } else { p.border_subtle };
    let inner = egui::Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0_f32, border))
        .corner_radius(egui::CornerRadius::same(p.corner))
        .inner_margin(egui::Margin { left: 10, right: 8, top: 7, bottom: 7 })
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            let t = &mut app.tasks[i];
            let title_col = if sel { p.selection_text } else { p.strong };
            let sub_col = if sel { p.selection_text } else { p.disabled };
            let dot_col = match t.kind {
                TaskKind::LiveCrawl => {
                    if t.capturing {
                        p.success
                    } else {
                        p.disabled
                    }
                }
                TaskKind::Scan { .. } => {
                    let stopping = t.stop.as_ref().is_some_and(|s| s.load(std::sync::atomic::Ordering::SeqCst));
                    let paused = t.is_paused();
                    match (t.running, stopping, paused) {
                        (true, false, false) => p.success,
                        (true, _, _) => p.medium,
                        (false, _, _) => p.disabled,
                    }
                }
            };
            let can_remove = matches!(t.kind, TaskKind::Scan { .. }) && !t.running;
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 5.0;
                let (dot_r, _) = ui.allocate_exact_size(egui::vec2(8.0, 14.0), egui::Sense::hover());
                ui.painter().circle_filled(dot_r.center(), 3.2, dot_col);
                if can_remove {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let rm_btn = theme::compact_button(ui, p, "×", true)
                            .on_hover_text("Remove finished task");
                        remove_rect = Some(rm_btn.rect);
                        if rm_btn.clicked() {
                            remove_clicked = true;
                        }
                        ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                            ui.add(egui::Label::new(bold(format!("{}. {}", i + 1, t.title()), theme::FONT_UI).color(title_col)).wrap());
                        });
                    });
                } else {
                    ui.add(egui::Label::new(bold(format!("{}. {}", i + 1, t.title()), theme::FONT_UI).color(title_col)).wrap());
                }
            });
            ui.add_space(3.0);
            match t.kind {
                TaskKind::LiveCrawl => {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Capturing").size(theme::FONT_CAPTION).color(sub_col));
                        toggle_rect = Some(theme::toggle_labeled(ui, &mut t.capturing, "Capturing").rect);
                    });
                }
                TaskKind::Scan { .. } => {
                    let stopping = t.stop.as_ref().is_some_and(|s| s.load(std::sync::atomic::Ordering::SeqCst));
                    let paused = t.is_paused();
                    let status = match (t.running, stopping, paused) {
                        (true, true, _) => format!("Stopping · {} req", t.requests),
                        (true, false, true) => format!("Paused · {} req", t.requests),
                        (true, false, false) => format!("Running · {} req", t.requests),
                        _ => format!("Finished · {} req", t.requests),
                    };
                    ui.label(RichText::new(status).size(theme::FONT_CAPTION).color(sub_col));
                    ui.add_space(2.0);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        for (short, s) in [("H", Severity::High), ("M", Severity::Medium), ("L", Severity::Low), ("I", Severity::Info)] {
                            let n = t.findings.iter().filter(|f| f.severity == s).count();
                            ui.label(RichText::new(format!("{short}:{n}")).size(theme::FONT_CAPTION).monospace().color(sev_color(p, s)))
                                .on_hover_text(format!("{}: {n}", s.label()));
                        }
                    });
                }
            }
        });
    let card_rect = inner.response.rect;
    if sel {
        let bar = egui::Rect::from_min_max(
            egui::pos2(card_rect.left(), card_rect.top() + 3.0),
            egui::pos2(card_rect.left() + 3.0, card_rect.bottom() - 3.0),
        );
        ui.painter().rect_filled(bar, 0.0, p.accent);
    } else if ui.rect_contains_pointer(card_rect) {
        ui.painter().rect_stroke(
            card_rect,
            egui::CornerRadius::same(p.corner),
            Stroke::new(1.0_f32, p.border_focus),
            egui::StrokeKind::Inside,
        );
    }
    let click_pos = ui.input(|inp| {
        if inp.pointer.primary_clicked() {
            inp.pointer.interact_pos()
        } else {
            None
        }
    });
    let clicked_card = !remove_clicked
        && click_pos.is_some_and(|pos| {
            ui.ctx().layer_id_at(pos) == Some(ui.layer_id())
                && card_rect.contains(pos)
                && !toggle_rect.is_some_and(|r| r.contains(pos))
                && !remove_rect.is_some_and(|r| r.contains(pos))
        });
    if clicked_card {
        app.task_sel = i;
        app.task_sub = 0;
        app.finding_sel = 0;
    }
    remove_clicked
}

fn kpi_tile(ui: &mut Ui, p: &Palette, label: &str, value: &str, value_color: Color32) {
    egui::Frame::new()
        .fill(p.deep)
        .stroke(Stroke::new(1.0_f32, p.border_subtle))
        .corner_radius(egui::CornerRadius::same(p.corner))
        .inner_margin(egui::Margin { left: 10, right: 12, top: 6, bottom: 6 })
        .show(ui, |ui| {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.label(RichText::new(label).size(theme::FONT_CAPTION).color(p.disabled));
                ui.label(bold(value, theme::FONT_TITLE).color(value_color));
            });
        });
}

/// Width of the task details card on the right of a task.
const DETAILS_W: f32 = 224.0;

/// The task's details card: a side panel with its own fill and a subtle divider on its left edge,
/// holding sections of label/value pairs.
fn details_card(ui: &mut Ui, p: &Palette, id: &str, sections: &[(&str, Vec<(&str, String)>)], extra: impl FnOnce(&mut Ui)) {
    let w = DETAILS_W.min((ui.available_width() * 0.34).max(140.0));
    egui::SidePanel::right(id.to_owned()).resizable(false).exact_width(w)
        .frame(
            egui::Frame::new()
                .fill(p.deep)
                .stroke(Stroke::new(1.0_f32, p.border_subtle))
                .corner_radius(egui::CornerRadius::same(p.corner))
                .inner_margin(egui::Margin::same(10)),
        )
        .show_separator_line(false)
        .show_inside(ui, |ui| {
            egui::ScrollArea::vertical().id_salt((id, "scroll")).auto_shrink([false, false]).show(ui, |ui| {
                for (n, (title, rows)) in sections.iter().enumerate() {
                    if n > 0 {
                        ui.add_space(8.0);
                        ui.separator();
                        ui.add_space(6.0);
                    }
                    ui.label(bold(*title, theme::FONT_UI).color(p.strong));
                    ui.add_space(6.0);
                    for (k, v) in rows {
                        // label above value: long values wrap within the card
                        ui.label(RichText::new(*k).size(theme::FONT_CAPTION).color(p.disabled));
                        ui.add(egui::Label::new(RichText::new(v).size(theme::FONT_UI).color(p.text)).wrap());
                        ui.add_space(5.0);
                    }
                }
                extra(ui);
            });
        });
}

fn live_task(app: &mut App, ui: &mut Ui, p: &Palette, task: &Task, items: &[std::sync::Arc<crate::http::EntryRow>]) {
    ui.add_space(6.0);
    let mut open_browser = false;
    let mut picked: Option<&crate::http::EntryRow> = None;
    let mut menu_pick: Option<(std::sync::Arc<crate::http::EntryRow>, String, crate::ui_proxy::RowAction)> = None;
    let added = items.iter().map(|e| (e.host.clone(), e.path.clone())).collect::<std::collections::HashSet<_>>().len();
    if !items.is_empty() {
        details_card(ui, p, "live_task_details", &[
            ("Task configuration", vec![
                ("Task type", "Live passive crawl".to_string()),
                ("Scope", "Proxy (all traffic)".to_string()),
                ("Configuration", "Add links. Add item itself, same domain and URLs in suite scope.".to_string()),
                ("Capturing", if task.capturing { "On" } else { "Off" }.to_string()),
            ]),
            ("Task progress", vec![
                ("Site map items added", added.to_string()),
                ("Responses processed", items.len().to_string()),
            ]),
        ], |_| {});
    }
    egui::CentralPanel::default().frame(egui::Frame::new().inner_margin(egui::Margin { right: 10, ..Default::default() })).show_inside(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            kpi_tile(ui, p, "Endpoints", &added.to_string(), p.strong);
            kpi_tile(ui, p, "Responses", &items.len().to_string(), p.strong);
            kpi_tile(
                ui,
                p,
                "Capture",
                if task.capturing { "Active" } else { "Paused" },
                if task.capturing { p.success } else { p.disabled },
            );
        });
        ui.add_space(8.0);
        ui.label(bold("Items added to site map", theme::FONT_UI).color(p.strong));
        ui.add_space(4.0);
        // the table fills whatever space the panel has
        const COLS: [(f32, f32); 5] = [(130.0, 0.25), (64.0, 0.0), (160.0, 0.45), (120.0, 0.0), (110.0, 0.3)];
        let h = ui.available_height().max(120.0);
        theme::fitted_table(ui, p, "live_items_table", h, &COLS, |ui, w| {
            theme::table_header(ui, p, &[("Host", w[0]), ("Method", w[1]), ("URL", w[2]), ("Status code", w[3]), ("MIME type", w[4])]);
            if items.is_empty() {
                let (_, open) = theme::empty_state(ui, p, EmptyIcon::SiteMap, "No items to show", "Pages you visit in the proxy browser will display here.", Some("Open browser"));
                open_browser = open;
            } else {
                egui::ScrollArea::vertical().id_salt("live_items").auto_shrink([false, false]).show_rows(ui, theme::ROW_HEIGHT, items.len(), |ui, range| {
                    for i in range {
                        let e = &items[i];
                        let cells = [
                            (e.host.clone(), w[0], None),
                            (e.method.clone(), w[1], Some(crate::ui_core::method_color(p, &e.method))),
                            (e.path.clone(), w[2], None),
                            (e.status.clone(), w[3], Some(crate::ui_core::status_color(p, &e.status))),
                            (e.mime.clone(), w[4], Some(p.disabled)),
                        ];
                        let row = theme::table_row(ui, p, &cells, false, i % 2 == 1);
                        if row.clicked() {
                            picked = Some(e);
                        }
                        let prefix = actions::scope_prefix(e);
                        row.context_menu(|ui| {
                            if let Some(a) = crate::ui_proxy::scope_menu_pick_for(ui, app, e, &prefix, Tab::Dashboard) {
                                menu_pick = Some((e.clone(), prefix.clone(), a));
                            }
                        });
                    }
                });
            }
        });
    });
    if open_browser {
        crate::ui_proxy::open_browser(app);
    }
    if let Some((e, prefix, action)) = menu_pick {
        crate::ui_proxy::scope_menu_apply(app, &e, &prefix, action);
    }
    if let Some(e) = picked {
        // show the item in Target > Site map: its host/path selected in the tree, its request below
        app.tab = Tab::Target;
        app.target_sub = 0;
        let url = actions::entry_url(e);
        app.target_selected_node = Some(crate::target::node_url_for(&url));
        app.target_selected_history_id = Some(e.id);
        app.history_sel = Some(e.id);
    }
}

fn scan_summary(ui: &mut Ui, p: &Palette, task: &Task, depth: usize, max_pages: usize) -> Option<Severity> {
    let (kind, config) = match task.kind {
        TaskKind::Scan { crawl: true } => (
            "Crawl and audit",
            format!("Link depth {depth}, up to {max_pages} locations, {} minutes", rules::CRAWL_MAX_TIME_MIN),
        ),
        _ => ("Audit", "Audit only (no crawl)".to_string()),
    };
    let stopping = task.stop.as_ref().is_some_and(|s| s.load(std::sync::atomic::Ordering::SeqCst));
    let paused = task.is_paused();
    let state = match (task.running, stopping, paused) {
        (true, true, _) => "Stopping…",
        (true, false, true) => "Paused",
        (true, false, false) => "Running",
        (false, _, _) => "Finished",
    };
    let state_col = match (task.running, stopping, paused) {
        (true, false, false) => p.success,
        (true, _, _) => p.medium,
        (false, _, _) => p.strong,
    };
    let high_n = task.findings.iter().filter(|f| f.severity == Severity::High).count();
    let mut clicked_sev: Option<Severity> = None;
    details_card(ui, p, "scan_task_details", &[
        ("Task configuration", vec![("Task type", kind.to_string()), ("Scope", task.url.clone()), ("Configuration", config)]),
        ("Task progress", vec![("Status", state.to_string()), ("Requests made", task.requests.to_string()), ("Findings", task.findings.len().to_string())]),
    ], |ui| { if task.running && !paused { ui.spinner(); } });
    egui::CentralPanel::default().frame(egui::Frame::new().inner_margin(egui::Margin { right: 10, ..Default::default() })).show_inside(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            kpi_tile(ui, p, "Requests", &task.requests.to_string(), p.strong);
            kpi_tile(ui, p, "Findings", &task.findings.len().to_string(), p.strong);
            kpi_tile(ui, p, "High severity", &high_n.to_string(), if high_n > 0 { p.high } else { p.disabled });
            kpi_tile(ui, p, "Status", state, state_col);
        });
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            ui.label(bold("Findings by severity", theme::FONT_UI).color(p.strong));
            ui.label(RichText::new("Click a bar to filter Findings").size(theme::FONT_CAPTION).color(p.disabled));
        });
        ui.add_space(6.0);
        let max = task.findings.len().max(1) as f32;
        egui::Grid::new("scan_sev_bars").num_columns(3).spacing([10.0, 6.0]).show(ui, |ui| {
            for s in [Severity::High, Severity::Medium, Severity::Low, Severity::Info] {
                let n = task.findings.iter().filter(|f| f.severity == s).count();
                let lbl = ui
                    .add(egui::Label::new(RichText::new(s.label()).color(p.text)).sense(egui::Sense::click()))
                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                    .on_hover_text(format!("Filter Findings to {} and above", s.label()));
                let bar_w = (ui.available_width() - 56.0).clamp(40.0, 360.0);
                let (r, bar_resp) = ui.allocate_exact_size(egui::vec2(bar_w, 12.0), egui::Sense::click());
                let bar_resp = bar_resp
                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                    .on_hover_text(format!("{}: {n} — click to view in Findings", s.label()));
                let hovered = bar_resp.hovered() || lbl.hovered();
                ui.painter().rect_filled(r, egui::CornerRadius::same(p.corner), if hovered { p.hover } else { p.deep });
                let w = r.width() * (n as f32 / max);
                if w > 0.0 {
                    ui.painter().rect_filled(egui::Rect::from_min_size(r.min, egui::vec2(w, r.height())), egui::CornerRadius::same(p.corner), sev_color(p, s));
                }
                if hovered {
                    ui.painter().rect_stroke(r, egui::CornerRadius::same(p.corner), Stroke::new(1.0_f32, sev_color(p, s)), egui::StrokeKind::Inside);
                }
                ui.label(RichText::new(n.to_string()).monospace().color(p.text));
                if bar_resp.clicked() || lbl.clicked() {
                    clicked_sev = Some(s);
                }
                ui.end_row();
            }
        });
    });
    clicked_sev
}

fn issue_row_cells(p: &Palette, f: &Finding, w: &[f32]) -> [(String, f32, Option<Color32>); 4] {
    [
        (f.name.clone(), w[0], None),
        (f.point.clone(), w[1], None),
        (format!("{}{}", f.host, f.path), w[2], None),
        (f.severity.label().into(), w[3], Some(sev_color(p, f.severity))),
    ]
}

/// Where an issue in the listing came from: a scan task, or the Automation tab's imports.
/// Kept with the issue so the false-positive switch writes back to the right place.
#[derive(Clone, Copy, PartialEq, Eq)]
enum IssueHome {
    /// A scan task, by its place in `app.tasks`.
    Task(usize),
    /// Reported by a program, in `app.findings`.
    Imported,
}

/// Issue list + detail. `task` = one scan task, or None for every issue in the project
/// ("All issues"), which includes the ones a program reported through the Automation tab.
pub(crate) fn issues_view(app: &mut App, ui: &mut Ui, p: &Palette, task: Option<usize>) {
    let mut list: Vec<(IssueHome, usize, Finding)> = Vec::new();
    for (ti, t) in app.tasks.iter().enumerate() {
        if task.is_some_and(|x| x != ti) { continue; }
        for (fi, f) in t.findings.iter().enumerate() {
            list.push((IssueHome::Task(ti), fi, f.clone()));
        }
    }
    // an imported issue belongs to no scan task, so it shows in "All issues" and nowhere else
    if task.is_none() {
        for (fi, f) in app.findings.iter().enumerate() {
            list.push((IssueHome::Imported, fi, f.clone()));
        }
    }
    let total_count = list.len();
    let matched_count = list.iter().filter(|x| app.report_filter.matches(&x.2)).count();
    // Keep false positives visible in the table unless an explicit status filter excludes them,
    // so triaging a finding as false positive never hides it before the analyst can undo it;
    // `matched_count` and exports still follow `report_filter.include_false_positives`.
    let table_filter = crate::export::ReportFilter {
        include_false_positives: true,
        ..app.report_filter.clone()
    };
    let filtered: Vec<(IssueHome, usize, Finding)> = list.iter().filter(|x| table_filter.matches(&x.2)).cloned().collect();
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        if theme::plain_button(ui, p, "Import…", true)
            .on_hover_text("Import findings from a SARIF 2.1.0, ForgeJSON, or Nuclei JSONL file")
            .clicked()
        {
            if let Some(path) = rfd::FileDialog::new()
                .set_title("Import findings")
                .add_filter("Findings (SARIF, JSON, JSONL)", &["sarif", "json", "jsonl", "ndjson"])
                .pick_file()
            {
                app.report_msg = import_findings_from_path(app, &path);
            }
        }
        theme::chrome_divider(ui, p);
        ui.label(RichText::new("Export:").size(theme::FONT_CAPTION).color(p.disabled));
        for fmt in [
            crate::export::ReportFormat::Html,
            crate::export::ReportFormat::Markdown,
            crate::export::ReportFormat::Sarif,
            crate::export::ReportFormat::Json,
            crate::export::ReportFormat::Xml,
        ] {
            let label = fmt.label();
            if theme::plain_button(ui, p, label, matched_count > 0)
                .on_hover_text(format!("Export {matched_count} matching finding(s) as {label}"))
                .clicked()
            {
                let findings: Vec<Finding> = list.iter().map(|x| x.2.clone()).collect();
                let meta = report_meta_for(app, task);
                if let Some(msg) = export_report(&findings, fmt, &app.report_filter, &meta) {
                    app.report_msg = msg;
                }
            }
        }
        theme::chrome_divider(ui, p);
        ui.label(RichText::new("Min severity:").size(theme::FONT_CAPTION).color(p.disabled));
        egui::ComboBox::from_id_salt(("rep_min_sev", task))
            .width(92.0)
            .selected_text(app.report_filter.min_severity.label())
            .show_ui(ui, |ui| {
                for sev in [Severity::Info, Severity::Low, Severity::Medium, Severity::High] {
                    ui.selectable_value(&mut app.report_filter.min_severity, sev, sev.label());
                }
            });
        ui.label(RichText::new("Min confidence:").size(theme::FONT_CAPTION).color(p.disabled));
        egui::ComboBox::from_id_salt(("rep_min_conf", task))
            .width(104.0)
            .selected_text(app.report_filter.min_confidence.label())
            .show_ui(ui, |ui| {
            for conf in [
                crate::scan::Confidence::Tentative,
                crate::scan::Confidence::Firm,
                crate::scan::Confidence::Certain,
            ] {
                    ui.selectable_value(&mut app.report_filter.min_confidence, conf, conf.label());
                }
            });
        let status_label = match app.report_filter.statuses.as_slice() {
            [] => "All statuses",
            [one] => one.label(),
            _ => "Custom",
        };
        egui::ComboBox::from_id_salt(("rep_status", task))
            .width(126.0)
            .selected_text(status_label)
            .show_ui(ui, |ui| {
                if ui.selectable_label(app.report_filter.statuses.is_empty(), "All statuses").clicked() {
                    app.report_filter.statuses.clear();
                }
                for st in crate::scan::FindingStatus::ALL {
                    let selected = app.report_filter.statuses == [st];
                    if ui.selectable_label(selected, st.label()).clicked() {
                        app.report_filter.statuses = vec![st];
                        if st == crate::scan::FindingStatus::FalsePositive {
                            app.report_filter.include_false_positives = true;
                        }
                    }
                }
            });
        ui.checkbox(&mut app.report_filter.include_false_positives, "Include FP")
            .on_hover_text("Include findings marked as False positive");
        ui.label(
            RichText::new(format!("({matched_count}/{total_count})"))
                .size(theme::FONT_CAPTION)
                .color(p.disabled),
        );
    });
    if !app.report_msg.is_empty() {
        ui.horizontal(|ui| {
            ui.add(egui::Label::new(RichText::new(&app.report_msg).size(theme::FONT_CAPTION).color(p.disabled)).wrap());
            if theme::compact_button(ui, p, "×", true).on_hover_text("Dismiss").clicked() {
                app.report_msg.clear();
            }
        });
    }
    ui.add_space(6.0);
    if list.is_empty() {
        let _ = theme::empty_state(ui, p, EmptyIcon::SiteMap, "No findings yet", "Findings from scans and external tools will display here.", None);
        return;
    }
    if filtered.is_empty() {
        let (_, reset) = theme::empty_state(
            ui,
            p,
            EmptyIcon::SiteMap,
            "No matching findings",
            &format!("All {total_count} finding(s) are hidden by the active severity, confidence, or status filter."),
            Some("Reset filters"),
        );
        if reset {
            app.report_filter = crate::export::ReportFilter::default();
        }
        return;
    }
    let mut sel = app.finding_sel.min(filtered.len() - 1);
    let mut scroll_to_idx: Option<usize> = None;
    let in_drawer = task.is_none();
    let allow_nav = !app.has_modal_or_overlay() && (!in_drawer || ui.rect_contains_pointer(ui.max_rect()));
    if allow_nav {
        if let Some(next_idx) = theme::table_arrow_nav(ui, filtered.len(), Some(sel)) {
            app.finding_sel = next_idx;
            sel = next_idx;
            scroll_to_idx = Some(next_idx);
        }
    }
    let table_h = ui.available_height().max(120.0);
    const ISSUE_COLS: [(f32, f32); 4] = [(135.0, 0.40), (100.0, 0.28), (100.0, 0.32), (96.0, 0.0)];
    theme::columns(ui, 2, |cols| {
        theme::fitted_table(&mut cols[0], p, ("issues_tbl", task), table_h, &ISSUE_COLS, |ui, w| {
            theme::table_header(ui, p, &[("Finding", w[0]), ("Point", w[1]), ("Host", w[2]), ("Severity", w[3])]);
            egui::ScrollArea::vertical().id_salt(("issues", task)).auto_shrink([false, false]).show_rows(ui, theme::ROW_HEIGHT, filtered.len(), |ui, range| {
                if let Some(idx) = scroll_to_idx {
                    theme::scroll_row_into_view(ui, idx);
                }
                for k in range {
                    let (_, _, f) = &filtered[k];
                    let cells = issue_row_cells(p, f, w);
                    let r = theme::table_row(ui, p, &cells, k == sel, k % 2 == 1);
                    if !f.point.is_empty() {
                        r.clone().on_hover_text(format!("{} — {} ({}{})", f.name, f.point, f.host, f.path));
                    }
                    if r.clicked() { app.finding_sel = k; }
                }
            });
        });
        let (home, fi, f) = filtered[sel].clone();
        let home_key = match home { IssueHome::Task(ti) => (0u8, ti), IssueHome::Imported => (1u8, 0) };
        egui::ScrollArea::vertical().id_salt(("issue_detail", task)).auto_shrink([false, false]).show(&mut cols[1], |ui| {
            ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                ui.label(bold(&f.name, theme::FONT_TITLE).color(p.strong));
                ui.horizontal(|ui| {
                    theme::status_badge(ui, p, f.severity.label(), sev_color(p, f.severity));
                    ui.label(RichText::new(format!("Confidence: {}", f.confidence.label())).color(p.text));
                });
                ui.label(RichText::new(format!("{}{}", f.host, f.path)).monospace().color(p.disabled));
                if !f.point.is_empty() {
                    ui.label(RichText::new(format!("Insertion point: {}", f.point)).size(theme::FONT_CAPTION).color(p.text));
                }
                match crate::issue_defs::cwe_url(f.cwe) {
                    Some(url) => { ui.hyperlink_to(RichText::new(crate::cwe_catalog::title(f.cwe)).size(theme::FONT_CAPTION), url); }
                    None => { ui.label(RichText::new(crate::scan::cwe_label(f.cwe)).size(theme::FONT_CAPTION).color(p.disabled)); }
                }
                let st = crate::issue_defs::standards(f.cwe, f.severity);
                ui.label(
                    RichText::new(format!("CVSS 3.1: {:.1} · {} · ASVS {} · {}", st.cvss_score, st.owasp_top10, st.asvs, st.root_cause))
                        .size(theme::FONT_CAPTION)
                        .color(p.disabled),
                )
                .on_hover_text(st.cvss_vector);
                ui.add_space(8.0);
                let fp = f.severity == Severity::FalsePositive;
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    if theme::plain_button(ui, p, if fp { "Undo false positive" } else { "Mark as false positive" }, true).clicked() {
                        let restored = f.severity_override.unwrap_or_else(|| crate::issue_defs::typical_severity(f.cwe, &f.name));
                        let next = if fp { restored } else { Severity::FalsePositive };
                        let slot = match home {
                            IssueHome::Task(ti) => app.tasks.get_mut(ti).and_then(|t| t.findings.get_mut(fi)),
                            IssueHome::Imported => app.findings.get_mut(fi),
                        };
                        if let Some(found) = slot {
                            found.severity = next;
                            found.status = if fp { crate::scan::FindingStatus::New } else { crate::scan::FindingStatus::FalsePositive };
                        }
                    }
                    let mut st = f.status;
                    egui::ComboBox::from_id_salt(("issue_status", task, home_key, fi))
                        .selected_text(format!("Status: {}", st.label()))
                        .width(176.0)
                        .show_ui(ui, |ui| {
                            for opt in crate::scan::FindingStatus::ALL {
                                ui.selectable_value(&mut st, opt, opt.label());
                            }
                        });
                    if st != f.status {
                        let restored = f.severity_override.unwrap_or_else(|| crate::issue_defs::typical_severity(f.cwe, &f.name));
                        let slot = match home {
                            IssueHome::Task(ti) => app.tasks.get_mut(ti).and_then(|t| t.findings.get_mut(fi)),
                            IssueHome::Imported => app.findings.get_mut(fi),
                        };
                        if let Some(found) = slot {
                            found.status = st;
                            if st == crate::scan::FindingStatus::FalsePositive {
                                found.severity = Severity::FalsePositive;
                            } else if found.severity == Severity::FalsePositive {
                                found.severity = restored;
                            }
                        }
                    }
                    let mut sev_ov = f.severity_override;
                    let sev_label = match sev_ov {
                        Some(s) => format!("Override: {}", s.label()),
                        None => "Override: Default".into(),
                    };
                    egui::ComboBox::from_id_salt(("issue_sev_ov", task, home_key, fi))
                        .selected_text(sev_label)
                        .width(156.0)
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut sev_ov, None, "Default");
                            for s in [Severity::High, Severity::Medium, Severity::Low, Severity::Info] {
                                ui.selectable_value(&mut sev_ov, Some(s), s.label());
                            }
                        });
                    if sev_ov != f.severity_override {
                        let slot = match home {
                            IssueHome::Task(ti) => app.tasks.get_mut(ti).and_then(|t| t.findings.get_mut(fi)),
                            IssueHome::Imported => app.findings.get_mut(fi),
                        };
                        if let Some(found) = slot {
                            found.severity_override = sev_ov;
                            if found.status != crate::scan::FindingStatus::FalsePositive {
                                found.severity = sev_ov.unwrap_or_else(|| crate::issue_defs::typical_severity(found.cwe, &found.name));
                            }
                        }
                    }
                });
                let mut notes = f.notes.clone();
                ui.add_space(4.0);
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut notes)
                            .id_salt(("issue_notes", task, home_key, fi))
                            .desired_width(f32::INFINITY)
                            .hint_text("Analyst notes…"),
                    )
                    .changed()
                {
                    let slot = match home {
                        IssueHome::Task(ti) => app.tasks.get_mut(ti).and_then(|t| t.findings.get_mut(fi)),
                        IssueHome::Imported => app.findings.get_mut(fi),
                    };
                    if let Some(found) = slot {
                        found.notes = notes;
                    }
                }
                ui.add_space(4.0);
                ui.separator();
                ui.label(bold("Finding detail", theme::FONT_UI).color(p.strong));
                ui.add(egui::Label::new(RichText::new(&f.detail).color(p.text)).wrap());
                if let Some(w) = crate::cwe_catalog::lookup(f.cwe) {
                    ui.add_space(6.0);
                    ui.label(bold("Background", theme::FONT_UI).color(p.strong));
                    ui.add(egui::Label::new(RichText::new(&w.description).color(p.text)).wrap());
                }
                let remediation = if f.remediation.trim().is_empty() {
                    crate::cwe_catalog::remediation(f.cwe).unwrap_or_default()
                } else {
                    f.remediation.clone()
                };
                if !remediation.trim().is_empty() {
                    ui.add_space(6.0);
                    ui.label(bold("Remediation", theme::FONT_UI).color(p.strong));
                    ui.add(egui::Label::new(RichText::new(remediation).color(p.text)).wrap());
                }
                if !f.request.is_empty() || !f.response.is_empty() {
                    ui.add_space(6.0);
                    let search_id = egui::Id::new(("evidence_search", task, home_key, fi));
                    let mut ev_query: String = ui.ctx().data(|d| d.get_temp(search_id)).unwrap_or_default();
                    ui.horizontal(|ui| {
                        ui.label(bold("Evidence", theme::FONT_UI).color(p.strong));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if !ev_query.is_empty()
                                && theme::compact_button(ui, p, "×", true).on_hover_text("Clear search").clicked()
                            {
                                ev_query.clear();
                            }
                            ui.add(
                                egui::TextEdit::singleline(&mut ev_query)
                                    .id_salt(("evidence_search_input", task, home_key, fi))
                                    .desired_width(170.0)
                                    .hint_text("Search evidence…"),
                            );
                        });
                    });
                    ui.ctx().data_mut(|d| d.insert_temp(search_id, ev_query.clone()));
                    let mut send_req_to_repeater = false;
                    let mut copy_toast: Option<&'static str> = None;
                    for (heading, text, spans, is_req) in [
                        ("Request", f.request.as_str(), f.req_highlights.as_slice(), true),
                        ("Response", f.response.as_str(), f.resp_highlights.as_slice(), false),
                    ] {
                        if text.is_empty() {
                            continue;
                        }
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(heading).size(theme::FONT_CAPTION).color(p.disabled));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                if theme::compact_button(ui, p, "Copy", true)
                                    .on_hover_text(format!("Copy full {heading} to clipboard"))
                                    .clicked()
                                {
                                    ui.ctx().copy_text(text.to_owned());
                                    copy_toast = Some(heading);
                                }
                                if is_req
                                    && theme::compact_button(ui, p, "Send to Repeater", true)
                                        .on_hover_text("Open this evidence request in a new Repeater tab")
                                        .clicked()
                                {
                                    send_req_to_repeater = true;
                                }
                            });
                        });
                        let preview_end = text.floor_char_boundary(text.len().min(2048));
                        let snippet = &text[..preview_end];
                        let job = highlighted_evidence_job(snippet, spans, &ev_query, p);
                        theme::input_frame(p)
                            .inner_margin(egui::Margin::same(6))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.add(egui::Label::new(job).wrap());
                                if text.len() > preview_end {
                                    ui.add_space(4.0);
                                    ui.label(
                                        RichText::new(format!("… (truncated at {} of {} bytes)", preview_end, text.len()))
                                            .size(theme::FONT_CAPTION)
                                            .color(p.disabled),
                                    );
                                }
                            });
                        ui.add_space(4.0);
                    }
                    if let Some(heading) = copy_toast {
                        app.toast(theme::NoticeKind::Success, format!("Copied evidence {} to clipboard", heading.to_ascii_lowercase()));
                    }
                    if send_req_to_repeater {
                        let method = f
                            .request
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().next())
                            .filter(|m| !m.is_empty())
                            .unwrap_or("GET");
                        let url = if f.host.starts_with("http://") || f.host.starts_with("https://") {
                            format!("{}{}", f.host, f.path)
                        } else {
                            let scheme = match home {
                                IssueHome::Task(ti) => app
                                    .tasks
                                    .get(ti)
                                    .filter(|t| t.url.starts_with("http://"))
                                    .map(|_| "http")
                                    .unwrap_or("https"),
                                IssueHome::Imported => "https",
                            };
                            format!("{scheme}://{}{}", f.host, f.path)
                        };
                        actions::send_to_repeater(app, method, &url, &f.request);
                    }
                }
            });
        });
    });
}

/// Build an egui `LayoutJob` for an evidence snippet, highlighting matched byte spans with the
/// palette's `find_current` background token and optional case-insensitive search hits with `find_match`.
fn highlighted_evidence_job(
    text: &str,
    spans: &[(usize, usize)],
    query: &str,
    p: &Palette,
) -> egui::text::LayoutJob {
    let mut job = egui::text::LayoutJob::default();
    let base = egui::TextFormat {
        font_id: egui::FontId::monospace(theme::FONT_CAPTION),
        color: p.text,
        ..Default::default()
    };
    let hi = egui::TextFormat {
        font_id: egui::FontId::monospace(theme::FONT_CAPTION),
        color: p.strong,
        background: p.find_current,
        ..Default::default()
    };
    let search_hi = egui::TextFormat {
        font_id: egui::FontId::monospace(theme::FONT_CAPTION),
        color: p.strong,
        background: p.find_match,
        ..Default::default()
    };
    // (start, end, is_primary_evidence_span)
    let mut valid: Vec<(usize, usize, bool)> = spans
        .iter()
        .copied()
        .filter(|&(s, e)| s < e && e <= text.len() && text.is_char_boundary(s) && text.is_char_boundary(e))
        .map(|(s, e)| (s, e, true))
        .collect();
    let q = query.trim();
    if !q.is_empty() {
        let lower_text = text.to_ascii_lowercase();
        let lower_q = q.to_ascii_lowercase();
        if lower_text.len() == text.len() {
            let mut off = 0usize;
            while let Some(pos) = lower_text[off..].find(&lower_q) {
                let s = off + pos;
                let e = s + lower_q.len();
                if text.is_char_boundary(s) && text.is_char_boundary(e) {
                    valid.push((s, e, false));
                }
                off = e.max(s + 1);
            }
        }
    }
    valid.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.2.cmp(&a.2)));
    let mut cur = 0usize;
    for (s, e, primary) in valid {
        if s < cur {
            continue;
        }
        if s > cur {
            job.append(&text[cur..s], 0.0, base.clone());
        }
        job.append(&text[s..e], 0.0, if primary { hi.clone() } else { search_hi.clone() });
        cur = e;
    }
    if cur < text.len() {
        job.append(&text[cur..], 0.0, base);
    }
    job
}

/// Floating windows: "New scan".
pub fn windows(app: &mut App, ctx: &egui::Context, p: &Palette) {
    if app.show_new_scan {
        let mut open = true;
        let mut start = false;
        let err_id = egui::Id::new("new_scan_error");
        let err_msg: String = ctx.data(|d| d.get_temp(err_id)).unwrap_or_default();
        let dlg_w = theme::modal_width(ctx, 500.0);
        egui::Window::new(bold("New scan", theme::FONT_TITLE).color(p.strong))
            .id(egui::Id::new("new_scan_dialog"))
            .open(&mut open).collapsible(false).resizable(false).fixed_size(egui::vec2(dlg_w, 0.0))
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .show(ctx, |ui| {
                ui.label(bold("Scan type", theme::FONT_UI).color(p.strong));
                ui.radio_value(&mut app.new_scan_crawl, true, "Crawl and audit");
                ui.radio_value(&mut app.new_scan_crawl, false, "Audit only (no crawl)");
                if app.new_scan_crawl {
                    ui.add_space(4.0);
                    ui.checkbox(&mut app.new_scan_browser_crawl, "Browser crawl (headless Chromium / CDP)")
                        .on_hover_text("Render JS-heavy SPAs in headless Chromium over CDP to discover dynamic routes, capture XHR/fetch requests, sync cookies, and inspect runtime DOM sinks.");
                }
                if !app.scan_profiles.is_empty() {
                    ui.add_space(6.0);
                    app.active_scan_profile = app.active_scan_profile.min(app.scan_profiles.len() - 1);
                    let cur_name = app.scan_profiles[app.active_scan_profile].name.clone();
                    ui.horizontal(|ui| {
                        ui.label(bold("Profile:", theme::FONT_UI).color(p.strong));
                        egui::ComboBox::from_id_salt("new_scan_profile")
                            .selected_text(&cur_name)
                            .width(220.0)
                            .show_ui(ui, |ui| {
                                for (idx, prof) in app.scan_profiles.iter().enumerate() {
                                    ui.selectable_value(&mut app.active_scan_profile, idx, &prof.name);
                                }
                            });
                    });
                }
                ui.add_space(8.0);
                ui.label(bold("URLs to scan", theme::FONT_UI).color(p.strong));
                theme::input_frame(p).inner_margin(egui::Margin::same(4)).show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .id_salt("new_scan_urls_scroll")
                        .max_height(160.0)
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                            if ui
                                .add(
                                    egui::TextEdit::multiline(&mut app.new_scan_urls)
                                        .desired_rows(4)
                                        .desired_width(f32::INFINITY)
                                        .frame(false)
                                        .hint_text("https://example.com/ — one per line"),
                                )
                                .changed()
                            {
                                ui.ctx().data_mut(|d| d.remove::<String>(err_id));
                            }
                        });
                });
                if !err_msg.is_empty() {
                    ui.add_space(4.0);
                    ui.add(egui::Label::new(RichText::new(&err_msg).size(theme::FONT_CAPTION).color(p.error)).wrap());
                }
                ui.add_space(6.0);
                let (eff_intensity, eff_depth, eff_pages) = app
                    .scan_profiles
                    .get(app.active_scan_profile)
                    .map(|pr| (pr.intensity, pr.depth, pr.max_pages))
                    .unwrap_or((app.settings.scan_intensity, app.settings.scan_depth, app.settings.scan_max_pages));
                ui.add(egui::Label::new(RichText::new(format!(
                    "{} intensity · depth {} · max {} locations · {} min cap (Settings > Scanner). Only scan authorized targets.",
                    eff_intensity.label(), eff_depth, eff_pages, rules::CRAWL_MAX_TIME_MIN
                )).size(theme::FONT_CAPTION).color(p.disabled)).wrap());
                ui.add_space(10.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if theme::primary_button(ui, p, "OK").clicked() { start = true; }
                    if theme::plain_button(ui, p, "Cancel", true).clicked() {
                        app.show_new_scan = false;
                        ui.ctx().data_mut(|d| d.remove::<String>(err_id));
                    }
                });
            });
        if start {
            let urls: Vec<String> = app
                .new_scan_urls
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| {
                    let lower = l.to_ascii_lowercase();
                    lower.starts_with("http://") || lower.starts_with("https://")
                })
                .collect();
            if urls.is_empty() {
                ctx.data_mut(|d| d.insert_temp(err_id, "Enter at least one http:// or https:// URL.".to_string()));
            } else {
                let crawl = app.new_scan_crawl;
                for u in urls {
                    actions::start_scan(app, u, crawl);
                }
                ctx.data_mut(|d| d.remove::<String>(err_id));
                app.show_new_scan = false;
            }
        }
        if !open {
            app.show_new_scan = false;
            ctx.data_mut(|d| d.remove::<String>(err_id));
        }
    }
}

/// Build executive report metadata for the selected task or whole project.
fn report_meta_for(app: &App, task: Option<usize>) -> crate::export::ReportMeta {
    let target = task
        .and_then(|ti| app.tasks.get(ti))
        .map(|t| t.title())
        .unwrap_or_else(|| app.project_name.clone());
    let scope_summary = {
        let sc = app.proxy.scope.lock().unwrap_or_else(|e| e.into_inner());
        if sc.include.is_empty() {
            "Default (same-origin)".into()
        } else {
            sc.include
                .iter()
                .filter(|r| r.enabled)
                .map(|r| r.prefix.as_str())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(", ")
        }
    };
    crate::export::ReportMeta {
        title: if task.is_some() {
            format!("Scan report — {target}")
        } else {
            format!("{} — Findings report", app.project_name)
        },
        target,
        intensity: String::new(),
        scope_summary,
        generated_at: String::new(),
    }
}

/// The Dashboard's "Export report" buttons: write the filtered issues to `path` and return a
/// status message. The path's extension chooses the format.
#[cfg_attr(not(test), allow(dead_code))]
fn export_report_to(findings: &[Finding], path: &std::path::Path) -> String {
    export_report_to_with_options(
        findings,
        path,
        &crate::export::ReportFilter::all(),
        &crate::export::ReportMeta::default(),
    )
}

fn export_report_to_with_options(
    findings: &[Finding],
    path: &std::path::Path,
    filter: &crate::export::ReportFilter,
    meta: &crate::export::ReportMeta,
) -> String {
    match crate::export::write_report_with_options(findings, path, filter, meta) {
        Ok((_, n)) => format!("Saved {n} findings to {}", path.display()),
        Err(e) => format!("Couldn't save the report: {e}"),
    }
}

/// The Dashboard's "Export report" buttons: ask where the report goes, then write it there.
/// `None` when the dialog is dismissed, which leaves the status line as it was.
/// Import findings from raw file text (auto-detecting SARIF 2.1.0, ForgeJSON, or Nuclei JSONL),
/// merging via [`crate::actions::take_in_findings`] and returning the status message.
pub(crate) fn import_findings_from_text(app: &mut App, filename: &str, text: &str) -> String {
    let ctx = crate::tooling::ToolContext::default();
    match crate::tooling::parse_findings_auto(text, &ctx) {
        Ok((fmt, findings)) => {
            let total = findings.len();
            let added = crate::actions::take_in_findings(app, findings);
            let merged = total.saturating_sub(added);
            format!(
                "Imported {added} new finding(s) ({merged} merged) from {filename} ({})",
                fmt.label()
            )
        }
        Err(err) => format!("Couldn't import findings from {filename}: {err}"),
    }
}

/// Read up to [`crate::tooling::MAX_OUTPUT_READ`] bytes from `path` and import its findings.
pub(crate) fn import_findings_from_path(app: &mut App, path: &std::path::Path) -> String {
    use std::io::Read;
    let filename = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("findings");
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) => return format!("Couldn't read {filename}: {e}"),
    };
    let mut buf = Vec::new();
    if let Err(e) = file
        .take(crate::tooling::MAX_OUTPUT_READ as u64)
        .read_to_end(&mut buf)
    {
        return format!("Couldn't read {filename}: {e}");
    }
    let text = String::from_utf8_lossy(&buf);
    import_findings_from_text(app, filename, &text)
}

fn export_report(
    findings: &[Finding],
    fmt: crate::export::ReportFormat,
    filter: &crate::export::ReportFilter,
    meta: &crate::export::ReportMeta,
) -> Option<String> {
    let ext = fmt.extension();
    let path = rfd::FileDialog::new()
        .set_title("Save the findings report")
        .add_filter(fmt.label(), &[ext])
        .add_filter("All files", &["*"])
        .set_directory(crate::paths::documents_dir())
        .set_file_name(format!("forgeproxy-report.{ext}"))
        .save_file()?;
    Some(export_report_to_with_options(findings, &path, filter, meta))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dash_app() -> (egui::Context, App) {
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        let mut app = App::new(&cc, Some("/dev/null".into()), Some(Tab::Dashboard), false);
        app.force_exit = false;
        (ctx, app)
    }

    fn frame(ctx: &egui::Context, app: &mut App, events: Vec<egui::Event>) -> Option<egui::accesskit::TreeUpdate> {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1400.0, 800.0))),
            events,
            ..Default::default()
        };
        ctx.run(input, |ctx| crate::ui_core::frame(app, ctx)).platform_output.accesskit_update
    }

    fn click_at(ctx: &egui::Context, app: &mut App, at: egui::Pos2) {
        let button = |pressed| egui::Event::PointerButton { pos: at, button: egui::PointerButton::Primary, pressed, modifiers: Default::default() };
        frame(ctx, app, vec![egui::Event::PointerMoved(at), button(true)]);
        frame(ctx, app, vec![button(false)]);
        frame(ctx, app, vec![]);
    }

    fn find_rect(update: &Option<egui::accesskit::TreeUpdate>, label: &str, role: Option<egui::accesskit::Role>) -> egui::accesskit::Rect {
        let nodes = &update.as_ref().expect("accesskit output").nodes;
        nodes
            .iter()
            .find(|(_, n)| (n.label() == Some(label) || n.value() == Some(label)) && role.is_none_or(|r| n.role() == r))
            .and_then(|(_, n)| n.bounds())
            .unwrap_or_else(|| panic!("no widget labelled {label:?} with role {role:?}"))
    }

    fn center(r: egui::accesskit::Rect) -> egui::Pos2 {
        egui::pos2(((r.x0 + r.x1) / 2.0) as f32, ((r.y0 + r.y1) / 2.0) as f32)
    }

    #[test]
    fn capturing_toggle_flips_and_persists_state() {
        let (ctx, mut app) = dash_app();
        assert!(app.tasks[0].capturing, "Live crawl starts with capturing on");

        frame(&ctx, &mut app, vec![]);
        let update = frame(&ctx, &mut app, vec![]);
        let toggle_pos = center(find_rect(&update, "Capturing", Some(egui::accesskit::Role::CheckBox)));

        click_at(&ctx, &mut app, toggle_pos);
        assert!(!app.tasks[0].capturing, "Clicking toggle turns capturing off");

        click_at(&ctx, &mut app, toggle_pos);
        assert!(app.tasks[0].capturing, "Clicking toggle again turns capturing back on");
    }

    #[test]
    fn clicking_task_card_selects_task() {
        let (ctx, mut app) = dash_app();
        app.tasks.push(Task {
            id: crate::state::next_task_id(),
            stop: None,
            pause: None,
            kind: TaskKind::Scan { crawl: false },
            url: "http://example.com/".into(),
            capturing: false,
            running: false,
            requests: 3,
            findings: Vec::new(),
            log: Vec::new(),
        });
        assert_eq!(app.task_sel, 0);

        frame(&ctx, &mut app, vec![]);
        let update = frame(&ctx, &mut app, vec![]);
        let card2_pos = center(find_rect(&update, "2. Audit of example.com", None));

        click_at(&ctx, &mut app, card2_pos);
        assert_eq!(app.task_sel, 1, "Clicking second task card selects it");
    }

    #[test]
    fn new_scan_modal_url_input_defaults_to_empty() {
        let (ctx, mut app) = dash_app();
        assert!(app.new_scan_urls.is_empty(), "new_scan_urls starts empty");
        app.show_new_scan = true;
        frame(&ctx, &mut app, vec![]);
        assert!(app.new_scan_urls.is_empty(), "opening New scan keeps URL buffer empty");
    }

    /// The bounds of the first widget whose label begins with `prefix`. For the wrapped
    /// paragraphs, whose whole text is their label.
    fn find_rect_starting_with(update: &Option<egui::accesskit::TreeUpdate>, prefix: &str) -> egui::accesskit::Rect {
        let nodes = &update.as_ref().expect("accesskit output").nodes;
        nodes
            .iter()
            .filter(|(_, n)| n.role() != egui::accesskit::Role::TextRun)
            .filter(|(_, n)| n.label().or_else(|| n.value()).is_some_and(|l| l.starts_with(prefix)))
            .find_map(|(_, n)| n.bounds())
            .unwrap_or_else(|| panic!("no widget whose label starts with {prefix:?}"))
    }

    /// A finished audit holding one issue, with the Issues tab open on it. Its remediation
    /// runs long on purpose: the detail panel has to stay reachable to the end of it.
    fn issues_app() -> (egui::Context, App) {
        let (ctx, mut app) = dash_app();
        app.tasks.push(Task {
            id: crate::state::next_task_id(),
            stop: None,
            pause: None,
            kind: TaskKind::Scan { crawl: false },
            url: "http://127.0.0.1:8731/".into(),
            capturing: false,
            running: false,
            requests: 2,
            findings: vec![Finding {
                cwe: 548,
                name: "Directory listing".into(),
                severity: Severity::Info,
                confidence: crate::scan::Confidence::Firm,
                host: "127.0.0.1:8731".into(),
                path: "/".into(),
                detail: "The response looks like an automatic directory listing.".into(),
                remediation: "Restrict access to the directories this server publishes. ".repeat(40),
                ..Default::default()
            }],
            log: Vec::new(),
        });
        app.task_sel = 1;
        app.task_sub = 1;
        (ctx, app)
    }

    /// `theme::columns` hands out columns laid out top-down *justified*, so a widget added
    /// straight to one is stretched to the column's full width. The detail panel's button
    /// has to keep the width of its own label, and stay clear of the line above it.
    #[test]
    fn issue_detail_button_keeps_its_own_width_and_clears_the_line_above() {
        let (ctx, mut app) = issues_app();
        frame(&ctx, &mut app, vec![]);
        let update = frame(&ctx, &mut app, vec![]);

        let button = find_rect(&update, "Mark as false positive", Some(egui::accesskit::Role::Button));
        // the remediation runs long enough to wrap, so it measures how wide the panel is
        let paragraph = find_rect_starting_with(&update, "Restrict access to the directories");
        let panel_w = paragraph.x1 - paragraph.x0;
        let button_w = button.x1 - button.x0;
        assert!(
            button_w < panel_w / 2.0,
            "the button is {button_w:.0}px wide in a {panel_w:.0}px panel: it has been stretched across the whole detail panel instead of keeping the width of its label",
        );

        let cwe = find_rect(&update, &crate::cwe_catalog::title(548), None);
        let host = find_rect(&update, "127.0.0.1:8731/", None);
        for (what, above) in [("the CWE line", cwe), ("the host line", host)] {
            assert!(
                button.y0 >= above.y1,
                "the button's box (y {:.0}..{:.0}) runs into {what} (y {:.0}..{:.0})",
                button.y0, button.y1, above.y0, above.y1,
            );
        }
    }

    /// The action still acts: it sits two closures deep now, inside the scroll area.
    #[test]
    fn marking_an_issue_a_false_positive_writes_back_to_its_task() {
        let (ctx, mut app) = issues_app();
        frame(&ctx, &mut app, vec![]);
        let update = frame(&ctx, &mut app, vec![]);
        let button = center(find_rect(&update, "Mark as false positive", Some(egui::accesskit::Role::Button)));

        click_at(&ctx, &mut app, button);
        assert_eq!(app.tasks[1].findings[0].severity, Severity::FalsePositive, "the button marks the issue");

        let update = frame(&ctx, &mut app, vec![]);
        let undo = center(find_rect(&update, "Undo false positive", Some(egui::accesskit::Role::Button)));
        click_at(&ctx, &mut app, undo);
        assert_eq!(app.tasks[1].findings[0].severity, Severity::Info, "undoing restores the check's own severity");
    }

    /// MITRE's background and remediation text runs past the bottom of the panel, so the
    /// panel scrolls; without that the end of it cannot be read.
    #[test]
    fn issue_detail_scrolls_to_reach_text_past_the_bottom() {
        let (ctx, mut app) = issues_app();
        frame(&ctx, &mut app, vec![]);
        let update = frame(&ctx, &mut app, vec![]);
        let before = find_rect(&update, "Remediation", None);

        let at = center(before);
        let wheel = egui::Event::MouseWheel {
            unit: egui::MouseWheelUnit::Point,
            delta: egui::vec2(0.0, -200.0),
            modifiers: Default::default(),
        };
        frame(&ctx, &mut app, vec![egui::Event::PointerMoved(at), wheel]);
        let update = frame(&ctx, &mut app, vec![]);
        let after = find_rect(&update, "Remediation", None);

        assert!(
            after.y0 < before.y0 - 10.0,
            "the wheel moved the 'Remediation' heading from y {:.0} to y {:.0}: the detail panel does not scroll, so text past its bottom cannot be reached",
            before.y0, after.y0,
        );
    }

    /// A report is written where the operator chose, in the format that path asks for, and the
    /// message names the file so it can be found again.
    ///
    /// The export used to write one fixed name in the documents folder with no dialog at all,
    /// so exporting a second scan destroyed the first report without asking. Choosing the path
    /// is the fix; this is the half of it that can be tested without a native dialog.
    #[test]
    fn a_report_is_written_to_the_chosen_path_and_the_message_names_it() {
        let dir = std::env::temp_dir().join(format!("forgeproxy-report-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let findings = vec![
            crate::scan::Finding::new(crate::scan::REFLECTED_XSS, crate::scan::Confidence::Firm, "a.test", "/s", "reflected"),
            crate::scan::Finding::new(crate::scan::SQL_INJECTION, crate::scan::Confidence::Tentative, "a.test", "/i", "database error"),
        ];

        // two exports, two names: the second must not disturb the first
        let first = dir.join("audit-one.html");
        let msg = export_report_to(&findings, &first);
        assert!(msg.contains("2 findings"), "the message counts them: {msg}");
        assert!(msg.contains("audit-one.html"), "the message names the file: {msg}");
        let html = std::fs::read_to_string(&first).expect("the first report");
        assert!(html.starts_with("<!doctype html"), "the path's extension chose HTML: {}", &html[..40.min(html.len())]);

        let second = dir.join("audit-two.xml");
        let msg = export_report_to(&findings, &second);
        assert!(msg.contains("audit-two.xml"), "{msg}");
        let xml = std::fs::read_to_string(&second).expect("the second report");
        assert!(xml.starts_with("<?xml"), "the path's extension chose XML: {xml}");
        assert!(std::fs::read_to_string(&first).unwrap().starts_with("<!doctype html"), "the first report is still there");

        // a path that cannot be written is reported rather than lost
        let refused = export_report_to(&findings, std::path::Path::new("/"));
        assert!(refused.to_lowercase().contains("couldn't"), "a failure says so: {refused}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn evidence_job_highlights_primary_and_search_spans() {
        let p = &theme::DARK_WORKSTATION;
        let text = "GET /search?q=alpha HTTP/1.1\r\nHost: example.test\r\n\r\nalpha";
        let job = highlighted_evidence_job(text, &[(14, 19)], "ALPHA", p);
        assert_eq!(job.text, text);
        assert!(job.sections.iter().any(|s| s.format.background == p.find_current));
        assert!(job.sections.iter().any(|s| s.format.background == p.find_match));
    }

    #[test]
    fn clicking_severity_bar_filters_and_opens_issues() {
        let (ctx, mut app) = issues_app();
        app.task_sub = 0; // Summary
        frame(&ctx, &mut app, vec![]);
        let update = frame(&ctx, &mut app, vec![]);
        let high_pos = center(find_rect(&update, "High", None));
        click_at(&ctx, &mut app, high_pos);
        assert_eq!(app.task_sub, 1, "clicking severity label switches to Issues");
        assert_eq!(app.report_filter.min_severity, Severity::High);
    }

    #[test]
    fn audit_only_summary_omits_crawler_limits() {
        let (ctx, mut app) = issues_app();
        app.task_sub = 0; // Summary
        frame(&ctx, &mut app, vec![]);
        let update = frame(&ctx, &mut app, vec![]);
        let labels: Vec<String> = update
            .as_ref()
            .expect("accesskit output")
            .nodes
            .iter()
            .filter_map(|(_, n)| n.label().or_else(|| n.value()).map(str::to_string))
            .collect();
        assert!(
            !labels.iter().any(|l| l.contains("Link depth") || l.contains("locations")),
            "audit-only summary should not display crawler limits: {labels:?}"
        );
        assert!(
            labels.iter().any(|l| l == "Audit only (no crawl)"),
            "audit-only summary should display 'Audit only (no crawl)': {labels:?}"
        );

        app.tasks[1].kind = TaskKind::Scan { crawl: true };
        frame(&ctx, &mut app, vec![]);
        let crawl_update = frame(&ctx, &mut app, vec![]);
        let crawl_labels: Vec<String> = crawl_update
            .as_ref()
            .expect("accesskit output")
            .nodes
            .iter()
            .filter_map(|(_, n)| n.label().or_else(|| n.value()).map(str::to_string))
            .collect();
        assert!(
            crawl_labels.iter().any(|l| l.contains("Link depth") && l.contains("locations")),
            "crawl-and-audit summary should still display crawler limits: {crawl_labels:?}"
        );
    }

    #[test]
    fn issues_view_distinguishes_findings_by_insertion_point() {
        let (ctx, mut app) = dash_app();
        let make = |point: &str| Finding {
            cwe: 20,
            name: "Input returned in response (reflected)".into(),
            severity: Severity::Info,
            confidence: crate::scan::Confidence::Certain,
            host: "127.0.0.1:3001".into(),
            path: "/rest/user/login".into(),
            point: point.into(),
            detail: format!("A value sent in the {point} came back unchanged."),
            ..Default::default()
        };
        app.tasks.push(Task {
            id: crate::state::next_task_id(),
            stop: None,
            pause: None,
            kind: TaskKind::Scan { crawl: false },
            url: "POST http://127.0.0.1:3001/rest/user/login".into(),
            capturing: false,
            running: false,
            requests: 4,
            findings: vec![make("JSON value email"), make("JSON value password")],
            log: Vec::new(),
        });
        app.task_sel = 1;
        app.task_sub = 1;

        frame(&ctx, &mut app, vec![]);
        let update = frame(&ctx, &mut app, vec![]);
        let labels = |u: &Option<egui::accesskit::TreeUpdate>| -> Vec<String> {
            u.as_ref()
                .expect("accesskit output")
                .nodes
                .iter()
                .filter_map(|(_, n)| n.label().or_else(|| n.value()).map(str::to_string))
                .collect()
        };
        let l0 = labels(&update);
        assert!(
            l0.iter().any(|l| l == "Insertion point: JSON value email"),
            "selected finding detail should display its insertion point: {l0:?}"
        );

        app.finding_sel = 1;
        frame(&ctx, &mut app, vec![]);
        let update1 = frame(&ctx, &mut app, vec![]);
        let l1 = labels(&update1);
        assert!(
            l1.iter().any(|l| l == "Insertion point: JSON value password"),
            "second finding detail should display its distinct insertion point: {l1:?}"
        );

        let p = &theme::DARK_WORKSTATION;
        let w = [135.0, 100.0, 100.0, 96.0];
        let row0 = issue_row_cells(p, &app.tasks[1].findings[0], &w);
        let row1 = issue_row_cells(p, &app.tasks[1].findings[1], &w);
        assert_eq!(row0[1].0, "JSON value email");
        assert_eq!(row1[1].0, "JSON value password");
        assert_ne!(row0[1].0, row1[1].0, "table rows must distinguish duplicate findings by insertion point");
    }

    #[test]
    fn issues_import_button_is_enabled_when_empty_and_merges_findings() {
        let (ctx, mut app) = dash_app();
        // Open Findings drawer when there are 0 findings
        app.drawer = Some(crate::state::DrawerTab::Findings);
        frame(&ctx, &mut app, vec![]);
        let update = frame(&ctx, &mut app, vec![]);
        let import_node = update
            .as_ref()
            .expect("accesskit output")
            .nodes
            .iter()
            .find(|(_, n)| n.label() == Some("Import…"))
            .map(|(_, n)| n);
        let node = import_node.expect("Import… button must render even when issues list is empty");
        assert!(!node.is_disabled(), "Import… button must stay enabled when list is empty");

        // Import SARIF findings via helper and verify count + report_msg + dedup merge on re-import
        let sarif = r#"{
            "version": "2.1.0",
            "runs": [{
                "tool": { "driver": { "name": "test", "rules": [{ "id": "r1", "shortDescription": { "text": "Open Redirect" } }] } },
                "results": [{ "ruleId": "r1", "level": "warning", "message": { "text": "Redirect" }, "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "https://shop.test/go" } } }] }]
            }]
        }"#;
        let msg1 = import_findings_from_text(&mut app, "scan.sarif", sarif);
        assert_eq!(
            msg1,
            "Imported 1 new finding(s) (0 merged) from scan.sarif (SARIF 2.1.0)"
        );
        assert_eq!(app.findings.len(), 1);

        let msg2 = import_findings_from_text(&mut app, "scan.sarif", sarif);
        assert_eq!(
            msg2,
            "Imported 0 new finding(s) (1 merged) from scan.sarif (SARIF 2.1.0)"
        );
        assert_eq!(app.findings.len(), 1);

        let err_msg = import_findings_from_text(&mut app, "bad.json", "not json");
        assert!(err_msg.contains("Couldn't import findings from bad.json"));
    }
}
