//! Dashboard: `Overview | Findings | Tasks` workspace, unified findings triage,
//! live passive crawl, scans started with "New scan", and the bottom "Findings" drawer.

use crate::actions;
use crate::rules;
use crate::scan::{Finding, FindingStatus, Severity};
use crate::state::{App, DrawerTab, FindingSourceFilter, Tab, Task, TaskKind};
use crate::theme::{self, bold, EmptyIcon, Palette};
use crate::ui_core::sub_tabs;
use eframe::egui;
use egui::{Color32, RichText, Stroke, Ui};

/// Layout variant for [`findings_view`]: full-width stacked split in `Dashboard > Findings`,
/// or compact side-by-side split in the shorter bottom `Findings` drawer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FindingsLayout {
    Stacked,
    SideBySide,
}

/// Where a finding in the unified listing came from: a scan task, or imported tool findings.
/// Kept with the row so triage writes back to the exact backing slot.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum IssueHome {
    /// A scan task, by its place in `app.tasks`.
    Task(usize),
    /// Reported by an external tool or imported file, in `app.findings`.
    Imported,
}

/// One row in the unified Findings view.
#[derive(Clone)]
pub(crate) struct FindingRow {
    pub home: IssueHome,
    pub index: usize,
    pub source_label: String,
    pub finding: Finding,
}

#[cfg(test)]
fn non_fp_finding_count(app: &App) -> usize {
    deduped_project_findings(app)
        .into_iter()
        .filter(|f| !f.is_false_positive())
        .count()
}

#[derive(Clone)]
struct FindingsCountsCache {
    project_epoch: u64,
    findings_rev: u64,
    raw_count: usize,
    counts: [usize; 6],
}

/// Severity counts `[Critical, High, Medium, Low, Info, FalsePositive]` for deduplicated project
/// findings, cached in egui temp data keyed by `(project_epoch, findings_rev, raw_count)`.
pub(crate) fn findings_counts_cached(app: &App, ctx: &egui::Context) -> [usize; 6] {
    let id = egui::Id::new("findings_counts_cache");
    let raw_count = app.tasks.iter().map(|t| t.findings.len()).sum::<usize>() + app.findings.len();
    if let Some(hit) = ctx
        .data(|d| d.get_temp::<FindingsCountsCache>(id))
        .filter(|c| {
            c.project_epoch == app.global.project_epoch
                && c.findings_rev == app.findings_rev
                && c.raw_count == raw_count
        })
    {
        return hit.counts;
    }
    let mut counts = [0usize; 6];
    for f in deduped_project_findings(app) {
        let idx = if f.is_false_positive() {
            5
        } else {
            match f.severity {
                Severity::Critical => 0,
                Severity::High => 1,
                Severity::Medium => 2,
                Severity::Low => 3,
                Severity::Info => 4,
                Severity::FalsePositive => 5,
            }
        };
        counts[idx] += 1;
    }
    ctx.data_mut(|d| {
        d.insert_temp(
            id,
            FindingsCountsCache {
                project_epoch: app.global.project_epoch,
                findings_rev: app.findings_rev,
                raw_count,
                counts,
            },
        );
    });
    counts
}

pub fn dashboard(app: &mut App, ui: &mut Ui, p: &Palette) {
    let counts = findings_counts_cached(app, ui.ctx());
    let active_findings: usize = counts[..5].iter().sum();
    let findings_tab = if active_findings > 0 {
        format!("Findings ({active_findings})")
    } else {
        "Findings".to_string()
    };
    sub_tabs(ui, p, &["Overview", findings_tab.as_str(), "Tasks"], &mut app.dash_sub);
    ui.add_space(6.0);
    match app.dash_sub {
        1 => findings_view(app, ui, p, FindingsLayout::Stacked),
        2 => tasks_view(app, ui, p),
        _ => overview_view(app, ui, p),
    }
}

fn overview_view(app: &mut App, ui: &mut Ui, p: &Palette) {
    use std::sync::atomic::Ordering;

    egui::ScrollArea::vertical()
        .id_salt("dash_overview_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 10.0;

            // Quick actions
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                if theme::primary_button(ui, p, "New scan").clicked() {
                    app.show_new_scan = true;
                }
                if theme::plain_button(ui, p, "Passive audit", app.has_traffic())
                    .on_hover_text("Run passive checks over all captured traffic without sending new requests")
                    .clicked()
                {
                    actions::audit_traffic_passively(app);
                }
            });

            // Compact single-line status summary strip (no SaaS cards or duplicate nav)
            let proxy_running = app.global.proxy.running.load(Ordering::SeqCst);
            let proxy_intercept = app.global.proxy.intercept.load(Ordering::SeqCst);
            let (proxy_val, proxy_col) = match (proxy_running, proxy_intercept) {
                (false, _) => ("Listener off".to_string(), p.error),
                (true, true) => (format!("Intercepting :{}", app.global.proxy_port), p.warning),
                (true, false) => (format!("Listening :{}", app.global.proxy_port), p.success),
            };
            let scope_val = {
                let inc = app.target_scope.include.iter().filter(|r| r.enabled).count();
                let exc = app.target_scope.exclude.iter().filter(|r| r.enabled).count();
                if inc == 0 && exc == 0 {
                    "All targets".to_string()
                } else {
                    format!("{inc} include, {exc} exclude")
                }
            };
            let active_scans = app
                .tasks
                .iter()
                .filter(|t| matches!(t.kind, TaskKind::Scan { .. }) && t.running)
                .count();
            let running_tools = app.runs.running();
            let tasks_col = if active_scans > 0 || running_tools > 0 { p.accent } else { p.text };

            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 12.0;
                theme::status_badge(ui, p, &proxy_val, proxy_col);
                theme::chrome_divider(ui, p);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    ui.label(RichText::new("Scope:").size(theme::FONT_CAPTION).color(p.disabled));
                    ui.label(RichText::new(scope_val).size(theme::FONT_CAPTION).color(p.text));
                });
                theme::chrome_divider(ui, p);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    ui.label(RichText::new("Active:").size(theme::FONT_CAPTION).color(p.disabled));
                    ui.label(
                        RichText::new(format!("{active_scans} scan(s), {running_tools} tool(s)"))
                            .size(theme::FONT_CAPTION)
                            .color(tasks_col),
                    );
                });
            });
            ui.separator();

            // Clickable Severity Summary across ALL project findings (scans + imported)
            ui.vertical(|ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(bold("Findings by severity", theme::FONT_UI).color(p.strong));
                    ui.label(
                        RichText::new("Click a severity to inspect in Findings")
                            .size(theme::FONT_CAPTION)
                            .color(p.disabled),
                    );
                });
                ui.add_space(6.0);
                let counts = findings_counts_cached(app, ui.ctx());
                let total_all: usize = counts.iter().sum();
                let max = total_all.max(1) as f32;
                let bar_w = (ui.available_width() - 160.0).clamp(80.0, 560.0);
                let mut jump_sev: Option<Severity> = None;
                egui::Grid::new("overview_sev_bars")
                    .num_columns(3)
                    .spacing([10.0, 6.0])
                    .show(ui, |ui| {
                        for (idx, s) in [
                            Severity::Critical,
                            Severity::High,
                            Severity::Medium,
                            Severity::Low,
                            Severity::Info,
                            Severity::FalsePositive,
                        ]
                        .into_iter()
                        .enumerate()
                        {
                            let n = counts[idx];
                            let lbl = ui
                                .add(egui::Label::new(RichText::new(s.label()).color(p.text)).sense(egui::Sense::click()))
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .on_hover_text(format!("View {} findings", s.label()));
                            let (r, bar_resp) = ui.allocate_exact_size(egui::vec2(bar_w, 12.0), egui::Sense::click());
                            let bar_resp = bar_resp
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .on_hover_text(format!("{}: {n} — click to open in Findings", s.label()));
                            let hovered = bar_resp.hovered() || lbl.hovered();
                            ui.painter().rect_filled(r, egui::CornerRadius::same(p.corner), if hovered { p.hover } else { p.header });
                            let w = r.width() * (n as f32 / max);
                            if w > 0.0 {
                                ui.painter().rect_filled(
                                    egui::Rect::from_min_size(r.min, egui::vec2(w, r.height())),
                                    egui::CornerRadius::same(p.corner),
                                    theme::sev_color(p, s),
                                );
                            }
                            if hovered {
                                ui.painter().rect_stroke(
                                    r,
                                    egui::CornerRadius::same(p.corner),
                                    Stroke::new(1.0_f32, theme::sev_color(p, s)),
                                    egui::StrokeKind::Inside,
                                );
                            }
                            ui.label(RichText::new(n.to_string()).monospace().color(p.text));
                            if bar_resp.clicked() || lbl.clicked() {
                                jump_sev = Some(s);
                            }
                            ui.end_row();
                        }
                    });
                if let Some(sev) = jump_sev {
                    app.finding_source_filter = FindingSourceFilter::All;
                    app.finding_search.clear();
                    app.finding_sel = None;
                    if sev == Severity::FalsePositive {
                        app.report_filter.min_severity = Severity::Info;
                        app.report_filter.statuses = vec![FindingStatus::FalsePositive];
                        app.report_filter.include_false_positives = true;
                    } else {
                        app.report_filter.min_severity = sev;
                        app.report_filter.statuses.clear();
                    }
                    app.dash_sub = 1;
                }
            });
            ui.separator();

            // Tasks at a glance
            ui.vertical(|ui| {
                ui.set_width(ui.available_width());
                ui.label(bold("Tasks at a glance", theme::FONT_UI).color(p.strong));
                ui.add_space(6.0);
                for i in 0..app.tasks.len() {
                    let t = &mut app.tasks[i];
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        match t.kind {
                            TaskKind::LiveCrawl => {
                                ui.label(bold(t.title(), theme::FONT_UI).color(p.strong));
                                theme::toggle_labeled(ui, &mut t.capturing, "Capturing");
                                let (cap_text, cap_col) = if !t.capturing {
                                    ("Paused", p.disabled)
                                } else if proxy_running {
                                    ("Active", p.success)
                                } else {
                                    ("Armed (listener off)", p.warning)
                                };
                                theme::status_badge(ui, p, cap_text, cap_col);
                            }
                            TaskKind::Scan { .. } => {
                                let stopping = t.stop.as_ref().is_some_and(|s| s.load(Ordering::SeqCst));
                                let paused = t.is_paused();
                                let (badge, col) = match (t.running, stopping, paused) {
                                    (true, true, _) => ("Stopping", p.medium),
                                    (true, false, true) => ("Paused", p.medium),
                                    (true, false, false) => ("Running", p.success),
                                    (false, _, _) => ("Finished", p.disabled),
                                };
                                theme::status_badge(ui, p, badge, col);
                                ui.add(egui::Label::new(bold(t.title(), theme::FONT_UI).color(p.text)).truncate());
                                ui.label(
                                    RichText::new(format!("{} req · {} findings", t.requests, t.findings.len()))
                                        .size(theme::FONT_CAPTION)
                                        .color(p.disabled),
                                );
                                if t.running && !stopping {
                                    if t.pause.is_some()
                                        && theme::compact_button(ui, p, if paused { "Resume" } else { "Pause" }, true).clicked()
                                    {
                                        t.toggle_pause();
                                    }
                                    if t.stop.is_some()
                                        && theme::compact_button(ui, p, "Stop", true).clicked()
                                    {
                                        t.request_stop();
                                    }
                                }
                            }
                        }
                    });
                    if i + 1 < app.tasks.len() {
                        ui.add_space(4.0);
                    }
                }
            });
            ui.separator();

            // Recent events preview (clicks through to bottom Event log drawer)
            let recent: Vec<(String, String, crate::proxy::Level)> = {
                let ev = app.global.proxy.events.lock().unwrap_or_else(|e| e.into_inner());
                let start = ev.len().saturating_sub(5);
                ev.range(start..ev.len())
                    .rev()
                    .map(|e| (e.time.clone(), e.message.clone(), e.level))
                    .collect()
            };
            egui::Frame::new()
                .fill(p.deep)
                .stroke(Stroke::new(1.0_f32, p.border_subtle))
                .corner_radius(egui::CornerRadius::same(p.corner))
                .inner_margin(egui::Margin::same(10))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    let hdr = ui
                        .add(egui::Label::new(bold("Recent events", theme::FONT_UI).color(p.strong)).sense(egui::Sense::click()))
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .on_hover_text("Open Event log drawer");
                    if hdr.clicked() {
                        app.global.drawer = Some(DrawerTab::EventLog);
                    }
                    ui.add_space(4.0);
                    if recent.is_empty() {
                        ui.label(
                            RichText::new("No events yet. Listener starts, browser launches, and connection errors appear here.")
                                .size(theme::FONT_CAPTION)
                                .color(p.disabled),
                        );
                    } else {
                        for (time, msg, level) in recent {
                            let col = match level {
                                crate::proxy::Level::Error => p.error,
                                crate::proxy::Level::Warning => p.warning,
                                crate::proxy::Level::Info => p.text,
                            };
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(time).size(theme::FONT_CAPTION).monospace().color(p.disabled));
                                ui.add(egui::Label::new(RichText::new(msg).size(theme::FONT_CAPTION).color(col)).truncate());
                            });
                        }
                    }
                });
        });
}

fn tasks_view(app: &mut App, ui: &mut Ui, p: &Palette) {
    let tasks_range = theme::panel_width_range(ui.available_width(), 170.0, 256.0, 0.34, 240.0);
    let tasks_w = *tasks_range.end();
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
                    let removed_id = app.tasks[rm].id;
                    app.tasks.remove(rm);
                    if app.finding_source_filter == FindingSourceFilter::Task(removed_id) {
                        app.finding_source_filter = FindingSourceFilter::All;
                    }
                    if app.task_sel >= app.tasks.len() {
                        app.task_sel = app.tasks.len().saturating_sub(1);
                    } else if app.task_sel > rm {
                        app.task_sel -= 1;
                    }
                    app.task_sub = 0;
                    app.finding_sel = None;
                    app.bump_findings_rev();
                }
            }
        });
    egui::CentralPanel::default().frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin { left: 10, right: 4, top: 4, bottom: 4 })).show_inside(ui, |ui| {
        let i = app.task_sel.min(app.tasks.len().saturating_sub(1));
        // the task without its log, which can run to thousands of lines and is drawn straight
        // from the task below rather than copied every frame
        let Some(task) = app.tasks.get(i).map(|t| Task { log: Vec::new(), ..t.clone() }) else { return };
        let is_scan = matches!(task.kind, TaskKind::Scan { .. });
        ui.horizontal(|ui| {
            let full_title = format!("{}. {}", i + 1, task.title());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if is_scan {
                    if theme::plain_button(ui, p, "View findings", true)
                        .on_hover_text("Open Dashboard > Findings filtered to this task")
                        .clicked()
                    {
                        app.finding_source_filter = FindingSourceFilter::Task(task.id);
                        app.finding_sel = None;
                        app.dash_sub = 1;
                    }
                }
                if task.running && task.stop.is_some() {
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
                }
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    ui.add(egui::Label::new(bold(&full_title, theme::FONT_TITLE).color(p.strong)).truncate())
                        .on_hover_text(&full_title);
                });
            });
        });
        ui.add_space(6.0);
        match task.kind {
            TaskKind::LiveCrawl => {
                let items: Vec<std::sync::Arc<crate::http::EntryRow>> = if task.capturing {
                    app.global.history.rows().iter().filter(|e| e.tool == "Proxy").cloned().collect()
                } else { Vec::new() };
                live_task(app, ui, p, &task, &items)
            }
            TaskKind::Scan { .. } => {
                if app.task_sub > 1 {
                    app.task_sub = 0;
                }
                sub_tabs(ui, p, &["Summary", "Scan log"], &mut app.task_sub);
                ui.add_space(8.0);
                match app.task_sub {
                    1 => {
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
                            .unwrap_or((app.global.settings.scan_depth, app.global.settings.scan_max_pages));
                        if let Some(sev) = scan_summary(ui, p, &task, depth, max_pages) {
                            app.finding_source_filter = FindingSourceFilter::Task(task.id);
                            app.finding_search.clear();
                            app.report_filter.min_severity = sev;
                            app.report_filter.statuses.clear();
                            app.finding_sel = None;
                            app.dash_sub = 1;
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
                        for (short, s) in [("C", Severity::Critical), ("H", Severity::High), ("M", Severity::Medium), ("L", Severity::Low), ("I", Severity::Info)] {
                            let n = t.findings.iter().filter(|f| f.severity == s).count();
                            ui.label(RichText::new(format!("{short}:{n}")).size(theme::FONT_CAPTION).monospace().color(theme::sev_color(p, s)))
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
        app.finding_sel = None;
    }
    remove_clicked
}

/// Width of the task details card on the right of a task.
const DETAILS_W: f32 = 224.0;

/// The task's details panel: flush borderless side panel separated by a 1px hairline,
/// holding sections of label/value pairs.
fn details_card(ui: &mut Ui, p: &Palette, id: &str, sections: &[(&str, Vec<(&str, String)>)], extra: impl FnOnce(&mut Ui)) {
    let w = *theme::panel_width_range(ui.available_width(), 140.0, DETAILS_W, 0.34, 240.0).end();
    egui::SidePanel::right(id.to_owned()).resizable(false).exact_width(w)
        .frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin::same(10)))
        .show_separator_line(true)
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
    let live_added_id = egui::Id::new("live_task_unique_endpoints");
    let live_added_key = (app.global.project_epoch, app.global.history.revision(), items.len());
    let added: usize = if let Some((k, count)) = ui.ctx().data(|d| d.get_temp::<((u64, u64, usize), usize)>(live_added_id)) {
        if k == live_added_key {
            count
        } else {
            let count = items
                .iter()
                .map(|e| (e.host.as_str(), e.path.as_str()))
                .collect::<std::collections::HashSet<_>>()
                .len();
            ui.ctx().data_mut(|d| d.insert_temp(live_added_id, (live_added_key, count)));
            count
        }
    } else {
        let count = items
            .iter()
            .map(|e| (e.host.as_str(), e.path.as_str()))
            .collect::<std::collections::HashSet<_>>()
            .len();
        ui.ctx().data_mut(|d| d.insert_temp(live_added_id, (live_added_key, count)));
        count
    };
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
        app.global.tab = Tab::Target;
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
    let mut clicked_sev: Option<Severity> = None;
    details_card(ui, p, "scan_task_details", &[
        ("Task configuration", vec![("Task type", kind.to_string()), ("Scope", task.url.clone()), ("Configuration", config)]),
        ("Task progress", vec![("Status", state.to_string()), ("Requests made", task.requests.to_string()), ("Findings", task.findings.len().to_string())]),
    ], |ui| { if task.running && !paused { ui.spinner(); } });
    egui::CentralPanel::default().frame(egui::Frame::new().inner_margin(egui::Margin { right: 10, ..Default::default() })).show_inside(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(bold("Findings by severity", theme::FONT_UI).color(p.strong));
            ui.label(RichText::new("Click a bar to filter Findings").size(theme::FONT_CAPTION).color(p.disabled));
        });
        ui.add_space(6.0);
        let max = task.findings.len().max(1) as f32;
        let bar_w = (ui.available_width() - 140.0).clamp(80.0, 480.0);
        egui::Grid::new("scan_sev_bars").num_columns(3).spacing([10.0, 6.0]).show(ui, |ui| {
            for s in [Severity::Critical, Severity::High, Severity::Medium, Severity::Low, Severity::Info] {
                let n = task.findings.iter().filter(|f| f.severity == s).count();
                let lbl = ui
                    .add(egui::Label::new(RichText::new(s.label()).color(p.text)).sense(egui::Sense::click()))
                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                    .on_hover_text(format!("Filter Findings to {} and above", s.label()));
                let (r, bar_resp) = ui.allocate_exact_size(egui::vec2(bar_w, 12.0), egui::Sense::click());
                let bar_resp = bar_resp
                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                    .on_hover_text(format!("{}: {n} — click to view in Findings", s.label()));
                let hovered = bar_resp.hovered() || lbl.hovered();
                ui.painter().rect_filled(r, egui::CornerRadius::same(p.corner), if hovered { p.hover } else { p.deep });
                let w = r.width() * (n as f32 / max);
                if w > 0.0 {
                    ui.painter().rect_filled(egui::Rect::from_min_size(r.min, egui::vec2(w, r.height())), egui::CornerRadius::same(p.corner), theme::sev_color(p, s));
                }
                if hovered {
                    ui.painter().rect_stroke(r, egui::CornerRadius::same(p.corner), Stroke::new(1.0_f32, theme::sev_color(p, s)), egui::StrokeKind::Inside);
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
        (f.severity.label().into(), w[3], Some(theme::sev_color(p, f.severity))),
    ]
}

fn finding_row_cells_7(p: &Palette, row: &FindingRow, w: &[f32]) -> [(String, f32, Option<Color32>); 7] {
    let f = &row.finding;
    [
        (f.name.clone(), w[0], None),
        (format!("{}{}", f.host, f.path), w[1], None),
        (f.point.clone(), w[2], None),
        (f.severity.label().into(), w[3], Some(theme::sev_color(p, f.severity))),
        (f.confidence.label().into(), w[4], None),
        (f.status.label().into(), w[5], None),
        (row.source_label.clone(), w[6], Some(p.disabled)),
    ]
}

fn matches_finding_search(row: &FindingRow, query: &str) -> bool {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return true;
    }
    let f = &row.finding;
    let cwe_str = format!("cwe-{}", f.cwe);
    f.name.to_ascii_lowercase().contains(&q)
        || f.host.to_ascii_lowercase().contains(&q)
        || f.path.to_ascii_lowercase().contains(&q)
        || f.point.to_ascii_lowercase().contains(&q)
        || f.notes.to_ascii_lowercase().contains(&q)
        || cwe_str.contains(&q)
        || row.source_label.to_ascii_lowercase().contains(&q)
}

fn finding_evidence_score(f: &Finding) -> (u8, usize, bool) {
    let conf = f.confidence.rank();
    let ev = usize::from(!f.request.trim().is_empty()) + usize::from(!f.response.trim().is_empty());
    (conf, ev, f.entry_id.is_some())
}

fn merge_duplicate_finding(dst: &mut Finding, incoming: Finding) {
    let dst_score = finding_evidence_score(dst);
    let inc_score = finding_evidence_score(&incoming);
    if inc_score > dst_score {
        let mut chosen = incoming;
        if chosen.entry_id.is_none() {
            chosen.entry_id = dst.entry_id;
        }
        if chosen.original_severity.is_none() {
            chosen.original_severity = dst.original_severity;
        }
        if !chosen.is_false_positive() && dst.is_false_positive() {
            chosen.status = dst.status;
            chosen.severity = dst.severity;
        } else if chosen.status == FindingStatus::New && dst.status != FindingStatus::New {
            chosen.status = dst.status;
        }
        if chosen.severity_override.is_none() && dst.severity_override.is_some() {
            chosen.severity_override = dst.severity_override;
            if !chosen.is_false_positive() {
                chosen.severity = dst.severity;
            }
        }
        if chosen.notes.trim().is_empty() && !dst.notes.trim().is_empty() {
            chosen.notes = dst.notes.clone();
        }
        *dst = chosen;
    } else {
        if dst.entry_id.is_none() && incoming.entry_id.is_some() {
            dst.entry_id = incoming.entry_id;
        }
        if dst.original_severity.is_none() {
            dst.original_severity = incoming.original_severity;
        }
        if !dst.is_false_positive() && incoming.is_false_positive() {
            dst.status = incoming.status;
            dst.severity = incoming.severity;
        } else if dst.status == FindingStatus::New && incoming.status != FindingStatus::New {
            dst.status = incoming.status;
        }
        if dst.severity_override.is_none() && incoming.severity_override.is_some() {
            dst.severity_override = incoming.severity_override;
            if !dst.is_false_positive() {
                dst.severity = incoming.severity;
            }
        }
        if dst.notes.trim().is_empty() && !incoming.notes.trim().is_empty() {
            dst.notes = incoming.notes;
        }
    }
}

fn deduplicate_rows(rows: Vec<FindingRow>) -> Vec<FindingRow> {
    let mut index: std::collections::HashMap<crate::scan::FindingKey, usize> =
        std::collections::HashMap::new();
    let mut out: Vec<FindingRow> = Vec::new();
    for row in rows {
        let key = row.finding.dedup_key();
        match index.get(&key).copied() {
            Some(i) => {
                if finding_evidence_score(&row.finding) > finding_evidence_score(&out[i].finding) {
                    out[i].home = row.home;
                    out[i].index = row.index;
                    out[i].source_label = row.source_label;
                }
                merge_duplicate_finding(&mut out[i].finding, row.finding);
            }
            None => {
                index.insert(key, out.len());
                out.push(row);
            }
        }
    }
    out
}

fn gather_all_finding_rows(app: &App) -> Vec<FindingRow> {
    let mut all: Vec<FindingRow> = Vec::new();
    for (ti, t) in app.tasks.iter().enumerate() {
        let label = t.title();
        for (fi, f) in t.findings.iter().enumerate() {
            all.push(FindingRow {
                home: IssueHome::Task(ti),
                index: fi,
                source_label: label.clone(),
                finding: f.clone(),
            });
        }
    }
    for (fi, f) in app.findings.iter().enumerate() {
        all.push(FindingRow {
            home: IssueHome::Imported,
            index: fi,
            source_label: "Imported".to_string(),
            finding: f.clone(),
        });
    }
    all
}

/// All project findings across scan tasks and imports, deduplicated by canonical [`FindingKey`].
pub(crate) fn deduped_project_findings(app: &App) -> Vec<Finding> {
    deduplicate_rows(gather_all_finding_rows(app))
        .into_iter()
        .map(|row| row.finding)
        .collect()
}

/// Apply `update` to every finding matching `key` across all scan tasks and `app.findings`,
/// preventing split-brain triage across duplicate task copies.
pub(crate) fn update_findings_by_key(
    app: &mut App,
    key: &crate::scan::FindingKey,
    mut update: impl FnMut(&mut Finding),
) {
    let mut changed = false;
    for t in &mut app.tasks {
        for f in &mut t.findings {
            if &f.dedup_key() == key {
                update(f);
                changed = true;
            }
        }
    }
    for f in &mut app.findings {
        if &f.dedup_key() == key {
            update(f);
            changed = true;
        }
    }
    if changed {
        app.bump_findings_rev();
    }
}

/// Sort finding rows by `col`/`asc` with deterministic `(severity desc, confidence desc, name asc)` tie-breaking.
pub(crate) fn sort_finding_rows(
    rows: &mut [FindingRow],
    col: crate::state::FindingSortCol,
    asc: bool,
) {
    use crate::state::FindingSortCol;
    rows.sort_by(|a, b| {
        let primary = match col {
            FindingSortCol::Name => a
                .finding
                .name
                .to_ascii_lowercase()
                .cmp(&b.finding.name.to_ascii_lowercase()),
            FindingSortCol::HostPath => a
                .finding
                .host
                .to_ascii_lowercase()
                .cmp(&b.finding.host.to_ascii_lowercase())
                .then_with(|| {
                    a.finding
                        .path
                        .to_ascii_lowercase()
                        .cmp(&b.finding.path.to_ascii_lowercase())
                }),
            FindingSortCol::Point => a
                .finding
                .point
                .to_ascii_lowercase()
                .cmp(&b.finding.point.to_ascii_lowercase()),
            FindingSortCol::Severity => a.finding.severity.cmp(&b.finding.severity),
            FindingSortCol::Confidence => a
                .finding
                .confidence
                .rank()
                .cmp(&b.finding.confidence.rank()),
            FindingSortCol::Status => a.finding.status.label().cmp(b.finding.status.label()),
            FindingSortCol::Source => a
                .source_label
                .to_ascii_lowercase()
                .cmp(&b.source_label.to_ascii_lowercase()),
        };
        let ordered = if asc { primary } else { primary.reverse() };
        ordered
            .then_with(|| b.finding.severity.cmp(&a.finding.severity))
            .then_with(|| b.finding.confidence.rank().cmp(&a.finding.confidence.rank()))
            .then_with(|| {
                a.finding
                    .name
                    .to_ascii_lowercase()
                    .cmp(&b.finding.name.to_ascii_lowercase())
            })
            .then_with(|| {
                a.finding
                    .host
                    .to_ascii_lowercase()
                    .cmp(&b.finding.host.to_ascii_lowercase())
            })
            .then_with(|| a.finding.path.cmp(&b.finding.path))
            .then_with(|| a.finding.point.cmp(&b.finding.point))
    });
}

/// Toggle or switch the Findings table sort column.
pub(crate) fn toggle_finding_sort(app: &mut App, col: crate::state::FindingSortCol) {
    if app.finding_sort_col == col {
        app.finding_sort_asc = !app.finding_sort_asc;
    } else {
        app.finding_sort_col = col;
        app.finding_sort_asc = !matches!(
            col,
            crate::state::FindingSortCol::Severity | crate::state::FindingSortCol::Confidence
        );
    }
}

/// Open `Dashboard > Findings` focused on `target`, relaxing filters only if needed so it is visible.
pub(crate) fn jump_to_finding(app: &mut App, target: &Finding) {
    app.finding_source_filter = FindingSourceFilter::All;
    app.finding_search.clear();
    let table_filter = crate::export::ReportFilter {
        include_false_positives: true,
        ..app.report_filter.clone()
    };
    if !table_filter.matches(target) {
        app.report_filter = crate::export::ReportFilter::all();
    }
    app.finding_sel = Some(target.dedup_key());
    app.global.tab = Tab::Dashboard;
    app.dash_sub = 1;
}

/// Collect deduplicated project findings filtered by `app.finding_source_filter`, `app.finding_search`,
/// and `app.report_filter`, sorted by `app.finding_sort_col`/`app.finding_sort_asc`.
/// Returns `(total_deduped_in_project, matched_for_export, table_rows)`.
pub(crate) fn collect_filtered_findings(app: &App) -> (usize, usize, Vec<FindingRow>) {
    let all = gather_all_finding_rows(app);
    let deduped_all = deduplicate_rows(all.clone());
    let total_all = deduped_all.len();
    let scoped = match app.finding_source_filter {
        FindingSourceFilter::All => deduped_all,
        FindingSourceFilter::Imported => deduplicate_rows(
            all.into_iter()
                .filter(|row| row.home == IssueHome::Imported)
                .collect(),
        ),
        FindingSourceFilter::Task(tid) => deduplicate_rows(
            all.into_iter()
                .filter(|row| match row.home {
                    IssueHome::Task(ti) => app.tasks.get(ti).is_some_and(|t| t.id == tid),
                    IssueHome::Imported => false,
                })
                .collect(),
        ),
    };
    let in_scope: Vec<FindingRow> = scoped
        .into_iter()
        .filter(|row| matches_finding_search(row, &app.finding_search))
        .collect();
    let matched_count = in_scope
        .iter()
        .filter(|row| app.report_filter.matches(&row.finding))
        .count();
    // Keep false positives visible in the table unless an explicit status filter excludes them,
    // so triaging a finding as false positive never hides it before the analyst can undo it;
    // `matched_count` and exports still follow `report_filter.include_false_positives`.
    let table_filter = crate::export::ReportFilter {
        include_false_positives: true,
        ..app.report_filter.clone()
    };
    let mut filtered: Vec<FindingRow> = in_scope
        .into_iter()
        .filter(|row| table_filter.matches(&row.finding))
        .collect();
    sort_finding_rows(&mut filtered, app.finding_sort_col, app.finding_sort_asc);
    (total_all, matched_count, filtered)
}

/// Remove every finding matching any key in `keys` across all scan tasks and `app.findings`,
/// clear stale selection/multi-selection, and bump `findings_rev`.
pub(crate) fn delete_findings_by_keys(
    app: &mut App,
    keys: &std::collections::HashSet<crate::scan::FindingKey>,
) -> usize {
    if keys.is_empty() {
        return 0;
    }
    let mut removed = 0usize;
    for t in &mut app.tasks {
        let before = t.findings.len();
        t.findings.retain(|f| !keys.contains(&f.dedup_key()));
        removed += before.saturating_sub(t.findings.len());
    }
    let before = app.findings.len();
    app.findings.retain(|f| !keys.contains(&f.dedup_key()));
    removed += before.saturating_sub(app.findings.len());
    app.finding_multi_sel.retain(|k| !keys.contains(k));
    if app.finding_sel.as_ref().is_some_and(|k| keys.contains(k)) {
        app.finding_sel = None;
    }
    if removed > 0 {
        app.bump_findings_rev();
    }
    removed
}

/// Set or undo false-positive state across every copy matching any key in `keys`.
pub(crate) fn bulk_set_false_positive(
    app: &mut App,
    keys: &[crate::scan::FindingKey],
    fp: bool,
) {
    for key in keys {
        update_findings_by_key(app, key, |found| {
            found.set_false_positive(fp);
        });
    }
}

/// Set triage status across every copy matching any key in `keys`.
pub(crate) fn bulk_set_status(
    app: &mut App,
    keys: &[crate::scan::FindingKey],
    status: FindingStatus,
) {
    for key in keys {
        update_findings_by_key(app, key, |found| {
            found.set_status(status);
        });
    }
}

/// Open the "Add manual finding" modal pre-filled with `draft`.
pub(crate) fn open_manual_finding(app: &mut App, draft: crate::state::ManualFindingDraft) {
    app.manual_finding = Some(draft);
}

fn parse_manual_cwe(raw: &str) -> Result<u32, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(crate::scan::NO_CWE);
    }
    let digits = trimmed
        .strip_prefix("CWE-")
        .or_else(|| trimmed.strip_prefix("cwe-"))
        .unwrap_or(trimmed)
        .trim();
    digits
        .parse::<u32>()
        .map_err(|_| format!("CWE must be a number (e.g. 79 or CWE-79), got {trimmed:?}."))
}

/// Validate and commit `app.manual_finding` into `app.findings`, jumping to `Dashboard > Findings`.
pub(crate) fn submit_manual_finding(app: &mut App) -> bool {
    let Some(mut draft) = app.manual_finding.take() else {
        return false;
    };
    let name = draft.name.trim().to_string();
    if name.is_empty() {
        draft.error = "Enter a finding title.".into();
        app.manual_finding = Some(draft);
        return false;
    }
    let cwe = match parse_manual_cwe(&draft.cwe_input) {
        Ok(c) => c,
        Err(msg) => {
            draft.error = msg;
            app.manual_finding = Some(draft);
            return false;
        }
    };
    let host = draft.host.trim().to_string();
    if host.is_empty() {
        draft.error = "Enter a target host.".into();
        app.manual_finding = Some(draft);
        return false;
    }
    let path_raw = draft.path.trim();
    let path = if path_raw.is_empty() {
        "/".to_string()
    } else {
        path_raw.to_string()
    };
    let scheme = draft.scheme.trim().to_ascii_lowercase();
    let method = draft.method.trim().to_ascii_uppercase();
    let mut finding = Finding {
        cwe,
        name,
        severity: draft.severity,
        original_severity: Some(draft.severity),
        confidence: draft.confidence,
        scheme,
        host,
        method,
        path,
        detail: draft.detail.trim().to_string(),
        remediation: draft.remediation.trim().to_string(),
        request: draft.request,
        response: draft.response,
        point: draft.point.trim().to_string(),
        status: FindingStatus::Confirmed,
        notes: draft.notes,
        entry_id: draft.entry_id,
        ..Default::default()
    };
    finding.populate_highlights();
    let _ = crate::actions::take_in_findings(app, vec![finding.clone()]);
    app.finding_multi_sel.clear();
    jump_to_finding(app, &finding);
    app.toast(theme::NoticeKind::Success, format!("Added manual finding \"{}\"", finding.name));
    true
}

#[derive(Clone, Copy, Debug)]
enum FindingAction {
    OpenInHistory(usize),
    Repeater,
    Intruder,
    Terminal,
    External(crate::ui_tools::ExternalToolPick),
    Delete,
}

fn apply_finding_action(app: &mut App, row: &FindingRow, action: FindingAction) {
    match action {
        FindingAction::OpenInHistory(eid) => {
            actions::open_in_http_history(app, eid);
            return;
        }
        FindingAction::Delete => {
            let mut keys = std::collections::HashSet::new();
            keys.insert(row.finding.dedup_key());
            let _ = delete_findings_by_keys(app, &keys);
            return;
        }
        _ => {}
    }
    let task_idx = match row.home {
        IssueHome::Task(ti) => Some(ti),
        IssueHome::Imported => None,
    };
    let (method, full_url, raw_request, raw_response) =
        actions::finding_request_context(app, &row.finding, task_idx);
    match action {
        FindingAction::OpenInHistory(_) | FindingAction::Delete => unreachable!(),
        FindingAction::Repeater => actions::send_to_repeater(app, &method, &full_url, &raw_request),
        FindingAction::Intruder => actions::send_to_intruder(app, &full_url, &raw_request),
        FindingAction::Terminal => actions::open_in_terminal(
            app,
            crate::tooling::tool_context(&full_url, &raw_request, &raw_response),
        ),
        FindingAction::External(pick) => actions::launch_external_tool(
            app,
            pick.index,
            crate::tooling::tool_context(&full_url, &raw_request, &raw_response),
            pick.with_options,
        ),
    }
}

fn finding_row_context_menu(
    ui: &mut Ui,
    tools: &[(usize, String)],
    entry_id: Option<usize>,
    entry_exists: bool,
    out: &mut Option<FindingAction>,
) {
    let pal = theme::palette_for(ui);
    if let Some(eid) = entry_id {
        if theme::context_menu_item(ui, &pal, "Open in HTTP History", None, entry_exists)
            .clicked()
        {
            *out = Some(FindingAction::OpenInHistory(eid));
            ui.close_menu();
        }
        ui.separator();
    }
    if theme::context_menu_item(ui, &pal, "Send to Repeater", None, true).clicked() {
        *out = Some(FindingAction::Repeater);
        ui.close_menu();
    }
    if theme::context_menu_item(ui, &pal, "Send to Intruder", None, true).clicked() {
        *out = Some(FindingAction::Intruder);
        ui.close_menu();
    }
    ui.separator();
    if theme::context_menu_item(ui, &pal, "Open in Terminal", None, true)
        .on_hover_text("Open an interactive terminal with $URL, $HOST, $REQ, $RES, $PROXY, and $CA_CERT exported")
        .clicked()
    {
        *out = Some(FindingAction::Terminal);
        ui.close_menu();
    }
    if let Some(pick) = crate::ui_tools::external_tools_menu_pick_with_options(ui, tools) {
        *out = Some(FindingAction::External(pick));
    }
    ui.separator();
    if theme::context_menu_item(ui, &pal, "Delete finding", None, true).clicked() {
        *out = Some(FindingAction::Delete);
        ui.close_menu();
    }
}

fn handle_finding_row_click(
    app: &mut App,
    filtered: &[FindingRow],
    sel: usize,
    k: usize,
    modifiers: egui::Modifiers,
) {
    let key = filtered[k].finding.dedup_key();
    if modifiers.shift {
        let (lo, hi) = if sel <= k { (sel, k) } else { (k, sel) };
        for row in &filtered[lo..=hi] {
            app.finding_multi_sel.insert(row.finding.dedup_key());
        }
        app.finding_sel = Some(key);
    } else if modifiers.command {
        if app.finding_multi_sel.is_empty() {
            if let Some(prev_key) = app.finding_sel.clone() {
                if prev_key != key {
                    app.finding_multi_sel.insert(prev_key);
                }
            }
        }
        if !app.finding_multi_sel.remove(&key) {
            app.finding_multi_sel.insert(key.clone());
        }
        app.finding_sel = Some(key);
    } else {
        app.finding_multi_sel.clear();
        app.finding_sel = Some(key);
    }
}

/// Unified Findings workspace used by both `Dashboard > Findings` (`FindingsLayout::Stacked`)
/// and the bottom `Findings` drawer (`FindingsLayout::SideBySide`).
pub(crate) fn findings_view(app: &mut App, ui: &mut Ui, p: &Palette, layout: FindingsLayout) {
    let layout_salt: u8 = match layout {
        FindingsLayout::Stacked => 0,
        FindingsLayout::SideBySide => 1,
    };
    let (mut total_count, matched_count, mut filtered) = collect_filtered_findings(app);
    let source_task_idx: Option<usize> = match app.finding_source_filter {
        FindingSourceFilter::Task(tid) => app.tasks.iter().position(|t| t.id == tid),
        _ => None,
    };

    let source_label = match app.finding_source_filter {
        FindingSourceFilter::All => "All sources".to_string(),
        FindingSourceFilter::Imported => "Imported".to_string(),
        FindingSourceFilter::Task(tid) => app
            .tasks
            .iter()
            .find(|t| t.id == tid)
            .map(|t| t.title())
            .unwrap_or_else(|| "All sources".to_string()),
    };
    let scan_tasks: Vec<(u64, String)> = app
        .tasks
        .iter()
        .filter(|t| matches!(t.kind, TaskKind::Scan { .. }))
        .map(|t| (t.id, t.title()))
        .collect();
    let search_w = if layout == FindingsLayout::SideBySide { 120.0 } else { 150.0 };
    theme::wrapping_toolbar(ui, p, ("findings_toolbar", layout_salt), 6.0, 4.0, |ui, bar| {
        bar.item(ui, |ui| {
            if theme::plain_button(ui, p, "+ Manual finding", true)
                .on_hover_text("Record a manually discovered finding")
                .clicked()
            {
                open_manual_finding(app, crate::state::ManualFindingDraft::blank());
            }
        });
        bar.item(ui, |ui| {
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
        });
        bar.divider();
        bar.item(ui, |ui| {
            let export_enabled = matched_count > 0;
            ui.add_enabled_ui(export_enabled, |ui| {
                theme::menu_button(ui, p, ("findings_export", layout_salt), "Export", |ui| {
                    for fmt in [
                        crate::export::ReportFormat::Html,
                        crate::export::ReportFormat::Markdown,
                        crate::export::ReportFormat::Sarif,
                        crate::export::ReportFormat::Json,
                        crate::export::ReportFormat::Xml,
                    ] {
                        let label = fmt.label();
                        if theme::context_menu_item(ui, p, label, None, true)
                            .on_hover_text(format!("Export {matched_count} matching finding(s) as {label}"))
                            .clicked()
                        {
                            let findings: Vec<Finding> = filtered.iter().map(|row| row.finding.clone()).collect();
                            let meta = report_meta_for(app, source_task_idx);
                            if let Some(msg) = export_report(&findings, &app.global.history, fmt, &app.report_filter, &meta) {
                                app.report_msg = msg;
                            }
                            theme::close_bar_popup(ui);
                        }
                    }
                }).on_hover_text("Export matching findings");
            });
        });
        bar.divider();
        bar.item(ui, |ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
            ui.add(
                egui::TextEdit::singleline(&mut app.finding_search)
                    .id_salt(("finding_search", layout_salt))
                    .desired_width(search_w)
                    .hint_text("Search findings…"),
            );
            if !app.finding_search.is_empty()
                && theme::compact_button(ui, p, "×", true).on_hover_text("Clear search").clicked()
            {
                app.finding_search.clear();
            }
        });
        if layout == FindingsLayout::SideBySide {
            bar.item(ui, |ui| {
                theme::menu_button(ui, p, ("finding_filters_pop", layout_salt), "Filter", |ui| {
                    ui.set_min_width(240.0);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Source:").size(theme::FONT_CAPTION).color(p.disabled));
                        egui::ComboBox::from_id_salt(("finding_source", layout_salt))
                            .width(136.0)
                            .selected_text(&source_label)
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut app.finding_source_filter, FindingSourceFilter::All, "All sources");
                                ui.selectable_value(&mut app.finding_source_filter, FindingSourceFilter::Imported, "Imported");
                                for (tid, title) in &scan_tasks {
                                    ui.selectable_value(&mut app.finding_source_filter, FindingSourceFilter::Task(*tid), title);
                                }
                            });
                    });
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Min severity:").size(theme::FONT_CAPTION).color(p.disabled));
                        egui::ComboBox::from_id_salt(("rep_min_sev", layout_salt))
                            .width(96.0)
                            .selected_text(app.report_filter.min_severity.label())
                            .show_ui(ui, |ui| {
                                for sev in [Severity::Info, Severity::Low, Severity::Medium, Severity::High, Severity::Critical] {
                                    ui.selectable_value(&mut app.report_filter.min_severity, sev, sev.label());
                                }
                            });
                    });
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Min confidence:").size(theme::FONT_CAPTION).color(p.disabled));
                        egui::ComboBox::from_id_salt(("rep_min_conf", layout_salt))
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
                    });
                    let status_label = match app.report_filter.statuses.as_slice() {
                        [] => "All statuses",
                        [one] => one.label(),
                        _ => "Custom",
                    };
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Status:").size(theme::FONT_CAPTION).color(p.disabled));
                        egui::ComboBox::from_id_salt(("rep_status", layout_salt))
                            .width(126.0)
                            .selected_text(status_label)
                            .show_ui(ui, |ui| {
                                if ui.selectable_label(app.report_filter.statuses.is_empty(), "All statuses").clicked() {
                                    app.report_filter.statuses.clear();
                                }
                                for st in FindingStatus::ALL {
                                    let selected = app.report_filter.statuses == [st];
                                    if ui.selectable_label(selected, st.label()).clicked() {
                                        app.report_filter.statuses = vec![st];
                                        if st == FindingStatus::FalsePositive {
                                            app.report_filter.include_false_positives = true;
                                        }
                                    }
                                }
                            });
                    });
                    ui.checkbox(&mut app.report_filter.include_false_positives, "Include FP")
                        .on_hover_text("Include findings marked as False positive");
                }).on_hover_text("Filter findings by source, severity, confidence, and status");
            });
        } else {
            bar.item(ui, |ui| {
                ui.label(RichText::new("Source:").size(theme::FONT_CAPTION).color(p.disabled));
                egui::ComboBox::from_id_salt(("finding_source", layout_salt))
                    .width(136.0)
                    .selected_text(&source_label)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut app.finding_source_filter, FindingSourceFilter::All, "All sources");
                        ui.selectable_value(&mut app.finding_source_filter, FindingSourceFilter::Imported, "Imported");
                        for (tid, title) in &scan_tasks {
                            ui.selectable_value(&mut app.finding_source_filter, FindingSourceFilter::Task(*tid), title);
                        }
                    });
            });
            bar.item(ui, |ui| {
                ui.label(RichText::new("Min severity:").size(theme::FONT_CAPTION).color(p.disabled));
                egui::ComboBox::from_id_salt(("rep_min_sev", layout_salt))
                    .width(92.0)
                    .selected_text(app.report_filter.min_severity.label())
                    .show_ui(ui, |ui| {
                        for sev in [Severity::Info, Severity::Low, Severity::Medium, Severity::High, Severity::Critical] {
                            ui.selectable_value(&mut app.report_filter.min_severity, sev, sev.label());
                        }
                    });
            });
            bar.item(ui, |ui| {
                ui.label(RichText::new("Min confidence:").size(theme::FONT_CAPTION).color(p.disabled));
                egui::ComboBox::from_id_salt(("rep_min_conf", layout_salt))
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
            });
            bar.item(ui, |ui| {
                let status_label = match app.report_filter.statuses.as_slice() {
                    [] => "All statuses",
                    [one] => one.label(),
                    _ => "Custom",
                };
                egui::ComboBox::from_id_salt(("rep_status", layout_salt))
                    .width(126.0)
                    .selected_text(status_label)
                    .show_ui(ui, |ui| {
                        if ui.selectable_label(app.report_filter.statuses.is_empty(), "All statuses").clicked() {
                            app.report_filter.statuses.clear();
                        }
                        for st in FindingStatus::ALL {
                            let selected = app.report_filter.statuses == [st];
                            if ui.selectable_label(selected, st.label()).clicked() {
                                app.report_filter.statuses = vec![st];
                                if st == FindingStatus::FalsePositive {
                                    app.report_filter.include_false_positives = true;
                                }
                            }
                        }
                    });
            });
            bar.item(ui, |ui| {
                ui.checkbox(&mut app.report_filter.include_false_positives, "Include FP")
                    .on_hover_text("Include findings marked as False positive");
            });
        }
        bar.item(ui, |ui| {
            ui.label(
                RichText::new(format!("({matched_count}/{total_count})"))
                    .size(theme::FONT_CAPTION)
                    .color(p.disabled),
            );
        });
        if !filtered.is_empty() {
            bar.item(ui, |ui| {
                if theme::compact_button(ui, p, "Select all", true)
                    .on_hover_text("Select all shown findings for bulk triage (or use Ctrl/Shift-click)")
                    .clicked()
                {
                    for row in &filtered {
                        app.finding_multi_sel.insert(row.finding.dedup_key());
                    }
                }
            });
        }
    });
    let mut bulk_deleted = false;
    if !app.finding_multi_sel.is_empty() {
        let selected_keys: Vec<crate::scan::FindingKey> = filtered
            .iter()
            .map(|r| r.finding.dedup_key())
            .filter(|k| app.finding_multi_sel.contains(k))
            .collect();
        if !selected_keys.is_empty() {
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                ui.label(
                    bold(&format!("{} selected", selected_keys.len()), theme::FONT_CAPTION)
                        .color(p.strong),
                );
                if theme::compact_button(ui, p, "Mark FP", true).clicked() {
                    bulk_set_false_positive(app, &selected_keys, true);
                }
                if theme::compact_button(ui, p, "Undo FP", true).clicked() {
                    bulk_set_false_positive(app, &selected_keys, false);
                }
                let mut bulk_st: Option<FindingStatus> = None;
                theme::menu_button(
                    ui,
                    p,
                    ("bulk_finding_status", layout_salt),
                    "Set status",
                    |ui| {
                        for opt in FindingStatus::ALL {
                            if ui.button(opt.label()).clicked() {
                                bulk_st = Some(opt);
                                theme::close_bar_popup(ui);
                            }
                        }
                    },
                );
                if let Some(st) = bulk_st {
                    bulk_set_status(app, &selected_keys, st);
                }
                if theme::compact_button(ui, p, "Delete selected", true).clicked() {
                    let set: std::collections::HashSet<_> = selected_keys.iter().cloned().collect();
                    bulk_deleted = delete_findings_by_keys(app, &set) > 0;
                }
                if theme::compact_button(ui, p, "Clear", true).clicked() {
                    app.finding_multi_sel.clear();
                }
            });
        }
    }
    if bulk_deleted {
        (total_count, _, filtered) = collect_filtered_findings(app);
    }
    if !app.report_msg.is_empty() {
        ui.horizontal(|ui| {
            ui.add(egui::Label::new(RichText::new(&app.report_msg).size(theme::FONT_CAPTION).color(p.disabled)).wrap());
            if theme::compact_button(ui, p, "×", true).on_hover_text("Dismiss").clicked() {
                app.report_msg.clear();
            }
        });
    }
    ui.add_space(6.0);
    if total_count == 0 {
        let _ = theme::empty_state(
            ui,
            p,
            EmptyIcon::SiteMap,
            "No findings yet",
            "Findings from scans and external tools will display here.",
            None,
        );
        return;
    }
    if filtered.is_empty() {
        let (_, reset) = theme::empty_state(
            ui,
            p,
            EmptyIcon::SiteMap,
            "No matching findings",
            &format!("All {total_count} finding(s) are hidden by the active source, search, severity, confidence, or status filter."),
            Some("Reset filters"),
        );
        if reset {
            app.report_filter = crate::export::ReportFilter::deliverable();
            app.finding_source_filter = FindingSourceFilter::All;
            app.finding_search.clear();
        }
        return;
    }
    let mut sel = app
        .finding_sel
        .as_ref()
        .and_then(|key| filtered.iter().position(|r| &r.finding.dedup_key() == key))
        .unwrap_or(0);
    app.finding_sel = Some(filtered[sel].finding.dedup_key());
    let mut scroll_to_idx: Option<usize> = None;
    let in_drawer = layout == FindingsLayout::SideBySide;
    let allow_nav = !app.has_modal_or_overlay() && (!in_drawer || ui.rect_contains_pointer(ui.max_rect()));
    if allow_nav {
        if let Some(next_idx) = theme::table_arrow_nav(ui, filtered.len(), Some(sel)) {
            app.finding_sel = Some(filtered[next_idx].finding.dedup_key());
            sel = next_idx;
            scroll_to_idx = Some(next_idx);
        }
    }
    let selected_row = filtered[sel].clone();
    let menu_tools = crate::ui_tools::menu_external_tools(&app.global.settings);
    let mut row_action: Option<(FindingRow, FindingAction)> = None;

    match layout {
        FindingsLayout::Stacked => {
            let avail = ui.available_height();
            let max_insp = (avail - 120.0).max(80.0);
            let min_insp = 150.0_f32.min(max_insp);
            egui::TopBottomPanel::bottom(egui::Id::new("findings_inspector_panel"))
                .resizable(true)
                .default_height((avail * 0.48).clamp(min_insp, max_insp.min(360.0).max(min_insp)))
                .min_height(min_insp)
                .max_height(max_insp)
                .frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin { top: 6, ..Default::default() }))
                .show_separator_line(true)
                .show_inside(ui, |ui| {
                    ui.set_min_height(ui.max_rect().height());
                    finding_inspector(app, ui, p, &selected_row, &menu_tools, layout_salt);
                });
            egui::CentralPanel::default().frame(egui::Frame::NONE).show_inside(ui, |ui| {
                let table_h = ui.available_height().max(100.0);
                const FINDING_COLS_7: [(f32, f32); 7] = [
                    (128.0, 0.28),
                    (136.0, 0.28),
                    (84.0, 0.14),
                    (74.0, 0.0),
                    (78.0, 0.0),
                    (90.0, 0.10),
                    (90.0, 0.20),
                ];
                theme::fitted_table(ui, p, "findings_tbl_stacked", table_h, &FINDING_COLS_7, |ui, w| {
                    use crate::state::FindingSortCol;
                    if let Some(clicked_col) = theme::sort_header(
                        ui,
                        p,
                        &[
                            ("Finding", w[0], FindingSortCol::Name),
                            ("Host / Path", w[1], FindingSortCol::HostPath),
                            ("Point", w[2], FindingSortCol::Point),
                            ("Severity", w[3], FindingSortCol::Severity),
                            ("Confidence", w[4], FindingSortCol::Confidence),
                            ("Status", w[5], FindingSortCol::Status),
                            ("Source", w[6], FindingSortCol::Source),
                        ],
                        Some(app.finding_sort_col),
                        app.finding_sort_asc,
                    ) {
                        toggle_finding_sort(app, clicked_col);
                    }
                    egui::ScrollArea::vertical()
                        .id_salt("findings_rows_stacked")
                        .auto_shrink([false, false])
                        .show_rows(ui, theme::ROW_HEIGHT, filtered.len(), |ui, range| {
                            if let Some(idx) = scroll_to_idx {
                                theme::scroll_row_into_view(ui, idx);
                            }
                            for k in range {
                                let row = &filtered[k];
                                let row_key = row.finding.dedup_key();
                                let is_selected = k == sel || app.finding_multi_sel.contains(&row_key);
                                let cells = finding_row_cells_7(p, row, w);
                                let r = theme::table_row(ui, p, &cells, is_selected, k % 2 == 1);
                                if !row.finding.point.is_empty() {
                                    r.clone().on_hover_text(format!(
                                        "{} — {} ({}{})",
                                        row.finding.name, row.finding.point, row.finding.host, row.finding.path
                                    ));
                                }
                                if r.clicked() {
                                    let mods = ui.input(|i| i.modifiers);
                                    handle_finding_row_click(app, &filtered, sel, k, mods);
                                } else if r.secondary_clicked() {
                                    app.finding_sel = Some(row_key);
                                }
                                let mut picked = None;
                                let entry_exists = row.finding.entry_id.is_some_and(|id| app.global.history.row(id).is_some());
                                r.context_menu(|ui| {
                                    finding_row_context_menu(ui, &menu_tools, row.finding.entry_id, entry_exists, &mut picked);
                                });
                                if let Some(act) = picked {
                                    row_action = Some((row.clone(), act));
                                }
                            }
                        });
                });
            });
        }
        FindingsLayout::SideBySide => {
            let table_h = ui.available_height().max(120.0);
            const ISSUE_COLS: [(f32, f32); 4] = [(135.0, 0.40), (100.0, 0.28), (100.0, 0.32), (96.0, 0.0)];
            theme::columns(ui, 2, |cols| {
                theme::fitted_table(&mut cols[0], p, "findings_tbl_drawer", table_h, &ISSUE_COLS, |ui, w| {
                    use crate::state::FindingSortCol;
                    if let Some(clicked_col) = theme::sort_header(
                        ui,
                        p,
                        &[
                            ("Finding", w[0], FindingSortCol::Name),
                            ("Point", w[1], FindingSortCol::Point),
                            ("Host", w[2], FindingSortCol::HostPath),
                            ("Severity", w[3], FindingSortCol::Severity),
                        ],
                        Some(app.finding_sort_col),
                        app.finding_sort_asc,
                    ) {
                        toggle_finding_sort(app, clicked_col);
                    }
                    egui::ScrollArea::vertical()
                        .id_salt("findings_rows_drawer")
                        .auto_shrink([false, false])
                        .show_rows(ui, theme::ROW_HEIGHT, filtered.len(), |ui, range| {
                            if let Some(idx) = scroll_to_idx {
                                theme::scroll_row_into_view(ui, idx);
                            }
                            for k in range {
                                let row = &filtered[k];
                                let f = &row.finding;
                                let row_key = f.dedup_key();
                                let is_selected = k == sel || app.finding_multi_sel.contains(&row_key);
                                let cells = issue_row_cells(p, f, w);
                                let r = theme::table_row(ui, p, &cells, is_selected, k % 2 == 1);
                                if !f.point.is_empty() {
                                    r.clone().on_hover_text(format!("{} — {} ({}{})", f.name, f.point, f.host, f.path));
                                }
                                if r.clicked() {
                                    let mods = ui.input(|i| i.modifiers);
                                    handle_finding_row_click(app, &filtered, sel, k, mods);
                                } else if r.secondary_clicked() {
                                    app.finding_sel = Some(row_key);
                                }
                                let mut picked = None;
                                let entry_exists = f.entry_id.is_some_and(|id| app.global.history.row(id).is_some());
                                r.context_menu(|ui| {
                                    finding_row_context_menu(ui, &menu_tools, f.entry_id, entry_exists, &mut picked);
                                });
                                if let Some(act) = picked {
                                    row_action = Some((row.clone(), act));
                                }
                            }
                        });
                });
                finding_inspector(app, &mut cols[1], p, &selected_row, &menu_tools, layout_salt);
            });
        }
    }
    if let Some((row, act)) = row_action {
        apply_finding_action(app, &row, act);
    }
}

fn finding_inspector(
    app: &mut App,
    ui: &mut Ui,
    p: &Palette,
    row: &FindingRow,
    menu_tools: &[(usize, String)],
    layout_salt: u8,
) {
    let home = row.home;
    let fi = row.index;
    let f = &row.finding;
    let key = f.dedup_key();
    let fp_key = key.fingerprint();
    let home_key = match home {
        IssueHome::Task(ti) => (0u8, ti),
        IssueHome::Imported => (1u8, 0),
    };
    egui::ScrollArea::vertical()
        .id_salt(("finding_detail", layout_salt))
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                ui.label(bold(&f.name, theme::FONT_TITLE).color(p.strong));
                ui.horizontal_wrapped(|ui| {
                    theme::status_badge(ui, p, f.severity.label(), theme::sev_color(p, f.severity));
                    ui.label(RichText::new(format!("Confidence: {}", f.confidence.label())).color(p.text));
                    ui.label(RichText::new(format!("Source: {}", row.source_label)).size(theme::FONT_CAPTION).color(p.disabled));
                });
                ui.label(RichText::new(format!("{}{}", f.host, f.path)).monospace().color(p.disabled));
                if !f.point.is_empty() {
                    ui.label(RichText::new(format!("Insertion point: {}", f.point)).size(theme::FONT_CAPTION).color(p.text));
                }
                match crate::issue_defs::cwe_url(f.cwe) {
                    Some(url) => {
                        ui.hyperlink_to(RichText::new(crate::cwe_catalog::title(f.cwe)).size(theme::FONT_CAPTION), url);
                    }
                    None => {
                        ui.label(RichText::new(crate::scan::cwe_label(f.cwe)).size(theme::FONT_CAPTION).color(p.disabled));
                    }
                }
                let st = crate::issue_defs::standards(f.cwe, f.severity);
                ui.label(
                    RichText::new(format!("CVSS 3.1: {:.1} · {} · ASVS {} · {}", st.cvss_score, st.owasp_top10, st.asvs, st.root_cause))
                        .size(theme::FONT_CAPTION)
                        .color(p.disabled),
                )
                .on_hover_text(st.cvss_vector);
                ui.add_space(6.0);
                // Prominent cross-tab action bar
                let mut inspector_action: Option<FindingAction> = None;
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    if let Some(eid) = f.entry_id {
                        let exists = app.global.history.row(eid).is_some();
                        let tip = if exists {
                            format!("Jump to entry #{eid} in Proxy > HTTP history")
                        } else {
                            format!("History entry #{eid} is not in the current project history")
                        };
                        if theme::plain_button(ui, p, "Open in HTTP History", exists)
                            .on_hover_text(tip)
                            .clicked()
                        {
                            inspector_action = Some(FindingAction::OpenInHistory(eid));
                        }
                    }
                    if theme::plain_button(ui, p, "Send to Repeater", true)
                        .on_hover_text("Open this finding's request in a new Repeater tab")
                        .clicked()
                    {
                        inspector_action = Some(FindingAction::Repeater);
                    }
                    if theme::plain_button(ui, p, "Send to Intruder", true)
                        .on_hover_text("Load this finding's request into Intruder")
                        .clicked()
                    {
                        inspector_action = Some(FindingAction::Intruder);
                    }
                    theme::menu_button(
                        ui,
                        p,
                        ("finding_ext_tool", layout_salt, home_key, fi),
                        "Send to External Tool",
                        |ui| {
                            if ui
                                .button("Open in Terminal")
                                .on_hover_text("Open an interactive terminal with $URL, $HOST, $REQ, $RES, $PROXY, and $CA_CERT exported")
                                .clicked()
                            {
                                inspector_action = Some(FindingAction::Terminal);
                                theme::close_bar_popup(ui);
                            }
                            if let Some(pick) = crate::ui_tools::external_tools_menu_pick_with_options(ui, menu_tools) {
                                inspector_action = Some(FindingAction::External(pick));
                                theme::close_bar_popup(ui);
                            }
                        },
                    );
                });
                if let Some(act) = inspector_action {
                    apply_finding_action(app, row, act);
                }
                ui.add_space(6.0);
                let fp = f.is_false_positive();
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    if theme::plain_button(ui, p, if fp { "Undo false positive" } else { "Mark as false positive" }, true).clicked() {
                        update_findings_by_key(app, &key, |found| {
                            found.set_false_positive(!fp);
                        });
                    }
                    let mut st = f.status;
                    egui::ComboBox::from_id_salt(("issue_status", layout_salt, &fp_key))
                        .selected_text(format!("Status: {}", st.label()))
                        .width(176.0)
                        .show_ui(ui, |ui| {
                            for opt in FindingStatus::ALL {
                                ui.selectable_value(&mut st, opt, opt.label());
                            }
                        });
                    if st != f.status {
                        update_findings_by_key(app, &key, |found| {
                            found.set_status(st);
                        });
                    }
                    let mut sev_ov = f.severity_override;
                    let sev_label = match sev_ov {
                        Some(s) => format!("Override: {}", s.label()),
                        None => "Override: Default".into(),
                    };
                    egui::ComboBox::from_id_salt(("issue_sev_ov", layout_salt, &fp_key))
                        .selected_text(sev_label)
                        .width(156.0)
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut sev_ov, None, "Default");
                            for s in [Severity::Critical, Severity::High, Severity::Medium, Severity::Low, Severity::Info] {
                                ui.selectable_value(&mut sev_ov, Some(s), s.label());
                            }
                        });
                    if sev_ov != f.severity_override {
                        update_findings_by_key(app, &key, |found| {
                            found.set_severity_override(sev_ov);
                        });
                    }
                    if theme::plain_button(ui, p, "Delete", true)
                        .on_hover_text("Delete this finding from the project")
                        .clicked()
                    {
                        let mut set = std::collections::HashSet::new();
                        set.insert(key.clone());
                        let _ = delete_findings_by_keys(app, &set);
                    }
                });
                let mut notes = f.notes.clone();
                ui.add_space(4.0);
                if ui
                    .add(
                        egui::TextEdit::multiline(&mut notes)
                            .id_salt(("issue_notes", layout_salt, &fp_key))
                            .desired_rows(3)
                            .desired_width(f32::INFINITY)
                            .hint_text("Analyst notes (reproduction steps, impact, PoC)…"),
                    )
                    .changed()
                {
                    update_findings_by_key(app, &key, |found| {
                        found.notes = notes.clone();
                    });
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
                let history_rev = app.global.history.revision();
                let resolved_evidence: Option<std::sync::Arc<Finding>> = if f.entry_id.is_some()
                    && (f.request.trim().is_empty() || f.response.trim().is_empty())
                {
                    #[derive(Clone, PartialEq, Eq)]
                    struct ResolvedEvidenceKey {
                        project_epoch: u64,
                        findings_rev: u64,
                        history_rev: u64,
                        fp_key: String,
                    }
                    #[derive(Clone)]
                    struct ResolvedEvidenceCache {
                        key: ResolvedEvidenceKey,
                        finding: std::sync::Arc<Finding>,
                    }
                    let cache_id = egui::Id::new(("resolved_evidence_cache", layout_salt));
                    let cache_key = ResolvedEvidenceKey {
                        project_epoch: app.global.project_epoch,
                        findings_rev: app.findings_rev,
                        history_rev,
                        fp_key: fp_key.clone(),
                    };
                    if let Some(hit) = ui
                        .ctx()
                        .data(|d| d.get_temp::<ResolvedEvidenceCache>(cache_id))
                        .filter(|c| c.key == cache_key)
                    {
                        Some(hit.finding)
                    } else {
                        let resolved = std::sync::Arc::new(crate::export::resolve_finding_with_store(f, &app.global.history));
                        ui.ctx().data_mut(|d| {
                            d.insert_temp(
                                cache_id,
                                ResolvedEvidenceCache {
                                    key: cache_key,
                                    finding: std::sync::Arc::clone(&resolved),
                                },
                            );
                        });
                        Some(resolved)
                    }
                } else {
                    None
                };
                let ev_f: &Finding = resolved_evidence.as_deref().unwrap_or(f);
                if !ev_f.request.is_empty() || !ev_f.response.is_empty() {
                    ui.add_space(6.0);
                    let search_id = egui::Id::new(("evidence_search", layout_salt, &fp_key));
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
                                    .id_salt(("evidence_search_input", layout_salt, &fp_key))
                                    .desired_width(170.0)
                                    .hint_text("Search evidence…"),
                            );
                        });
                    });
                    ui.ctx().data_mut(|d| d.insert_temp(search_id, ev_query.clone()));
                    let mut copy_toast: Option<&'static str> = None;
                    for (heading, text, spans) in [
                        ("Request", ev_f.request.as_str(), ev_f.req_highlights.as_slice()),
                        ("Response", ev_f.response.as_str(), ev_f.resp_highlights.as_slice()),
                    ] {
                        if text.is_empty() {
                            continue;
                        }
                        let full_id = egui::Id::new(("evidence_full", layout_salt, &fp_key, heading));
                        let mut show_full: bool = ui.ctx().data(|d| d.get_temp(full_id)).unwrap_or(false);
                        let mut jump_line: Option<usize> = None;
                        let first_hi = spans.iter().copied().find(|&(s, e)| {
                            s < e && e <= text.len() && text.is_char_boundary(s) && text.is_char_boundary(e)
                        });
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
                                if text.len() > EVIDENCE_PREVIEW_BYTES {
                                    let toggle_lbl = if show_full { "Show preview" } else { "Show full" };
                                    if theme::compact_button(ui, p, toggle_lbl, true)
                                        .on_hover_text("Toggle between 2 KiB preview and full message")
                                        .clicked()
                                    {
                                        show_full = !show_full;
                                    }
                                }
                                if let Some((hs, he)) = first_hi {
                                    if theme::compact_button(ui, p, "Jump to highlight", true)
                                        .on_hover_text("Reveal and scroll to the matched highlight")
                                        .clicked()
                                    {
                                        if he > EVIDENCE_PREVIEW_BYTES {
                                            show_full = true;
                                        }
                                        jump_line = Some(text[..hs].matches('\n').count());
                                    }
                                }
                            });
                        });
                        ui.ctx().data_mut(|d| d.insert_temp(full_id, show_full));
                        let (snippet, preview_end, has_hidden_hi) = evidence_window(text, spans, show_full);
                        let dark_mode = ui.visuals().dark_mode;
                        #[derive(Clone, PartialEq, Eq)]
                        struct EvidenceJobKey {
                            project_epoch: u64,
                            findings_rev: u64,
                            history_rev: u64,
                            fp_key: String,
                            heading: &'static str,
                            show_full: bool,
                            ev_query: String,
                            dark_mode: bool,
                            text_len: usize,
                        }
                        #[derive(Clone)]
                        struct EvidenceJobCache {
                            key: EvidenceJobKey,
                            job: egui::text::LayoutJob,
                        }
                        let ev_job_id = egui::Id::new(("evidence_job_cache", layout_salt, heading));
                        let ev_job_key = EvidenceJobKey {
                            project_epoch: app.global.project_epoch,
                            findings_rev: app.findings_rev,
                            history_rev,
                            fp_key: fp_key.clone(),
                            heading,
                            show_full,
                            ev_query: ev_query.clone(),
                            dark_mode,
                            text_len: snippet.len(),
                        };
                        let job = if let Some(hit) = ui
                            .ctx()
                            .data(|d| d.get_temp::<EvidenceJobCache>(ev_job_id))
                            .filter(|c| c.key == ev_job_key)
                        {
                            hit.job
                        } else {
                            let built = highlighted_evidence_job(snippet, spans, &ev_query, p);
                            ui.ctx().data_mut(|d| {
                                d.insert_temp(
                                    ev_job_id,
                                    EvidenceJobCache {
                                        key: ev_job_key,
                                        job: built.clone(),
                                    },
                                );
                            });
                            built
                        };
                        theme::input_frame(p)
                            .inner_margin(egui::Margin::same(6))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                let ev_resp = ui.add(egui::Label::new(job).wrap());
                                if jump_line.is_some() {
                                    ev_resp.scroll_to_me(Some(egui::Align::Center));
                                }
                                if text.len() > preview_end {
                                    ui.add_space(4.0);
                                    let note = if has_hidden_hi {
                                        format!(
                                            "… (truncated at {} of {} bytes; highlight past preview — click Show full or Jump to highlight)",
                                            preview_end,
                                            text.len()
                                        )
                                    } else {
                                        format!("… (truncated at {} of {} bytes)", preview_end, text.len())
                                    };
                                    ui.label(
                                        RichText::new(note)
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
                }
            });
        });
}

pub(crate) const EVIDENCE_PREVIEW_BYTES: usize = 2048;

/// Slice `text` for the Evidence viewer (2 KiB preview unless `show_full` is enabled) and report
/// whether any valid highlight span falls past the preview boundary.
pub(crate) fn evidence_window<'a>(
    text: &'a str,
    spans: &[(usize, usize)],
    show_full: bool,
) -> (&'a str, usize, bool) {
    if show_full || text.len() <= EVIDENCE_PREVIEW_BYTES {
        return (text, text.len(), false);
    }
    let end = text.floor_char_boundary(EVIDENCE_PREVIEW_BYTES);
    let has_hidden_highlight = spans
        .iter()
        .any(|&(s, e)| s < e && e <= text.len() && e > end);
    (&text[..end], end, has_hidden_highlight)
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
        let mut close = false;
        let mut start = false;
        let err_id = egui::Id::new("new_scan_error");
        let err_msg: String = ctx.data(|d| d.get_temp(err_id)).unwrap_or_default();
        let dlg_w = theme::modal_width(ctx, 500.0);
        let modal = egui::Modal::new(egui::Id::new("new_scan_dialog")).show(ctx, |ui| {
            ui.set_width(dlg_w);
            ui.horizontal(|ui| {
                ui.label(bold("New scan", theme::FONT_TITLE).color(p.strong));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if theme::close_button(ui, p, "Close").clicked() {
                        close = true;
                    }
                });
            });
            ui.add_space(6.0);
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
                            for (idx, prof) in app.project.scan_profiles.iter().enumerate() {
                                ui.selectable_value(&mut app.project.active_scan_profile, idx, &prof.name);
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
                .unwrap_or((app.global.settings.scan_intensity, app.global.settings.scan_depth, app.global.settings.scan_max_pages));
            ui.add(egui::Label::new(RichText::new(format!(
                "{} intensity · depth {} · max {} locations · {} min cap (Settings > Scanner).",
                eff_intensity.label(), eff_depth, eff_pages, rules::CRAWL_MAX_TIME_MIN
            )).size(theme::FONT_CAPTION).color(p.disabled)).wrap());
            ui.add_space(10.0);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if theme::primary_button(ui, p, "Start scan").clicked() { start = true; }
                if theme::plain_button(ui, p, "Cancel", true).clicked() {
                    close = true;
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
        if modal.should_close() || close {
            app.show_new_scan = false;
            ctx.data_mut(|d| d.remove::<String>(err_id));
        }
    }
    manual_finding_modal(app, ctx, p);
}

fn manual_finding_modal(app: &mut App, ctx: &egui::Context, p: &Palette) {
    let Some(mut draft) = app.manual_finding.take() else {
        return;
    };
    let mut save = false;
    let mut cancel = false;
    let dlg_w = theme::modal_width(ctx, 560.0);
    let field_w = (dlg_w - 150.0).max(160.0);
    let scroll_h = (ctx.screen_rect().height() - 180.0).clamp(160.0, 520.0);
    let modal = egui::Modal::new(egui::Id::new("manual_finding_dialog")).show(ctx, |ui| {
        ui.set_width(dlg_w);
        ui.horizontal(|ui| {
            ui.label(bold("Add manual finding", theme::FONT_TITLE).color(p.strong));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if theme::close_button(ui, p, "Close").clicked() {
                    cancel = true;
                }
            });
        });
        ui.add_space(6.0);
        egui::ScrollArea::vertical()
            .id_salt("manual_finding_scroll")
            .max_height(scroll_h)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                egui::Grid::new("manual_finding_grid")
                    .num_columns(2)
                    .spacing([10.0, 6.0])
                    .show(ui, |ui| {
                        theme::grid_label(ui, p, "Title:");
                        ui.add(
                            egui::TextEdit::singleline(&mut draft.name)
                                .desired_width(field_w)
                                .hint_text("e.g. Insecure direct object reference"),
                        );
                        ui.end_row();

                        theme::grid_label(ui, p, "CWE:");
                        ui.add(
                            egui::TextEdit::singleline(&mut draft.cwe_input)
                                .desired_width(140.0_f32.min(field_w))
                                .hint_text("e.g. 639 (optional)"),
                        );
                        ui.end_row();

                        theme::grid_label(ui, p, "Severity / Confidence:");
                        ui.horizontal(|ui| {
                            let combo_w = ((field_w - 8.0) * 0.5).clamp(80.0, 120.0);
                            egui::ComboBox::from_id_salt("manual_sev")
                                .selected_text(draft.severity.label())
                                .width(combo_w)
                                .show_ui(ui, |ui| {
                                    for s in [
                                        Severity::Critical,
                                        Severity::High,
                                        Severity::Medium,
                                        Severity::Low,
                                        Severity::Info,
                                    ] {
                                        ui.selectable_value(&mut draft.severity, s, s.label());
                                    }
                                });
                            egui::ComboBox::from_id_salt("manual_conf")
                                .selected_text(draft.confidence.label())
                                .width(combo_w)
                                .show_ui(ui, |ui| {
                                    for c in [
                                        crate::scan::Confidence::Certain,
                                        crate::scan::Confidence::Firm,
                                        crate::scan::Confidence::Tentative,
                                    ] {
                                        ui.selectable_value(&mut draft.confidence, c, c.label());
                                    }
                                });
                        });
                        ui.end_row();

                        theme::grid_label(ui, p, "Target:");
                        ui.horizontal(|ui| {
                            let avail = (field_w - 24.0).max(120.0);
                            let scheme_w = (avail * 0.14).clamp(38.0, 52.0);
                            let method_w = (avail * 0.16).clamp(42.0, 58.0);
                            let rem = (avail - scheme_w - method_w).max(40.0);
                            let host_w = rem * 0.5;
                            let path_w = rem * 0.5;
                            ui.add(egui::TextEdit::singleline(&mut draft.scheme).desired_width(scheme_w).hint_text("https"));
                            ui.add(egui::TextEdit::singleline(&mut draft.method).desired_width(method_w).hint_text("GET"));
                            ui.add(egui::TextEdit::singleline(&mut draft.host).desired_width(host_w).hint_text("api.example.com"));
                            ui.add(egui::TextEdit::singleline(&mut draft.path).desired_width(path_w).hint_text("/v1/orders"));
                        });
                        ui.end_row();

                        theme::grid_label(ui, p, "Insertion point:");
                        ui.add(
                            egui::TextEdit::singleline(&mut draft.point)
                                .desired_width(field_w)
                                .hint_text("e.g. path segment \"id\" (optional)"),
                        );
                        ui.end_row();

                        theme::grid_label(ui, p, "Detail:");
                        ui.add(
                            egui::TextEdit::multiline(&mut draft.detail)
                                .desired_rows(3)
                                .desired_width(field_w)
                                .hint_text("Observed behavior and reproduction steps…"),
                        );
                        ui.end_row();

                        theme::grid_label(ui, p, "Remediation:");
                        ui.add(
                            egui::TextEdit::multiline(&mut draft.remediation)
                                .desired_rows(2)
                                .desired_width(field_w)
                                .hint_text("Recommended fix (optional)…"),
                        );
                        ui.end_row();

                        theme::grid_label(ui, p, "Analyst notes:");
                        ui.add(
                            egui::TextEdit::multiline(&mut draft.notes)
                                .desired_rows(2)
                                .desired_width(field_w)
                                .hint_text("Notes…"),
                        );
                        ui.end_row();
                    });
                if !draft.request.trim().is_empty() || !draft.response.trim().is_empty() {
                    ui.add_space(4.0);
                    let eid_note = draft
                        .entry_id
                        .map(|id| format!(" (linked to history #{id})"))
                        .unwrap_or_default();
                    ui.label(
                        RichText::new(format!(
                            "Attached HTTP evidence: {} B request, {} B response{eid_note}",
                            draft.request.len(),
                            draft.response.len()
                        ))
                        .size(theme::FONT_CAPTION)
                        .color(p.disabled),
                    );
                }
            });
        if !draft.error.is_empty() {
            ui.add_space(4.0);
            ui.label(RichText::new(&draft.error).color(p.error));
        }
        ui.add_space(8.0);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if theme::action_button(ui, p, "Add finding", true, egui::vec2(104.0, theme::CONTROL_H))
                .clicked()
            {
                save = true;
            }
            if theme::plain_button(ui, p, "Cancel", true).clicked() {
                cancel = true;
            }
        });
    });
    if save {
        app.manual_finding = Some(draft);
        let _ = submit_manual_finding(app);
    } else if !modal.should_close() && !cancel {
        app.manual_finding = Some(draft);
    }
}

/// Build executive report metadata for the selected task or whole project.
fn report_meta_for(app: &App, task: Option<usize>) -> crate::export::ReportMeta {
    let target = task
        .and_then(|ti| app.tasks.get(ti))
        .map(|t| t.title())
        .unwrap_or_else(|| app.project_name.clone());
    let scope_summary = {
        let cfg = app.global.proxy.config();
        let sc = &cfg.scope;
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
    let empty = crate::store::History::temporary();
    export_report_to_with_options(
        findings,
        &empty,
        path,
        &crate::export::ReportFilter::all(),
        &crate::export::ReportMeta::default(),
    )
}

fn export_report_to_with_options(
    findings: &[Finding],
    store: &crate::store::History,
    path: &std::path::Path,
    filter: &crate::export::ReportFilter,
    meta: &crate::export::ReportMeta,
) -> String {
    match crate::export::write_report_with_store(findings, store, path, filter, meta) {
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
    store: &crate::store::History,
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
    Some(export_report_to_with_options(findings, store, &path, filter, meta))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dash_app() -> (egui::Context, App) {
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        let mut app = App::new(&cc, Some("/dev/null".into()), Some(Tab::Dashboard), false);
        app.global.force_exit = false;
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
        app.dash_sub = 2; // Tasks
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
        app.dash_sub = 1; // Findings
        app.task_sel = 1;
        app.task_sub = 0;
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
        // Hover over a visible heading inside the inspector scroll area (Remediation itself may start clipped near the bottom)
        let at = center(find_rect(&update, "Finding detail", None));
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
        app.dash_sub = 2; // Tasks
        app.task_sub = 0; // Summary
        frame(&ctx, &mut app, vec![]);
        let update = frame(&ctx, &mut app, vec![]);
        let high_pos = center(find_rect(&update, "High", None));
        click_at(&ctx, &mut app, high_pos);
        assert_eq!(app.dash_sub, 1, "clicking severity label switches to Dashboard > Findings");
        assert_eq!(app.report_filter.min_severity, Severity::High);
        assert_eq!(app.finding_source_filter, FindingSourceFilter::Task(app.tasks[1].id));
    }

    #[test]
    fn audit_only_summary_omits_crawler_limits() {
        let (ctx, mut app) = issues_app();
        app.dash_sub = 2; // Tasks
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
        app.dash_sub = 1; // Findings
        app.task_sel = 1;
        app.task_sub = 0;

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

        app.finding_sel = Some(app.tasks[1].findings[1].dedup_key());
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
        app.global.drawer = Some(crate::state::DrawerTab::Findings);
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

    #[test]
    fn dashboard_overview_navigation_and_findings_badge() {
        let (ctx, mut app) = dash_app();
        let labels_of = |u: &Option<egui::accesskit::TreeUpdate>| -> Vec<String> {
            u.as_ref()
                .expect("accesskit output")
                .nodes
                .iter()
                .filter_map(|(_, n)| n.label().or_else(|| n.value()).map(str::to_string))
                .collect()
        };

        // Zero findings: sub-tab shows "Findings" without a count; pluralized card text; no duplicate buttons
        frame(&ctx, &mut app, vec![]);
        let l0 = labels_of(&frame(&ctx, &mut app, vec![]));
        for want in [
            "Overview",
            "Findings",
            "Tasks",
            "New scan",
            "Passive audit",
            "Recent events",
            "0 scan(s), 0 tool(s)",
        ] {
            assert!(l0.iter().any(|l| l == want), "Overview missing {want:?}: {l0:?}");
        }
        for unwanted in ["Manage tasks", "Open Event log", "Details"] {
            assert!(!l0.iter().any(|l| l == unwanted), "Overview should not duplicate {unwanted:?}: {l0:?}");
        }
        // Only the top command bar's Open browser icon button exists (no duplicate in Overview)
        assert_eq!(
            l0.iter().filter(|l| l.as_str() == "Open browser").count(),
            1,
            "Overview should not duplicate the top-bar Open browser button: {l0:?}"
        );

        // Clicking "Recent events" header opens the bottom Event log drawer
        let update = frame(&ctx, &mut app, vec![]);
        let ev_hdr = center(find_rect(&update, "Recent events", None));
        click_at(&ctx, &mut app, ev_hdr);
        assert_eq!(app.global.drawer, Some(DrawerTab::EventLog));
        app.global.drawer = None;

        // Add 1 scan finding + 1 imported finding -> sub-tab becomes "Findings (2)"
        app.tasks.push(Task {
            id: crate::state::next_task_id(),
            stop: None,
            pause: None,
            kind: TaskKind::Scan { crawl: false },
            url: "https://shop.test/".into(),
            capturing: false,
            running: false,
            requests: 5,
            findings: vec![Finding {
                cwe: 79,
                name: "Reflected XSS".into(),
                severity: Severity::High,
                confidence: crate::scan::Confidence::Firm,
                host: "shop.test".into(),
                path: "/search".into(),
                point: "query q".into(),
                detail: "Reflected input".into(),
                ..Default::default()
            }],
            log: vec!["Scan completed".into()],
        });
        app.findings.push(Finding {
            cwe: 601,
            name: "Open Redirect".into(),
            severity: Severity::Medium,
            confidence: crate::scan::Confidence::Firm,
            host: "shop.test".into(),
            path: "/next".into(),
            detail: "Redirected to external URL".into(),
            notes: "needs retest".into(),
            ..Default::default()
        });
        frame(&ctx, &mut app, vec![]);
        let l1 = labels_of(&frame(&ctx, &mut app, vec![]));
        assert!(l1.iter().any(|l| l == "Findings (2)"), "expected Findings (2) sub-tab: {l1:?}");

        // Clicking "High" severity in Overview jumps to Dashboard > Findings filtered to High
        let update1 = frame(&ctx, &mut app, vec![]);
        let high_pos = center(find_rect(&update1, "High", None));
        click_at(&ctx, &mut app, high_pos);
        assert_eq!(app.dash_sub, 1);
        assert_eq!(app.report_filter.min_severity, Severity::High);
        assert_eq!(app.finding_source_filter, FindingSourceFilter::All);

        // Tasks view exposes "Scan log" (not "Event log") and "View findings"
        app.dash_sub = 2;
        app.task_sel = 1;
        app.task_sub = 0;
        frame(&ctx, &mut app, vec![]);
        let task_labels = labels_of(&frame(&ctx, &mut app, vec![]));
        assert!(task_labels.iter().any(|l| l == "Scan log"), "Tasks scan view should name inner log tab 'Scan log': {task_labels:?}");
        assert!(task_labels.iter().any(|l| l == "View findings"), "Tasks scan view should offer 'View findings': {task_labels:?}");
    }

    #[test]
    fn unified_findings_filtering_triage_and_console_jump() {
        let (ctx, mut app) = dash_app();
        let tid = crate::state::next_task_id();
        app.tasks.push(Task {
            id: tid,
            stop: None,
            pause: None,
            kind: TaskKind::Scan { crawl: false },
            url: "https://api.test/".into(),
            capturing: false,
            running: false,
            requests: 3,
            findings: vec![Finding {
                cwe: 89,
                name: "SQL Injection".into(),
                severity: Severity::High,
                confidence: crate::scan::Confidence::Certain,
                host: "api.test".into(),
                path: "/users".into(),
                point: "param id".into(),
                detail: "SQL error".into(),
                ..Default::default()
            }],
            log: Vec::new(),
        });
        app.findings.push(Finding {
            cwe: 601,
            name: "Open Redirect".into(),
            severity: Severity::Medium,
            confidence: crate::scan::Confidence::Firm,
            host: "api.test".into(),
            path: "/go".into(),
            detail: "Unvalidated redirect".into(),
            notes: "triage-alpha".into(),
            ..Default::default()
        });
        app.dash_sub = 1;

        // Both scan and imported findings appear together
        let (total, matched, rows) = collect_filtered_findings(&app);
        assert_eq!(total, 2);
        assert_eq!(matched, 2);
        assert_eq!(rows.len(), 2);

        // Source filter: Imported only
        app.finding_source_filter = FindingSourceFilter::Imported;
        let (_, _, imp_rows) = collect_filtered_findings(&app);
        assert_eq!(imp_rows.len(), 1);
        assert_eq!(imp_rows[0].finding.name, "Open Redirect");

        // Source filter: specific task
        app.finding_source_filter = FindingSourceFilter::Task(tid);
        let (_, _, task_rows) = collect_filtered_findings(&app);
        assert_eq!(task_rows.len(), 1);
        assert_eq!(task_rows[0].finding.name, "SQL Injection");

        // Text search across CWE and notes
        app.finding_source_filter = FindingSourceFilter::All;
        app.finding_search = "triage-alpha".into();
        let (_, _, note_rows) = collect_filtered_findings(&app);
        assert_eq!(note_rows.len(), 1);
        assert_eq!(note_rows[0].finding.name, "Open Redirect");

        app.finding_search = "cwe-89".into();
        let (_, _, cwe_rows) = collect_filtered_findings(&app);
        assert_eq!(cwe_rows.len(), 1);
        assert_eq!(cwe_rows[0].finding.name, "SQL Injection");

        // jump_to_imported_finding resets filters and selects the exact imported row in Dashboard > Findings
        app.global.tab = Tab::Automation;
        let jumped = crate::ui_automation::console::jump_to_imported_finding(
            &mut app,
            "[new] [Medium] Open Redirect — api.test/go",
        );
        assert!(jumped);
        assert_eq!(app.global.tab, Tab::Dashboard);
        assert_eq!(app.dash_sub, 1);
        assert_eq!(app.finding_source_filter, FindingSourceFilter::All);
        assert!(app.finding_search.is_empty());
        assert_eq!(app.finding_sel, Some(app.findings[0].dedup_key()));

        // Triage on imported finding writes back to app.findings without hiding the row
        frame(&ctx, &mut app, vec![]);
        let update = frame(&ctx, &mut app, vec![]);
        let fp_btn = center(find_rect(&update, "Mark as false positive", Some(egui::accesskit::Role::Button)));
        click_at(&ctx, &mut app, fp_btn);
        assert_eq!(app.findings[0].severity, Severity::FalsePositive);
        assert_eq!(app.findings[0].status, FindingStatus::FalsePositive);

        let update_after = frame(&ctx, &mut app, vec![]);
        let undo_btn = center(find_rect(&update_after, "Undo false positive", Some(egui::accesskit::Role::Button)));
        click_at(&ctx, &mut app, undo_btn);
        assert_ne!(app.findings[0].severity, Severity::FalsePositive);
        assert_eq!(app.findings[0].status, FindingStatus::New);
    }

    #[test]
    fn cross_tab_actions_from_scan_and_imported_findings() {
        let (ctx, mut app) = dash_app();
        // 1. Scan finding with captured raw HTTP POST evidence on http:// task
        let raw_post = "POST /api/login HTTP/1.1\r\nHost: local.test:8080\r\nContent-Type: application/json\r\n\r\n{\"u\":\"a\"}";
        let raw_resp = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\n\r\nfail";
        app.tasks.push(Task {
            id: crate::state::next_task_id(),
            stop: None,
            pause: None,
            kind: TaskKind::Scan { crawl: false },
            url: "http://local.test:8080/".into(),
            capturing: false,
            running: false,
            requests: 2,
            findings: vec![Finding {
                cwe: 89,
                name: "SQL Injection".into(),
                severity: Severity::High,
                confidence: crate::scan::Confidence::Certain,
                host: "local.test:8080".into(),
                path: "/api/login".into(),
                detail: "SQL error".into(),
                request: raw_post.into(),
                response: raw_resp.into(),
                ..Default::default()
            }],
            log: Vec::new(),
        });
        // 2. Imported finding with URL only (no captured raw HTTP request)
        app.findings.push(Finding {
            cwe: 601,
            name: "Open Redirect".into(),
            severity: Severity::Medium,
            confidence: crate::scan::Confidence::Firm,
            host: "ext.test".into(),
            path: "/redir?to=evil".into(),
            detail: "Redirected".into(),
            ..Default::default()
        });

        // Verify finding_request_context for both
        let (m1, url1, req1, resp1) = actions::finding_request_context(&app, &app.tasks[1].findings[0], Some(1));
        assert_eq!(m1, "POST");
        assert_eq!(url1, "http://local.test:8080/api/login");
        assert_eq!(req1, raw_post);
        assert_eq!(resp1, raw_resp);

        let (m2, url2, req2, resp2) = actions::finding_request_context(&app, &app.findings[0], None);
        assert_eq!(m2, "GET");
        assert_eq!(url2, "https://ext.test/redir?to=evil");
        assert!(req2.starts_with("GET /redir?to=evil HTTP/1.1\r\nHost: ext.test\r\n"));
        assert!(resp2.is_empty());

        // Inspector action bar exposes Send to Repeater, Send to Intruder, Send to External Tool
        app.dash_sub = 1;
        app.finding_sel = Some(app.tasks[1].findings[0].dedup_key());
        frame(&ctx, &mut app, vec![]);
        let update = frame(&ctx, &mut app, vec![]);
        let rep_btn = center(find_rect(&update, "Send to Repeater", Some(egui::accesskit::Role::Button)));
        let _ = find_rect(&update, "Send to External Tool", Some(egui::accesskit::Role::Button));

        click_at(&ctx, &mut app, rep_btn);
        assert_eq!(app.global.tab, Tab::Repeater);
        assert_eq!(app.rep().url, "http://local.test:8080/api/login");
        assert_eq!(app.rep().request, raw_post);

        // Send imported URL-only finding to Intruder via inspector button
        app.global.tab = Tab::Dashboard;
        app.dash_sub = 1;
        app.finding_sel = Some(app.findings[0].dedup_key());
        frame(&ctx, &mut app, vec![]);
        let update2 = frame(&ctx, &mut app, vec![]);
        let int_btn = center(find_rect(&update2, "Send to Intruder", Some(egui::accesskit::Role::Button)));
        click_at(&ctx, &mut app, int_btn);
        assert_eq!(app.global.tab, Tab::Intruder);
        assert_eq!(app.int_target, "https://ext.test");
        assert!(app.int_template.starts_with("GET /redir?to=evil HTTP/1.1\r\n"));

        // External tool launch: edit_before_run / with_options opens Quick-Launch modal
        app.global.settings.external_tools.clear();
        app.global.settings.external_tools.push(crate::tokenize::ExternalTool {
            name: "probe".into(),
            command: "echo".into(),
            args: "{url}".into(),
            edit_before_run: true,
            ..Default::default()
        });
        let (_, _, rows) = collect_filtered_findings(&app);
        apply_finding_action(
            &mut app,
            &rows[1],
            FindingAction::External(crate::ui_tools::ExternalToolPick {
                index: 0,
                with_options: false,
            }),
        );
        let ql = app.quick_launch.as_ref().expect("edit_before_run tool should open Quick-Launch modal");
        assert_eq!(ql.ctx.url, "https://ext.test/redir?to=evil");
        assert!(ql.ctx.request.starts_with("GET /redir?to=evil HTTP/1.1\r\n"));

        // Immediate launch with edit_before_run: false and with_options: false
        app.quick_launch = None;
        app.global.settings.external_tools[0].edit_before_run = false;
        apply_finding_action(
            &mut app,
            &rows[0],
            FindingAction::External(crate::ui_tools::ExternalToolPick {
                index: 0,
                with_options: true,
            }),
        );
        assert!(app.quick_launch.is_some(), "Shift+Click / with_options forces Quick-Launch modal");

        app.quick_launch = None;
        apply_finding_action(
            &mut app,
            &rows[0],
            FindingAction::External(crate::ui_tools::ExternalToolPick {
                index: 0,
                with_options: false,
            }),
        );
        assert!(app.quick_launch.is_none(), "immediate launch skips Quick-Launch modal");
        assert!(!app.runs.snapshot().is_empty(), "immediate launch records a tool run");
    }

    #[test]
    fn passive_finding_resolves_entry_id_for_inspector_export_repeater_and_history_jump() {
        let (ctx, mut app) = dash_app();
        let raw_post = "POST /api/login HTTP/1.1\r\nHost: local.test\r\nCookie: session=abc\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nu=alice&p=123";
        let raw_resp = "HTTP/1.1 200 OK\r\nSet-Cookie: sid=xyz; Path=/\r\nContent-Length: 2\r\n\r\nok";
        let rec = app.recorder();
        let entry_id = rec
            .record(|id| crate::http::HttpEntry {
                row: crate::http::EntryRow {
                    id,
                    tool: "Scanner".into(),
                    method: "POST".into(),
                    host: "local.test".into(),
                    path: "/api/login".into(),
                    status: "200 OK".into(),
                    length: raw_resp.len(),
                    mime: "text/plain".into(),
                    url: "http://local.test/api/login".into(),
                    ..Default::default()
                },
                request: raw_post.into(),
                response: raw_resp.into(),
            })
            .expect("entry recorded");

        let mut passive_f = Finding::new(
            crate::scan::COOKIE_NO_HTTPONLY,
            crate::scan::Confidence::Certain,
            "local.test",
            "/api/login",
            "cookie without HttpOnly",
        );
        passive_f.point = "cookie \"sid\"".into();
        passive_f.entry_id = Some(entry_id);

        app.tasks.push(Task {
            id: crate::state::next_task_id(),
            stop: None,
            pause: None,
            kind: TaskKind::Scan { crawl: false },
            url: "Passive audit of 1 captured responses".into(),
            capturing: false,
            running: false,
            requests: 1,
            findings: vec![passive_f],
            log: Vec::new(),
        });

        // 1. finding_request_context resolves authentic POST + http:// URL + body/response from Store
        let (method, url, req, resp) = actions::finding_request_context(&app, &app.tasks[1].findings[0], Some(1));
        assert_eq!(method, "POST");
        assert_eq!(url, "http://local.test/api/login");
        assert_eq!(req, raw_post);
        assert_eq!(resp, raw_resp);

        // 2. finding_inspector shows Evidence and "Open in HTTP History" for entry_id
        app.dash_sub = 1;
        app.finding_sel = Some(app.tasks[1].findings[0].dedup_key());
        frame(&ctx, &mut app, vec![]);
        let update = frame(&ctx, &mut app, vec![]);
        let _ = find_rect(&update, "Request", None);
        let _ = find_rect(&update, "Response", None);
        let _ = find_rect(&update, "Open in HTTP History", Some(egui::accesskit::Role::Button));

        // 3. Send to Repeater loads authentic POST request and http:// URL
        let rep_btn = center(find_rect(&update, "Send to Repeater", Some(egui::accesskit::Role::Button)));
        click_at(&ctx, &mut app, rep_btn);
        assert_eq!(app.global.tab, Tab::Repeater);
        assert_eq!(app.rep().url, "http://local.test/api/login");
        assert_eq!(app.rep().request, raw_post);

        // 4. Open in HTTP History jumps to Proxy > HTTP history, selects entry_id, and clears mismatched tool filter
        app.global.tab = Tab::Dashboard;
        app.dash_sub = 1;
        app.history_tool_filter = Some("Proxy".into());
        frame(&ctx, &mut app, vec![]);
        let update_hist = frame(&ctx, &mut app, vec![]);
        let hist_btn = center(find_rect(&update_hist, "Open in HTTP History", Some(egui::accesskit::Role::Button)));
        click_at(&ctx, &mut app, hist_btn);
        assert_eq!(app.global.tab, Tab::Proxy);
        assert_eq!(app.proxy_sub, 1);
        assert_eq!(app.history_sel, Some(entry_id));
        assert!(app.history_tool_filter.is_none());

        // 5. Export resolves passive entry_id and highlights matched cookie name
        let dir = std::env::temp_dir().join(format!("forgeproxy-ui-export-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let html_path = dir.join("passive.html");
        let msg = export_report_to_with_options(
            &app.tasks[1].findings,
            &app.global.history,
            &html_path,
            &crate::export::ReportFilter::all(),
            &crate::export::ReportMeta::default(),
        );
        assert!(msg.contains("1 findings"), "{msg}");
        let html = std::fs::read_to_string(&html_path).unwrap();
        assert!(html.contains("POST /api/login"), "HTML includes resolved POST request");
        assert!(html.contains("Set-Cookie: "), "HTML includes resolved response");
        assert!(html.contains("<mark>sid</mark>"), "HTML includes cookie highlight");
        let _ = std::fs::remove_dir_all(&dir);

        // 6. Finding without entry_id does NOT show "Open in HTTP History"
        app.global.tab = Tab::Dashboard;
        app.dash_sub = 1;
        app.tasks[1].findings.clear();
        app.findings.push(Finding::new(
            crate::scan::OPEN_REDIRECT,
            crate::scan::Confidence::Firm,
            "ext.test",
            "/go",
            "redirects",
        ));
        app.finding_sel = Some(app.findings[0].dedup_key());
        frame(&ctx, &mut app, vec![]);
        let no_eid_update = frame(&ctx, &mut app, vec![]);
        let has_hist_btn = no_eid_update
            .as_ref()
            .expect("accesskit output")
            .nodes
            .iter()
            .any(|(_, n)| {
                n.label() == Some("Open in HTTP History")
                    && n.role() == egui::accesskit::Role::Button
            });
        assert!(!has_hist_btn, "Open in HTTP History button must be hidden when entry_id is None");
    }

    #[test]
    fn cross_task_dedup_synced_triage_sorting_and_stable_selection() {
        let (ctx, mut app) = dash_app();
        let make_task = |url: &str, findings: Vec<Finding>| Task {
            id: crate::state::next_task_id(),
            stop: None,
            pause: None,
            kind: TaskKind::Scan { crawl: false },
            url: url.into(),
            capturing: false,
            running: false,
            requests: 1,
            findings,
            log: Vec::new(),
        };

        // Task 1 has Medium (Firm) and Low (Certain)
        let mut f_med_t1 = Finding::new(
            crate::scan::HSTS_NOT_ENFORCED,
            crate::scan::Confidence::Firm,
            "shop.test",
            "/a",
            "no hsts",
        );
        f_med_t1.scheme = "https".into();
        f_med_t1.method = "GET".into();
        let mut f_low = Finding::new(
            crate::scan::COOKIE_NO_HTTPONLY,
            crate::scan::Confidence::Firm,
            "shop.test",
            "/login",
            "cookie",
        );
        f_low.scheme = "https".into();
        f_low.method = "GET".into();
        f_low.point = "cookie \"sid\"".into();
        app.tasks.push(make_task("https://shop.test/", vec![f_low.clone(), f_med_t1.clone()]));

        // Task 2 duplicates the host-level HSTS finding on /b with Certain confidence, plus adds Info
        let mut f_med_t2 = f_med_t1.clone();
        f_med_t2.path = "/b".into();
        f_med_t2.confidence = crate::scan::Confidence::Certain;
        let mut f_info = Finding::new(
            crate::scan::VERSION_BANNER,
            crate::scan::Confidence::Firm,
            "shop.test",
            "/b",
            "banner",
        );
        f_info.scheme = "https".into();
        app.tasks.push(make_task("https://shop.test/b", vec![f_med_t2, f_info]));

        // Imported also carries the same HSTS finding
        app.findings.push(f_med_t1.clone());

        // 1. Cross-task + imported deduplication and default sort (severity desc, confidence desc, name asc)
        let (total, matched, rows) = collect_filtered_findings(&app);
        assert_eq!(total, 3, "3 unique findings across 2 tasks + imported");
        assert_eq!(matched, 3);
        assert_eq!(rows.len(), 3);
        assert_eq!(non_fp_finding_count(&app), 3);
        assert_eq!(rows[0].finding.name, crate::scan::HSTS_NOT_ENFORCED.1);
        assert_eq!(rows[0].finding.confidence, crate::scan::Confidence::Certain);
        assert_eq!(rows[1].finding.name, crate::scan::COOKIE_NO_HTTPONLY.1);
        assert_eq!(rows[2].finding.name, crate::scan::VERSION_BANNER.1);

        // 2. Stable selection by FindingKey when a higher-severity finding arrives
        app.dash_sub = 1;
        app.finding_sel = Some(f_low.dedup_key());
        frame(&ctx, &mut app, vec![]);
        let f_crit = Finding {
            cwe: 78,
            name: "Command Injection".into(),
            severity: Severity::Critical,
            original_severity: Some(Severity::Critical),
            confidence: crate::scan::Confidence::Certain,
            scheme: "https".into(),
            host: "shop.test".into(),
            method: "POST".into(),
            path: "/exec".into(),
            ..Default::default()
        };
        crate::actions::take_in_findings(&mut app, vec![f_crit.clone()]);
        frame(&ctx, &mut app, vec![]);
        let update_sel = frame(&ctx, &mut app, vec![]);
        assert_eq!(
            app.finding_sel,
            Some(f_low.dedup_key()),
            "selection must remain on f_low even after Critical finding prepends at row 0"
        );
        let (_, _, rows_after) = collect_filtered_findings(&app);
        assert_eq!(rows_after[0].finding.name, "Command Injection");
        let inspector_labels: Vec<String> = update_sel
            .as_ref()
            .unwrap()
            .nodes
            .iter()
            .filter_map(|(_, n)| n.label().or_else(|| n.value()).map(str::to_string))
            .collect();
        assert!(
            inspector_labels.iter().any(|l| l == crate::scan::COOKIE_NO_HTTPONLY.1),
            "inspector should still show f_low: {inspector_labels:?}"
        );

        // 3. Clickable column sorting via header click and toggle_finding_sort
        let finding_hdr = center(find_rect(&update_sel, "Finding", None));
        click_at(&ctx, &mut app, finding_hdr);
        assert_eq!(app.finding_sort_col, crate::state::FindingSortCol::Name);
        assert!(app.finding_sort_asc);
        let (_, _, sorted_by_name_asc) = collect_filtered_findings(&app);
        let names_asc: Vec<&str> = sorted_by_name_asc.iter().map(|r| r.finding.name.as_str()).collect();
        assert_eq!(
            names_asc,
            [
                "Command Injection",
                crate::scan::COOKIE_NO_HTTPONLY.1,
                crate::scan::VERSION_BANNER.1,
                crate::scan::HSTS_NOT_ENFORCED.1,
            ]
        );
        toggle_finding_sort(&mut app, crate::state::FindingSortCol::Name);
        assert!(!app.finding_sort_asc);
        let (_, _, sorted_by_name_desc) = collect_filtered_findings(&app);
        assert_eq!(sorted_by_name_desc[0].finding.name, crate::scan::HSTS_NOT_ENFORCED.1);

        // 4. Synced triage via UI inspector propagates across Task 1, Task 2, and app.findings
        app.finding_sel = Some(f_med_t1.dedup_key());
        let rev_before = app.findings_rev;
        frame(&ctx, &mut app, vec![]);
        let update_hsts = frame(&ctx, &mut app, vec![]);
        let fp_btn = center(find_rect(&update_hsts, "Mark as false positive", Some(egui::accesskit::Role::Button)));
        click_at(&ctx, &mut app, fp_btn);
        assert!(app.findings_rev > rev_before, "triage edit must bump findings_rev");
        assert_eq!(non_fp_finding_count(&app), 3);
        let all_hsts_copies: Vec<&Finding> = app
            .tasks
            .iter()
            .flat_map(|t| t.findings.iter())
            .chain(app.findings.iter())
            .filter(|f| f.name == crate::scan::HSTS_NOT_ENFORCED.1)
            .collect();
        assert_eq!(all_hsts_copies.len(), 3);
        assert!(
            all_hsts_copies.iter().all(|f| f.is_false_positive()),
            "every duplicate copy must be marked FP with zero split-brain triage"
        );
    }

    #[test]
    fn manual_finding_creation_from_repeater_and_validation() {
        let (ctx, mut app) = dash_app();
        app.global.tab = Tab::Repeater;
        let raw_req = "POST /api/orders HTTP/1.1\r\nHost: shop.test\r\n\r\n{\"id\":42}";
        let raw_resp = "HTTP/1.1 200 OK\r\n\r\n{\"owner\":\"bob\"}";
        app.repeater_tabs[0].url = "https://shop.test/api/orders".into();
        app.repeater_tabs[0].method = "POST".into();
        app.repeater_tabs[0].request = raw_req.into();
        app.repeater_tabs[0].response = Some(raw_resp.into());

        frame(&ctx, &mut app, vec![]);
        let update = frame(&ctx, &mut app, vec![]);
        let actions_btn = center(find_rect(&update, "Actions", Some(egui::accesskit::Role::Button)));
        click_at(&ctx, &mut app, actions_btn);
        let update = frame(&ctx, &mut app, vec![]);
        let add_btn = center(find_rect(&update, "Add manual finding…", Some(egui::accesskit::Role::Button)));
        click_at(&ctx, &mut app, add_btn);

        let draft = app.manual_finding.as_ref().expect("manual finding modal opened");
        assert_eq!(draft.scheme, "https");
        assert_eq!(draft.method, "POST");
        assert_eq!(draft.host, "shop.test");
        assert_eq!(draft.path, "/api/orders");
        assert_eq!(draft.request, raw_req);
        assert_eq!(draft.response, raw_resp);
        assert_eq!(draft.entry_id, None);

        // Validation: empty title fails, bad CWE fails
        assert!(!submit_manual_finding(&mut app));
        assert!(!app.manual_finding.as_ref().unwrap().error.is_empty());

        if let Some(d) = app.manual_finding.as_mut() {
            d.name = "IDOR on Order Details".into();
            d.cwe_input = "not-a-cwe".into();
        }
        assert!(!submit_manual_finding(&mut app));
        assert!(app.manual_finding.as_ref().unwrap().error.contains("CWE"));

        // Proxy/Site Map pre-fill preserves entry_id and submits cleanly
        let draft_proxy = crate::state::ManualFindingDraft::from_exchange(
            "http://shop.test/admin?debug=1",
            "GET",
            "GET /admin?debug=1 HTTP/1.1\r\nHost: shop.test\r\n\r\n",
            "HTTP/1.1 200 OK\r\n\r\nsecret",
            Some(7),
        );
        assert_eq!(draft_proxy.entry_id, Some(7));
        assert_eq!(draft_proxy.scheme, "http");
        open_manual_finding(&mut app, draft_proxy);
        if let Some(d) = app.manual_finding.as_mut() {
            d.name = "Unauthenticated Admin Panel".into();
            d.cwe_input = "CWE-284".into();
            d.severity = Severity::High;
            d.confidence = crate::scan::Confidence::Certain;
            d.detail = "Admin panel accessible without auth.\nLine 2".into();
            d.notes = "Step 1\nStep 2".into();
        }
        let rev_before = app.findings_rev;
        assert!(submit_manual_finding(&mut app));
        assert!(app.manual_finding.is_none());
        assert_eq!(app.global.tab, Tab::Dashboard);
        assert_eq!(app.dash_sub, 1);
        assert!(app.findings_rev > rev_before);
        assert_eq!(app.findings.len(), 1);
        let saved = &app.findings[0];
        assert_eq!(saved.cwe, 284);
        assert_eq!(saved.severity, Severity::High);
        assert_eq!(saved.original_severity, Some(Severity::High));
        assert_eq!(saved.status, FindingStatus::Confirmed);
        assert_eq!(saved.entry_id, Some(7));
        assert_eq!(saved.notes, "Step 1\nStep 2");
        assert_eq!(app.finding_sel, Some(saved.dedup_key()));
    }

    #[test]
    fn individual_and_bulk_deletion_and_bulk_triage_sync_across_tasks() {
        let (ctx, mut app) = dash_app();
        let make_f = |def: crate::scan::IssueDef, path: &str| {
            let mut f = Finding::new(def, crate::scan::Confidence::Firm, "api.test", path, "detail");
            f.scheme = "https".into();
            f.method = "GET".into();
            f
        };
        let f_sql = make_f(crate::scan::SQL_INJECTION, "/items");
        let f_xss = make_f(crate::scan::REFLECTED_XSS, "/search");
        let f_open = make_f(crate::scan::OPEN_REDIRECT, "/go");

        // SQL Injection appears in BOTH Task 1 and app.findings (duplicate key)
        app.tasks.push(Task {
            id: crate::state::next_task_id(),
            stop: None,
            pause: None,
            kind: TaskKind::Scan { crawl: false },
            url: "https://api.test/".into(),
            capturing: false,
            running: false,
            requests: 2,
            findings: vec![f_sql.clone(), f_xss.clone()],
            log: Vec::new(),
        });
        app.findings.push(f_sql.clone());
        app.findings.push(f_open.clone());

        app.dash_sub = 1;
        app.finding_sel = Some(f_sql.dedup_key());
        frame(&ctx, &mut app, vec![]);
        let update = frame(&ctx, &mut app, vec![]);

        // Single delete via Inspector "Delete" removes BOTH copies of SQL Injection
        let rev0 = app.findings_rev;
        let del_btn = center(find_rect(&update, "Delete", Some(egui::accesskit::Role::Button)));
        click_at(&ctx, &mut app, del_btn);
        assert!(app.findings_rev > rev0);
        assert!(!app.tasks[1].findings.iter().any(|f| f.dedup_key() == f_sql.dedup_key()));
        assert!(!app.findings.iter().any(|f| f.dedup_key() == f_sql.dedup_key()));
        assert_ne!(app.finding_sel, Some(f_sql.dedup_key()));

        // Bulk select all -> Mark FP -> Delete selected
        frame(&ctx, &mut app, vec![]);
        let update2 = frame(&ctx, &mut app, vec![]);
        let sel_all = center(find_rect(&update2, "Select all", Some(egui::accesskit::Role::Button)));
        click_at(&ctx, &mut app, sel_all);
        assert_eq!(app.finding_multi_sel.len(), 2);

        frame(&ctx, &mut app, vec![]);
        let update3 = frame(&ctx, &mut app, vec![]);
        let mark_fp = center(find_rect(&update3, "Mark FP", Some(egui::accesskit::Role::Button)));
        click_at(&ctx, &mut app, mark_fp);
        assert_eq!(non_fp_finding_count(&app), 0);
        assert!(app.tasks[1].findings[0].is_false_positive());
        assert!(app.findings[0].is_false_positive());

        let del_sel = center(find_rect(&update3, "Delete selected", Some(egui::accesskit::Role::Button)));
        click_at(&ctx, &mut app, del_sel);
        assert!(app.tasks[1].findings.is_empty());
        assert!(app.findings.is_empty());
        assert!(app.finding_sel.is_none());
        assert!(app.finding_multi_sel.is_empty());
    }

    #[test]
    fn evidence_past_2kib_supports_show_full_and_jump_to_highlight() {
        let padding = "A".repeat(2400);
        let marker = "LEAKED_TOKEN_XYZ";
        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n{padding}\n{marker}\nend");
        let start = resp.find(marker).expect("marker present");
        let end = start + marker.len();
        assert!(end > EVIDENCE_PREVIEW_BYTES);

        // Preview hides highlight; full window reveals it and LayoutJob colors it
        let (prev_slice, prev_end, hidden) = evidence_window(&resp, &[(start, end)], false);
        assert_eq!(prev_end, EVIDENCE_PREVIEW_BYTES);
        assert_eq!(prev_slice.len(), EVIDENCE_PREVIEW_BYTES);
        assert!(hidden, "highlight past 2 KiB should be flagged in preview");

        let (full_slice, full_end, hidden_full) = evidence_window(&resp, &[(start, end)], true);
        assert_eq!(full_end, resp.len());
        assert!(!hidden_full);

        let p = &theme::DARK_WORKSTATION;
        let job_prev = highlighted_evidence_job(prev_slice, &[(start, end)], "", p);
        assert!(!job_prev.sections.iter().any(|s| s.format.background == p.find_current));
        let job_full = highlighted_evidence_job(full_slice, &[(start, end)], "", p);
        assert!(
            job_full
                .sections
                .iter()
                .any(|s| s.format.background == p.find_current && &job_full.text[s.byte_range.clone()] == marker),
            "full view must render highlight past 2 KiB"
        );

        // Inspector shows "Show full" and "Jump to highlight"; clicking reveals full response
        let (ctx, mut app) = dash_app();
        let mut f = Finding::new(
            crate::scan::SECRET_IN_RESPONSE,
            crate::scan::Confidence::Certain,
            "api.test",
            "/cfg",
            "secret past 2k",
        );
        f.response = resp.clone();
        f.resp_highlights = vec![(start, end)];
        app.finding_sel = Some(f.dedup_key());
        app.findings.push(f);

        let run_frame = |ctx: &egui::Context, app: &mut App, events: Vec<egui::Event>| {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1400.0, 1200.0))),
                events,
                ..Default::default()
            };
            ctx.run(input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    findings_view(app, ui, &theme::DARK_WORKSTATION, FindingsLayout::SideBySide);
                });
            })
            .platform_output
            .accesskit_update
        };
        let click_sbs = |ctx: &egui::Context, app: &mut App, at: egui::Pos2| {
            let btn = |pressed| egui::Event::PointerButton {
                pos: at,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: Default::default(),
            };
            run_frame(ctx, app, vec![egui::Event::PointerMoved(at), btn(true)]);
            run_frame(ctx, app, vec![btn(false)]);
            run_frame(ctx, app, vec![]);
        };

        run_frame(&ctx, &mut app, vec![]);
        let update = run_frame(&ctx, &mut app, vec![]);
        let _ = find_rect(&update, "Show full", Some(egui::accesskit::Role::Button));
        let jump_btn = center(find_rect(&update, "Jump to highlight", Some(egui::accesskit::Role::Button)));
        assert!(jump_btn.y < 1200.0, "Jump to highlight button should be visible: {jump_btn:?}");
        click_sbs(&ctx, &mut app, jump_btn);

        run_frame(&ctx, &mut app, vec![]);
        let update_full = run_frame(&ctx, &mut app, vec![]);
        let _ = find_rect(&update_full, "Show preview", Some(egui::accesskit::Role::Button));
        let nodes = &update_full.as_ref().expect("accesskit").nodes;
        assert!(
            nodes.iter().any(|(_, n)| {
                n.label().is_some_and(|l| l.contains(marker))
                    || n.value().is_some_and(|v| v.contains(marker))
            }),
            "expanded evidence should render marker past 2 KiB"
        );
    }

    #[test]
    fn merge_duplicate_finding_preserves_triage_in_both_directions() {
        // dst has higher evidence score, incoming carries analyst triage
        let mut dst = Finding {
            confidence: crate::scan::Confidence::Firm,
            request: "GET / HTTP/1.1\r\n\r\n".into(),
            response: "HTTP/1.1 200 OK\r\n\r\n".into(),
            ..Default::default()
        };
        let mut incoming = Finding {
            confidence: crate::scan::Confidence::Tentative,
            notes: "verified by analyst".into(),
            ..Default::default()
        };
        incoming.status = FindingStatus::Confirmed;
        incoming.severity_override = Some(Severity::High);
        incoming.severity = Severity::High;

        merge_duplicate_finding(&mut dst, incoming);
        assert_eq!(dst.status, FindingStatus::Confirmed);
        assert_eq!(dst.severity_override, Some(Severity::High));
        assert_eq!(dst.severity, Severity::High);
        assert_eq!(dst.notes, "verified by analyst");

        // dst has higher evidence score, incoming is FalsePositive
        let mut dst_fp = Finding {
            confidence: crate::scan::Confidence::Firm,
            request: "GET / HTTP/1.1\r\n\r\n".into(),
            response: "HTTP/1.1 200 OK\r\n\r\n".into(),
            severity: Severity::Medium,
            ..Default::default()
        };
        let mut inc_fp = Finding {
            confidence: crate::scan::Confidence::Tentative,
            severity: Severity::Info,
            ..Default::default()
        };
        inc_fp.status = FindingStatus::FalsePositive;
        merge_duplicate_finding(&mut dst_fp, inc_fp);
        assert_eq!(dst_fp.status, FindingStatus::FalsePositive);
        assert_eq!(dst_fp.severity, Severity::Info);

        // incoming has higher evidence score, dst is Confirmed
        let mut dst_conf = Finding {
            confidence: crate::scan::Confidence::Tentative,
            status: FindingStatus::Confirmed,
            ..Default::default()
        };
        let inc_rich = Finding {
            confidence: crate::scan::Confidence::Firm,
            request: "GET / HTTP/1.1\r\n\r\n".into(),
            response: "HTTP/1.1 200 OK\r\n\r\n".into(),
            ..Default::default()
        };
        merge_duplicate_finding(&mut dst_conf, inc_rich);
        assert_eq!(dst_conf.status, FindingStatus::Confirmed);
    }
}
