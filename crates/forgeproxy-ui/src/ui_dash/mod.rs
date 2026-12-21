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

mod findings;
pub(crate) use findings::*;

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
mod tests;
