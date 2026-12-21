use super::*;

// ---- HTTP history capture bar & unified traffic view ---------------------

/// Capture switch and storage limits strip shown at the top of Proxy > HTTP history.
/// `app.global.capture_paused` is shared across the proxy listener and all background tools.
pub fn capture_toolbar(app: &mut App, ui: &mut Ui, p: &Palette) {
    let paused = app.global.capture_paused.load(std::sync::atomic::Ordering::Relaxed);
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        let toggle_tip = if paused {
            "Resume recording HTTP traffic from all tools (Proxy, Repeater, Intruder, Scanner, Sequencer)"
        } else {
            "Pause recording HTTP traffic from all tools (Proxy, Repeater, Intruder, Scanner, Sequencer)"
        };
        if theme::plain_button(ui, p, if paused { "Resume capture" } else { "Pause capture" }, true)
            .on_hover_text(toggle_tip)
            .clicked()
        {
            app.global.capture_paused.store(!paused, std::sync::atomic::Ordering::Relaxed);
        }
        let mib = |n: u64| n >> 20;
        let kept = app.global.settings.max_entries;
        let proxy_running = app.global.proxy.running.load(std::sync::atomic::Ordering::Relaxed);
        let (badge, col) = if paused {
            ("Capture paused", p.warning)
        } else if proxy_running {
            ("Capturing", p.success)
        } else {
            ("Armed (listener off)", p.warning)
        };
        let limits = format!(
            "Controls recording across all tools (Proxy, Repeater, Intruder, Scanner, Sequencer). Keeps up to {kept} requests ({}). Proxy bodies up to {} MiB ({} MiB buffered); tools read up to {} KiB.",
            if app.global.settings.pause_when_full { "pauses when full" } else { "rolling buffer" },
            mib(crate::proxy::MAX_REQUEST_BODY),
            mib(crate::proxy::MAX_BUFFERED),
            app.global.settings.max_body_kib
        );
        theme::status_badge(ui, p, badge, col).on_hover_text(&limits);
    });
}

/// Distinct tool names for the `Tool:` dropdown: `"Proxy"` pinned first, followed by sorted
/// distinct non-Proxy tool names present in `history`.
pub fn history_tool_options(history: &crate::store::History) -> Vec<String> {
    let mut others = std::collections::BTreeSet::new();
    for e in history.rows().iter() {
        let t = e.tool.trim();
        if !t.is_empty() && t != "Proxy" {
            others.insert(t.to_string());
        }
    }
    let mut out = Vec::with_capacity(1 + others.len());
    out.push("Proxy".to_string());
    out.extend(others);
    out
}

#[derive(Clone, Copy)]
enum ExportFormat {
    Har,
    Csv,
}

/// Pick a file and write the chosen rows to it, returning a status line to show. `None` when
/// the save dialog is dismissed.
fn run_export(fmt: ExportFormat, rows: &[std::sync::Arc<crate::http::EntryRow>], store: &crate::store::History) -> Option<String> {
    let (ext, name) = match fmt {
        ExportFormat::Har => ("har", "history.har"),
        ExportFormat::Csv => ("csv", "history.csv"),
    };
    let path = rfd::FileDialog::new().add_filter(ext.to_uppercase(), &[ext]).set_file_name(name).save_file()?;
    let written = match fmt {
        // the messages are read from the store one at a time and written straight out
        ExportFormat::Har => (|| -> std::io::Result<()> {
            let ids: std::collections::HashSet<usize> = rows.iter().map(|r| r.id).collect();
            let mut w = crate::export::HarWriter::new(std::io::BufWriter::new(std::fs::File::create(&path)?))?;
            let mut failed = None;
            store.for_each_where(|r| ids.contains(&r.id), |e| {
                if failed.is_none() {
                    failed = w.add(&e).err();
                }
            });
            match failed {
                Some(e) => Err(e),
                None => w.finish().map(|_| ()),
            }
        })(),
        // a CSV holds the table's columns only, which are in memory already
        ExportFormat::Csv => std::fs::write(&path, crate::export::to_csv(rows)),
    };
    Some(match written {
        Ok(()) => format!("Exported {} requests to {}", rows.len(), path.display()),
        Err(e) => format!("Couldn't write {}: {e}", path.display()),
    })
}

/// The HTTP history "Export" menu: HAR or CSV, of the filtered rows or of everything.
fn export_dropdown(ui: &mut Ui, filtered: &[std::sync::Arc<crate::http::EntryRow>], history: &crate::store::History) {
    let p = if ui.visuals().dark_mode {
        &theme::DARK_WORKSTATION
    } else {
        &theme::LIGHT_WORKSTATION
    };
    theme::menu_button(ui, p, "history_export", "Export", |ui| {
        let options = [
            ("HAR — filtered rows…", ExportFormat::Har, false),
            ("HAR — all requests…", ExportFormat::Har, true),
            ("CSV — filtered rows…", ExportFormat::Csv, false),
            ("CSV — all requests…", ExportFormat::Csv, true),
        ];
        for (label, fmt, use_all) in options {
            if theme::menu_item(ui, p, label, None).clicked() {
                // only the rows are copied (no bodies), and only when everything was asked for
                let all_rows: Vec<std::sync::Arc<crate::http::EntryRow>>;
                let src: &[std::sync::Arc<crate::http::EntryRow>] = if use_all {
                    all_rows = history.rows().iter().cloned().collect();
                    &all_rows
                } else {
                    filtered
                };
                if let Some(m) = run_export(fmt, src, history) {
                    let kind = if m.starts_with("Couldn't") {
                        theme::NoticeKind::Error
                    } else {
                        theme::NoticeKind::Success
                    };
                    theme::push_toast(ui.ctx(), kind, m);
                }
                theme::close_bar_popup(ui);
            }
        }
    });
}

/// What the filtered, sorted traffic table was last built from. While none of it changes the
/// table is not rebuilt: the window repaints on every mouse move and while traffic arrives,
/// and filtering and sorting tens of thousands of rows each time is what made it lag.
#[derive(Clone, PartialEq)]
struct TrafficKey {
    len: usize,
    first_id: usize,
    last_id: usize,
    revision: u64,
    filter: crate::history::HistoryFilter,
    scope: crate::scope::TargetScope,
    skip: Vec<String>,
    /// Worker hit set address for the active unified query.
    hits: usize,
    /// Project + global preset lists so edits invalidate the cache.
    project_presets: Vec<crate::query::FilterPreset>,
    global_presets: Vec<crate::query::FilterPreset>,
    /// Invalidates the cache whenever user TrafficFilter scripts change.
    script_revision: u64,
    /// Single-select tool filter (`None` = All tools).
    tool_filter: Option<String>,
    /// Invalidates the cache on project reset/open.
    project_epoch: u64,
}

#[derive(Clone)]
struct TrafficRows {
    key: TrafficKey,
    rows: std::sync::Arc<Vec<std::sync::Arc<crate::http::EntryRow>>>,
    in_view: usize,
    filter_errors: std::sync::Arc<Vec<String>>,
}

/// The rows the table shows, how many entries the view holds before filtering, whether a
/// search of the messages is still reading, and any traffic-filter script diagnostics:
/// from the cache when nothing it was built from has changed, else rebuilt and cached.
type TrafficRowsResult = (
    std::sync::Arc<Vec<std::sync::Arc<crate::http::EntryRow>>>,
    usize,
    bool,
    std::sync::Arc<Vec<String>>,
);

fn traffic_rows(
    app: &App,
    ctx: &egui::Context,
) -> TrafficRowsResult {
    let id = egui::Id::new("traffic_rows");
    let (hits, searching) = filter_hits(app, ctx);
    let all = app.global.history.rows();
    let key = TrafficKey {
        len: all.len(),
        first_id: all.front().map_or(0, |e| e.id),
        last_id: all.back().map_or(0, |e| e.id),
        revision: app.global.history.revision(),
        filter: app.history_filter.clone(),
        scope: app.target_scope.clone(),
        skip: app.skip_extensions.clone(),
        hits: hits.query.as_ref().map_or(0, |h| std::sync::Arc::as_ptr(h) as usize),
        project_presets: app.project.filter_presets.clone(),
        global_presets: app.global.settings.filter_presets.clone(),
        script_revision: app.global.script_revision,
        tool_filter: app.history_tool_filter.clone(),
        project_epoch: app.global.project_epoch,
    };
    if let Some(c) = ctx.data(|d| d.get_temp::<TrafficRows>(id)).filter(|c| c.key == key) {
        return (c.rows, c.in_view, searching, c.filter_errors);
    }
    let compiled_query = app
        .history_filter
        .compile_query(&app.project.filter_presets, &app.global.settings.filter_presets)
        .and_then(|r| r.ok());
    let in_view: Vec<&std::sync::Arc<crate::http::EntryRow>> = all
        .iter()
        .filter(|e| match &app.history_tool_filter {
            Some(tool) => e.tool == *tool,
            None => true,
        })
        .collect();
    let compiled_filters = if crate::script::has_active_traffic_filters(&app.global.settings.scripts) {
        Some(crate::script::CompiledTrafficFilters::compile(&app.global.settings.scripts))
    } else {
        None
    };
    let mut rows: Vec<std::sync::Arc<crate::http::EntryRow>> = in_view
        .iter()
        .filter(|e| {
            app.history_filter.matches_with_compiled(
                e,
                &app.target_scope,
                &app.skip_extensions,
                &hits,
                compiled_query.as_deref(),
            ) && compiled_filters
                .as_ref()
                .is_none_or(|f| f.matches(e, app.target_scope.is_in_scope(&e.url)))
        })
        .map(|e| (*e).clone())
        .collect();
    let filter_errors = std::sync::Arc::new(
        compiled_filters.map(|f| f.errors()).unwrap_or_default(),
    );
    let in_view_len = in_view.len();
    drop(all);
    app.history_filter.sort(&mut rows);
    let rows = std::sync::Arc::new(rows);
    ctx.data_mut(|d| {
        d.insert_temp(
            id,
            TrafficRows {
                key,
                rows: rows.clone(),
                in_view: in_view_len,
                filter_errors: filter_errors.clone(),
            },
        );
    });
    (rows, in_view_len, searching, filter_errors)
}

/// What the worker running the unified query has found (when the query requires FTS5 or raw
/// message bodies), and whether it is still running.
pub fn filter_hits(app: &App, ctx: &egui::Context) -> (crate::history::FilterHits, bool) {
    let compiled = app
        .history_filter
        .compile_query(&app.project.filter_presets, &app.global.settings.filter_presets);
    let query = match compiled {
        Some(Ok(q)) if !q.is_row_only() => {
            let repaint = ctx.clone();
            Some(app.message_search.query_hits(
                app.history_filter.query.trim().to_string(),
                q,
                &app.global.history,
                move || repaint.request_repaint(),
            ))
        }
        _ => None,
    };
    let searching = query.as_ref().is_some_and(|h| h.searching);
    (crate::history::FilterHits { query: query.map(|h| h.hits) }, searching)
}

/// Recorded HTTP traffic in Proxy > HTTP history, with a single-select `Tool:` filter,
/// filter ribbon, sortable table, and resizable request/response inspector pane.
pub fn traffic_view(app: &mut App, ui: &mut Ui, p: &Palette) {
    let (hist, in_view_len, searching, filter_errors) = traffic_rows(app, ui.ctx());
    let hist: &[std::sync::Arc<crate::http::EntryRow>] = &hist;
    if !app.history_multi_sel.is_empty() {
        let visible_ids: std::collections::HashSet<usize> = hist.iter().map(|e| e.id).collect();
        app.history_multi_sel.retain(|id| visible_ids.contains(id));
    }
    let history_handle = app.global.history.clone();
    let tool_options = history_tool_options(&app.global.history);
    let mut tool_filter = app.history_tool_filter.clone();
    let mut tool_changed = false;
    let mut clear_multi_sel = false;
    let multi_count = app.history_multi_sel.len();
    crate::ui_proxy::filter_ribbon_with_trailing(app, ui, p, hist.len(), in_view_len, searching, |ui| {
        if multi_count > 1 {
            if theme::compact_button(ui, p, "Clear", true).on_hover_text("Clear multi-row selection").clicked() {
                clear_multi_sel = true;
            }
            theme::status_pill(ui, p, &format!("{multi_count} selected"), p.badge_info);
        }
        export_dropdown(ui, hist, &history_handle);
        let selected_tool = tool_filter.as_deref().unwrap_or("All tools");
        egui::ComboBox::from_id_salt("history_tool_filter")
            .selected_text(selected_tool)
            .width(104.0)
            .show_ui(ui, |ui| {
                if ui.selectable_label(tool_filter.is_none(), "All tools").clicked() {
                    tool_filter = None;
                    tool_changed = true;
                }
                for name in &tool_options {
                    let is_sel = tool_filter.as_deref() == Some(name.as_str());
                    if ui.selectable_label(is_sel, name).clicked() {
                        tool_filter = Some(name.clone());
                        tool_changed = true;
                    }
                }
            });
        ui.label(RichText::new("Tool:").size(theme::FONT_CAPTION).color(p.disabled));
    });
    if clear_multi_sel {
        app.history_multi_sel.clear();
    }
    if tool_changed {
        app.history_tool_filter = tool_filter;
    }
    if crate::script::has_active_traffic_filters(&app.global.settings.scripts) {
        let names: Vec<&str> = app
            .global
            .settings
            .scripts
            .iter()
            .filter(|s| s.enabled && s.kind == crate::script::ScriptKind::TrafficFilter)
            .map(|s| s.name.as_str())
            .collect();
        ui.add_space(2.0);
        ui.horizontal(|ui| {
            if theme::status_pill(ui, p, &format!("Script filter active ({})", names.len()), p.badge_info)
                .on_hover_text(format!("Active TrafficFilter scripts: {}\nClick to open Automation > Scripts", names.join(", ")))
                .clicked()
            {
                app.global.tab = Tab::Automation;
                app.global.automation_subtab = 1;
            }
            if !filter_errors.is_empty() {
                let label = if filter_errors.len() == 1 {
                    "1 filter error".to_string()
                } else {
                    format!("{} filter errors", filter_errors.len())
                };
                if theme::status_pill(ui, p, &label, p.error)
                    .on_hover_text(filter_errors.join("\n"))
                    .clicked()
                {
                    app.global.tab = Tab::Automation;
                    app.global.automation_subtab = 1;
                }
            }
        });
    }
    ui.add_space(4.0);
    let source_tab = Tab::Proxy;
    let mut menu_pick: Option<(std::sync::Arc<crate::http::EntryRow>, String, crate::ui_proxy::RowAction)> = None;
    let sel_id = app.history_sel;
    let mut clicked: Option<(usize, usize, bool, egui::Modifiers)> = None;
    let mut right_clicked: Option<usize> = None;
    let mut close_detail = false;
    // the open entry's request and response are read from the store (its cache, after the
    // first frame); no other row's are
    let selected = app.history_sel.and_then(|id| app.global.history.load(id));

    let avail = ui.available_height();
    if let Some(e) = selected {
        let view_tag = "hist";
        let max_detail = (avail - 120.0).max(80.0);
        let min_detail = 140.0_f32.min(max_detail);
        egui::TopBottomPanel::bottom(egui::Id::new("traffic_detail"))
            .resizable(true)
            .default_height(300.0_f32.clamp(min_detail, max_detail))
            .min_height(min_detail)
            .max_height(max_detail)
            .frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin { top: 6, ..Default::default() }))
            .show_separator_line(true)
            .show_inside(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if theme::compact_button(ui, p, "×", true).on_hover_text("Close detail pane").clicked() {
                            close_detail = true;
                        }
                        crate::ui_inspector::toggle_button(ui, &mut app.global.inspector);
                        ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                            ui.label(bold(format!("#{}", e.id), theme::FONT_UI).color(p.strong));
                            ui.label(bold(&e.method, theme::FONT_CAPTION).color(method_color(p, &e.method)));
                            if !e.status.is_empty() {
                                let short_st = e.status.split_whitespace().next().unwrap_or(&e.status);
                                theme::status_badge(ui, p, short_st, crate::ui_core::status_color(p, &e.status))
                                    .on_hover_text(&e.status);
                            }
                            if e.elapsed_ms > 0 {
                                ui.label(
                                    RichText::new(format!("{} ms", e.elapsed_ms))
                                        .size(theme::FONT_CAPTION)
                                        .monospace()
                                        .color(p.disabled),
                                );
                            }
                            if theme::plain_button(ui, p, "Repeater", true).on_hover_text("Send to Repeater").clicked() { actions::send_to(app, &e, actions::SendTo::Repeater); }
                            if theme::plain_button(ui, p, "Intruder", true).on_hover_text("Send to Intruder").clicked() { actions::send_to(app, &e, actions::SendTo::Intruder); }
                            theme::menu_button(ui, p, "tv_send_to", "Actions", |ui| {
                                if theme::context_menu_item(ui, p, "Send to Sequencer", None, true).clicked() { actions::send_to(app, &e, actions::SendTo::Sequencer); theme::close_bar_popup(ui); }
                                if theme::context_menu_item(ui, p, "Send to Comparer (request)", None, true).clicked() { actions::send_to(app, &e, actions::SendTo::ComparerRequest); theme::close_bar_popup(ui); }
                                if theme::context_menu_item(ui, p, "Send to Comparer (response)", None, true).clicked() { actions::send_to(app, &e, actions::SendTo::Comparer); theme::close_bar_popup(ui); }
                                if theme::context_menu_item(ui, p, "Send to Decoder", None, true).clicked() { actions::send_to(app, &e, actions::SendTo::Decoder); theme::close_bar_popup(ui); }
                                if theme::context_menu_item(ui, p, "Send to Organizer", None, true).clicked() { actions::send_to(app, &e, actions::SendTo::Organizer); theme::close_bar_popup(ui); }
                                ui.separator();
                                if theme::context_menu_item(ui, p, "Copy as cURL", None, true).clicked() {
                                    ui.ctx().copy_text(actions::entry_as_curl(&e));
                                    theme::push_toast(ui.ctx(), theme::NoticeKind::Success, "Copied as cURL");
                                    theme::close_bar_popup(ui);
                                }
                                if theme::context_menu_item(ui, p, "Add host to scope", None, true).clicked() {
                                    actions::send_to(app, &e, actions::SendTo::Scope);
                                    theme::close_bar_popup(ui);
                                }
                            });
                            if ui.available_width() > 60.0 {
                                let url = actions::entry_url(&e);
                                ui.add(
                                    egui::Label::new(RichText::new(&url).monospace().size(theme::FONT_CAPTION).color(p.disabled))
                                        .truncate(),
                                )
                                .on_hover_text(&url);
                            }
                        });
                    });
                });
                ui.add_space(4.0);
                crate::ui_proxy::annotation_bar(ui, p, &app.global.history, &e.row, "traffic_ann_hist");
                ui.add_space(4.0);
                let name = format!("{} #{}", actions::history_name(&e), e.id);
                // Inspector sits outside any ScrollArea as a sibling right panel
                let (req_t, resp_t) = (e.request.text(), e.response.text());
                crate::ui_inspector::inspector_panel(ui, p, &mut app.global.inspector, view_tag, &e.id.to_string(), &req_t, Some(&resp_t));
                // Bound the message columns inside an auto_shrink([false, false]) ScrollArea so
                // closing the Inspector (or dragging the splitter) never drifts the panel height.
                egui::ScrollArea::vertical()
                    .id_salt("traffic_detail_scroll")
                    .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::VisibleWhenNeeded)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let h = (ui.available_height() - 24.0).max(40.0);
                        let w = ui.available_width().max(0.0);
                        let (out_req, out_resp) = if w < 180.0 {
                            theme::columns(ui, 2, |cols| {
                                cols[0].label(bold("Request", theme::FONT_UI).color(p.strong));
                                let req_v = editor::message_view_bytes(&mut cols[0], p, &format!("tv_req_{view_tag}"), &req_t, e.request.bytes(), h);
                                cols[1].label(bold("Response", theme::FONT_UI).color(p.strong));
                                let resp_v = editor::message_view_bytes(&mut cols[1], p, &format!("tv_resp_{view_tag}"), &resp_t, e.response.bytes(), h);
                                (req_v, resp_v)
                            })
                        } else {
                            let min_w = (w * 0.25).max(80.0).min(w);
                            let max_w = (w * 0.75).max(min_w).min(w);
                            let resp_v = egui::SidePanel::right(egui::Id::new("tv_resp_split"))
                                .resizable(true)
                                .default_width((w / 2.0).clamp(min_w, max_w))
                                .width_range(min_w..=max_w)
                                .frame(egui::Frame::new().inner_margin(egui::Margin { left: 6, ..Default::default() }))
                                .show_inside(ui, |ui| {
                                    ui.label(bold("Response", theme::FONT_UI).color(p.strong));
                                    editor::message_view_bytes(ui, p, &format!("tv_resp_{view_tag}"), &resp_t, e.response.bytes(), h)
                                })
                                .inner;
                            let req_v = egui::CentralPanel::default()
                                .frame(egui::Frame::new().inner_margin(egui::Margin { right: 6, ..Default::default() }))
                                .show_inside(ui, |ui| {
                                    ui.label(bold("Request", theme::FONT_UI).color(p.strong));
                                    editor::message_view_bytes(ui, p, &format!("tv_req_{view_tag}"), &req_t, e.request.bytes(), h)
                                })
                                .inner;
                            (req_v, resp_v)
                        };
                        let e_url = actions::entry_url(&e);
                        let e_req = actions::raw_request(&e);
                        attach_view_context_menu(&out_req, &req_t, app, source_tab, &e_url, &e_req, Some(&resp_t), &format!("{name} request"));
                        attach_view_context_menu(&out_resp, &resp_t, app, source_tab, &e_url, &e_req, Some(&resp_t), &format!("{name} response"));
                    });
            });
    }

    let show_tool_col = app.history_tool_filter.is_none();
    egui::CentralPanel::default().frame(egui::Frame::NONE).show_inside(ui, |ui| {
        let table_h = ui.available_height().max(100.0);
        let col_spec: &[(f32, f32)] = if show_tool_col { &HISTORY_COLS } else { &HISTORY_COLS_NO_TOOL };
        theme::fitted_table(ui, p, ("traffic_table", show_tool_col), table_h, col_spec, |ui, w| {
            use crate::history::HistorySortColumn as C;
            let sort_click = if show_tool_col {
                let cols: &[(&str, f32, C)] = &[("#", w[0], C::Id), ("Time", w[1], C::Time), ("Tool", w[2], C::Tool), ("Method", w[3], C::Method), ("Host", w[4], C::Host),
                    ("Path", w[5], C::Path), ("Operation", w[6], C::Operation), ("Status code", w[7], C::Status),
                    ("Length", w[8], C::Length), ("MIME type", w[9], C::Mime), ("Proto", w[10], C::Protocol), ("Note", w[11], C::Note)];
                theme::sort_header(ui, p, cols, app.history_filter.sort_column, app.history_filter.sort_ascending)
            } else {
                let cols: &[(&str, f32, C)] = &[("#", w[0], C::Id), ("Time", w[1], C::Time), ("Method", w[2], C::Method), ("Host", w[3], C::Host),
                    ("Path", w[4], C::Path), ("Operation", w[5], C::Operation), ("Status code", w[6], C::Status),
                    ("Length", w[7], C::Length), ("MIME type", w[8], C::Mime), ("Proto", w[9], C::Protocol), ("Note", w[10], C::Note)];
                theme::sort_header(ui, p, cols, app.history_filter.sort_column, app.history_filter.sort_ascending)
            };
            if let Some(col) = sort_click {
                app.history_filter.click_column(col);
            }
            if hist.is_empty() {
                egui::Frame::new().inner_margin(egui::Margin::symmetric(10, 8)).show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("No requests match the active filter.").size(theme::FONT_UI).color(p.disabled));
                        if let Some(ref selected_tool) = app.history_tool_filter {
                            if theme::compact_button(ui, p, "Switch to All tools", true)
                                .on_hover_text(format!("Currently filtered to {selected_tool}; show requests from every tool"))
                                .clicked()
                            {
                                app.history_tool_filter = None;
                            }
                        }
                        if !app.history_filter.is_default_filter() && theme::compact_button(ui, p, "Reset filters", true).clicked() {
                            app.history_filter.reset_filter();
                        }
                        if in_view_len > 0
                            && (app.history_filter.hide_static_assets || app.history_filter.hide_browser_noise)
                            && theme::compact_button(ui, p, "Show all", true).clicked()
                        {
                            app.history_filter.hide_static_assets = false;
                            app.history_filter.hide_browser_noise = false;
                        }
                    });
                });
                return;
            }
            let cur_idx = sel_id.and_then(|id| hist.iter().position(|e| e.id == id));
            let mut scroll_to_idx: Option<usize> = app
                .history_scroll_to
                .take()
                .and_then(|id| hist.iter().position(|e| e.id == id));
            if !app.has_modal_or_overlay() {
                if let Some(next_idx) = theme::table_arrow_nav(ui, hist.len(), cur_idx) {
                    clicked = Some((next_idx, hist[next_idx].id, false, egui::Modifiers::NONE));
                    scroll_to_idx = Some(next_idx);
                } else if sel_id.is_some() && app.global.drawer.is_none() && theme::detail_escape_pressed(ui) {
                    close_detail = true;
                }
            }
            egui::ScrollArea::vertical().id_salt("traffic").auto_shrink([false, false]).show_rows(ui, theme::ROW_HEIGHT, hist.len(), |ui, range| {
                if let Some(idx) = scroll_to_idx {
                    theme::scroll_row_into_view(ui, idx);
                }
                for (i, e) in hist.iter().enumerate().skip(range.start).take(range.len()) {
                    let selected = sel_id == Some(e.id) || app.history_multi_sel.contains(&e.id);
                    let tint = e.highlight.and_then(|h| theme::HIGHLIGHTS.get(h)).map(|(_, c)| *c);
                    let (row, cells) = theme::table_row_cells(ui, p, ("tr_row", show_tool_col, e.id), w, theme::ROW_HEIGHT, selected, i % 2 == 1, tint);
                    let fg = if selected { p.selection_text } else { p.text };
                    theme::cell_text_right(ui, cells[0], &e.id.to_string(), fg);
                    theme::cell_text_right(ui, cells[1], &crate::history::time_of_day(e.time), if selected { p.selection_text } else { p.disabled });
                    let off = if show_tool_col {
                        theme::cell_text(ui, cells[2], &e.tool, fg);
                        1
                    } else {
                        0
                    };
                    theme::cell_text(ui, cells[2 + off], &e.method, if selected { fg } else { method_color(p, &e.method) });
                    theme::cell_text(ui, cells[3 + off], &e.host, fg);
                    theme::cell_text(ui, cells[4 + off], &e.path, fg);
                    theme::cell_text(ui, cells[5 + off], &e.graphql, if selected { fg } else { p.badge_info });
                    theme::cell_text(ui, cells[6 + off], &e.status, if selected { fg } else { crate::ui_core::status_color(p, &e.status) });
                    theme::cell_text_right(ui, cells[7 + off], &e.length.to_string(), fg);
                    theme::cell_text(ui, cells[8 + off], &e.mime, fg);
                    let proto_short = e.protocol_short();
                    let proto_col = if selected {
                        p.selection_text
                    } else if proto_short == "H2" {
                        p.badge_info
                    } else {
                        p.disabled
                    };
                    theme::cell_text(ui, cells[9 + off], proto_short, proto_col);
                    theme::cell_text(ui, cells[10 + off], &e.note_summary(), fg);
                    if row.clicked() {
                        let mods = ui.input(|inp| inp.modifiers);
                        clicked = Some((i, e.id, true, mods));
                    }
                    if row.secondary_clicked() {
                        right_clicked = Some(e.id);
                    }
                    let prefix = actions::scope_prefix(e);
                    row.context_menu(|ui| {
                        if let Some(a) = crate::ui_proxy::scope_menu_pick_for(ui, app, e, &prefix, source_tab) { menu_pick = Some((e.clone(), prefix.clone(), a)); }
                    });
                }
            });
        });
    });
    if close_detail {
        app.history_sel = None;
        app.history_multi_sel.clear();
    } else if let Some((row_idx, id, toggle, mods)) = clicked {
        if mods.shift {
            let anchor_idx = app
                .history_sel
                .and_then(|aid| hist.iter().position(|e| e.id == aid))
                .unwrap_or(row_idx);
            let (lo, hi) = if anchor_idx <= row_idx { (anchor_idx, row_idx) } else { (row_idx, anchor_idx) };
            for r in &hist[lo..=hi] {
                app.history_multi_sel.insert(r.id);
            }
            app.history_sel = Some(id);
        } else if mods.command {
            if app.history_multi_sel.is_empty() {
                if let Some(prev_id) = app.history_sel {
                    if prev_id != id {
                        app.history_multi_sel.insert(prev_id);
                    }
                }
            }
            if !app.history_multi_sel.remove(&id) {
                app.history_multi_sel.insert(id);
            }
            app.history_sel = Some(id);
        } else {
            app.history_multi_sel.clear();
            app.history_sel = if toggle && app.history_sel == Some(id) { None } else { Some(id) };
        }
    } else if let Some(id) = right_clicked {
        if !app.history_multi_sel.contains(&id) {
            app.history_multi_sel.clear();
        }
        app.history_sel = Some(id);
    }
    if let Some((e, prefix, action)) = menu_pick {
        crate::ui_proxy::scope_menu_apply(app, &e, &prefix, action);
    }
}

/// HTTP history columns (All tools): includes the `Tool` column at index 2.
pub(super) const HISTORY_COLS: [(f32, f32); 12] = [
    (44.0, 0.0), (62.0, 0.0), (60.0, 0.0), (54.0, 0.0), (124.0, 0.14),
    (136.0, 0.42), (96.0, 0.14), (164.0, 0.0), (58.0, 0.0), (138.0, 0.08), (44.0, 0.0), (86.0, 0.22),
];

/// HTTP history columns (single tool selected): omits the redundant `Tool` column.
const HISTORY_COLS_NO_TOOL: [(f32, f32); 11] = [
    (44.0, 0.0), (62.0, 0.0), (54.0, 0.0), (124.0, 0.14),
    (136.0, 0.42), (96.0, 0.14), (164.0, 0.0), (58.0, 0.0), (138.0, 0.08), (44.0, 0.0), (86.0, 0.22),
];


/// Standard inter-tool routing targets offered in traffic context menus, excluding the calling tool (`source_tab`).
pub fn traffic_context_menu_targets(source_tab: Tab) -> Vec<(&'static str, actions::SendTo)> {
    use actions::SendTo;
    let all = [
        ("Send to Repeater", Tab::Repeater, SendTo::Repeater),
        ("Send to Intruder", Tab::Intruder, SendTo::Intruder),
        ("Send to Sequencer", Tab::Sequencer, SendTo::Sequencer),
        ("Send to Comparer", Tab::Comparer, SendTo::Comparer),
        ("Send to Decoder", Tab::Decoder, SendTo::Decoder),
        ("Send to Organizer", Tab::Organizer, SendTo::Organizer),
        ("Scan this request", Tab::Dashboard, SendTo::Scanner),
    ];
    all.into_iter()
        .filter(|(_, tab, _)| *tab != source_tab)
        .map(|(label, _, to)| (label, to))
        .collect()
}

/// Centralized traffic context menu for HTTP message editors, viewers, and traffic rows.
/// Hides any redundant link to `source_tab` (e.g. hides "Send to Repeater" when inside Repeater).
#[allow(clippy::too_many_arguments)]
pub fn show_traffic_context_menu(
    ui: &mut Ui,
    app: &mut App,
    source_tab: Tab,
    url: &str,
    request: &str,
    response: Option<&str>,
    active_text: &str,
    selection: Option<&str>,
    label: &str,
) {
    let pal = theme::palette_for(ui);
    let sel = selection.filter(|s| !s.is_empty());
    let has_req = !request.trim().is_empty();
    let payload_text = sel.unwrap_or(if !active_text.is_empty() { active_text } else { request });

    for (btn_label, to) in traffic_context_menu_targets(source_tab) {
        match to {
            actions::SendTo::Repeater => {
                if theme::context_menu_item(ui, &pal, btn_label, None, has_req).clicked() {
                    let method = actions::request_method(request).unwrap_or_else(|| "GET".to_string());
                    actions::send_to_repeater(app, &method, url, request);
                    ui.close_menu();
                }
            }
            actions::SendTo::Intruder => {
                if theme::context_menu_item(ui, &pal, btn_label, None, has_req).clicked() {
                    actions::send_to_intruder(app, url, request);
                    ui.close_menu();
                }
            }
            actions::SendTo::Sequencer => {
                if theme::context_menu_item(ui, &pal, btn_label, None, has_req).clicked() {
                    actions::send_to_sequencer(app, url, request);
                    ui.close_menu();
                }
            }
            actions::SendTo::Comparer => {
                if theme::context_menu_item(ui, &pal, btn_label, None, true).clicked() {
                    let item_label = match sel {
                        Some(s) => format!("{label} selection ({} bytes)", s.len()),
                        None => label.to_string(),
                    };
                    crate::ui_comparer::add(app, item_label, payload_text.as_bytes());
                    app.global.tab = Tab::Comparer;
                    ui.close_menu();
                }
            }
            actions::SendTo::Decoder => {
                if theme::context_menu_item(ui, &pal, btn_label, None, true).clicked() {
                    actions::send_text_to_decoder(app, payload_text.to_string());
                    ui.close_menu();
                }
            }
            actions::SendTo::Organizer => {
                if theme::context_menu_item(ui, &pal, btn_label, None, has_req).clicked() {
                    actions::send_to_organizer(app, url, request, response.unwrap_or(""));
                    ui.close_menu();
                }
            }
            actions::SendTo::Scanner
                if theme::context_menu_item(ui, &pal, btn_label, None, has_req)
                    .on_hover_text("Actively audit this request as it is (method, headers, body) at the Settings > Scanner intensity")
                    .clicked() =>
            {
                actions::scan_request(app, &actions::repeater_target(request, url), request);
                ui.close_menu();
            }
            _ => {}
        }
    }
    ui.separator();
    if let Some(s) = sel {
        if theme::context_menu_item(ui, &pal, "Copy selection", None, true).clicked() {
            ui.ctx().copy_text(s.to_string());
            ui.close_menu();
        }
    }
    if !active_text.is_empty() && theme::context_menu_item(ui, &pal, "Copy raw message", None, true).clicked() {
        ui.ctx().copy_text(active_text.to_string());
        ui.close_menu();
    }
    if has_req && theme::context_menu_item(ui, &pal, "Copy as cURL", None, true).on_hover_text("Copy request as curl").clicked() {
        let full_url = actions::repeater_target(request, url);
        ui.ctx().copy_text(crate::export::to_curl(request, &actions::origin_of(&full_url)));
        ui.close_menu();
    }
    if (has_req || !url.is_empty())
        && theme::context_menu_item(ui, &pal, "Open in Terminal", None, true)
            .on_hover_text("Open an interactive terminal with $URL, $HOST, $REQ, $RES, $PROXY, and $CA_CERT exported")
            .clicked()
    {
        let full_url = if has_req {
            actions::repeater_target(request, url)
        } else {
            url.to_string()
        };
        let mut ctx = crate::tooling::tool_context(&full_url, request, response.unwrap_or(""));
        if let Some(s) = sel {
            ctx.selection = s.to_string();
        }
        actions::open_in_terminal(app, ctx);
        ui.close_menu();
    }
    let mut tool_ctx = crate::tooling::tool_context(url, request, response.unwrap_or(""));
    if let Some(s) = sel {
        tool_ctx.selection = s.to_string();
    }
    append_external_tools_menu_with_ctx(ui, app, tool_ctx);
}

pub const MENU_TOOLS_INLINE_MAX: usize = 5;
pub const MENU_TOOLS_SUBMENU: &str = "External tools";
const MENU_TOOLS_SUBMENU_HEIGHT: f32 = 220.0;
const MENU_TOOLS_HINT: &str = "Run external tool from Automation";

/// The registered programs a right-click menu offers, as (place in the registry, menu label).
///
/// An entry too unfinished to run is left out; the index is the one in the registry, so what
/// comes back can be routed with [`actions::SendTo::External`] whatever the filtering left out.
pub fn menu_external_tools(settings: &crate::state::UserSettings) -> Vec<(usize, String)> {
    settings
        .external_tools
        .iter()
        .enumerate()
        .filter(|(_, t)| t.is_runnable())
        .map(|(i, t)| (i, t.name.trim().to_string()))
        .collect()
}

/// Selection returned by [`external_tools_menu_pick_with_options`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExternalToolPick {
    pub index: usize,
    pub with_options: bool,
}

/// Draw `tools` at the end of an open context menu, under a line of their own, and report
/// which one was picked along with whether the user requested Quick-Launch options (via
/// `Shift+Click` or the `"Run with options…"` submenu). Nothing at all is drawn for an empty list.
pub fn external_tools_menu_pick_with_options(
    ui: &mut Ui,
    tools: &[(usize, String)],
) -> Option<ExternalToolPick> {
    if tools.is_empty() {
        return None;
    }
    let pal = theme::palette_for(ui);
    let shift = ui.input(|i| i.modifiers.shift);
    let mut pick = None;
    ui.separator();
    if tools.len() <= MENU_TOOLS_INLINE_MAX {
        for (i, name) in tools {
            if theme::context_menu_item(ui, &pal, name, None, true)
                .on_hover_text(format!("{MENU_TOOLS_HINT} (Shift+click for Quick-Launch)"))
                .clicked()
            {
                pick = Some(ExternalToolPick {
                    index: *i,
                    with_options: shift,
                });
                ui.close_menu();
            }
        }
    } else {
        ui.menu_button(MENU_TOOLS_SUBMENU, |ui| {
            // bounded, and scrolling past the bound: the submenu stays on the screen however many
            // programs are registered
            egui::ScrollArea::vertical()
                .id_salt("external_tools_submenu")
                .max_height(MENU_TOOLS_SUBMENU_HEIGHT)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    for (i, name) in tools {
                        if theme::context_menu_item(ui, &pal, name, None, true)
                            .on_hover_text(format!("{MENU_TOOLS_HINT} (Shift+click for Quick-Launch)"))
                            .clicked()
                        {
                            pick = Some(ExternalToolPick {
                                index: *i,
                                with_options: shift,
                            });
                            ui.close_menu();
                        }
                    }
                });
        })
        .response
        .on_hover_text(format!("{} registered tools (Automation)", tools.len()));
    }
    ui.menu_button("Run with options…", |ui| {
        egui::ScrollArea::vertical()
            .id_salt("external_tools_options_submenu")
            .max_height(MENU_TOOLS_SUBMENU_HEIGHT)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                for (i, name) in tools {
                    if theme::context_menu_item(ui, &pal, name, None, true)
                        .on_hover_text("Open Quick-Launch to edit arguments before running")
                        .clicked()
                    {
                        pick = Some(ExternalToolPick {
                            index: *i,
                            with_options: true,
                        });
                        ui.close_menu();
                    }
                }
            });
    })
    .response
    .on_hover_text("Open Quick-Launch modal to edit arguments before running");
    pick
}

/// Draw `tools` at the end of an open context menu, under a line of their own, and report
/// which one was picked. Nothing at all is drawn (not even the separator) for an empty list.
pub fn external_tools_menu_pick(ui: &mut Ui, tools: &[(usize, String)]) -> Option<usize> {
    external_tools_menu_pick_with_options(ui, tools).map(|p| p.index)
}

/// Append the programs the user registered to an open traffic context menu with a prepared
/// [`crate::tooling::ToolContext`] (carrying optional editor selection or batch targets).
pub fn append_external_tools_menu_with_ctx(
    ui: &mut Ui,
    app: &mut App,
    ctx: crate::tooling::ToolContext,
) {
    let tools = menu_external_tools(&app.global.settings);
    if let Some(pick) = external_tools_menu_pick_with_options(ui, &tools) {
        actions::launch_external_tool(app, pick.index, ctx, pick.with_options);
    }
}

/// Append the programs the user registered to an open traffic context menu, under a line of
/// their own, and start the one that is picked.
pub fn append_external_tools_menu(ui: &mut Ui, app: &mut App, url: &str, request: &str, response: &str) {
    append_external_tools_menu_with_ctx(
        ui,
        app,
        crate::tooling::tool_context(url, request, response),
    );
}

/// Attach [`show_traffic_context_menu`] to an [`editor::message_editor`] output while preserving
/// right-click text selections and feeding the Inspector's Auto-Decoder.
#[allow(clippy::too_many_arguments)]
pub fn attach_editor_context_menu(
    out: &egui::text_edit::TextEditOutput,
    shown: &str,
    raw_active: &str,
    app: &mut App,
    source_tab: Tab,
    url: &str,
    request: &str,
    response: Option<&str>,
    label: &str,
) {
    let _ = message_context_menu(out, shown, raw_active, app, source_tab, url, request, response, label, false);
}

/// [`attach_editor_context_menu`] for a message the user edits: the menu also offers to
/// convert the selection in place (URL, Base64, HTML), which the caller applies to its own
/// buffer with [`editor::Conversion::apply_to`].
#[allow(clippy::too_many_arguments)]
pub fn attach_editable_context_menu(
    out: &egui::text_edit::TextEditOutput,
    text: &str,
    app: &mut App,
    source_tab: Tab,
    url: &str,
    response: Option<&str>,
    label: &str,
) -> Option<editor::Conversion> {
    message_context_menu(out, text, text, app, source_tab, url, text, response, label, true)
}

#[allow(clippy::too_many_arguments)]
fn message_context_menu(
    out: &egui::text_edit::TextEditOutput,
    shown: &str,
    raw_active: &str,
    app: &mut App,
    source_tab: Tab,
    url: &str,
    request: &str,
    response: Option<&str>,
    label: &str,
    editable: bool,
) -> Option<editor::Conversion> {
    let selection = editor::prepare_context_menu(out, shown);
    // the selection by character, kept across the right-click (see `prepare_context_menu`)
    let range = out.state.cursor.char_range().map(|r| r.primary.index.min(r.secondary.index)..r.primary.index.max(r.secondary.index)).filter(|r| !r.is_empty());
    let mut picked = None;
    out.response.context_menu(|ui| {
        let pal = theme::palette_for(ui);
        show_traffic_context_menu(ui, app, source_tab, url, request, response, raw_active, selection.as_deref(), label);
        if editable {
            ui.separator();
            let sel = selection.as_deref().filter(|_| range.is_some());
            ui.add_enabled_ui(sel.is_some(), |ui| {
                ui.menu_button("Convert selection", |ui| {
                    for convert in editor::Convert::ALL {
                        let can = sel.and_then(|s| convert.apply(s)).is_some();
                        let b = theme::context_menu_item(ui, &pal, convert.label(), None, can);
                        if b.clicked() {
                            picked = range.clone().map(|range| editor::Conversion { convert, range });
                            ui.close_menu();
                        }
                    }
                });
            })
            .response
            .on_disabled_hover_text("Select some text first");
        }
        ui.separator();
        let keys = crate::hotkeys::label_for(&app.global.settings.hotkeys, crate::hotkeys::Action::FindInMessage);
        if theme::context_menu_item(ui, &pal, "Find in message…", keys.as_deref(), true).clicked() {
            editor::request_find(ui.ctx(), out.response.id);
            ui.close_menu();
        }
    });
    picked
}

/// Attach [`show_traffic_context_menu`] to an [`editor::MessageView`] output while preserving
/// right-click text selections in Raw, Pretty, or Hex mode.
#[allow(clippy::too_many_arguments)]
pub fn attach_view_context_menu(
    view: &editor::MessageView,
    raw_active: &str,
    app: &mut App,
    source_tab: Tab,
    url: &str,
    request: &str,
    response: Option<&str>,
    label: &str,
) {
    attach_editor_context_menu(&view.out, view.shown_text(raw_active), raw_active, app, source_tab, url, request, response, label);
}



