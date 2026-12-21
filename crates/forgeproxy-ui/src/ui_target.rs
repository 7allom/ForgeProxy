//! Target > Site map: the hierarchical tree of everything seen (left), the requests under the
//! selected branch (right, top) and the request/response viewer for the selected row (right,
//! bottom). The tree engine is [`crate::target`]; scope configuration stays in ui_tools'
//! `target_scope` view, and both share [`crate::scope::TargetScope`].

use crate::actions;
use crate::editor;
use crate::state::App;
use crate::target::SiteMapNode;
use crate::theme::{self, bold, Palette};
use crate::ui_core::method_color;
use eframe::egui;
use egui::{RichText, Ui};

/// A right-click choice on a tree node or table row, applied after drawing (drawing can't touch the app).
enum NodeAction {
    /// Add the node's origin to the target scope (via a representative request).
    AddHostToScope(usize),
    /// Crawl and audit strictly under this branch URL (C8).
    ScanBranch(String),
    /// Open Content Discovery pre-filled with this branch URL (C7 + C8).
    DiscoverBranch(String),
    /// Send a request under the node to another tool.
    Send(usize, actions::SendTo),
    /// Set or clear a row's highlight colour.
    Highlight(usize, Option<usize>),
    /// Copy the node's URL to the clipboard.
    CopyUrl(String),
    /// Open an interactive terminal for a Site Map branch (with `$URLS` and `$HOSTS`).
    OpenBranchInTerminal(Vec<usize>, String),
    /// Launch an external tool on a Site Map branch (with batch `urls` and `hosts`).
    LaunchBranchExternal {
        ids: Vec<usize>,
        branch_url: String,
        tool_index: usize,
        force_modal: bool,
    },
}

/// A representative history id for a node: its own first, else the first found in a descendant.
fn first_id(node: &SiteMapNode) -> Option<usize> {
    node.history_ids.first().copied().or_else(|| node.children.values().find_map(first_id))
}

/// Collect all history IDs under a Site Map branch.
fn collect_branch_ids(node: &SiteMapNode, out: &mut Vec<usize>) {
    out.extend(node.history_ids.iter().copied());
    for child in node.children.values() {
        collect_branch_ids(child, out);
    }
}

/// Build a batch `ToolContext` from a Site Map branch's history IDs.
fn build_branch_context(app: &App, ids: &[usize], branch_url: &str) -> crate::tooling::ToolContext {
    let mut urls = Vec::new();
    let mut hosts = Vec::new();
    for &id in ids {
        if let Some(row) = app.global.history.row(id) {
            let u = actions::entry_url(&row);
            if !u.is_empty() {
                let origin = actions::origin_of(&u);
                if !origin.is_empty() {
                    hosts.push(origin);
                }
                urls.push(u);
            }
        }
    }
    let mut ctx = if let Some(first) = ids.first().and_then(|id| app.global.history.load(*id)) {
        crate::tooling::tool_context(
            &actions::entry_url(&first),
            &actions::raw_request(&first),
            &first.response.text(),
        )
    } else {
        crate::tooling::tool_context(branch_url, "", "")
    };
    ctx.urls = urls;
    ctx.hosts = hosts;
    ctx
}

/// The node's right-click menu. Returns the choice; `apply_node_action` carries it out.
/// `tools` is the registered programs on offer, from `crate::ui_tools::menu_external_tools`.
fn node_menu(ui: &mut Ui, p: &Palette, node: &SiteMapNode, tools: &[(usize, String)]) -> Option<NodeAction> {
    let mut pick = None;
    ui.set_max_width(320.0);
    ui.add(egui::Label::new(RichText::new(&node.full_url).monospace().size(theme::FONT_CAPTION).color(p.disabled)).truncate());
    ui.separator();
    if theme::context_menu_item(ui, p, "Scan this branch", None, true).clicked() {
        pick = Some(NodeAction::ScanBranch(node.full_url.clone()));
    }
    if theme::context_menu_item(ui, p, "Discover content under branch…", None, true).clicked() {
        pick = Some(NodeAction::DiscoverBranch(node.full_url.clone()));
    }
    ui.separator();
    if let Some(id) = first_id(node) {
        if theme::context_menu_item(ui, p, "Add host to scope", None, true).clicked() {
            pick = Some(NodeAction::AddHostToScope(id));
        }
        ui.separator();
        for (label, to) in crate::ui_tools::traffic_context_menu_targets(crate::state::Tab::Target) {
            if to == actions::SendTo::Comparer {
                if theme::context_menu_item(ui, p, "Send request to Comparer", None, true).clicked() {
                    pick = Some(NodeAction::Send(id, actions::SendTo::ComparerRequest));
                }
                if theme::context_menu_item(ui, p, "Send response to Comparer", None, true).clicked() {
                    pick = Some(NodeAction::Send(id, actions::SendTo::Comparer));
                }
            } else if theme::context_menu_item(ui, p, label, None, true).clicked() {
                pick = Some(NodeAction::Send(id, to));
            }
        }
        ui.separator();
    }
    if theme::context_menu_item(ui, p, "Copy URL", None, true).clicked() {
        pick = Some(NodeAction::CopyUrl(node.full_url.clone()));
    }
    let mut branch_ids = Vec::new();
    collect_branch_ids(node, &mut branch_ids);
    if !branch_ids.is_empty() {
        if theme::context_menu_item(ui, p, "Open in Terminal", None, true)
            .on_hover_text("Open an interactive terminal with branch $URLS and $HOSTS exported")
            .clicked()
        {
            pick = Some(NodeAction::OpenBranchInTerminal(
                branch_ids.clone(),
                node.full_url.clone(),
            ));
        }
        if let Some(tp) = crate::ui_tools::external_tools_menu_pick_with_options(ui, tools) {
            pick = Some(NodeAction::LaunchBranchExternal {
                ids: branch_ids,
                branch_url: node.full_url.clone(),
                tool_index: tp.index,
                force_modal: tp.with_options,
            });
        }
    }
    if pick.is_some() {
        ui.close_menu();
    }
    pick
}

fn apply_node_action(app: &mut App, action: NodeAction, ctx: &egui::Context) {
    match action {
        NodeAction::AddHostToScope(id) => {
            if let Some(e) = app.global.history.row(id) {
                app.target_scope.add(&actions::scope_prefix(&e));
                app.mark_config_dirty();
            }
        }
        NodeAction::ScanBranch(url) => {
            actions::scan_branch(app, &url);
        }
        NodeAction::DiscoverBranch(url) => {
            actions::discover_branch(app, &url);
        }
        NodeAction::Send(id, to) => {
            if let Some(e) = app.global.history.load(id) {
                actions::send_to(app, &e, to);
            }
        }
        NodeAction::Highlight(id, h) => {
            app.global.history.set_highlight(id, h);
        }
        NodeAction::CopyUrl(url) => ctx.copy_text(url),
        NodeAction::OpenBranchInTerminal(ids, branch_url) => {
            let tctx = build_branch_context(app, &ids, &branch_url);
            actions::open_in_terminal(app, tctx);
        }
        NodeAction::LaunchBranchExternal {
            ids,
            branch_url,
            tool_index,
            force_modal,
        } => {
            let tctx = build_branch_context(app, &ids, &branch_url);
            actions::launch_external_tool(app, tool_index, tctx, force_modal);
        }
    }
}

/// One tree node and its subtree. Branches are `CollapsingHeader`s; leaves are selectable rows.
/// Out-of-scope nodes are dimmed, or left out altogether when the filter bar says so. Clicking
/// a node selects its branch for the right pane.
/// Cached per-node `(request_count, issue_summary)` map for the Site Map tree.
#[derive(Clone)]
struct SiteMapNodeStatsCache {
    project_epoch: u64,
    history_rev: u64,
    findings_rev: u64,
    site_map_cursor: usize,
    stats: std::sync::Arc<std::collections::HashMap<String, (usize, Option<(usize, crate::scan::Severity)>)>>,
}

fn fill_node_stats(
    node: &SiteMapNode,
    all_findings: &[&crate::scan::Finding],
    out: &mut std::collections::HashMap<String, (usize, Option<(usize, crate::scan::Severity)>)>,
) -> usize {
    let mut count = node.history_ids.len();
    for child in node.children.values() {
        count += fill_node_stats(child, all_findings, out);
    }
    let badge = crate::target::node_issue_summary(&node.full_url, all_findings);
    out.insert(node.full_url.clone(), (count, badge));
    count
}

#[allow(clippy::too_many_arguments)]
fn draw_node(
    ui: &mut Ui,
    p: &Palette,
    node: &SiteMapNode,
    depth: usize,
    filter: crate::target::SiteMapFilter<'_>,
    selected: &Option<String>,
    default_open: bool,
    pick: &mut Option<String>,
    menu: &mut Option<NodeAction>,
    tools: &[(usize, String)],
    stats: &std::collections::HashMap<String, (usize, Option<(usize, crate::scan::Severity)>)>,
) -> bool {
    if !filter.keeps(node) {
        return false;
    }
    let below = if filter.hits(node) { filter.below_a_match() } else { filter };
    let is_sel = selected.as_deref() == Some(node.full_url.as_str());
    let col = if is_sel {
        p.selection_text
    } else if filter.scope.is_in_scope(&node.full_url) {
        if depth == 0 {
            p.strong
        } else {
            p.text
        }
    } else {
        p.disabled
    };
    let (req_count, badge) = stats.get(&node.full_url).copied().unwrap_or((0, None));
    let draw_row = |ui: &mut Ui| {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            let row_w = ui.available_width();
            let count_txt = if req_count > 0 { format!("({req_count})") } else { String::new() };
            let badge_txt = badge.map(|(cnt, _)| format!("[{cnt}]")).unwrap_or_default();
            let right_w = if count_txt.is_empty() && badge_txt.is_empty() {
                0.0
            } else {
                let f = egui::FontId::monospace(theme::FONT_CAPTION);
                let cw = if count_txt.is_empty() { 0.0 } else { ui.painter().layout_no_wrap(count_txt.clone(), f.clone(), p.disabled).size().x + 4.0 };
                let bw = if badge_txt.is_empty() { 0.0 } else { ui.painter().layout_no_wrap(badge_txt.clone(), f, p.disabled).size().x + 4.0 };
                cw + bw + 4.0
            };
            let label_max_w = (row_w - right_w).max(24.0);
            let display_text = if depth > 0 && !node.children.is_empty() {
                format!("{}/", node.name)
            } else {
                node.name.clone()
            };
            let display_label = if depth == 0 {
                bold(&display_text, theme::FONT_UI).color(col)
            } else {
                RichText::new(&display_text).size(theme::FONT_UI).color(col).monospace()
            };
            let resp = ui
                .add_sized([label_max_w, 18.0], egui::Button::new(display_label).selected(is_sel).frame(is_sel).truncate())
                .on_hover_text(&node.full_url);
            if right_w > 0.0 {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    if let Some((cnt, sev)) = badge {
                        ui.label(RichText::new(badge_txt).size(theme::FONT_CAPTION).monospace().color(theme::sev_color(p, sev)))
                            .on_hover_text(format!("{cnt} issue(s) under this branch (highest: {})", sev.label()));
                    }
                    if req_count > 0 {
                        ui.label(
                            RichText::new(count_txt)
                                .size(theme::FONT_CAPTION)
                                .monospace()
                                .color(if is_sel { p.selection_text } else { p.disabled }),
                        )
                        .on_hover_text(format!("{req_count} recorded request(s) under this node"));
                    }
                });
            }
            resp
        })
        .inner
    };
    if node.children.is_empty() {
        let resp = ui.horizontal(|ui| {
            ui.add_space(14.0);
            draw_row(ui)
        }).inner;
        if resp.clicked() {
            *pick = Some(node.full_url.clone());
        }
        resp.context_menu(|ui| {
            if let Some(a) = node_menu(ui, p, node, tools) {
                *menu = Some(a);
            }
        });
    } else {
        let id = ui.make_persistent_id(&node.full_url);
        let state = egui::collapsing_header::CollapsingState::load_with_default_open(ui.ctx(), id, default_open);
        let header = state.show_header(ui, |ui| {
            let resp = draw_row(ui);
            if resp.clicked() {
                *pick = Some(node.full_url.clone());
            }
            resp.context_menu(|ui| {
                if let Some(a) = node_menu(ui, p, node, tools) {
                    *menu = Some(a);
                }
            });
            resp
        });
        header.body(|ui| {
            for child in node.children.values() {
                draw_node(ui, p, child, depth + 1, below, selected, false, pick, menu, tools, stats);
            }
        });
    }
    true
}

/// The site map's unified top toolbar: single search/expression filter bar, mode pills,
/// scope toggle, and API import.
fn filter_bar(app: &mut App, ui: &mut Ui, p: &Palette) {
    let expr_mode = app.site_map_expr_mode || !app.site_map_expression.is_empty();
    let msg_mode = !expr_mode && (app.site_map_search_messages || !app.site_map_global_search.is_empty());
    egui::Frame::new()
        .fill(p.panel)
        .stroke(egui::Stroke::new(1.0_f32, p.border_subtle))
        .corner_radius(egui::CornerRadius::same(p.corner))
        .inner_margin(egui::Margin::symmetric(8, 4))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            let bar_w = ui.max_rect().width();
            theme::wrapping_toolbar(ui, p, "site_map_filter_bar", 6.0, 4.0, |ui, bar| {
                if expr_mode {
                    bar.item(ui, |ui| {
                        crate::ui_proxy::expression_field(ui, p, &mut app.site_map_expression, "site_map_expression");
                    });
                } else {
                    bar.item(ui, |ui| {
                        let search_w = (bar_w * 0.30).clamp(140.0, 300.0).min((bar_w - 24.0).max(100.0));
                        let (buf, salt, hint, tip) = if msg_mode {
                            (
                                &mut app.site_map_global_search,
                                "site_map_global_search",
                                "Search all traffic headers & bodies…",
                                "Search request and response headers and bodies across all captured traffic",
                            )
                        } else {
                            (
                                &mut app.site_map_search,
                                "site_map_search",
                                "Filter site map host, path, URL…",
                                "Matches host, path segment, or full address (case-insensitive)",
                            )
                        };
                        ui.spacing_mut().item_spacing.x = 2.0;
                        ui.add(egui::TextEdit::singleline(buf).id_salt(salt).hint_text(hint).desired_width(search_w))
                            .on_hover_text(tip);
                        if !buf.is_empty()
                            && theme::close_button_sized(ui, p, 18.0, "Clear search").clicked()
                        {
                            buf.clear();
                        }
                    });
                }
                bar.item(ui, |ui| {
                    if theme::pill(ui, p, "Expr", expr_mode)
                        .on_hover_text("Switch between quick search and filter expression syntax")
                        .clicked()
                    {
                        let next = !expr_mode;
                        app.site_map_expr_mode = next;
                        if next {
                            app.site_map_search.clear();
                            app.site_map_global_search.clear();
                            app.site_map_search_messages = false;
                        } else {
                            app.site_map_expression.clear();
                        }
                    }
                });
                if !expr_mode {
                    bar.item(ui, |ui| {
                        if theme::pill(ui, p, "In messages", msg_mode)
                            .on_hover_text("Search full request and response headers and bodies across all traffic")
                            .clicked()
                        {
                            let next = !msg_mode;
                            app.site_map_search_messages = next;
                            if next {
                                if app.site_map_global_search.is_empty() && !app.site_map_search.is_empty() {
                                    app.site_map_global_search = std::mem::take(&mut app.site_map_search);
                                } else {
                                    app.site_map_search.clear();
                                }
                            } else if app.site_map_search.is_empty() && !app.site_map_global_search.is_empty() {
                                app.site_map_search = std::mem::take(&mut app.site_map_global_search);
                            } else {
                                app.site_map_global_search.clear();
                            }
                        }
                    });
                }
                bar.item(ui, |ui| {
                    if theme::pill(ui, p, "Scope only", app.site_map_scope_only)
                        .on_hover_text("Hide items outside Target > Scope")
                        .clicked()
                    {
                        app.site_map_scope_only = !app.site_map_scope_only;
                    }
                });
                bar.item(ui, |ui| {
                    if theme::plain_button(ui, p, "Import API…", true)
                        .on_hover_text("Import OpenAPI/Swagger, Postman, HAR, or GraphQL schema JSON into the site map")
                        .clicked()
                    {
                        if let Some(path) = rfd::FileDialog::new()
                            .add_filter("API / Traffic (JSON, HAR)", &["json", "har"])
                            .add_filter("All files", &["*"])
                            .pick_file()
                        {
                            let base_hint = app.target_selected_node.clone();
                            if let Err(e) = actions::import_api_into_history(app, &path, base_hint.as_deref()) {
                                crate::proxy::log_error(&app.global.proxy.events, format!("API import failed: {e}"));
                            }
                        }
                    }
                });
            });
        });
    ui.add_space(4.0);
}

/// Whether the site map's expression keeps a request: always without one (or with one that
/// doesn't parse yet); from the row, or from what the worker reading the messages has found.
fn site_map_keeps(app: &App, ctx: &egui::Context) -> (impl Fn(&crate::http::EntryRow) -> bool, Option<usize>) {
    let src = app.site_map_expression.trim().to_string();
    let parsed = (!src.is_empty()).then(|| crate::filter::compiled(&src).ok()).flatten();
    let hits = parsed.as_ref().filter(|e| e.needs_messages()).map(|e| {
        let repaint = ctx.clone();
        app.site_map_expression_search.expression_hits(&src, e.clone(), &app.global.history, move || repaint.request_repaint()).hits
    });
    let hits_len = hits.as_ref().map(|h| h.len());
    let pred = move |row: &crate::http::EntryRow| match (&parsed, &hits) {
        (None, _) => true,
        (Some(_), Some(hits)) => hits.contains(&row.id),
        (Some(e), None) => e.matches_row(row),
    };
    (pred, hits_len)
}

/// Site map request columns, as (minimum width, share of the spare width): #, Time, Method,
/// Host, Path, Operation, Status code, Length. Path takes the slack; below these minimums the
/// table scrolls sideways instead of cutting the last columns off. Status code is as wide as it
/// is in HTTP history, so "405 Method Not Allowed" reads in full, and Operation is as wide as
/// it is there too.
pub(crate) const SITE_MAP_COLS: [(f32, f32); 9] = [
    (50.0, 0.0), (72.0, 0.0), (70.0, 0.0), (140.0, 0.0), (150.0, 0.75),
    (100.0, 0.0), (170.0, 0.0), (64.0, 0.0), (86.0, 0.25),
];

#[derive(Clone)]
struct SiteMapFindingsCache {
    project_epoch: u64,
    findings_rev: u64,
    findings: std::sync::Arc<Vec<crate::scan::Finding>>,
}

#[derive(Clone, PartialEq)]
struct SiteMapRowsCacheKey {
    project_epoch: u64,
    history_rev: u64,
    site_map_cursor: usize,
    selected_node: Option<String>,
    scope: crate::scope::TargetScope,
    scope_only: bool,
    search: String,
    expression: String,
    expr_search_messages: bool,
    expr_hits_len: Option<usize>,
    global_q: String,
    global_hits_len: Option<usize>,
    sort_col: Option<crate::history::HistorySortColumn>,
    sort_asc: bool,
}

#[derive(Clone)]
struct SiteMapRowsCache {
    key: SiteMapRowsCacheKey,
    rows: std::sync::Arc<Vec<std::sync::Arc<crate::http::EntryRow>>>,
    rebuilds: u64,
}

#[cfg(test)]
pub(crate) fn site_map_rows_cache_rebuilds(ctx: &egui::Context) -> u64 {
    ctx.data(|d| d.get_temp::<SiteMapRowsCache>(egui::Id::new("site_map_rows_cache")))
        .map_or(0, |c| c.rebuilds)
}

pub fn site_map(app: &mut App, ui: &mut Ui, p: &Palette) {
    let mut pick_node: Option<String> = None;
    let mut menu: Option<NodeAction> = None;

    filter_bar(app, ui, p);
    // the panels below take `app` mutably, so the filter reads from copies taken here; the
    // rules are a handful of short strings
    let scope = app.target_scope.clone();
    // likewise the registered programs the node menus offer: the tree is drawn from `app`
    let menu_tools = crate::ui_tools::menu_external_tools(&app.global.settings);
    let findings_cache_id = egui::Id::new("site_map_findings_cache");
    let all_findings_arc: std::sync::Arc<Vec<crate::scan::Finding>> =
        if let Some(hit) = ui
            .ctx()
            .data(|d| d.get_temp::<SiteMapFindingsCache>(findings_cache_id))
            .filter(|c| c.project_epoch == app.global.project_epoch && c.findings_rev == app.findings_rev)
        {
            hit.findings
        } else {
            let built = std::sync::Arc::new(crate::ui_dash::deduped_project_findings(app));
            ui.ctx().data_mut(|d| {
                d.insert_temp(
                    findings_cache_id,
                    SiteMapFindingsCache {
                        project_epoch: app.global.project_epoch,
                        findings_rev: app.findings_rev,
                        findings: std::sync::Arc::clone(&built),
                    },
                );
            });
            built
        };
    let all_findings_refs: Vec<&crate::scan::Finding> = all_findings_arc.iter().collect();
    let history_rev = app.global.history.revision();
    let node_stats_id = egui::Id::new("site_map_node_stats_cache");
    let node_stats: std::sync::Arc<std::collections::HashMap<String, (usize, Option<(usize, crate::scan::Severity)>)>> =
        if let Some(hit) = ui
            .ctx()
            .data(|d| d.get_temp::<SiteMapNodeStatsCache>(node_stats_id))
            .filter(|c| {
                c.project_epoch == app.global.project_epoch
                    && c.history_rev == history_rev
                    && c.findings_rev == app.findings_rev
                    && c.site_map_cursor == app.site_map_cursor
            })
        {
            hit.stats
        } else {
            let mut map = std::collections::HashMap::new();
            for root in app.site_map.roots.values() {
                fill_node_stats(root, &all_findings_refs, &mut map);
            }
            let arc = std::sync::Arc::new(map);
            ui.ctx().data_mut(|d| {
                d.insert_temp(
                    node_stats_id,
                    SiteMapNodeStatsCache {
                        project_epoch: app.global.project_epoch,
                        history_rev,
                        findings_rev: app.findings_rev,
                        site_map_cursor: app.site_map_cursor,
                        stats: std::sync::Arc::clone(&arc),
                    },
                );
            });
            arc
        };

    // the tree gives way as the window narrows: it keeps at most 60% of whatever width there
    // is, so the requests beside it always have room, and the splitter cannot be dragged past
    // either edge. On a window too narrow for the usual minimum, that minimum gives way too.
    let avail_w = ui.available_width().max(0.0);
    let tree_range = theme::panel_width_range(avail_w, 160.0, 420.0, 0.42, 280.0);
    let query = app.site_map_search.clone();
    let filter = crate::target::SiteMapFilter { scope: &scope, scope_only: app.site_map_scope_only, query: &query };
    egui::SidePanel::left("site_map_tree")
        .resizable(true)
        .default_width(280.0_f32.clamp(*tree_range.start(), *tree_range.end()))
        .width_range(tree_range)
        .frame(egui::Frame::new().fill(p.row_bg).inner_margin(egui::Margin::same(8)))
        .show_separator_line(true)
        .show_inside(ui, |ui| {
            egui::ScrollArea::both().id_salt("site_map_scroll").auto_shrink([false, false]).show(ui, |ui| {
                if app.site_map.roots.is_empty() {
                    ui.label(RichText::new("No requests recorded yet.").size(theme::FONT_UI).color(p.disabled));
                }
                let mut shown = 0usize;
                for root in app.site_map.roots.values() {
                    if draw_node(ui, p, root, 0, filter, &app.target_selected_node, true, &mut pick_node, &mut menu, &menu_tools, &node_stats) {
                        shown += 1;
                    }
                }
                if shown == 0 && !app.site_map.roots.is_empty() {
                    ui.label(RichText::new("Nothing here matches the filter.").size(theme::FONT_UI).color(p.disabled));
                }
            });
        });

    egui::CentralPanel::default().frame(egui::Frame::new().inner_margin(egui::Margin { left: 6, ..Default::default() })).show_inside(ui, |ui| {
        let (expression_keeps, expr_hits_len) = site_map_keeps(app, ui.ctx());
        let global_q = app.site_map_global_search.trim().to_string();
        let (global_hits, global_searching) = if !global_q.is_empty() {
            let mut hf = crate::history::HistoryFilter::default();
            hf.search_term = global_q.clone();
            hf.search_messages = true;
            let repaint = ui.ctx().clone();
            match app.site_map_global_hits.hits(&hf, &app.global.history, move || repaint.request_repaint()) {
                Some(m) => (Some(m.hits), m.searching),
                None => (None, false),
            }
        } else {
            (None, false)
        };
        let history_rev = app.global.history.revision();
        let sort_id = egui::Id::new("site_map_sort");
        let mut sort_state: (Option<crate::history::HistorySortColumn>, bool) =
            ui.ctx().data(|d| d.get_temp(sort_id)).unwrap_or((None, true));
        let rows_cache_id = egui::Id::new("site_map_rows_cache");
        let rows_key = SiteMapRowsCacheKey {
            project_epoch: app.global.project_epoch,
            history_rev,
            site_map_cursor: app.site_map_cursor,
            selected_node: app.target_selected_node.clone(),
            scope: scope.clone(),
            scope_only: app.site_map_scope_only,
            search: app.site_map_search.clone(),
            expression: app.site_map_expression.clone(),
            expr_search_messages: app.site_map_search_messages,
            expr_hits_len,
            global_q: global_q.clone(),
            global_hits_len: global_hits.as_ref().map(|h| h.len()),
            sort_col: sort_state.0,
            sort_asc: sort_state.1,
        };
        let rows_arc: std::sync::Arc<Vec<std::sync::Arc<crate::http::EntryRow>>> =
            if let Some(hit) = ui
                .ctx()
                .data(|d| d.get_temp::<SiteMapRowsCache>(rows_cache_id))
                .filter(|c| c.key == rows_key)
            {
                hit.rows
            } else {
                let all = app.global.history.rows();
                let mut built: Vec<std::sync::Arc<crate::http::EntryRow>> = if !global_q.is_empty() {
                    let qlow = global_q.to_ascii_lowercase();
                    all.iter()
                        .filter(|e| {
                            let meta_hit = e.host.to_ascii_lowercase().contains(&qlow)
                                || e.path.to_ascii_lowercase().contains(&qlow)
                                || e.method.to_ascii_lowercase().contains(&qlow)
                                || e.status.to_ascii_lowercase().contains(&qlow)
                                || e.comment.to_ascii_lowercase().contains(&qlow)
                                || e.tags.iter().any(|t| t.to_ascii_lowercase().contains(&qlow));
                            let body_hit = global_hits.as_ref().is_some_and(|h| h.contains(&e.id));
                            (meta_hit || body_hit) && filter.keeps_url(&actions::entry_url(e)) && expression_keeps(e)
                        })
                        .cloned()
                        .collect()
                } else {
                    let ids = app
                        .target_selected_node
                        .as_ref()
                        .map(|n| app.site_map.collect_history_ids(n))
                        .unwrap_or_default();
                    let by_id: std::collections::HashMap<usize, &std::sync::Arc<crate::http::EntryRow>> =
                        all.iter().map(|e| (e.id, e)).collect();
                    ids.iter()
                        .filter_map(|id| by_id.get(id).copied())
                        .filter(|e| filter.keeps_url(&actions::entry_url(e)) && expression_keeps(e))
                        .cloned()
                        .collect()
                };
                if let Some(col) = sort_state.0 {
                    let asc = sort_state.1;
                    built.sort_by(|a, b| {
                        use crate::history::HistorySortColumn as C;
                        let status_num = |s: &str| s.split_whitespace().next().and_then(|t| t.parse::<u16>().ok()).unwrap_or(0);
                        let ord = match col {
                            C::Id => a.id.cmp(&b.id),
                            C::Time => a.time.cmp(&b.time),
                            C::Method => a.method.cmp(&b.method),
                            C::Host => a.host.cmp(&b.host),
                            C::Path => a.path.cmp(&b.path),
                            C::Operation => a.graphql.cmp(&b.graphql),
                            C::Status => status_num(&a.status).cmp(&status_num(&b.status)).then_with(|| a.status.cmp(&b.status)),
                            C::Length => a.length.cmp(&b.length),
                            C::Note => a.note_summary().cmp(&b.note_summary()),
                            _ => a.id.cmp(&b.id),
                        }
                        .then_with(|| a.id.cmp(&b.id));
                        if asc { ord } else { ord.reverse() }
                    });
                }
                let arc = std::sync::Arc::new(built);
                let prev_rebuilds = ui
                    .ctx()
                    .data(|d| d.get_temp::<SiteMapRowsCache>(rows_cache_id))
                    .map_or(0, |c| c.rebuilds);
                ui.ctx().data_mut(|d| {
                    d.insert_temp(
                        rows_cache_id,
                        SiteMapRowsCache {
                            key: rows_key,
                            rows: std::sync::Arc::clone(&arc),
                            rebuilds: prev_rebuilds.saturating_add(1),
                        },
                    );
                });
                arc
            };
        let rows: &[std::sync::Arc<crate::http::EntryRow>] = &rows_arc;

        // Branch insights header & cached computation when a node is selected (C8)
        let branch_insights = if let Some(branch_url) = app.target_selected_node.clone() {
            let f_rev = app.findings_rev;
            let cache_hit = app
                .site_map_insights_cache
                .as_ref()
                .is_some_and(|(u, r, fr, _)| u == &branch_url && *r == history_rev && *fr == f_rev);
            if !cache_hit {
                let ids = app.site_map.collect_history_ids(&branch_url);
                let ins = crate::target::collect_branch_insights(&branch_url, &ids, &app.global.history, &all_findings_refs);
                app.site_map_insights_cache = Some((branch_url, history_rev, f_rev, ins));
            }
            app.site_map_insights_cache.as_ref().map(|(_, _, _, ins)| ins.clone())
        } else {
            None
        };

        // the detail viewer for the selected row, pinned to the bottom (cached per history_rev/id)
        let detail = app
            .target_selected_history_id
            .and_then(|id| crate::ui_proxy::load_history_cached(ui.ctx(), app, id));
        if let Some(e) = detail {
            let container_h = ui.max_rect().height().max(0.0);
            let detail_tallest = (container_h * 0.7).max(0.0);
            let detail_shortest = 100.0_f32.min(detail_tallest);
            egui::TopBottomPanel::bottom("site_map_detail")
                .resizable(true)
                .default_height(260.0)
                .height_range(detail_shortest..=detail_tallest.max(detail_shortest))
                .frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin { top: 6, left: 2, right: 2, bottom: 2 }))
                .show_separator_line(true)
                .show_inside(ui, |ui| {
                    // pinned header bar: URL, concise actions, and Inspector toggle
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        let url = actions::entry_url(&e);
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if theme::compact_button(ui, p, "×", true).on_hover_text("Close detail pane (Esc)").clicked() {
                                app.target_selected_history_id = None;
                            }
                            crate::ui_inspector::toggle_button(ui, &mut app.global.inspector);
                            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                                ui.label(bold(format!("#{}", e.id), theme::FONT_UI).color(p.strong));
                                if theme::plain_button(ui, p, "Repeater", true).on_hover_text("Send to Repeater").clicked() {
                                    actions::send_to(app, &e, actions::SendTo::Repeater);
                                }
                                if theme::plain_button(ui, p, "Intruder", true).on_hover_text("Send to Intruder").clicked() {
                                    actions::send_to(app, &e, actions::SendTo::Intruder);
                                }
                                theme::menu_button(ui, p, "sm_send_to", "Send to", |ui| {
                                    if ui.button("Sequencer").clicked() { actions::send_to(app, &e, actions::SendTo::Sequencer); theme::close_bar_popup(ui); }
                                    if ui.button("Comparer (request)").clicked() { actions::send_to(app, &e, actions::SendTo::ComparerRequest); theme::close_bar_popup(ui); }
                                    if ui.button("Comparer (response)").clicked() { actions::send_to(app, &e, actions::SendTo::Comparer); theme::close_bar_popup(ui); }
                                    if ui.button("Decoder").clicked() { actions::send_to(app, &e, actions::SendTo::Decoder); theme::close_bar_popup(ui); }
                                    if ui.button("Organizer").clicked() { actions::send_to(app, &e, actions::SendTo::Organizer); theme::close_bar_popup(ui); }
                                });
                                if theme::plain_button(ui, p, "Copy cURL", true).clicked() {
                                    ui.ctx().copy_text(actions::entry_as_curl(&e));
                                    theme::push_toast(ui.ctx(), theme::NoticeKind::Success, "Copied as cURL");
                                }
                                if ui.available_width() > 40.0 {
                                    ui.add(egui::Label::new(RichText::new(&url).monospace().size(theme::FONT_CAPTION).color(p.disabled)).truncate())
                                        .on_hover_text(&url);
                                }
                            });
                        });
                    });
                    ui.add_space(4.0);
                    crate::ui_proxy::annotation_bar(ui, p, &app.global.history, &e.row, "sitemap_ann");
                    ui.add_space(4.0);
                    let (req_t, resp_t) = (e.request.text(), e.response.text());
                    crate::ui_inspector::inspector_panel(ui, p, &mut app.global.inspector, "sitemap", &e.id.to_string(), &req_t, Some(&resp_t));
                    let name = format!("{} #{}", actions::history_name(&e), e.id);
                    let view_h = (ui.available_height() - 24.0).max(40.0);
                    let w = ui.available_width().max(0.0);
                    let (out_req, out_resp) = if w < 180.0 {
                        theme::columns(ui, 2, |cols| {
                            cols[0].label(bold("Request", theme::FONT_UI).color(p.strong));
                            let req_v = editor::message_view_bytes(&mut cols[0], p, "sm_req", &req_t, e.request.bytes(), view_h);
                            cols[1].label(bold("Response", theme::FONT_UI).color(p.strong));
                            let resp_v = editor::message_view_bytes(&mut cols[1], p, "sm_resp", &resp_t, e.response.bytes(), view_h);
                            (req_v, resp_v)
                        })
                    } else {
                        let min_w = (w * 0.25).max(80.0).min(w);
                        let max_w = (w * 0.75).max(min_w).min(w);
                        let resp_v = egui::SidePanel::right(egui::Id::new("sm_resp_split"))
                            .resizable(true)
                            .default_width((w / 2.0).clamp(min_w, max_w))
                            .width_range(min_w..=max_w)
                            .frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin { left: 6, ..Default::default() }))
                            .show_separator_line(true)
                            .show_inside(ui, |ui| {
                                ui.label(bold("Response", theme::FONT_UI).color(p.strong));
                                let vh = (ui.available_height() - 4.0).max(32.0);
                                editor::message_view_bytes(ui, p, "sm_resp", &resp_t, e.response.bytes(), vh)
                            })
                            .inner;
                        let req_v = egui::CentralPanel::default()
                            .frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin { right: 6, ..Default::default() }))
                            .show_inside(ui, |ui| {
                                ui.label(bold("Request", theme::FONT_UI).color(p.strong));
                                let vh = (ui.available_height() - 4.0).max(32.0);
                                editor::message_view_bytes(ui, p, "sm_req", &req_t, e.request.bytes(), vh)
                            })
                            .inner;
                        (req_v, resp_v)
                    };
                    let e_url = actions::entry_url(&e);
                    let e_req = actions::raw_request(&e);
                    crate::ui_tools::attach_view_context_menu(&out_req, &req_t, app, crate::state::Tab::Target, &e_url, &e_req, Some(&resp_t), &format!("{name} request"));
                    crate::ui_tools::attach_view_context_menu(&out_resp, &resp_t, app, crate::state::Tab::Target, &e_url, &e_req, Some(&resp_t), &format!("{name} response"));
                });
        }

        egui::CentralPanel::default().frame(egui::Frame::NONE).show_inside(ui, |ui| {
            if !global_q.is_empty() {
                ui.horizontal(|ui| {
                    let status = if global_searching {
                        format!("Searching all traffic for \"{global_q}\"… ({} match(es) so far)", rows.len())
                    } else {
                        format!("All-traffic search \"{global_q}\": {} match(es)", rows.len())
                    };
                    ui.label(bold(status, theme::FONT_UI).color(p.strong));
                });
                ui.add_space(4.0);
            } else if let Some(branch_url) = app.target_selected_node.clone() {
                let ins_total = branch_insights
                    .as_ref()
                    .map(|i| i.parameters.len() + i.issues.len() + i.comments.len() + i.scripts.len() + i.js_endpoints.len())
                    .unwrap_or(0);
                let ins_lbl = format!("Insights ({ins_total})");
                let req_lbl = format!("Requests ({})", rows.len());
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    theme::segmented(ui, p, &[req_lbl.as_str(), ins_lbl.as_str()], &mut app.site_map_panel_tab);
                    if theme::plain_button(ui, p, "Scan branch", true).on_hover_text("Crawl and audit strictly under this branch").clicked() {
                        menu = Some(NodeAction::ScanBranch(branch_url.clone()));
                    }
                    if theme::plain_button(ui, p, "Discover…", true).on_hover_text("Run route discovery under this branch").clicked() {
                        menu = Some(NodeAction::DiscoverBranch(branch_url.clone()));
                    }
                });
                ui.add_space(4.0);
            } else {
                let _ = theme::empty_state(ui, p, theme::EmptyIcon::SiteMap, "Select a branch", "Choose a host or path on the left to inspect its requests, or search across all traffic above.", None);
                return;
            }

            if global_q.is_empty() && app.site_map_panel_tab == 1 {
                if let Some(ins) = &branch_insights {
                    draw_branch_insights(app, ui, p, ins);
                }
                return;
            }
            // as tall as the space the viewer below has left, never taller
            let table_h = ui.available_height().max(0.0);
            theme::fitted_table(ui, p, "site_map_table", table_h, &SITE_MAP_COLS, |ui, w| {
                use crate::history::{time_of_day, HistorySortColumn as C};
                let cols: &[(&str, f32, C)] = &[
                    ("#", w[0], C::Id), ("Time", w[1], C::Time), ("Method", w[2], C::Method),
                    ("Host", w[3], C::Host), ("Path", w[4], C::Path), ("Operation", w[5], C::Operation),
                    ("Status code", w[6], C::Status), ("Length", w[7], C::Length), ("Note", w[8], C::Note),
                ];
                if let Some(col) = theme::sort_header(ui, p, cols, sort_state.0, sort_state.1) {
                    if sort_state.0 == Some(col) {
                        sort_state.1 = !sort_state.1;
                    } else {
                        sort_state = (Some(col), true);
                    }
                    ui.ctx().data_mut(|d| d.insert_temp(sort_id, sort_state));
                }
                if rows.is_empty() {
                    egui::Frame::new().inner_margin(egui::Margin::symmetric(10, 8)).show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("No requests match the active filter.").size(theme::FONT_UI).color(p.disabled));
                            if (!app.site_map_search.is_empty() || !app.site_map_expression.is_empty() || !app.site_map_global_search.is_empty() || app.site_map_scope_only)
                                && theme::compact_button(ui, p, "Reset filters", true).clicked()
                            {
                                app.site_map_search.clear();
                                app.site_map_expression.clear();
                                app.site_map_global_search.clear();
                                app.site_map_expr_mode = false;
                                app.site_map_search_messages = false;
                                app.site_map_scope_only = false;
                            }
                        });
                    });
                    return;
                }
                let sel = app.target_selected_history_id;
                let mut clicked = None;
                let mut right_clicked = None;
                let mut scroll_to_idx: Option<usize> = None;
                if !app.has_modal_or_overlay() {
                    let cur_idx = sel.and_then(|id| rows.iter().position(|e| e.id == id));
                    if let Some(next_idx) = theme::table_arrow_nav(ui, rows.len(), cur_idx) {
                        right_clicked = Some(rows[next_idx].id);
                        scroll_to_idx = Some(next_idx);
                    } else if sel.is_some() && app.global.drawer.is_none() && theme::detail_escape_pressed(ui) {
                        app.target_selected_history_id = None;
                    }
                }
                egui::ScrollArea::vertical().id_salt("site_map_rows").auto_shrink([false, false]).show_rows(ui, theme::ROW_HEIGHT, rows.len(), |ui, range| {
                    if let Some(idx) = scroll_to_idx {
                        theme::scroll_row_into_view(ui, idx);
                    }
                    for (i, e) in rows.iter().enumerate().skip(range.start).take(range.len()) {
                        let tint = e.highlight.and_then(|h| theme::HIGHLIGHTS.get(h)).map(|(_, c)| *c);
                        let (row, cells) = theme::table_row_cells(ui, p, ("sm_row", e.id), w, theme::ROW_HEIGHT, sel == Some(e.id), i % 2 == 1, tint);
                        let text_col = if sel == Some(e.id) { p.selection_text } else { p.text };
                        let time_col = if sel == Some(e.id) { p.selection_text } else { p.disabled };
                        theme::cell_text(ui, cells[0], &e.id.to_string(), text_col);
                        theme::cell_text(ui, cells[1], &time_of_day(e.time), time_col);
                        theme::cell_text(ui, cells[2], &e.method, method_color(p, &e.method));
                        theme::cell_text(ui, cells[3], &e.host, text_col);
                        theme::cell_text(ui, cells[4], &e.path, text_col);
                        theme::cell_text(ui, cells[5], &e.graphql, p.badge_info);
                        theme::cell_text(ui, cells[6], &e.status, crate::ui_core::status_color(p, &e.status));
                        theme::cell_text(ui, cells[7], &e.length.to_string(), text_col);
                        theme::cell_text(ui, cells[8], &e.note_summary(), text_col);
                        if row.clicked() {
                            clicked = Some(e.id);
                        }
                        if row.secondary_clicked() {
                            right_clicked = Some(e.id);
                        }
                        row.context_menu(|ui| {
                            if let Some(hl) = crate::ui_proxy::highlight_submenu(ui, p, e.highlight) {
                                menu = Some(NodeAction::Highlight(e.id, hl));
                            }
                            ui.separator();
                            if theme::context_menu_item(ui, p, "Add host to scope", None, true).clicked() {
                                menu = Some(NodeAction::AddHostToScope(e.id));
                                ui.close_menu();
                            }
                            ui.separator();
                            for (label, to) in crate::ui_tools::traffic_context_menu_targets(crate::state::Tab::Target) {
                                if to == actions::SendTo::Comparer {
                                    if theme::context_menu_item(ui, p, "Send request to Comparer", None, true).clicked() {
                                        menu = Some(NodeAction::Send(e.id, actions::SendTo::ComparerRequest));
                                        ui.close_menu();
                                    }
                                    if theme::context_menu_item(ui, p, "Send response to Comparer", None, true).clicked() {
                                        menu = Some(NodeAction::Send(e.id, actions::SendTo::Comparer));
                                        ui.close_menu();
                                    }
                                } else if theme::context_menu_item(ui, p, label, None, true).clicked() {
                                    menu = Some(NodeAction::Send(e.id, to));
                                    ui.close_menu();
                                }
                            }
                            ui.separator();
                            // Cached per (project_epoch, history_rev, id) so an open menu does not hit SQLite every frame.
                            let full = crate::ui_proxy::load_history_cached(ui.ctx(), app, e.id);
                            if theme::context_menu_item(ui, p, "Copy as cURL", None, full.is_some()).clicked() {
                                if let Some(full) = &full {
                                    ui.ctx().copy_text(actions::entry_as_curl(full));
                                }
                                ui.close_menu();
                            }
                            if theme::context_menu_item(ui, p, "Open in Terminal", None, full.is_some())
                                .on_hover_text("Open an interactive terminal with $URL, $HOST, $REQ, $RES, $PROXY, and $CA_CERT exported")
                                .clicked()
                            {
                                if let Some(full) = &full {
                                    let ctx = crate::tooling::tool_context(
                                        &actions::entry_url(e),
                                        &actions::raw_request(full),
                                        &full.response.text(),
                                    );
                                    actions::open_in_terminal(app, ctx);
                                }
                                ui.close_menu();
                            }
                            if theme::context_menu_item(ui, p, "Copy URL", None, true).clicked() {
                                ui.ctx().copy_text(actions::entry_url(e));
                                ui.close_menu();
                            }
                            if theme::context_menu_item(ui, p, "Add manual finding…", None, full.is_some())
                                .on_hover_text("Record a manual finding pre-filled from this exchange")
                                .clicked()
                            {
                                if let Some(full) = &full {
                                    let draft = crate::state::ManualFindingDraft::from_exchange(
                                        &actions::entry_url(e),
                                        &e.method,
                                        &actions::raw_request(full),
                                        &full.response.text(),
                                        Some(e.id),
                                    );
                                    crate::ui_dash::open_manual_finding(app, draft);
                                }
                                ui.close_menu();
                            }
                            if let Some(full) = &full {
                                crate::ui_tools::append_external_tools_menu(
                                    ui,
                                    app,
                                    &actions::entry_url(e),
                                    &actions::raw_request(full),
                                    &full.response.text(),
                                );
                            }
                        });
                    }
                });
                if let Some(id) = right_clicked {
                    app.target_selected_history_id = Some(id);
                } else if let Some(id) = clicked {
                    app.target_selected_history_id = if sel == Some(id) { None } else { Some(id) };
                }
            });
        });
    });

    if let Some(n) = pick_node {
        let changed = app.target_selected_node.as_deref() != Some(n.as_str());
        app.target_selected_node = Some(n);
        if changed {
            app.target_selected_history_id = None;
        }
    }
    if let Some(a) = menu {
        apply_node_action(app, a, ui.ctx());
    }
}

/// Draw the enriched per-branch insights panel (parameters, issues, comments, scripts & JS endpoints) (C8).
fn draw_branch_insights(app: &mut App, ui: &mut Ui, p: &Palette, ins: &crate::target::BranchInsights) {
    let mut open_history_id = None;
    let mut send_url_to_repeater = None;
    let mut open_finding: Option<crate::scan::Finding> = None;
    egui::ScrollArea::vertical().id_salt("site_map_insights_scroll").auto_shrink([false, false]).show(ui, |ui| {
        // Parameters
        egui::CollapsingHeader::new(bold(format!("Discovered parameters ({})", ins.parameters.len()), theme::FONT_UI).color(p.strong))
            .id_salt("sm_ins_params")
            .default_open(true)
            .show(ui, |ui| {
                if ins.parameters.is_empty() {
                    ui.label(RichText::new("No parameters observed under this branch.").size(theme::FONT_CAPTION).color(p.disabled));
                } else {
                    ui.horizontal_wrapped(|ui| {
                        for (name, src) in &ins.parameters {
                            theme::status_badge(ui, p, &format!("{name} ({src})"), p.badge_info);
                        }
                    });
                }
            });
        ui.add_space(6.0);

        // Findings
        egui::CollapsingHeader::new(bold(format!("Findings ({})", ins.issues.len()), theme::FONT_UI).color(p.strong))
            .id_salt("sm_ins_issues")
            .default_open(true)
            .show(ui, |ui| {
                if ins.issues.is_empty() {
                    ui.label(RichText::new("No findings reported under this branch.").size(theme::FONT_CAPTION).color(p.disabled));
                } else {
                    for f in &ins.issues {
                        ui.horizontal(|ui| {
                            theme::status_badge(ui, p, f.severity.label(), theme::sev_color(p, f.severity));
                            if ui
                                .link(RichText::new(&f.name).size(theme::FONT_UI))
                                .on_hover_text("Open in Dashboard > Findings")
                                .clicked()
                            {
                                open_finding = Some(f.clone());
                            }
                            ui.add(egui::Label::new(RichText::new(&f.path).size(theme::FONT_CAPTION).monospace().color(p.disabled)).truncate())
                                .on_hover_text(&f.path);
                        });
                    }
                }
            });
        ui.add_space(6.0);

        // Comments & annotations
        egui::CollapsingHeader::new(bold(format!("Comments & annotations ({})", ins.comments.len()), theme::FONT_UI).color(p.strong))
            .id_salt("sm_ins_comments")
            .default_open(!ins.comments.is_empty())
            .show(ui, |ui| {
                if ins.comments.is_empty() {
                    ui.label(RichText::new("No analyst comments or tags under this branch.").size(theme::FONT_CAPTION).color(p.disabled));
                } else {
                    for (id, url, note) in &ins.comments {
                        ui.horizontal(|ui| {
                            if ui.link(format!("#{id}")).clicked() {
                                open_history_id = Some(*id);
                            }
                            ui.add(egui::Label::new(RichText::new(note).size(theme::FONT_UI).color(p.text)).truncate())
                                .on_hover_text(note);
                            ui.add(egui::Label::new(RichText::new(url).size(theme::FONT_CAPTION).monospace().color(p.disabled)).truncate())
                                .on_hover_text(url);
                        });
                    }
                }
            });
        ui.add_space(6.0);

        // Scripts
        egui::CollapsingHeader::new(bold(format!("Scripts ({})", ins.scripts.len()), theme::FONT_UI).color(p.strong))
            .id_salt("sm_ins_scripts")
            .default_open(!ins.scripts.is_empty())
            .show(ui, |ui| {
                if ins.scripts.is_empty() {
                    ui.label(RichText::new("No scripts observed under this branch.").size(theme::FONT_CAPTION).color(p.disabled));
                } else {
                    for s in &ins.scripts {
                        ui.horizontal(|ui| {
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if theme::compact_button(ui, p, "Copy", true).clicked() {
                                    ui.ctx().copy_text(s.clone());
                                }
                                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                                    ui.add(egui::Label::new(RichText::new(s).size(theme::FONT_CAPTION).monospace().color(p.text)).truncate())
                                        .on_hover_text(s);
                                });
                            });
                        });
                    }
                }
            });
        ui.add_space(6.0);

        // JS-referenced endpoints
        egui::CollapsingHeader::new(bold(format!("JS-referenced endpoints ({})", ins.js_endpoints.len()), theme::FONT_UI).color(p.strong))
            .id_salt("sm_ins_js_eps")
            .default_open(!ins.js_endpoints.is_empty())
            .show(ui, |ui| {
                if ins.js_endpoints.is_empty() {
                    ui.label(RichText::new("No JS-referenced endpoints extracted under this branch.").size(theme::FONT_CAPTION).color(p.disabled));
                } else {
                    for ep in &ins.js_endpoints {
                        ui.horizontal(|ui| {
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if theme::compact_button(ui, p, "Copy", true).clicked() {
                                    ui.ctx().copy_text(ep.clone());
                                }
                                if theme::compact_button(ui, p, "Repeater", true).clicked() {
                                    send_url_to_repeater = Some(ep.clone());
                                }
                                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                                    ui.add(egui::Label::new(RichText::new(ep).size(theme::FONT_CAPTION).monospace().color(p.text)).truncate())
                                        .on_hover_text(ep);
                                });
                            });
                        });
                    }
                }
            });
    });
    if let Some(id) = open_history_id {
        app.target_selected_history_id = Some(id);
        app.site_map_panel_tab = 0;
    }
    if let Some(url) = send_url_to_repeater {
        let (host, path) = crate::http::split_url(&url);
        let raw = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ForgeProxy/{}\r\nAccept: */*\r\n\r\n", env!("CARGO_PKG_VERSION"));
        actions::send_to_repeater(app, "GET", &url, &raw);
    }
    if let Some(target) = open_finding {
        crate::ui_dash::jump_to_finding(app, &target);
    }
}

#[cfg(test)]
mod node_menu_tests {
    use crate::state::{App, Tab};
    use crate::test_utils::{assert_table, HttpFixture, MockAppBuilder};
    use crate::tooling::ExternalTool;
    use eframe::egui;

    /// The Target tab with one recorded exchange filed in the site map, nothing selected, and
    /// `tools` registered.
    fn tree_app(tools: Vec<ExternalTool>) -> (egui::Context, App) {
        let entry = HttpFixture::get("shop.test", "/orders")
            .with_response("200 OK", "{}")
            .into_history_entry(1, "Proxy");
        let (ctx, mut app) =
            MockAppBuilder::new().with_tab(Tab::Target).with_history_entry(entry).build_with_ctx();
        ctx.enable_accesskit();
        crate::actions::sync_site_map(&mut app);
        app.target_sub = 0;
        app.global.settings.external_tools = tools;
        (ctx, app)
    }

    fn frame(ctx: &egui::Context, app: &mut App, events: Vec<egui::Event>) -> Option<egui::accesskit::TreeUpdate> {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1500.0, 950.0))),
            events,
            ..Default::default()
        };
        ctx.run(input, |ctx| crate::ui_core::frame(app, ctx)).platform_output.accesskit_update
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

    /// Right-click the tree node labelled `node` and return what its menu offers.
    fn node_menu(ctx: &egui::Context, app: &mut App, node: &str) -> Vec<String> {
        frame(ctx, app, Vec::new());
        let update = frame(ctx, app, Vec::new());
        let nodes = &update.as_ref().expect("accesskit output").nodes;
        let r = nodes
            .iter()
            .find(|(_, n)| n.label() == Some(node) || n.value() == Some(node))
            .and_then(|(_, n)| n.bounds())
            .unwrap_or_else(|| panic!("no tree node labelled {node:?} among {:?}", labels(&update)));
        let at = egui::pos2(((r.x0 + r.x1) / 2.0) as f32, ((r.y0 + r.y1) / 2.0) as f32);
        let button = |pressed| egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Secondary,
            pressed,
            modifiers: Default::default(),
        };
        frame(ctx, app, vec![egui::Event::PointerMoved(at), button(true)]);
        let open = labels(&frame(ctx, app, vec![button(false)]));
        assert!(open.iter().any(|l| l == "Copy URL"), "the node's menu is open: {open:?}");
        open
    }

    /// A tree node's menu offers the registered programs, on the exchange filed under it, and
    /// groups them once there are more than fit a menu. Both shapes of node are covered: the
    /// host, which is a branch with a collapsing header, and the leaf under it.
    #[test]
    fn a_tree_node_offers_the_registered_programs_matrix() {
        let cases = ["http://shop.test", "orders"];
        assert_table!(cases, |idx, node| {
            let one = vec![ExternalTool {
                name: "Header survey".into(),
                command: "/bin/echo".into(),
                ..Default::default()
            }];
            let (ctx, mut app) = tree_app(one);
            let open = node_menu(&ctx, &mut app, node);
            assert!(
                open.iter().any(|l| l == "Header survey"),
                "case #{idx} ({node:?}): the registered program is offered: {open:?}"
            );

            let many: Vec<ExternalTool> = (1..=crate::ui_tools::MENU_TOOLS_INLINE_MAX + 1)
                .map(|n| ExternalTool {
                    name: format!("Survey {n}"),
                    command: "/bin/echo".into(),
                    ..Default::default()
                })
                .collect();
            let (ctx, mut app) = tree_app(many);
            let open = node_menu(&ctx, &mut app, node);
            assert!(
                open.iter().any(|l| l == crate::ui_tools::MENU_TOOLS_SUBMENU),
                "case #{idx} ({node:?}): a long registry is grouped: {open:?}"
            );
            assert!(
                !open.iter().any(|l| l.starts_with("Survey ")),
                "case #{idx} ({node:?}): and none of them is listed beside it: {open:?}"
            );
        });
    }
}

#[cfg(test)]
mod layout_tests {
    use crate::state::Tab;
    use crate::test_utils::{assert_table, HttpFixture, MockAppBuilder};
    use eframe::egui;

    /// The Target tab with a site map, a selected branch and a selected row, so the tree, the
    /// table and the request/response viewer are all on screen at once.
    fn target_app() -> (egui::Context, crate::state::App) {
        let entry = HttpFixture::get("shop.test", "/api/v1/orders?page=2")
            .with_response("200 OK", r#"{"orders":[]}"#)
            .into_history_entry(1, "Proxy");
        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Target).with_history_entry(entry).build_with_ctx();
        crate::actions::sync_site_map(&mut app);
        app.target_selected_node = app.site_map.roots.keys().next().cloned();
        app.target_selected_history_id = Some(1);
        (ctx, app)
    }

    /// Dragging the window down to nothing must not take the app with it. egui asserts on a
    /// negative width or height, so every size worked out from the space left has to stay at
    /// or above zero however little of it there is.
    #[test]
    fn the_target_tab_survives_a_window_squeezed_to_nothing() {
        let sizes: [(f32, f32); 6] = [(1400.0, 800.0), (400.0, 300.0), (200.0, 200.0), (100.0, 100.0), (50.0, 50.0), (1.0, 1.0)];
        assert_table!(sizes, |idx, (w, h)| {
            let (ctx, mut app) = target_app();
            for _ in 0..2 {
                let input = egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(w, h))),
                    ..Default::default()
                };
                let _ = ctx.run(input.clone(), |ctx| crate::ui_core::frame(&mut app, ctx));
            }
            assert_eq!(app.global.tab, Tab::Target, "case #{idx} ({w}x{h}): still on the Target tab");
        });
    }

    /// The crash was in a helper every table in the app draws through, so every tab is worth
    /// the same squeeze, at the smallest size and with something selected to draw.
    #[test]
    fn every_tab_survives_a_window_squeezed_to_nothing() {
        assert_table!(Tab::ALL, |idx, tab| {
            let (ctx, mut app) = target_app();
            app.global.tab = tab;
            for size in [egui::vec2(1400.0, 800.0), egui::vec2(50.0, 50.0), egui::vec2(1.0, 1.0)] {
                let input = egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                    ..Default::default()
                };
                let _ = ctx.run(input, |ctx| crate::ui_core::frame(&mut app, ctx));
            }
            assert_eq!(app.global.tab, tab, "case #{idx} ({}): drawn at every size", tab.label());
        });
    }

    /// The sub-tabs and the floating windows draw through the same helpers, and are only
    /// reached by setting the state that opens them.
    #[test]
    fn the_sub_tabs_and_windows_survive_it_too() {
        struct Scene(&'static str, fn(&mut crate::state::App));
        let scenes = [
            Scene("Proxy > Intercept", |a| { a.global.tab = Tab::Proxy; a.proxy_sub = 0; }),
            Scene("Proxy > HTTP history", |a| { a.global.tab = Tab::Proxy; a.proxy_sub = 1; }),
            Scene("Proxy > WebSockets", |a| { a.global.tab = Tab::Proxy; a.proxy_sub = 2; }),
            Scene("Proxy > Match and replace", |a| { a.global.tab = Tab::Proxy; a.proxy_sub = 3; }),
            Scene("Proxy > Proxy settings", |a| { a.global.tab = Tab::Proxy; a.proxy_sub = 4; }),
            Scene("Target > Scope", |a| { a.global.tab = Tab::Target; a.target_sub = 1; }),
            Scene("Target > Scope, advanced", |a| {
                a.global.tab = Tab::Target;
                a.target_sub = 1;
                a.target_scope.advanced = true;
                a.target_scope.include.push(crate::scope::ScopeRule {
                    protocol: crate::scope::ScopeProtocol::Https,
                    host: "^corp\\.test$".into(),
                    port: "^8443$".into(),
                    file: "^/api/".into(),
                    ..crate::scope::ScopeRule::new("")
                });
                // and one the engine cannot compile, which the table marks up
                a.target_scope.exclude.push(crate::scope::ScopeRule {
                    host: "^(unclosed".into(),
                    ..crate::scope::ScopeRule::new("")
                });
            }),
            Scene("Sequencer > Manual load", |a| {
                a.global.tab = Tab::Sequencer;
                a.seq_sub = 1;
                a.seq_paste = "a1b2\n\nc3d4\n".into();
            }),
            Scene("Sequencer > Analysis", |a| { a.global.tab = Tab::Sequencer; a.seq_sub = 2; }),
            Scene("the Intruder attack window", |a| { a.global.tab = Tab::Intruder; a.show_attack = true; }),
            Scene("the comparison window", |a| {
                a.global.tab = Tab::Comparer;
                let item = |id: usize, text: &str| crate::comparer::ComparerItem::from_text(id, format!("Item {id}"), text);
                a.comparer_active_diff = Some(crate::comparer::DiffView::new(
                    item(1, "{\"id\": 101}"),
                    item(2, "{\"id\": 102, \"debug\": 1}"),
                    crate::comparer::DiffMode::Bytes,
                ));
            }),
            Scene("Organizer, with a row selected and its message under it", |a| {
                a.global.tab = Tab::Organizer;
                crate::actions::send_to_organizer(
                    a,
                    "http://shop.test/cart?id=2",
                    "GET /cart?id=2 HTTP/1.1\nHost: shop.test\n\n",
                    "HTTP/1.1 200 OK\ncontent-length: 2\n\nok",
                );
                a.organizer[0].note = "two lines\nof notes".into();
                a.organizer[0].highlight = Some(0);
            }),
            Scene("Organizer, a collection of its own", |a| {
                a.global.tab = Tab::Organizer;
                crate::actions::send_to_organizer(a, "http://shop.test/pay", "POST /pay HTTP/1.1\nHost: shop.test\n\nx=1", "");
                let id = crate::organizer::add_collection(&mut a.org_collections, "Auth flows");
                a.organizer[0].collection = id;
                a.org_collection = id;
                a.org_renaming = Some((id, "Auth".into()));
                a.org_new_collection = Some("Later".into());
            }),
            Scene("the settings window", |a| a.global.show_settings = true),
            Scene("the command palette", |a| a.global.show_palette = true),
        ];
        assert_table!(scenes, |idx, Scene(what, open)| {
            let (ctx, mut app) = target_app();
            open(&mut app);
            for size in [egui::vec2(1400.0, 800.0), egui::vec2(50.0, 50.0), egui::vec2(1.0, 1.0)] {
                let input = egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                    ..Default::default()
                };
                let _ = ctx.run(input, |ctx| crate::ui_core::frame(&mut app, ctx));
            }
            assert!(!what.is_empty(), "case #{idx} ({what}): drawn at every size");
        });
    }

    #[test]
    fn branch_insights_cache_invalidates_on_triage_and_clicking_finding_jumps_to_dashboard() {
        let entry = HttpFixture::get("shop.test", "/orders")
            .with_response("200 OK", "<html>ok</html>")
            .into_history_entry(1, "Proxy");
        let (ctx, mut app) =
            MockAppBuilder::new().with_tab(Tab::Target).with_history_entry(entry).build_with_ctx();
        ctx.enable_accesskit();
        crate::actions::sync_site_map(&mut app);
        app.target_sub = 0;
        app.target_selected_node = Some("http://shop.test/orders".into());
        app.site_map_panel_tab = 1; // Branch insights

        let mut f = crate::scan::Finding::new(
            crate::scan::SQL_INJECTION,
            crate::scan::Confidence::Firm,
            "shop.test",
            "/orders",
            "sqli",
        );
        f.scheme = "http".into();
        f.method = "GET".into();
        let f_key = f.dedup_key();
        app.findings.push(f);

        let run_frame = |ctx: &egui::Context, app: &mut crate::state::App, events: Vec<egui::Event>| {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1500.0, 950.0))),
                events,
                ..Default::default()
            };
            ctx.run(input, |ctx| crate::ui_core::frame(app, ctx)).platform_output.accesskit_update
        };

        let update0 = run_frame(&ctx, &mut app, Vec::new());
        let update1 = run_frame(&ctx, &mut app, Vec::new());
        let cached1 = app.site_map_insights_cache.as_ref().expect("insights cached");
        assert_eq!(cached1.2, app.findings_rev);
        assert_eq!(cached1.3.issues.len(), 1);
        assert_eq!(cached1.3.issues[0].severity, crate::scan::Severity::High);

        // Triage finding without changing findings.len() -> bump_findings_rev invalidates cache
        crate::ui_dash::update_findings_by_key(&mut app, &f_key, |found| {
            found.set_severity_override(Some(crate::scan::Severity::Critical));
        });
        run_frame(&ctx, &mut app, Vec::new());
        let update2 = run_frame(&ctx, &mut app, Vec::new());
        let cached2 = app.site_map_insights_cache.as_ref().expect("insights refreshed");
        assert_eq!(cached2.2, app.findings_rev);
        assert_eq!(cached2.3.issues[0].severity, crate::scan::Severity::Critical);

        // Clicking the finding link in Branch insights jumps to Dashboard > Findings with that finding selected
        let find_link_bounds = |u: &Option<egui::accesskit::TreeUpdate>| {
            u.as_ref().and_then(|tree| {
                tree.nodes
                    .iter()
                    .find(|(_, n)| {
                        n.label() == Some(crate::scan::SQL_INJECTION.1)
                            || n.value() == Some(crate::scan::SQL_INJECTION.1)
                    })
                    .and_then(|(_, n)| n.bounds())
            })
        };
        let bounds = find_link_bounds(&update2)
            .or_else(|| find_link_bounds(&update1))
            .or_else(|| find_link_bounds(&update0))
            .expect("clickable finding link in Branch insights");
        let pos = egui::pos2(((bounds.x0 + bounds.x1) / 2.0) as f32, ((bounds.y0 + bounds.y1) / 2.0) as f32);
        let btn = |pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Default::default(),
        };
        run_frame(&ctx, &mut app, vec![egui::Event::PointerMoved(pos), btn(true)]);
        run_frame(&ctx, &mut app, vec![btn(false)]);

        assert_eq!(app.global.tab, Tab::Dashboard);
        assert_eq!(app.dash_sub, 1);
        assert_eq!(app.finding_sel, Some(f_key));
    }
}

