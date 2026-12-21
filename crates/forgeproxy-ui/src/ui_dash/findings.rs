use super::*;

pub(super) fn issue_row_cells(p: &Palette, f: &Finding, w: &[f32]) -> [(String, f32, Option<Color32>); 4] {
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

pub(super) fn merge_duplicate_finding(dst: &mut Finding, incoming: Finding) {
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
pub(super) enum FindingAction {
    OpenInHistory(usize),
    Repeater,
    Intruder,
    Terminal,
    External(crate::ui_tools::ExternalToolPick),
    Delete,
}

pub(super) fn apply_finding_action(app: &mut App, row: &FindingRow, action: FindingAction) {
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
pub(super) fn highlighted_evidence_job(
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

