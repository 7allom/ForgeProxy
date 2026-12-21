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
