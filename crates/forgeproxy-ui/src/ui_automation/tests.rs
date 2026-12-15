use super::*;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::{assert_table, MockAppBuilder};
    use crate::theme::ThemeMode;
    use crate::tooling::{AutomationPlan, PipelineStep};

    fn frame(ctx: &egui::Context, app: &mut App) -> Option<egui::accesskit::TreeUpdate> {
        frame_with(ctx, app, Vec::new())
    }

    /// One full frame of the app with these input events.
    fn frame_with(ctx: &egui::Context, app: &mut App, events: Vec<egui::Event>) -> Option<egui::accesskit::TreeUpdate> {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1500.0, 950.0))),
            events,
            ..Default::default()
        };
        ctx.run(input, |ctx| crate::ui_core::frame(app, ctx)).platform_output.accesskit_update
    }

    /// Click the widget labelled `label`, press and release over a frame each, the way a user
    /// would; the layout is settled first so the widget is found where it is drawn.
    fn click(ctx: &egui::Context, app: &mut App, label: &str) {
        frame(ctx, app);
        let update = frame(ctx, app);
        let nodes = &update.as_ref().expect("accesskit output").nodes;
        let r = nodes
            .iter()
            .find(|(_, n)| n.label() == Some(label))
            .and_then(|(_, n)| n.bounds())
            .unwrap_or_else(|| panic!("no widget labelled {label:?}"));
        let at = egui::pos2(((r.x0 + r.x1) / 2.0) as f32, ((r.y0 + r.y1) / 2.0) as f32);
        let button = |pressed| egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Default::default(),
        };
        frame_with(ctx, app, vec![egui::Event::PointerMoved(at), button(true)]);
        frame_with(ctx, app, vec![button(false)]);
        frame_with(ctx, app, Vec::new());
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

    fn panel_rect(ctx: &egui::Context, id: &str) -> egui::Rect {
        egui::containers::panel::PanelState::load(ctx, egui::Id::new(id))
            .map(|s| s.rect)
            .unwrap_or_else(|| panic!("no panel {id:?} on screen"))
    }

    /// The tab draws under both themes, with nothing selected, with a program selected and
    /// with a pipeline selected, and each of the three console tabs draws too.
    #[test]
    fn the_automation_tab_draws_in_both_themes_matrix() {
        struct Case {
            name: &'static str,
            open: fn(&mut App),
            wants: &'static [&'static str],
        }
        let cases = [
            Case {
                name: "nothing selected yet",
                open: |_| {},
                wants: &["Automation", "+ New tool", "+ New pipeline", "Import...", "Export...", "Nothing selected"],
            },
            Case {
                name: "a program selected",
                open: |app| {
                    app.settings.external_tools = vec![ExternalTool {
                        name: "Inspect in script".into(),
                        command: "python3".into(),
                        args: "-u check.py {url}".into(),
                        ..Default::default()
                    }];
                    app.automation_sel = AutomationSel::Program(0);
                },
                wants: &[
                    "Menu label:",
                    "Description:",
                    "Arguments:",
                    "Timeout (seconds):",
                    "{url}",
                    "{host}",
                    "{req_file}",
                    "Copy sample JSON schema",
                    "Run in Terminal",
                ],
            },
            Case {
                name: "a pipeline selected",
                open: |app| {
                    app.settings.external_tools =
                        vec![ExternalTool { name: "one".into(), command: "true".into(), ..Default::default() }];
                    app.settings.automation_plans = vec![AutomationPlan {
                        name: "Collect and report".into(),
                        steps: vec![PipelineStep::default(), PipelineStep::default()],
                        ..Default::default()
                    }];
                    app.automation_sel = AutomationSel::Pipeline(0);
                },
                wants: &["Pipeline name:", "Description:", "Step 1", "Step 2", "+ Add step", "Import findings"],
            },
        ];
        assert_table!(cases, |idx, case| {
            for look in [ThemeMode::DarkWorkstation, ThemeMode::LightWorkstation] {
                let (ctx, mut app) = MockAppBuilder::new()
                    .with_tab(Tab::Automation)
                    .with_light_theme(look == ThemeMode::LightWorkstation)
                    .build_with_ctx();
                ctx.enable_accesskit();
                app.set_theme(look);
                crate::theme::apply_theme(&ctx, look);
                (case.open)(&mut app);
                for console in ConsoleTab::ALL {
                    app.automation_console = console;
                    frame(&ctx, &mut app);
                    let seen = labels(&frame(&ctx, &mut app));
                    assert!(
                        seen.iter().any(|l| l == console.label()),
                        "case #{idx} ({}, {look:?}, {console:?}): the console tab is there: {seen:?}",
                        case.name
                    );
                    for want in case.wants {
                        assert!(
                            seen.iter().any(|l| l == want),
                            "case #{idx} ({}, {look:?}, {console:?}): {want:?} is missing from {seen:?}",
                            case.name
                        );
                    }
                }
            }
        });
    }

    /// The sidebar's search narrows both lists -- by a name, by the program a row runs, and
    /// for a pipeline by the programs its steps run -- and a row it leaves showing still
    /// selects the entry it stands for, not the one at that place in the shortened list.
    #[test]
    fn the_sidebar_search_narrows_both_lists() {
        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Automation).build_with_ctx();
        ctx.enable_accesskit();
        app.settings.external_tools = vec![
            ExternalTool { name: "Header survey".into(), command: "/opt/survey".into(), ..Default::default() },
            ExternalTool { name: "Token report".into(), command: "python3".into(), ..Default::default() },
        ];
        app.settings.automation_plans = vec![
            AutomationPlan {
                name: "Collect and report".into(),
                steps: vec![PipelineStep { tool_index: 1, ..Default::default() }],
                ..Default::default()
            },
            AutomationPlan {
                name: "Headers only".into(),
                steps: vec![PipelineStep { tool_index: 0, ..Default::default() }],
                ..Default::default()
            },
        ];
        // nothing is selected while the lists are read, so the editor's own text boxes are
        // not on the screen holding a program's name: a name found here is a row's
        let listed = |ctx: &egui::Context, app: &mut App| {
            frame(ctx, app);
            labels(&frame(ctx, app))
        };

        let all = listed(&ctx, &mut app);
        for want in ["Header survey", "Token report", "Collect and report", "Headers only"] {
            assert!(all.iter().any(|l| l == want), "{want:?} is listed when nothing is searched for: {all:?}");
        }

        // by name, ignoring case; the pipeline comes with it because its step runs that program
        app.automation_filter = "token".into();
        let seen = listed(&ctx, &mut app);
        assert!(seen.iter().any(|l| l == "Token report"), "the program searched for: {seen:?}");
        assert!(!seen.iter().any(|l| l == "Header survey"), "and not the one beside it: {seen:?}");
        assert!(
            seen.iter().any(|l| l == "Collect and report"),
            "a pipeline matches through the programs its steps run: {seen:?}"
        );
        assert!(!seen.iter().any(|l| l == "Headers only"), "but not one that runs something else: {seen:?}");

        // by the program itself, which is what answers "what runs this?"
        app.automation_filter = "/opt/survey".into();
        let seen = listed(&ctx, &mut app);
        assert!(seen.iter().any(|l| l == "Header survey"), "matched by its program: {seen:?}");
        assert!(seen.iter().any(|l| l == "Headers only"), "and the pipeline that runs it: {seen:?}");
        assert!(!seen.iter().any(|l| l == "Token report"), "{seen:?}");

        // a search that matches nothing says so, rather than looking like an empty registry
        app.automation_filter = "no such thing".into();
        let seen = listed(&ctx, &mut app);
        assert!(seen.iter().any(|l| l == "No program matches the search."), "{seen:?}");
        assert!(seen.iter().any(|l| l == "No pipeline matches the search."), "{seen:?}");
        for gone in ["Header survey", "Token report", "Collect and report", "Headers only"] {
            assert!(!seen.iter().any(|l| l == gone), "{gone:?} is hidden: {seen:?}");
        }
        assert_eq!(app.settings.external_tools.len(), 2, "and nothing was unregistered by searching");
        assert_eq!(app.settings.automation_plans.len(), 2);

        // the one row a search leaves showing still stands for the second entry in the
        // registry, not for the first place in the shortened list
        app.automation_filter = "token".into();
        click(&ctx, &mut app, "Token report");
        assert_eq!(app.automation_sel, AutomationSel::Program(1), "the place in the registry travels with the row");
    }

    /// The import dialog shows what a bundle holds -- what it says about itself, every program
    /// with its arguments, every pipeline with what its steps run, and which names are already
    /// registered -- and registers nothing until it is confirmed.
    #[test]
    fn the_import_dialog_shows_a_bundle_and_registers_it_only_when_confirmed() {
        let bundle = || AutomationBundle {
            format_version: crate::tooling::BUNDLE_FORMAT_VERSION,
            name: "Nightly sweep".into(),
            description: "Looks over a response, then reports.".into(),
            author: "a colleague".into(),
            tools: vec![
                ExternalTool {
                    name: "Collect".into(),
                    command: "/opt/collect".into(),
                    args: "--url {url} --token {var:TOKEN}".into(),
                    stdin_mode: ToolStdinMode::RawResponse,
                    ..Default::default()
                },
                ExternalTool { name: "Report".into(), command: "/opt/report".into(), ..Default::default() },
            ],
            plans: vec![AutomationPlan {
                name: "Nightly".into(),
                steps: vec![
                    PipelineStep { tool_name: "Collect".into(), ..Default::default() },
                    PipelineStep { tool_name: "Report".into(), ..Default::default() },
                ],
                ..Default::default()
            }],
        };
        let opened = |app: &mut App| {
            app.automation_import = Some(ImportPreview {
                path: "/tmp/nightly.json".into(),
                bundle: bundle(),
                policy: ConflictPolicy::default(),
            });
        };

        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Automation).build_with_ctx();
        ctx.enable_accesskit();
        // one of the names is already registered, so the dialog has both badges to show
        app.settings.external_tools =
            vec![ExternalTool { name: "Report".into(), command: "/usr/bin/mine".into(), ..Default::default() }];
        opened(&mut app);
        frame(&ctx, &mut app);
        let seen = labels(&frame(&ctx, &mut app));

        for want in [
            IMPORT_TITLE,
            "/tmp/nightly.json",
            "Nightly sweep",
            "Looks over a response, then reports.",
            "a colleague",
            IMPORT_CONFIRM,
            "Cancel",
        ] {
            assert!(seen.iter().any(|l| l == want), "the dialog shows {want:?}: {seen:?}");
        }
        assert!(
            seen.iter().any(|l| l.contains("came from somewhere else")),
            "and warns about what it is: {seen:?}"
        );
        for choice in ConflictPolicy::ALL {
            assert!(seen.iter().any(|l| l == choice.label()), "{:?} is on offer: {seen:?}", choice.label());
        }
        // the programs, with their arguments and whether the name is taken
        let row = |part: &str| seen.iter().find(|l| l.contains(part)).cloned();
        let collect = row("/opt/collect").unwrap_or_else(|| panic!("no row for the first program: {seen:?}"));
        for part in ["Collect", "/opt/collect", "--url {url} --token {var:TOKEN}", "Raw response", "New"] {
            assert!(collect.contains(part), "the row says {part:?}: {collect:?}");
        }
        let report = row("/opt/report").expect("a row for the second program");
        assert!(report.contains("Exists"), "the name already registered is marked: {report:?}");
        // and the pipeline, with what its steps run
        let pipeline = row("2 steps").expect("a row for the pipeline");
        for part in ["Nightly", "Collect, Report", "New"] {
            assert!(pipeline.contains(part), "the pipeline row says {part:?}: {pipeline:?}");
        }
        // nothing has been registered by looking at it
        assert_eq!(app.settings.external_tools.len(), 1, "still only ours");
        assert!(app.settings.automation_plans.is_empty());

        // cancelling leaves the registry alone and closes the dialog
        click(&ctx, &mut app, "Cancel");
        assert!(app.automation_import.is_none(), "the dialog closed");
        assert_eq!(app.settings.external_tools.len(), 1, "and registered nothing");
        assert_eq!(app.automation_msg, "Nothing was imported.");

        // confirming registers it, keeping both where a name was taken
        opened(&mut app);
        click(&ctx, &mut app, IMPORT_CONFIRM);
        assert!(app.automation_import.is_none(), "the dialog closed");
        let names: Vec<&str> = app.settings.external_tools.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(names, ["Report", "Collect", "Report (2)"], "the taken name was kept and theirs renamed");
        assert_eq!(app.settings.automation_plans.len(), 1);
        // and the imported pipeline runs the programs it arrived with, not ours
        let runs: Vec<String> = app.settings.automation_plans[0]
            .steps
            .iter()
            .map(|s| s.resolve(&app.settings.external_tools).map(|t| t.command.clone()).unwrap_or_default())
            .collect();
        assert_eq!(runs, ["/opt/collect", "/opt/report"], "{:?}", app.settings.automation_plans[0].steps);
        assert!(app.automation_msg.contains("Imported 3 of 3"), "{}", app.automation_msg);
        assert!(app.automation_msg.contains("registered as \"Report (2)\""), "{}", app.automation_msg);
    }

    /// Both of the tab's splitters hold where they were let go, and neither can be dragged
    /// past the edge of the region the tab was given.
    #[test]
    fn the_automation_splitters_are_bounded_and_hold_matrix() {
        struct Case {
            name: &'static str,
            panel: &'static str,
            /// Which way the grip is dragged, and which measurement of the panel it changes.
            horizontal: bool,
        }
        let cases = [
            Case { name: "the sidebar", panel: "automation_sidebar", horizontal: true },
            Case { name: "the console", panel: "automation_console", horizontal: false },
        ];
        assert_table!(cases, |idx, case| {
            for (direction, delta) in [("growing it", 160.0_f32), ("shrinking it", -160.0)] {
                let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Automation).build_with_ctx();
                ctx.enable_accesskit();
                frame(&ctx, &mut app);
                frame(&ctx, &mut app);
                let what = format!("case #{idx} ({}, {direction})", case.name);

                let size = |ctx: &egui::Context| {
                    let r = panel_rect(ctx, case.panel);
                    if case.horizontal { r.width() } else { r.height() }
                };
                let before = size(&ctx);
                // the grip: the sidebar's right edge, or the console's top edge
                let r = panel_rect(&ctx, case.panel);
                let grip = if case.horizontal {
                    egui::pos2(r.right(), r.center().y)
                } else {
                    egui::pos2(r.center().x, r.top())
                };
                // the console grows upward and the sidebar rightward, so the pointer moves
                // the other way to grow the console
                let step = if case.horizontal { delta } else { -delta };
                let button = |pos, pressed| egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                };
                let at = |n: f32| {
                    if case.horizontal {
                        egui::pos2(grip.x + n, grip.y)
                    } else {
                        egui::pos2(grip.x, grip.y + n)
                    }
                };
                let send = |app: &mut App, events: Vec<egui::Event>| {
                    let input = egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            egui::vec2(1500.0, 950.0),
                        )),
                        events,
                        ..Default::default()
                    };
                    let _ = ctx.run(input, |ctx| crate::ui_core::frame(app, ctx));
                };
                send(&mut app, vec![egui::Event::PointerMoved(grip)]);
                send(&mut app, vec![button(grip, true)]);
                for n in 1..=4 {
                    send(&mut app, vec![egui::Event::PointerMoved(at(step * (n as f32 / 4.0)))]);
                }
                send(&mut app, vec![button(at(step), false)]);
                let released = size(&ctx);
                for _ in 0..5 {
                    frame(&ctx, &mut app);
                }
                let settled = size(&ctx);

                assert!(
                    (settled - released).abs() < 0.5,
                    "{what}: it did not hold ({released} on release, {settled} five frames later)"
                );
                if delta > 0.0 {
                    assert!(released > before + 60.0, "{what}: the drag grew it ({before} -> {released})");
                } else {
                    assert!(released < before - 40.0, "{what}: the drag shrank it ({before} -> {released})");
                }
            }
        });
    }

    /// Dragged as far as it will go, each splitter still leaves the pane beside it on screen:
    /// the bound is taken from the tab's own region, so neither pane can swallow the other.
    #[test]
    fn a_splitter_dragged_to_the_edge_leaves_the_other_pane_standing() {
        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Automation).build_with_ctx();
        ctx.enable_accesskit();
        frame(&ctx, &mut app);
        frame(&ctx, &mut app);
        let tab_w = panel_rect(&ctx, "automation_sidebar").width() + panel_rect(&ctx, "automation_console").width();

        let send = |app: &mut App, events: Vec<egui::Event>| {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1500.0, 950.0))),
                events,
                ..Default::default()
            };
            let _ = ctx.run(input, |ctx| crate::ui_core::frame(app, ctx));
        };
        let button = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        // the sidebar, dragged right across the window
        let r = panel_rect(&ctx, "automation_sidebar");
        let grip = egui::pos2(r.right(), r.center().y);
        send(&mut app, vec![egui::Event::PointerMoved(grip)]);
        send(&mut app, vec![button(grip, true)]);
        send(&mut app, vec![egui::Event::PointerMoved(egui::pos2(grip.x + 4000.0, grip.y))]);
        send(&mut app, vec![button(egui::pos2(grip.x + 4000.0, grip.y), false)]);
        frame(&ctx, &mut app);
        let sidebar = panel_rect(&ctx, "automation_sidebar").width();
        assert!(
            sidebar <= tab_w * SIDEBAR_SHARE + 2.0,
            "the sidebar stopped at its share of the tab ({sidebar:.0} of {tab_w:.0})"
        );

        // the console, dragged to the top of the window
        let r = panel_rect(&ctx, "automation_console");
        let grip = egui::pos2(r.center().x, r.top());
        send(&mut app, vec![egui::Event::PointerMoved(grip)]);
        send(&mut app, vec![button(grip, true)]);
        send(&mut app, vec![egui::Event::PointerMoved(egui::pos2(grip.x, grip.y - 4000.0))]);
        send(&mut app, vec![button(egui::pos2(grip.x, grip.y - 4000.0), false)]);
        frame(&ctx, &mut app);
        let console = panel_rect(&ctx, "automation_console");
        assert!(console.top() > 60.0, "the editor above the console is still on screen (top {:.0})", console.top());
    }

    /// Adding, duplicating and deleting from the sidebar does what it says, and deleting a
    /// program carries the steps that pointed past it down with it.
    #[test]
    fn the_sidebar_edits_the_registry_and_the_plans() {
        let mut app = MockAppBuilder::new().with_tab(Tab::Automation).build();

        apply_sidebar_edit(&mut app, SidebarEdit::NewProgram);
        apply_sidebar_edit(&mut app, SidebarEdit::NewProgram);
        assert_eq!(app.settings.external_tools.len(), 2);
        assert_eq!(app.automation_sel, AutomationSel::Program(1), "the new one is the one being edited");

        app.settings.external_tools[0].name = "first".into();
        app.settings.external_tools[1].name = "second".into();
        app.automation_sel = AutomationSel::Program(0);
        apply_sidebar_edit(&mut app, SidebarEdit::Duplicate);
        assert_eq!(app.settings.external_tools.len(), 3);
        assert_eq!(app.settings.external_tools[1].name, "first copy", "the copy sits next to its original");
        assert_eq!(app.automation_sel, AutomationSel::Program(1));

        apply_sidebar_edit(&mut app, SidebarEdit::NewPipeline);
        let plan = AutomationPlan {
            name: "p".into(),
            steps: vec![
                PipelineStep { tool_index: 0, ..Default::default() },
                PipelineStep { tool_index: 2, ..Default::default() },
            ],
            ..Default::default()
        };
        app.settings.automation_plans = vec![plan];

        // the first program goes: the step that ran it is left pointing at slot 0, and the
        // step that ran the third program follows it down to slot 1
        app.automation_sel = AutomationSel::Program(0);
        apply_sidebar_edit(&mut app, SidebarEdit::Delete);
        assert_eq!(app.settings.external_tools.len(), 2);
        let steps = &app.settings.automation_plans[0].steps;
        assert_eq!((steps[0].tool_index, steps[1].tool_index), (0, 1), "the later step came with it");
        assert_eq!(app.automation_sel, AutomationSel::None, "and nothing is selected afterwards");

        app.automation_sel = AutomationSel::Pipeline(0);
        apply_sidebar_edit(&mut app, SidebarEdit::Delete);
        assert!(app.settings.automation_plans.is_empty());
    }

    #[test]
    fn script_manager_creates_renders_and_tests_script() {
        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Automation).build_with_ctx();
        app.automation_subtab = 1;
        add_script_from_template(&mut app, crate::script::ScriptKind::PassiveCheck);
        assert_eq!(app.settings.scripts.len(), 1);
        assert_eq!(app.script_sel, Some(0));

        // Render the Scripts sub-tab cleanly without panics.
        frame(&ctx, &mut app);
        let outcome = crate::script::test_script_dry_run(&app.settings.scripts[0]);
        assert!(outcome.ok, "starter passive check should pass dry run: {}", outcome.summary);
        assert_eq!(outcome.findings.len(), 1, "starter passive check flags synthetic API response");
        app.script_test_outcome = Some(outcome);
        frame(&ctx, &mut app);
    }

    #[test]
    fn starter_presets_can_be_added_without_overwriting_existing_tools() {
        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Automation).build_with_ctx();
        ctx.enable_accesskit();

        frame(&ctx, &mut app);
        let seen = labels(&frame(&ctx, &mut app));
        assert!(
            seen.iter().any(|l| l == "+ jq: Pretty-print exchange"),
            "empty state offers starter presets: {seen:?}"
        );

        click(&ctx, &mut app, "+ jq: Pretty-print exchange");
        assert_eq!(app.settings.external_tools.len(), 1);
        assert_eq!(app.automation_sel, AutomationSel::Program(0));
        assert_eq!(app.settings.external_tools[0].command, "jq");
        assert_eq!(app.settings.external_tools[0].stdin_mode, ToolStdinMode::JsonEnvelope);

        // Customize the user's tool, return to empty selection, and add the same preset again.
        app.settings.external_tools[0].command = "/custom/jq".into();
        app.automation_sel = AutomationSel::None;
        click(&ctx, &mut app, "+ jq: Pretty-print exchange");
        assert_eq!(app.settings.external_tools.len(), 2);
        assert_eq!(app.settings.external_tools[0].command, "/custom/jq", "existing tool preserved");
        assert_eq!(app.settings.external_tools[1].name, "jq: Pretty-print exchange (2)");
        assert_eq!(app.automation_sel, AutomationSel::Program(1));
    }

    #[test]
    fn live_preview_shows_resolved_command_and_stdin_without_warning_banner() {
        let entry = crate::test_utils::HttpFixture::get("shop.test", "/cart")
            .with_response("200 OK", r#"{"ok":true}"#)
            .into_history_entry(1, "Proxy");
        let (ctx, mut app) = MockAppBuilder::new()
            .with_tab(Tab::Automation)
            .with_history_entry(entry)
            .build_with_ctx();
        ctx.enable_accesskit();

        let jq = crate::tooling::STARTER_PRESETS[0].to_tool();
        app.settings.external_tools = vec![jq];
        app.automation_sel = AutomationSel::Program(0);
        app.automation_source = Some(1);
        app.automation_target = "https://shop.test/cart".into();

        frame(&ctx, &mut app);
        let seen = labels(&frame(&ctx, &mut app));
        assert!(
            seen.iter().any(|l| l.contains("jq .") && l.contains("JSON envelope from #1")),
            "live preview shows resolved command and stdin source: {seen:?}"
        );

        // Clearing target updates the preview line cleanly without rendering a warning banner.
        app.automation_source = None;
        app.automation_target.clear();
        frame(&ctx, &mut app);
        let seen = labels(&frame(&ctx, &mut app));
        assert!(
            seen.iter().any(|l| l.contains("jq .") && l.contains("JSON envelope (no target)")),
            "live preview updates stdin summary when target is empty: {seen:?}"
        );
        assert!(
            !seen.iter().any(|l| l.contains("Enter a target URL")),
            "preview card should not render warning text: {seen:?}"
        );
    }

    #[test]
    fn clicking_placeholder_chip_inserts_into_arguments() {
        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Automation).build_with_ctx();
        ctx.enable_accesskit();

        app.settings.external_tools = vec![ExternalTool {
            name: "Probe".into(),
            command: "curl".into(),
            args: "-u".into(),
            ..Default::default()
        }];
        app.automation_sel = AutomationSel::Program(0);

        click(&ctx, &mut app, "{url}");
        assert_eq!(app.settings.external_tools[0].args, "-u {url}");

        frame(&ctx, &mut app);
        let seen = labels(&frame(&ctx, &mut app));
        assert!(
            seen.iter().any(|l| l == "Placeholder reference"),
            "collapsible placeholder reference is available: {seen:?}"
        );
        // Standalone program chip bar shows only the 5 web-focused placeholders.
        for kept in ["{url}", "{host}", "{path}", "{req_file}", "{res_file}"] {
            assert!(seen.iter().any(|l| l == kept), "expected chip {kept:?} in {seen:?}");
        }
        for removed in ["{scheme}", "{port}", "{method}", "{var:KEY}", "{prev_out_file}"] {
            assert!(!seen.iter().any(|l| l == removed), "unexpected chip {removed:?} in {seen:?}");
        }

        // Pipeline step 2 includes {prev_out_file} and excludes removed placeholders.
        app.settings.automation_plans = vec![AutomationPlan {
            name: "TwoStep".into(),
            steps: vec![
                PipelineStep { tool_name: "Probe".into(), ..Default::default() },
                PipelineStep { tool_name: "Probe".into(), ..Default::default() },
            ],
            ..Default::default()
        }];
        app.automation_sel = AutomationSel::Pipeline(0);
        frame(&ctx, &mut app);
        let pipe_seen = labels(&frame(&ctx, &mut app));
        assert!(
            pipe_seen.iter().any(|l| l == "{prev_out_file}"),
            "pipeline step 2 should offer {{prev_out_file}}: {pipe_seen:?}"
        );
        for removed in ["{scheme}", "{port}", "{method}", "{var:KEY}"] {
            assert!(
                !pipe_seen.iter().any(|l| l == removed),
                "pipeline step should not offer {removed:?}: {pipe_seen:?}"
            );
        }
    }

    #[test]
    fn clicking_placeholder_chip_inserts_at_cursor_and_restores_focus() {
        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Automation).build_with_ctx();
        ctx.enable_accesskit();

        app.settings.external_tools = vec![ExternalTool {
            name: "HeaderProbe".into(),
            command: "curl".into(),
            args: r#"-H "Host: ""#.into(),
            ..Default::default()
        }];
        app.automation_sel = AutomationSel::Program(0);

        // Prime layout, then place the cursor right before the closing quote (index 10).
        frame(&ctx, &mut app);
        let args_id = egui::Id::new(("automation_tool_args", 0usize));
        let mut state = egui::TextEdit::load_state(&ctx, args_id).unwrap_or_default();
        state.cursor.set_char_range(Some(egui::text::CCursorRange::one(
            egui::text::CCursor::new(10),
        )));
        state.store(&ctx, args_id);

        // Clicking `{host}` inserts verbatim inside the quotes, moves cursor to 16, and keeps focus.
        click(&ctx, &mut app, "{host}");
        assert_eq!(app.settings.external_tools[0].args, r#"-H "Host: {host}""#);
        let after = egui::TextEdit::load_state(&ctx, args_id).expect("TextEditState after insert");
        let range = after.cursor.char_range().expect("cursor range after insert");
        assert_eq!(range.primary.index, 16);
        assert_eq!(range.secondary.index, 16);
        assert_eq!(
            ctx.memory(|m| m.focused()),
            Some(args_id),
            "focus should return to Arguments TextEdit after clicking a chip"
        );
    }

    #[test]
    fn program_and_pipeline_editors_are_visually_distinct_with_chain_flow() {
        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Automation).build_with_ctx();
        ctx.enable_accesskit();

        app.settings.external_tools = vec![
            ExternalTool { name: "Fetch".into(), command: "curl".into(), args: "-s {url}".into(), ..Default::default() },
            ExternalTool { name: "Parse".into(), command: "jq".into(), args: ". {prev_out_file}".into(), ..Default::default() },
        ];
        app.settings.automation_plans = vec![AutomationPlan {
            name: "Fetch and parse".into(),
            steps: vec![
                PipelineStep { tool_name: "Fetch".into(), ..Default::default() },
                PipelineStep { tool_name: "Parse".into(), ..Default::default() },
            ],
            ..Default::default()
        }];

        app.automation_sel = AutomationSel::Program(0);
        frame(&ctx, &mut app);
        let prog_labels = labels(&frame(&ctx, &mut app));
        assert!(!prog_labels.iter().any(|l| l == "PROGRAM"), "redundant program badge removed: {prog_labels:?}");
        assert!(!prog_labels.iter().any(|l| l == "Idle"), "idle status pill removed: {prog_labels:?}");
        assert!(!prog_labels.iter().any(|l| l == "Re-run"), "Re-run button removed: {prog_labels:?}");
        assert!(
            !prog_labels.iter().any(|l| l == "Show in right-click menus"),
            "Menus checkbox removed: {prog_labels:?}"
        );
        assert!(
            !prog_labels.iter().any(|l| l.contains("Interactive (run in system terminal)")),
            "Terminal checkbox removed: {prog_labels:?}"
        );
        assert!(prog_labels.iter().any(|l| l == "Run in Terminal"), "Run in Terminal kept: {prog_labels:?}");
        let col_names: Vec<&str> = RUN_HISTORY_COLUMNS.iter().map(|(name, _, _)| *name).collect();
        assert_eq!(col_names, vec!["Status", "Tool", "Target", "Duration", "Findings"]);

        app.automation_sel = AutomationSel::Pipeline(0);
        frame(&ctx, &mut app);
        let pipe_labels = labels(&frame(&ctx, &mut app));
        assert!(!pipe_labels.iter().any(|l| l == "PIPELINE"), "redundant pipeline badge removed: {pipe_labels:?}");
        assert!(
            pipe_labels.iter().any(|l| l.contains("stdout -> {prev_out_file}")),
            "pipeline flow indicator shown: {pipe_labels:?}"
        );
    }

    #[test]
    fn scripts_empty_state_separates_blank_scripts_from_examples() {
        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Automation).build_with_ctx();
        ctx.enable_accesskit();
        app.automation_subtab = 1;

        frame(&ctx, &mut app);
        let seen = labels(&frame(&ctx, &mut app));
        assert!(seen.iter().any(|l| l == "New blank script"), "blank section heading shown: {seen:?}");
        assert!(seen.iter().any(|l| l == "Examples"), "examples section heading shown: {seen:?}");

        // Clicking a blank kind creates a minimal skeleton, not the full example.
        click(&ctx, &mut app, "+ Traffic hook");
        assert_eq!(app.settings.scripts.len(), 1);
        assert_eq!(app.settings.scripts[0].kind, crate::script::ScriptKind::TrafficHook);
        assert_eq!(app.settings.scripts[0].source, crate::script::UserScript::blank(1, crate::script::ScriptKind::TrafficHook).source);

        // Return to empty state and click a built-in example.
        app.script_sel = None;
        frame(&ctx, &mut app);
        click(&ctx, &mut app, "Detect API keys & secrets");
        assert_eq!(app.settings.scripts.len(), 2);
        assert_eq!(app.settings.scripts[1].kind, crate::script::ScriptKind::PassiveCheck);
        assert_eq!(app.settings.scripts[1].name, "Detect API keys & secrets");
        assert!(app.settings.scripts[1].source.contains("AKIA"));
    }

    #[test]
    fn scripts_examples_dropdown_and_load_example_menu_load_real_world_examples() {
        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Automation).build_with_ctx();
        ctx.enable_accesskit();
        app.automation_subtab = 1;

        // Fresh session sidebar stays empty until the user adds a script.
        assert!(app.settings.scripts.is_empty());
        frame(&ctx, &mut app);

        // Open the sidebar Examples menu and pick a real-world ActiveCheck example.
        click(&ctx, &mut app, "Examples");
        let menu_labels = labels(&frame(&ctx, &mut app));
        assert!(
            menu_labels.iter().any(|l| l == "Probe CORS origin reflection"),
            "grouped Examples menu should list real-world active check: {menu_labels:?}"
        );
        click(&ctx, &mut app, "Probe CORS origin reflection");
        assert_eq!(app.settings.scripts.len(), 1);
        assert_eq!(app.settings.scripts[0].kind, crate::script::ScriptKind::ActiveCheck);
        assert!(app.settings.scripts[0].source.contains("Access-Control-Allow-Origin"));

        // Open Load example in the editor toolbar and swap to another ActiveCheck example.
        frame(&ctx, &mut app);
        click(&ctx, &mut app, "Load example");
        let load_labels = labels(&frame(&ctx, &mut app));
        assert!(
            load_labels.iter().any(|l| l == "Probe X-Forwarded-Host reflection"),
            "Load example menu should list examples for the current kind: {load_labels:?}"
        );
        click(&ctx, &mut app, "Probe X-Forwarded-Host reflection");
        assert!(app.settings.scripts[0].source.contains("X-Forwarded-Host"));
    }

    #[test]
    fn scripts_editor_shows_runs_in_indicator_compact_contract_and_docs_link() {
        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Automation).build_with_ctx();
        ctx.enable_accesskit();
        app.automation_subtab = 1;
        add_blank_script(&mut app, crate::script::ScriptKind::PassiveCheck);

        frame(&ctx, &mut app);
        let seen = labels(&frame(&ctx, &mut app));
        assert!(
            seen.iter().any(|l| l.contains(crate::script::ScriptKind::PassiveCheck.runs_in_hint())),
            "where-it-runs indicator should be visible: {seen:?}"
        );
        assert!(
            seen.iter().any(|l| l.contains("fn check_passive(exchange)")),
            "compact contract hint should be visible: {seen:?}"
        );
        assert!(
            seen.iter().any(|l| l == "Scripting docs"),
            "Scripting docs link should be visible: {seen:?}"
        );
        assert!(
            !seen.iter().any(|l| l == "API reference & sandbox limits"),
            "bulky inline API reference collapsing wall should be removed: {seen:?}"
        );
    }

    #[test]
    fn scripts_compile_and_test_runs_against_selected_captured_exchange() {
        let entry = crate::test_utils::HttpFixture::get("shop.test", "/api/orders")
            .with_response("200 OK", r#"{"ok":true}"#)
            .into_history_entry(1, "Proxy");
        let (ctx, mut app) = MockAppBuilder::new()
            .with_tab(Tab::Automation)
            .with_history_entry(entry)
            .build_with_ctx();
        ctx.enable_accesskit();
        app.automation_subtab = 1;
        add_script_from_template(&mut app, crate::script::ScriptKind::PassiveCheck);
        app.script_test_exchange = Some(1);

        frame(&ctx, &mut app);
        click(&ctx, &mut app, "Compile & Test");

        let outcome = app.script_test_outcome.as_ref().expect("dry run outcome recorded");
        assert!(outcome.ok, "dry run should succeed: {}", outcome.summary);
        assert!(outcome.summary.contains("#1"), "outcome should reference captured exchange #1: {}", outcome.summary);
        assert_eq!(outcome.findings.len(), 1);
        assert_eq!(outcome.findings[0].host, "shop.test");
    }

    #[test]
    fn importing_rhai_source_preserves_detected_kind_and_safe_defaults() {
        let (_, mut app) = MockAppBuilder::new().with_tab(Tab::Automation).build_with_ctx();
        let mut exported_script = crate::script::UserScript::template(1, crate::script::ScriptKind::TrafficFilter);
        exported_script.permissions.modify_traffic = true;
        exported_script.permissions.network_send = true;
        let raw = crate::script::export_rhai_source(&exported_script);

        import_script_source(&mut app, "my_filter".into(), "from unit test".into(), &raw);

        assert_eq!(app.settings.scripts.len(), 1);
        let imported = &app.settings.scripts[0];
        assert_eq!(imported.kind, crate::script::ScriptKind::TrafficFilter);
        assert!(!imported.enabled);
        assert_eq!(imported.permissions, crate::script::ScriptPermissions::default());
        assert!(imported.in_scope_only);
        assert!(app.script_msg.contains("Traffic filter"));
    }

    #[test]
    fn console_shows_resolved_command_combined_tab_and_terminal_controls() {
        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Automation).build_with_ctx();
        ctx.enable_accesskit();
        app.settings.external_tools = vec![ExternalTool {
            name: "Probe".into(),
            command: "curl".into(),
            args: "-i {url}".into(),
            ..Default::default()
        }];
        app.automation_sel = AutomationSel::Program(0);
        let run_ctx = crate::tooling::tool_context("https://demo.test/v1", "", "");
        let id = app.runs.begin("Probe", crate::tooling::RunOrigin::Program("Probe".into()), &run_ctx);
        app.runs.set_command_line(id, "curl -i https://demo.test/v1");
        app.runs.append_stdout(id, "\x1b[32mHTTP/1.1 200 OK\x1b[0m\n");
        app.runs.append_stderr(id, "note: connected\n");
        app.runs.finish(id, crate::tooling::RunStatus::Succeeded, Some(0), 42);
        app.automation_run_sel = Some(id);
        app.automation_console = ConsoleTab::Combined;

        frame(&ctx, &mut app);
        let seen = labels(&frame(&ctx, &mut app));

        for want in [
            "Combined",
            "Standard output",
            "Standard error",
            "Imported issues",
            "Run in Terminal",
        ] {
            assert!(seen.iter().any(|l| l == want), "expected {want:?} in Automation UI: {seen:?}");
        }
        assert!(
            !seen.iter().any(|l| l.contains("Interactive (run in system terminal)")),
            "interactive checkbox should be removed: {seen:?}"
        );
        assert!(
            seen.iter().any(|l| l.contains("$ curl -i https://demo.test/v1")),
            "expected resolved command header in console: {seen:?}"
        );
        assert!(
            seen.iter().any(|l| l.contains("HTTP/1.1 200 OK") && l.contains("note: connected")),
            "expected combined ANSI-stripped output in console: {seen:?}"
        );
    }

    #[test]
    fn preview_shows_unclosed_quote_error_and_copy_stays_on_single_tab_row() {
        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Automation).build_with_ctx();
        ctx.enable_accesskit();
        app.automation_target = "https://demo.test/v1".into();
        app.settings.external_tools = vec![ExternalTool {
            name: "BadTool".into(),
            command: "curl".into(),
            args: r#"-H "Authorization: Bearer"#.into(),
            ..Default::default()
        }];
        app.automation_sel = AutomationSel::Program(0);

        // Render on a compact 1024x680 viewport to verify Copy never wraps below tabs.
        let raw = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1024.0, 680.0))),
            ..Default::default()
        };
        let _ = ctx.run(raw.clone(), |c| {
            egui::CentralPanel::default().show(c, |ui| automation(&mut app, ui, &theme::DARK_WORKSTATION));
        });
        let out = ctx.run(raw, |c| {
            egui::CentralPanel::default().show(c, |ui| automation(&mut app, ui, &theme::DARK_WORKSTATION));
        });
        let seen = labels(&out.platform_output.accesskit_update);
        let update = out.platform_output.accesskit_update.expect("accesskit update");
        assert!(
            seen.iter().any(|l| l.contains("Unclosed \" quote")),
            "expected inline unclosed quote error in Command preview: {seen:?}"
        );

        let rect_of = |wanted: &str| -> egui::Rect {
            update
                .nodes
                .iter()
                .find_map(|(_, node)| {
                    (node.label() == Some(wanted)).then(|| {
                        let b = node.bounds().expect("node bounds");
                        egui::Rect::from_min_max(
                            egui::pos2(b.x0 as f32, b.y0 as f32),
                            egui::pos2(b.x1 as f32, b.y1 as f32),
                        )
                    })
                })
                .unwrap_or_else(|| panic!("missing node {wanted:?}"))
        };
        let tab_rect = rect_of("Combined");
        let copy_rect = rect_of("Copy");
        let issues_rect = rect_of("Imported issues");
        assert!(
            (copy_rect.center().y - tab_rect.center().y).abs() <= 4.0,
            "Copy ({copy_rect:?}) wrapped off the console tab row ({tab_rect:?})"
        );
        assert!(
            copy_rect.left() >= issues_rect.right() - 1.0,
            "Copy ({copy_rect:?}) overlapped console tabs ({issues_rect:?})"
        );

        // Clicking Run with unclosed quotes surfaces an error and does not spawn a run.
        crate::actions::run_automation_selection(&mut app);
        assert!(app.runs.snapshot().is_empty(), "must not spawn run with unclosed quotes");
        assert!(
            app.automation_msg.to_ascii_lowercase().contains("unclosed"),
            "expected unclosed quote message, got {:?}",
            app.automation_msg
        );
    }

    #[test]
    fn pipeline_console_shows_all_step_commands() {
        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Automation).build_with_ctx();
        ctx.enable_accesskit();
        app.automation_target = "https://demo.test/".into();
        app.settings.external_tools = vec![ExternalTool {
            name: "FetchStep".into(),
            command: "curl".into(),
            args: "-i -s {url}".into(),
            ..Default::default()
        }];
        app.settings.automation_plans = vec![AutomationPlan {
            name: "FetchPipe".into(),
            steps: vec![PipelineStep {
                tool_name: "FetchStep".into(),
                ..Default::default()
            }],
            ..Default::default()
        }];
        app.automation_sel = AutomationSel::Pipeline(0);

        let run_ctx = crate::tooling::tool_context("https://demo.test/", "", "");
        let id = app.runs.begin(
            "FetchPipe",
            crate::tooling::RunOrigin::Pipeline("FetchPipe".into()),
            &run_ctx,
        );
        app.runs.set_command_line(id, "curl -i -s https://demo.test/");
        app.runs.set_command_line(id, "jq . /tmp/step1");
        app.runs.note(id, "Step 1 of 2: Fetch");
        app.runs.append_stdout(id, "ok\n");
        app.runs.finish(id, crate::tooling::RunStatus::Succeeded, Some(0), 12);
        app.automation_run_sel = Some(id);
        app.automation_console = ConsoleTab::Combined;

        frame(&ctx, &mut app);
        let seen = labels(&frame(&ctx, &mut app));
        assert!(
            seen.iter()
                .any(|l| l.contains("$ curl -i -s https://demo.test/") && l.contains("$ jq . /tmp/step1")),
            "expected all pipeline step command lines in console header: {seen:?}"
        );
    }
}
