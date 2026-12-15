//! The Automation tab: the program registry, the pipelines built from it, the target a run is
//! started on, and the console the run writes into while it works.
//!
//! Three panes, two splitters. The sidebar lists what can be run; the editor above the fold
//! sets up whichever of those is selected; the console below it holds the run history and the
//! output. Both splitters are bounded against the region the tab was given -- never against
//! the height still unspent in it, which falls as a pane grows and so would let a pane chase
//! its own ceiling down the screen.

use crate::state::{App, Tab};
use crate::theme::{self, bold, Palette};
use crate::tooling::{
    add_preset_tool, insert_placeholder_at_cursor, pipeline_chain_nodes,
    pipeline_step_uses_prev_out, preview_pipeline_step, preview_tool_command, AutomationBundle,
    AutomationPlan, CommandPreview, ConflictPolicy, ExternalTool, PipelineStep, PreviewSeverity,
    StepFailurePolicy, ToolPreset, ToolRun, ToolStdinMode, PLACEHOLDERS, PROGRAM_PLACEHOLDERS,
    STARTER_PRESETS,
};
use eframe::egui;
use egui::{RichText, Ui};

/// The status colour for an automation run, sourced from the active palette.
fn run_status_colour(status: crate::tooling::RunStatus, p: &Palette) -> egui::Color32 {
    match status {
        crate::tooling::RunStatus::Running => p.badge_info,
        crate::tooling::RunStatus::Succeeded => p.success,
        crate::tooling::RunStatus::Failed => p.error,
        crate::tooling::RunStatus::TimedOut => p.warning,
        crate::tooling::RunStatus::Cancelled => p.disabled,
    }
}

pub mod console;
pub use console::ConsoleTab;

/// What the editor is showing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AutomationSel {
    None,
    /// A registered program, by its place in the registry.
    Program(usize),
    /// A pipeline, by its place in the plan list.
    Pipeline(usize),
}

/// How wide the sidebar may be: never more than this share of the tab, so the editor beside
/// it always has room and the splitter cannot be dragged past either edge.
const SIDEBAR_SHARE: f32 = 0.45;
const SIDEBAR_MIN: f32 = 170.0;
const SIDEBAR_DEFAULT: f32 = 240.0;
/// The same again downwards for the console.
const CONSOLE_SHARE: f32 = 0.7;
const CONSOLE_MIN: f32 = 120.0;
const CONSOLE_DEFAULT: f32 = 260.0;
/// How many recent exchanges the target bar offers to pick from.
const QUICK_PICK_ROWS: usize = 20;
/// What the program editor's menu-visibility checkbox says.
pub const MENU_VISIBILITY_LABEL: &str = "Show in right-click menus";

/// One edit the sidebar's buttons ask for, carried out after the lists have been drawn (a
/// list cannot be added to or removed from while it is being walked).
enum SidebarEdit {
    NewProgram,
    NewPipeline,
    AddPreset(&'static ToolPreset),
    Duplicate,
    Delete,
    /// Choose a bundle file and put its contents up for review.
    Import,
    /// Write whatever is selected -- or the whole registry -- out as a bundle file.
    Export,
}

/// A bundle chosen for import, held while the user looks over what is in it.
///
/// Nothing is registered until they say so: a bundle is a file from somewhere else naming
/// programs to run on this machine, so what it holds is shown first and imported second.
#[derive(Clone, Debug, PartialEq)]
pub struct ImportPreview {
    /// Where it was read from, to show which file is being considered.
    pub path: String,
    pub bundle: AutomationBundle,
    /// How names already registered are to be settled.
    pub policy: ConflictPolicy,
}

/// What the preview dialog warns about. A bundle is someone else's list of programs to start.
const IMPORT_WARNING: &str = "This file came from somewhere else and names programs to run on \
     this machine, with the arguments below. Read them over before importing, and import only \
     from someone you trust.";

pub fn automation(app: &mut App, ui: &mut Ui, p: &Palette) {
    header(app, ui, p);

    if app.automation_subtab == 1 {
        scripts_view(app, ui, p);
        return;
    }

    let avail_w = ui.available_width().max(0.0);
    let widest = (avail_w * SIDEBAR_SHARE).max(0.0);
    let narrowest = SIDEBAR_MIN.min(widest);
    egui::SidePanel::left("automation_sidebar")
        .resizable(true)
        .default_width(SIDEBAR_DEFAULT)
        .width_range(narrowest..=widest.max(narrowest))
        .frame(egui::Frame::new().fill(p.deep).inner_margin(egui::Margin::same(6)))
        .show_inside(ui, |ui| sidebar(app, ui, p));

    egui::CentralPanel::default().frame(egui::Frame::NONE).show_inside(ui, |ui| {
        // measured from the region this panel was given, not from what is left unspent in it
        let container_h = ui.max_rect().height().max(0.0);
        let tallest = (container_h * CONSOLE_SHARE).max(0.0);
        let shortest = CONSOLE_MIN.min(tallest);
        egui::TopBottomPanel::bottom("automation_console")
            .resizable(true)
            .default_height(CONSOLE_DEFAULT)
            .height_range(shortest..=tallest.max(shortest))
            .frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin::same(6)))
            .show_inside(ui, |ui| console(app, ui, p));
        egui::ScrollArea::vertical().id_salt("automation_editor_scroll").auto_shrink([false, false]).show(
            ui,
            |ui| editor(app, ui, p),
        );
    });
    import_dialog(app, ui, p);
}

/// Column minimums and flex weights in the preview dialog's tables.
const PREVIEW_PROG_COLS: [(f32, f32); 5] = [(130.0, 0.2), (140.0, 0.25), (170.0, 0.4), (95.0, 0.15), (64.0, 0.0)];
const PREVIEW_PLAN_COLS: [(f32, f32); 4] = [(140.0, 0.25), (90.0, 0.0), (240.0, 0.75), (64.0, 0.0)];
/// What the dialog is called, and what its two buttons say.
pub const IMPORT_TITLE: &str = "Import Automation Bundle";
pub const IMPORT_CONFIRM: &str = "Import";

/// What a painted table row says about itself: its cells, in order, with the empty ones left
/// out so a row reads as a sentence rather than as a run of separators.
fn row_label(cells: &[(String, f32, Option<egui::Color32>)]) -> String {
    let said: Vec<&str> = cells.iter().map(|(text, _, _)| text.trim()).filter(|t| !t.is_empty()).collect();
    said.join(" — ")
}

/// The review dialog for a bundle chosen with "Import...": what is in the file, how names
/// already registered are to be settled, and nothing registered until it is confirmed.
fn import_dialog(app: &mut App, ui: &mut Ui, p: &Palette) {
    let Some(preview) = app.automation_import.clone() else { return };
    /// What the dialog was closed with.
    enum Choice {
        Import(ConflictPolicy),
        Cancel,
    }
    let mut policy = preview.policy;
    let modal = egui::Modal::new(egui::Id::new("automation_import_preview")).show(ui.ctx(), |ui| {
        ui.set_width(theme::modal_width(ui.ctx(), 760.0));
        ui.label(bold(IMPORT_TITLE, theme::FONT_TITLE).color(p.strong));
        ui.add(egui::Label::new(RichText::new(&preview.path).size(theme::FONT_CAPTION).monospace().color(p.disabled)).truncate());
        ui.add_space(6.0);

        // what the file says about itself
        let b = &preview.bundle;
        egui::Grid::new("automation_import_about").num_columns(2).spacing([10.0, 3.0]).show(ui, |ui| {
            for (label, text) in [
                ("Bundle:", b.name.trim()),
                ("Description:", b.description.trim()),
                ("Author:", b.author.trim()),
            ] {
                theme::grid_label(ui, p, label);
                let (text, colour) = match text.is_empty() {
                    true => ("not given", p.disabled),
                    false => (text, p.text),
                };
                ui.add(egui::Label::new(RichText::new(text).size(theme::FONT_CAPTION).color(colour)).wrap());
                ui.end_row();
            }
        });
        ui.add_space(6.0);
        // the banner: this is someone else's list of programs to start
        egui::Frame::new()
            .fill(p.banner)
            .stroke(egui::Stroke::new(1.0_f32, p.warning))
            .corner_radius(p.corner)
            .inner_margin(egui::Margin::symmetric(10, 7))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.add(egui::Label::new(RichText::new(IMPORT_WARNING).size(theme::FONT_CAPTION).color(p.text)).wrap());
            });
        ui.add_space(8.0);

        let badge = |exists: bool| if exists { ("Exists", p.warning) } else { ("New", p.success) };
        let preview_max_h = (ui.ctx().screen_rect().height() - 330.0).clamp(110.0, 280.0);
        egui::ScrollArea::vertical().id_salt("automation_import_rows").max_height(preview_max_h).show(ui, |ui| {
            if !b.tools.is_empty() {
                ui.label(bold("Programs", theme::FONT_UI).color(p.strong));
                ui.add_space(2.0);
                let h = 22.0 + (b.tools.len() as f32) * theme::ROW_HEIGHT + 4.0;
                theme::fitted_table(ui, p, "import_preview_tools", h, &PREVIEW_PROG_COLS, |ui, w| {
                    theme::table_header(
                        ui,
                        p,
                        &[("Name", w[0]), ("Program", w[1]), ("Arguments", w[2]), ("Given on input", w[3]), ("Status", w[4])],
                    );
                    for (n, tool) in b.tools.iter().enumerate() {
                        let (word, colour) = badge(AutomationBundle::tool_is_registered(&app.settings.external_tools, &tool.name));
                        let cells = [
                            (tool.display_name(), w[0], None),
                            (tool.command.clone(), w[1], None),
                            (tool.args.clone(), w[2], None),
                            (tool.stdin_mode.label().to_string(), w[3], None),
                            (word.to_string(), w[4], Some(colour)),
                        ];
                        let said = row_label(&cells);
                        let tip = format!(
                            "Program: {}\nArguments: {}\nInput: {}",
                            tool.command,
                            if tool.args.is_empty() { "(none)" } else { &tool.args },
                            tool.stdin_mode.label()
                        );
                        let row = theme::table_row(ui, p, &cells, false, n % 2 == 1);
                        row.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Label, true, &said));
                        row.on_hover_text(tip);
                    }
                });
                ui.add_space(8.0);
            }
            if !b.plans.is_empty() {
                ui.label(bold("Pipelines", theme::FONT_UI).color(p.strong));
                ui.add_space(2.0);
                let h = 22.0 + (b.plans.len() as f32) * theme::ROW_HEIGHT + 4.0;
                theme::fitted_table(ui, p, "import_preview_plans", h, &PREVIEW_PLAN_COLS, |ui, w| {
                    theme::table_header(ui, p, &[("Name", w[0]), ("Steps", w[1]), ("Runs", w[2]), ("Status", w[3])]);
                    for (n, plan) in b.plans.iter().enumerate() {
                        let (word, colour) = badge(AutomationBundle::plan_is_registered(&app.settings.automation_plans, &plan.name));
                        let steps = match plan.steps.len() {
                            1 => "1 step".to_string(),
                            k => format!("{k} steps"),
                        };
                        let runs: Vec<String> = plan
                            .steps
                            .iter()
                            .map(|s| {
                                let ov = s.args_override.trim();
                                if ov.is_empty() {
                                    s.display_target()
                                } else {
                                    format!("{} ({ov})", s.display_target())
                                }
                            })
                            .collect();
                        let tip: String = plan
                            .steps
                            .iter()
                            .enumerate()
                            .map(|(i, s)| {
                                let ov = s.args_override.trim();
                                if ov.is_empty() {
                                    format!("{}. {}", i + 1, s.display_target())
                                } else {
                                    format!("{}. {} — args override: {ov}", i + 1, s.display_target())
                                }
                            })
                            .collect::<Vec<_>>()
                            .join("\n");
                        let cells = [
                            (plan.display_name(), w[0], None),
                            (steps, w[1], None),
                            (runs.join(", "), w[2], None),
                            (word.to_string(), w[3], Some(colour)),
                        ];
                        let said = row_label(&cells);
                        let row = theme::table_row(ui, p, &cells, false, n % 2 == 1);
                        row.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Label, true, &said));
                        if !tip.is_empty() {
                            row.on_hover_text(tip);
                        }
                    }
                });
            }
        });

        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("If name exists:").size(theme::FONT_CAPTION).color(p.disabled));
            for choice in ConflictPolicy::ALL {
                if theme::pill(ui, p, choice.label(), policy == choice).clicked() {
                    policy = choice;
                }
            }
        });
        if policy == ConflictPolicy::Replace {
            let affected: Vec<String> = b
                .tools
                .iter()
                .filter(|t| {
                    let name = t.name.trim();
                    !name.is_empty()
                        && app.mr_rules.iter().any(|r| {
                            r.action == crate::rewrite::RuleAction::TransformCommand
                                && r.program.trim() == name
                        })
                })
                .map(|t| t.display_name())
                .collect();
            if !affected.is_empty() {
                ui.add_space(6.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(format!(
                            "Warning: replacing {} will change the command run automatically by Proxy Match & Replace rules.",
                            affected.join(", ")
                        ))
                        .size(theme::FONT_CAPTION)
                        .color(p.warning),
                    )
                    .wrap(),
                );
            }
        }
        ui.add_space(10.0);
        let mut chosen = None;
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if theme::primary_button(ui, p, IMPORT_CONFIRM).clicked() {
                chosen = Some(Choice::Import(policy));
            }
            if theme::plain_button(ui, p, "Cancel", true).clicked() {
                chosen = Some(Choice::Cancel);
            }
        });
        chosen
    });

    let closed = modal.should_close();
    match modal.inner.or_else(|| closed.then_some(Choice::Cancel)) {
        Some(Choice::Import(policy)) => {
            let report = preview.bundle.merge_into(&mut app.settings.external_tools, &mut app.settings.automation_plans, policy);
            app.automation_import = None;
            app.automation_sel = AutomationSel::None;
            app.automation_msg = format!(
                "Imported {} of {} from {}: {}",
                report.taken(),
                report.tools.len() + report.plans.len(),
                preview.path,
                report.lines().join("; ")
            );
        }
        Some(Choice::Cancel) => {
            app.automation_import = None;
            app.automation_msg = "Nothing was imported.".into();
        }
        // still open: keep whichever policy is showing
        None => {
            if let Some(open) = &mut app.automation_import {
                open.policy = policy;
            }
        }
    }
}

fn header(app: &mut App, ui: &mut Ui, p: &Palette) {
    ui.horizontal(|ui| {
        ui.label(bold("Automation", theme::FONT_TITLE).color(p.strong));
        ui.add_space(6.0);
        theme::segmented(ui, p, &["External tools", "Scripts"], &mut app.automation_subtab);
        if app.automation_subtab == 0 {
            theme::icon_help(ui, p).on_hover_text(
                "Register a program, or chain several into a pipeline, and run it on a recorded \
                 exchange. Programs run directly with their arguments (no shell), and JSON findings \
                 written to stdout can be imported into the issue store.",
            );
        } else {
            theme::icon_help(ui, p).on_hover_text(
                "Author sandboxed Rhai scripts for live proxy hooks, custom passive/active scanner \
                 checks, traffic filters, and lazy Intruder input generators. Scripts have no \
                 filesystem, environment, or process access and require explicit per-script permissions.",
            );
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if app.automation_subtab == 0 {
                let going = app.runs.running();
                let (badge, colour) = match going {
                    0 => ("Idle".to_string(), p.disabled),
                    1 => ("1 run in progress".to_string(), p.badge_info),
                    n => (format!("{n} runs in progress"), p.badge_info),
                };
                theme::status_badge(ui, p, &badge, colour);
            } else {
                let active = app.settings.scripts.iter().filter(|s| s.enabled).count();
                let (badge, colour) = match active {
                    0 => ("0 scripts active".to_string(), p.disabled),
                    1 => ("1 script active".to_string(), p.success),
                    n => (format!("{n} scripts active"), p.success),
                };
                theme::status_badge(ui, p, &badge, colour);
            }
        });
    });
    ui.add_space(4.0);
}

// ---------------------------------------------------------------- embedded scripts manager

fn next_script_id(scripts: &[crate::script::UserScript]) -> u64 {
    scripts.iter().map(|s| s.id).max().unwrap_or(0).saturating_add(1)
}

fn script_kind_color(kind: crate::script::ScriptKind, p: &Palette) -> egui::Color32 {
    use crate::script::ScriptKind as K;
    match kind {
        K::TrafficHook => p.warning,
        K::PassiveCheck => p.badge_info,
        K::ActiveCheck => p.error,
        K::TrafficFilter => p.success,
        K::InputGenerator => p.accent,
    }
}

fn add_blank_script(app: &mut App, kind: crate::script::ScriptKind) {
    let id = next_script_id(&app.settings.scripts);
    let script = crate::script::UserScript::blank(id, kind);
    app.settings.scripts.push(script);
    app.script_sel = Some(app.settings.scripts.len() - 1);
    app.script_test_outcome = None;
    app.script_msg = format!("Created blank {} script.", kind.label());
    app.script_revision = app.script_revision.wrapping_add(1);
}

fn add_script_from_example(app: &mut App, example: &crate::script::ScriptExample) {
    let id = next_script_id(&app.settings.scripts);
    let script = crate::script::UserScript::from_example(id, example);
    app.settings.scripts.push(script);
    app.script_sel = Some(app.settings.scripts.len() - 1);
    app.script_test_outcome = None;
    app.script_msg = format!("Added example '{}'.", example.name);
    app.script_revision = app.script_revision.wrapping_add(1);
}

#[cfg(test)]
fn add_script_from_template(app: &mut App, kind: crate::script::ScriptKind) {
    add_script_from_example(app, crate::script::ScriptExample::default_for_kind(kind));
}

fn import_script_source(app: &mut App, name: String, description: String, raw_source: &str) {
    let id = next_script_id(&app.settings.scripts);
    let imported = crate::script::import_rhai_source(id, name.clone(), description, raw_source);
    let kind_label = imported.script.kind.label();
    let elevated = imported.requested_permissions.is_some_and(|p| {
        p.modify_traffic || p.report_findings || p.network_send
    });
    app.settings.scripts.push(imported.script);
    app.script_sel = Some(app.settings.scripts.len() - 1);
    app.script_test_outcome = None;
    app.script_msg = if elevated {
        format!(
            "Imported '{name}' as {kind_label} (disabled, read-only). Elevated @permissions were kept off—review before enabling."
        )
    } else {
        format!(
            "Imported '{name}' as {kind_label} (disabled, read-only). Review the code and permissions before enabling."
        )
    };
    app.script_revision = app.script_revision.wrapping_add(1);
}

fn scripts_view(app: &mut App, ui: &mut Ui, p: &Palette) {
    let avail_w = ui.available_width().max(0.0);
    let widest = (avail_w * SIDEBAR_SHARE).max(0.0);
    let narrowest = SIDEBAR_MIN.min(widest);

    egui::SidePanel::left("scripts_sidebar")
        .resizable(true)
        .default_width(SIDEBAR_DEFAULT)
        .width_range(narrowest..=widest.max(narrowest))
        .frame(egui::Frame::new().fill(p.deep).inner_margin(egui::Margin::same(6)))
        .show_inside(ui, |ui| scripts_sidebar(app, ui, p));

    egui::CentralPanel::default()
        .frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin::same(8)))
        .show_inside(ui, |ui| scripts_editor(app, ui, p));
}

fn scripts_sidebar(app: &mut App, ui: &mut Ui, p: &Palette) {
    let mut create_blank_kind: Option<crate::script::ScriptKind> = None;
    let mut create_example: Option<&'static crate::script::ScriptExample> = None;
    let mut delete_sel = false;
    let mut import_file = false;
    let mut export_file = false;

    ui.horizontal_wrapped(|ui| {
        theme::menu_button(ui, p, "scripts_new", "+ New script", |ui| {
            for kind in crate::script::ScriptKind::ALL {
                if ui.button(kind.label()).clicked() {
                    create_blank_kind = Some(kind);
                    theme::close_bar_popup(ui);
                }
            }
        });
        theme::menu_button(ui, p, "scripts_examples", "Examples", |ui| {
            for (group_idx, kind) in crate::script::ScriptKind::ALL.iter().enumerate() {
                if group_idx > 0 {
                    ui.separator();
                }
                ui.label(
                    RichText::new(kind.label())
                        .size(theme::FONT_CAPTION)
                        .strong()
                        .color(script_kind_color(*kind, p)),
                );
                for ex in crate::script::ScriptExample::for_kind(*kind) {
                    if ui.button(ex.name).on_hover_text(ex.description).clicked() {
                        create_example = Some(ex);
                        theme::close_bar_popup(ui);
                    }
                }
            }
        });
        let has_sel = app.script_sel.is_some_and(|i| i < app.settings.scripts.len());
        if theme::plain_button(ui, p, "Delete", has_sel).clicked() {
            delete_sel = true;
        }
    });
    ui.horizontal_wrapped(|ui| {
        if theme::plain_button(ui, p, "Import .rhai…", true)
            .on_hover_text("Load a .rhai source file as a new disabled script with auto-detected kind and read-only permissions.")
            .clicked()
        {
            import_file = true;
        }
        let has_sel = app.script_sel.is_some_and(|i| i < app.settings.scripts.len());
        if theme::plain_button(ui, p, "Export .rhai…", has_sel)
            .on_hover_text("Save the selected script source to a .rhai file with @kind and @permissions metadata.")
            .clicked()
        {
            export_file = true;
        }
    });
    ui.add_space(6.0);

    let mut changed = false;
    let mut pick = app.script_sel;
    egui::ScrollArea::vertical()
        .id_salt("scripts_list_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            if app.settings.scripts.is_empty() {
                ui.label(
                    RichText::new("No scripts yet. Use '+ New script' or 'Examples' to get started.")
                        .size(theme::FONT_CAPTION)
                        .color(p.disabled),
                );
                return;
            }
            for (idx, script) in app.settings.scripts.iter_mut().enumerate() {
                let selected = pick == Some(idx);
                ui.push_id(("script_row", script.id), |ui| {
                    ui.horizontal(|ui| {
                        if ui.checkbox(&mut script.enabled, "").on_hover_text("Enable or disable this script").changed() {
                            changed = true;
                        }
                        let badge_col = script_kind_color(script.kind, p);
                        ui.add_sized(
                            egui::vec2(48.0, theme::ROW_HEIGHT),
                            egui::Label::new(
                                RichText::new(script.kind.short_badge())
                                    .size(theme::FONT_CAPTION)
                                    .monospace()
                                    .color(badge_col),
                            ),
                        );
                        let title = if script.name.trim().is_empty() { "(unnamed)" } else { script.name.as_str() };
                        let avail_w = ui.available_width().max(40.0);
                        let resp = ui.add_sized(
                            egui::vec2(avail_w, theme::ROW_HEIGHT),
                            egui::SelectableLabel::new(selected, RichText::new(title).size(theme::FONT_UI)),
                        ).on_hover_text(title);
                        if resp.clicked() {
                            pick = Some(idx);
                        }
                    });
                });
            }
        });

    if pick != app.script_sel {
        app.script_sel = pick;
        app.script_test_outcome = None;
    }
    if changed {
        app.script_revision = app.script_revision.wrapping_add(1);
    }

    if let Some(kind) = create_blank_kind {
        add_blank_script(app, kind);
    }
    if let Some(ex) = create_example {
        add_script_from_example(app, ex);
    }
    if delete_sel {
        if let Some(idx) = app.script_sel.filter(|&i| i < app.settings.scripts.len()) {
            let removed = app.settings.scripts.remove(idx);
            app.script_sel = if app.settings.scripts.is_empty() {
                None
            } else {
                Some(idx.min(app.settings.scripts.len() - 1))
            };
            app.script_test_outcome = None;
            app.script_msg = format!("Deleted script '{}'.", removed.name);
            app.script_revision = app.script_revision.wrapping_add(1);
        }
    }
    if import_file {
        if let Some(path) = rfd::FileDialog::new()
            .add_filter("Rhai script", &["rhai"])
            .add_filter("All files", &["*"])
            .pick_file()
        {
            match std::fs::read_to_string(&path) {
                Ok(source) => {
                    let name = path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("Imported script")
                        .to_string();
                    import_script_source(app, name, format!("Imported from {}", path.display()), &source);
                }
                Err(e) => {
                    app.script_msg = format!("Failed to read {}: {e}", path.display());
                }
            }
        }
    }
    if export_file {
        if let Some(script) = app.script_sel.and_then(|i| app.settings.scripts.get(i)) {
            let default_name = format!(
                "{}.rhai",
                script
                    .name
                    .chars()
                    .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
                    .collect::<String>()
            );
            if let Some(path) = rfd::FileDialog::new()
                .add_filter("Rhai script", &["rhai"])
                .set_file_name(&default_name)
                .save_file()
            {
                let content = crate::script::export_rhai_source(script);
                match std::fs::write(&path, content) {
                    Ok(()) => app.script_msg = format!("Exported script to {}.", path.display()),
                    Err(e) => app.script_msg = format!("Failed to write {}: {e}", path.display()),
                }
            }
        }
    }
}

fn scripts_editor(app: &mut App, ui: &mut Ui, p: &Palette) {
    let Some(sel) = app.script_sel.filter(|&i| i < app.settings.scripts.len()) else {
        egui::ScrollArea::vertical().id_salt("script_empty_scroll").auto_shrink([false, false]).show(ui, |ui| {
            ui.vertical(|ui| {
                ui.label(bold("Embedded Scripting (Rhai)", theme::FONT_TITLE).color(p.strong));
                ui.add_space(4.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(
                            "Write lightweight, sandboxed Rhai scripts that hook live proxy traffic, run custom \
                             passive or active scanner checks, filter HTTP history rows, or generate lazy \
                             indexed test vectors for Intruder.",
                        )
                        .size(theme::FONT_UI)
                        .color(p.text),
                    )
                    .wrap(),
                );
                ui.add_space(10.0);
                ui.label(bold("New blank script", theme::FONT_UI).color(p.strong));
                ui.add_space(4.0);
                let mut pick_blank: Option<crate::script::ScriptKind> = None;
                ui.horizontal_wrapped(|ui| {
                    for kind in crate::script::ScriptKind::ALL {
                        if theme::plain_button(ui, p, &format!("+ {}", kind.label()), true)
                            .on_hover_text(kind.runs_in_hint())
                            .clicked()
                        {
                            pick_blank = Some(kind);
                        }
                    }
                });
                ui.add_space(10.0);
                ui.label(bold("Examples", theme::FONT_UI).color(p.strong));
                ui.add_space(4.0);
                let mut pick_example: Option<&'static crate::script::ScriptExample> = None;
                for kind in crate::script::ScriptKind::ALL {
                    ui.horizontal_wrapped(|ui| {
                        ui.add_sized(
                            egui::vec2(104.0, theme::ROW_HEIGHT),
                            egui::Label::new(
                                RichText::new(kind.label())
                                    .size(theme::FONT_CAPTION)
                                    .strong()
                                    .color(script_kind_color(kind, p)),
                            ),
                        );
                        for ex in crate::script::ScriptExample::for_kind(kind) {
                            if theme::plain_button(ui, p, ex.name, true)
                                .on_hover_text(ex.description)
                                .clicked()
                            {
                                pick_example = Some(ex);
                            }
                        }
                    });
                    ui.add_space(2.0);
                }
                if let Some(kind) = pick_blank {
                    add_blank_script(app, kind);
                }
                if let Some(ex) = pick_example {
                    add_script_from_example(app, ex);
                }
                if !app.script_msg.is_empty() {
                    let col = if app.script_msg.starts_with("Failed") { p.error } else { p.disabled };
                    ui.add_space(8.0);
                    ui.add(egui::Label::new(RichText::new(&app.script_msg).size(theme::FONT_CAPTION).color(col)).wrap());
                }
            });
        });
        return;
    };

    let font_size = app.eff().editor_font_size;
    let recent_exchanges = recent_targets(app);
    let mut edited = false;
    let mut run_test = false;
    let mut load_example: Option<&'static crate::script::ScriptExample> = None;
    let mut open_scripting_docs = false;

    egui::ScrollArea::vertical()
        .id_salt("script_editor_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let script = &mut app.settings.scripts[sel];
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Name").size(theme::FONT_CAPTION).color(p.disabled));
                if ui
                    .add(egui::TextEdit::singleline(&mut script.name).id_salt(("script_name", script.id)).desired_width(210.0))
                    .changed()
                {
                    edited = true;
                }
                ui.label(RichText::new("Kind").size(theme::FONT_CAPTION).color(p.disabled));
                let prev_kind = script.kind;
                egui::ComboBox::from_id_salt(("script_kind", script.id))
                    .selected_text(script.kind.label())
                    .width(135.0)
                    .show_ui(ui, |ui| {
                        for kind in crate::script::ScriptKind::ALL {
                            ui.selectable_value(&mut script.kind, kind, kind.label());
                        }
                    });
                if script.kind != prev_kind {
                    edited = true;
                }
                if ui.checkbox(&mut script.enabled, "Enabled").changed() {
                    edited = true;
                }
                if ui
                    .checkbox(&mut script.in_scope_only, "In scope only")
                    .on_hover_text("Restrict hooks, checks, and filters to URLs inside Target > Scope.")
                    .changed()
                {
                    edited = true;
                }
            });
            ui.add(
                egui::Label::new(
                    RichText::new(format!("Runs in: {}", script.kind.runs_in_hint()))
                        .size(theme::FONT_CAPTION)
                        .color(p.disabled),
                )
                .wrap(),
            );

            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Description").size(theme::FONT_CAPTION).color(p.disabled));
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut script.description)
                            .id_salt(("script_desc", script.id))
                            .desired_width(ui.available_width())
                            .hint_text("Optional note explaining what this script does"),
                    )
                    .changed()
                {
                    edited = true;
                }
            });

            ui.add_space(6.0);
            theme::input_frame(p).inner_margin(egui::Margin::symmetric(8, 6)).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.label(bold("Permissions", theme::FONT_CAPTION).color(p.strong));
                    if ui.checkbox(&mut script.permissions.read_traffic, "Read traffic").changed() {
                        edited = true;
                    }
                    if ui
                        .checkbox(&mut script.permissions.modify_traffic, "Modify traffic")
                        .on_hover_text("Allows TrafficHook scripts to mutate live proxied headers and bodies.")
                        .changed()
                    {
                        edited = true;
                    }
                    if ui
                        .checkbox(&mut script.permissions.report_findings, "Report findings")
                        .on_hover_text("Allows PassiveCheck and ActiveCheck scripts to record scanner findings.")
                        .changed()
                    {
                        edited = true;
                    }
                    if ui
                        .checkbox(&mut script.permissions.network_send, "Send network requests")
                        .on_hover_text("Allows ActiveCheck scripts to send up to 16 scoped HTTP requests per target.")
                        .changed()
                    {
                        edited = true;
                    }
                });
                if script.permissions.network_send || script.permissions.modify_traffic {
                    ui.label(
                        RichText::new(
                            "Least-privilege notice: this script can mutate traffic or issue scoped HTTP requests. \
                             Sandbox caps remain enforced (50k ops, no filesystem/env/shell access).",
                        )
                        .size(theme::FONT_CAPTION)
                        .color(p.warning),
                    );
                }
            });

            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                if theme::primary_button(ui, p, "Compile & Test").clicked() {
                    run_test = true;
                }
                if script.kind != crate::script::ScriptKind::InputGenerator {
                    let picked_label = app
                        .script_test_exchange
                        .and_then(|id| recent_exchanges.iter().find(|(eid, _)| *eid == id).map(|(_, l)| l.clone()))
                        .unwrap_or_else(|| "Test against recent exchange…".to_string());
                    egui::ComboBox::from_id_salt(("script_test_exchange", script.id))
                        .selected_text(picked_label)
                        .width(240.0)
                        .show_ui(ui, |ui| {
                            if ui
                                .selectable_label(app.script_test_exchange.is_none(), "Synthetic sample (example.test)")
                                .clicked()
                            {
                                app.script_test_exchange = None;
                            }
                            if recent_exchanges.is_empty() {
                                ui.label(
                                    RichText::new("No captured exchanges yet.")
                                        .size(theme::FONT_CAPTION)
                                        .color(p.disabled),
                                );
                            } else {
                                ui.separator();
                                for (id, label) in &recent_exchanges {
                                    if ui.selectable_label(app.script_test_exchange == Some(*id), label).clicked() {
                                        app.script_test_exchange = Some(*id);
                                    }
                                }
                            }
                        });
                }
                theme::menu_button(ui, p, "script_load_example", "Load example", |ui| {
                    for ex in crate::script::ScriptExample::for_kind(script.kind) {
                        if ui.button(ex.name).on_hover_text(ex.description).clicked() {
                            load_example = Some(ex);
                            theme::close_bar_popup(ui);
                        }
                    }
                });
            });

            ui.add_space(4.0);
            let editor_h = (ui.ctx().screen_rect().height() * 0.36).clamp(220.0, 420.0);
            theme::input_frame(p).inner_margin(egui::Margin::same(6)).show(ui, |ui| {
                egui::ScrollArea::both()
                    .id_salt(("script_source_scroll", script.id))
                    .max_height(editor_h)
                    .min_scrolled_height(editor_h)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let mut layouter = |ui: &Ui, s: &str, _wrap: f32| {
                            let job = rhai_highlight_job(p, s, font_size);
                            ui.fonts(|f| f.layout_job(job))
                        };
                        let te = egui::TextEdit::multiline(&mut script.source)
                            .id_salt(("script_source", script.id))
                            .code_editor()
                            .desired_rows(14)
                            .desired_width(f32::INFINITY)
                            .font(egui::FontId::monospace(font_size))
                            .frame(false)
                            .layouter(&mut layouter);
                        if ui.add(te).changed() {
                            edited = true;
                        }
                    });
            });

            if !app.script_msg.is_empty() {
                let col = if app.script_msg.starts_with("Failed") { p.error } else { p.disabled };
                ui.add_space(4.0);
                ui.add(egui::Label::new(RichText::new(&app.script_msg).size(theme::FONT_CAPTION).color(col)).wrap());
            }

            if let Some(outcome) = &app.script_test_outcome {
                ui.add_space(6.0);
                let border = if outcome.ok { p.success } else { p.error };
                egui::Frame::new()
                    .fill(p.deep)
                    .stroke(egui::Stroke::new(1.0_f32, border))
                    .corner_radius(p.corner)
                    .inner_margin(egui::Margin::symmetric(8, 6))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(bold(&outcome.summary, theme::FONT_CAPTION).color(border));
                        egui::ScrollArea::vertical()
                            .id_salt(("script_outcome_scroll", script.id))
                            .max_height(140.0)
                            .auto_shrink([false, true])
                            .show(ui, |ui| {
                                for line in &outcome.logs {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(format!("log: {line}"))
                                                .size(theme::FONT_CAPTION)
                                                .monospace()
                                                .color(p.text),
                                        )
                                        .wrap(),
                                    );
                                }
                                for f in &outcome.findings {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(format!(
                                                "finding: [{} / {}] {} — {}",
                                                f.severity.label(),
                                                f.confidence.label(),
                                                f.name,
                                                f.detail
                                            ))
                                            .size(theme::FONT_CAPTION)
                                            .monospace()
                                            .color(p.badge_info),
                                        )
                                        .wrap(),
                                    );
                                }
                                if !outcome.preview_items.is_empty() {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(format!("Preview: {}", outcome.preview_items.join(" | ")))
                                                .size(theme::FONT_CAPTION)
                                                .monospace()
                                                .color(p.text),
                                        )
                                        .wrap(),
                                    );
                                }
                            });
                    });
            }

            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new(script.kind.contract_hint())
                            .size(theme::FONT_CAPTION)
                            .monospace()
                            .color(p.disabled),
                    )
                    .wrap(),
                );
                if theme::plain_button(ui, p, "Scripting docs", true)
                    .on_hover_text("Open the bundled Scripting reference (helpers, fields, and sandbox limits).")
                    .clicked()
                {
                    open_scripting_docs = true;
                }
            });
        });

    if let Some(ex) = load_example {
        app.settings.scripts[sel].source = ex.source.into();
        if app.settings.scripts[sel].description.trim().is_empty() {
            app.settings.scripts[sel].description = ex.description.into();
        }
        app.script_test_outcome = None;
        app.script_msg = format!("Loaded example '{}'.", ex.name);
        edited = true;
    }
    if run_test {
        let exchange = app.script_test_exchange.and_then(|id| app.history.load(id));
        if app.script_test_exchange.is_some() && exchange.is_none() {
            app.script_test_exchange = None;
        }
        let outcome = crate::script::test_script_dry_run_with_exchange(
            &app.settings.scripts[sel],
            exchange.as_deref(),
        );
        app.script_test_outcome = Some(outcome);
    }
    if open_scripting_docs {
        crate::actions::open_docs_page(app, "scripting");
    }
    if edited {
        app.script_revision = app.script_revision.wrapping_add(1);
    }
}

// ---------------------------------------------------------------- sidebar

fn sidebar(app: &mut App, ui: &mut Ui, p: &Palette) {
    let mut edit: Option<SidebarEdit> = None;
    let mut pick: Option<AutomationSel> = None;

    ui.horizontal_wrapped(|ui| {
        if theme::plain_button(ui, p, "+ New tool", true).clicked() {
            edit = Some(SidebarEdit::NewProgram);
        }
        if theme::plain_button(ui, p, "+ New pipeline", true).clicked() {
            edit = Some(SidebarEdit::NewPipeline);
        }
        theme::menu_button(ui, p, "automation_presets", "+ Preset", |ui| {
            for preset in &STARTER_PRESETS {
                let tip = format!(
                    "{} {}\nInput: {}\n{}",
                    preset.command,
                    preset.args,
                    preset.stdin_mode.label(),
                    preset.description
                );
                if ui.button(preset.name).on_hover_text(tip).clicked() {
                    edit = Some(SidebarEdit::AddPreset(preset));
                    theme::close_bar_popup(ui);
                }
            }
        });
    });
    ui.horizontal_wrapped(|ui| {
        let chosen = app.automation_sel != AutomationSel::None;
        if theme::plain_button(ui, p, "Duplicate", chosen).clicked() {
            edit = Some(SidebarEdit::Duplicate);
        }
        if theme::plain_button(ui, p, "Delete", chosen).clicked() {
            edit = Some(SidebarEdit::Delete);
        }
    });
    ui.horizontal_wrapped(|ui| {
        if theme::plain_button(ui, p, "Import...", true)
            .on_hover_text("Read a bundle file someone sent you. What is in it is shown before anything is registered.")
            .clicked()
        {
            edit = Some(SidebarEdit::Import);
        }
        let what = match app.automation_sel {
            AutomationSel::Program(_) => "Write the selected program out as a bundle file.",
            AutomationSel::Pipeline(_) => {
                "Write the selected pipeline out as a bundle file, with every program its steps run."
            }
            AutomationSel::None => "Write every program and pipeline out as one bundle file.",
        };
        if theme::plain_button(ui, p, "Export...", true).on_hover_text(what).clicked() {
            edit = Some(SidebarEdit::Export);
        }
    });
    search_box(app, ui);
    ui.add_space(6.0);

    let query = app.automation_filter.trim().to_lowercase();
    egui::ScrollArea::vertical().id_salt("automation_sidebar_scroll").auto_shrink([false, false]).show(ui, |ui| {
        // the places in the registry and the plan list are kept with the rows, so what the
        // search leaves out never shifts what a visible row selects
        let programs: Vec<(usize, &ExternalTool)> = app
            .settings
            .external_tools
            .iter()
            .enumerate()
            .filter(|(_, t)| program_matches(t, &query))
            .collect();
        let plans: Vec<(usize, &AutomationPlan)> = app
            .settings
            .automation_plans
            .iter()
            .enumerate()
            .filter(|(_, pl)| plan_matches(pl, &app.settings.external_tools, &query))
            .collect();

        ui.label(bold("Registered programs", 12.5).color(p.strong));
        if app.settings.external_tools.is_empty() {
            ui.label(RichText::new("None yet. \"+ New tool\" adds one.").size(11.5).color(p.disabled));
        } else if programs.is_empty() {
            ui.label(RichText::new("No program matches the search.").size(11.5).color(p.disabled));
        }
        for (i, tool) in programs {
            let sel = app.automation_sel == AutomationSel::Program(i);
            let colour = if tool.is_runnable() { p.text } else { p.disabled };
            if list_row(ui, p, &tool.display_name(), &tool.command, sel, colour, p.accent).clicked() {
                pick = Some(AutomationSel::Program(i));
            }
        }
        ui.add_space(8.0);
        ui.label(bold("Pipelines", 12.5).color(p.strong));
        if app.settings.automation_plans.is_empty() {
            ui.label(RichText::new("None yet. \"+ New pipeline\" adds one.").size(11.5).color(p.disabled));
        } else if plans.is_empty() {
            ui.label(RichText::new("No pipeline matches the search.").size(11.5).color(p.disabled));
        }
        for (i, plan) in plans {
            let sel = app.automation_sel == AutomationSel::Pipeline(i);
            let colour = if plan.is_runnable() { p.text } else { p.disabled };
            let steps = match plan.steps.len() {
                1 => "1 step".to_string(),
                n => format!("{n} steps"),
            };
            if list_row(ui, p, &plan.display_name(), &steps, sel, colour, p.badge_info).clicked() {
                pick = Some(AutomationSel::Pipeline(i));
            }
        }
    });

    if let Some(sel) = pick {
        app.automation_sel = sel;
    }
    if let Some(edit) = edit {
        apply_sidebar_edit(app, edit);
    }
}

/// The sidebar's search box: one line, with a button to empty it again. It narrows both
/// lists below and changes nothing that is registered.
fn search_box(app: &mut App, ui: &mut Ui) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        let room = (ui.available_width() - 26.0).max(60.0);
        ui.add(
            egui::TextEdit::singleline(&mut app.automation_filter)
                .id_salt("automation_sidebar_search")
                .hint_text("Search…")
                .desired_width(room),
        )
        .on_hover_text("Matches a name or a program, ignoring case; a pipeline also matches the programs its steps run");
        if ui
            .add_enabled(!app.automation_filter.is_empty(), egui::Button::new("×").frame(false))
            .on_hover_text("Clear the search")
            .clicked()
        {
            app.automation_filter.clear();
        }
    });
}

/// Does `text` hold `query`, ignoring case? `query` is already folded by the caller, which
/// does it once for the whole list rather than once per row. An empty query matches
/// everything, so an empty search box hides nothing.
fn holds(text: &str, query: &str) -> bool {
    query.is_empty() || text.to_lowercase().contains(query)
}

/// Is this program one the search is looking for: by the name on its menu entry, or by the
/// program it runs?
fn program_matches(tool: &ExternalTool, query: &str) -> bool {
    holds(&tool.name, query) || holds(&tool.command, query)
}

/// Is this pipeline one the search is looking for: by its own name, or by any program its
/// steps run -- which is what answers "what uses this script?".
fn plan_matches(plan: &AutomationPlan, tools: &[ExternalTool], query: &str) -> bool {
    holds(&plan.name, query)
        || plan
            .steps
            .iter()
            .filter_map(|s| s.resolve(tools))
            .any(|t| program_matches(t, query))
}

/// One row of a sidebar list: a name, and under it the one thing worth knowing at a glance.
fn list_row(
    ui: &mut Ui,
    p: &Palette,
    name: &str,
    sub: &str,
    selected: bool,
    colour: egui::Color32,
    accent: egui::Color32,
) -> egui::Response {
    let width = ui.available_width().max(40.0);
    let (rect, response) = ui.allocate_exact_size(egui::vec2(width, 38.0), egui::Sense::click());
    if ui.is_rect_visible(rect) {
        if selected {
            ui.painter().rect_filled(rect, p.corner as f32, p.selection_soft);
            let bar = egui::Rect::from_min_max(rect.min, egui::pos2(rect.left() + 2.5, rect.bottom()));
            ui.painter().rect_filled(bar, 1.0, accent);
        } else if response.hovered() {
            ui.painter().rect_filled(rect, p.corner as f32, p.hover);
        }
        let clipped = ui.painter().with_clip_rect(rect.shrink2(egui::vec2(6.0, 0.0)));
        let left = rect.left() + 8.0;
        clipped.text(
            egui::pos2(left, rect.top() + 11.0),
            egui::Align2::LEFT_CENTER,
            name,
            egui::FontId::proportional(theme::FONT_UI),
            if selected { p.strong } else { colour },
        );
        clipped.text(
            egui::pos2(left, rect.top() + 27.0),
            egui::Align2::LEFT_CENTER,
            sub,
            egui::FontId::monospace(theme::FONT_CAPTION - 0.5),
            if selected { p.text } else { p.disabled },
        );
    }
    let label = name.to_string();
    response.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::Button, true, selected, label.clone()));
    response
}

fn apply_sidebar_edit(app: &mut App, edit: SidebarEdit) {
    match edit {
        SidebarEdit::NewProgram => {
            app.settings.external_tools.push(ExternalTool { name: "New tool".into(), ..Default::default() });
            app.automation_sel = AutomationSel::Program(app.settings.external_tools.len() - 1);
        }
        SidebarEdit::NewPipeline => {
            app.settings
                .automation_plans
                .push(AutomationPlan { name: "New pipeline".into(), steps: Vec::new(), ..Default::default() });
            app.automation_sel = AutomationSel::Pipeline(app.settings.automation_plans.len() - 1);
        }
        SidebarEdit::AddPreset(preset) => {
            let idx = add_preset_tool(&mut app.settings.external_tools, preset);
            let added_name = app.settings.external_tools[idx].name.clone();
            app.automation_sel = AutomationSel::Program(idx);
            app.automation_msg = format!("Added preset \"{added_name}\".");
        }
        SidebarEdit::Duplicate => match app.automation_sel {
            AutomationSel::Program(i) => {
                if let Some(tool) = app.settings.external_tools.get(i).cloned() {
                    let copy = ExternalTool { name: format!("{} copy", tool.display_name()), ..tool };
                    app.settings.external_tools.insert(i + 1, copy);
                    for plan in &mut app.settings.automation_plans {
                        for step in &mut plan.steps {
                            if step.tool_index > i {
                                step.tool_index += 1;
                            }
                        }
                    }
                    app.automation_sel = AutomationSel::Program(i + 1);
                }
            }
            AutomationSel::Pipeline(i) => {
                if let Some(plan) = app.settings.automation_plans.get(i).cloned() {
                    let copy = AutomationPlan { name: format!("{} copy", plan.display_name()), ..plan };
                    app.settings.automation_plans.insert(i + 1, copy);
                    app.automation_sel = AutomationSel::Pipeline(i + 1);
                }
            }
            AutomationSel::None => {}
        },
        SidebarEdit::Delete => match app.automation_sel {
            AutomationSel::Program(i) if i < app.settings.external_tools.len() => {
                app.settings.external_tools.remove(i);
                // a pipeline step pointing past the end of the registry is caught when it
                // runs, but the ones that pointed *after* the removed program would silently
                // move onto their neighbour, so they are followed down with it
                for plan in &mut app.settings.automation_plans {
                    for step in &mut plan.steps {
                        if step.tool_index > i {
                            step.tool_index -= 1;
                        }
                    }
                }
                app.automation_sel = AutomationSel::None;
            }
            AutomationSel::Pipeline(i) if i < app.settings.automation_plans.len() => {
                app.settings.automation_plans.remove(i);
                app.automation_sel = AutomationSel::None;
            }
            _ => app.automation_sel = AutomationSel::None,
        },
        SidebarEdit::Import => choose_bundle_to_import(app),
        SidebarEdit::Export => export_selection(app),
    }
    // either list may have changed; every step is pointed back at the program it names
    let tools = app.settings.external_tools.clone();
    crate::tooling::bind_steps(&tools, &mut app.settings.automation_plans);
}

/// What the selected program or pipeline -- or the whole registry -- looks like as a bundle,
/// and the file name to offer for it.
fn selection_as_bundle(app: &App) -> (AutomationBundle, String) {
    // the author is left for whoever shares the file to fill in: nothing here puts a name to
    // it on their behalf
    let tools = &app.settings.external_tools;
    match app.automation_sel {
        AutomationSel::Program(i) if i < tools.len() => {
            (AutomationBundle::from_tool(&tools[i], ""), bundle_file_name(&tools[i].display_name()))
        }
        AutomationSel::Pipeline(i) if i < app.settings.automation_plans.len() => {
            let plan = &app.settings.automation_plans[i];
            (AutomationBundle::from_plan(plan, tools, ""), bundle_file_name(&plan.display_name()))
        }
        _ => (
            AutomationBundle::from_all(tools, &app.settings.automation_plans, ""),
            "forgeproxy-automation.json".to_string(),
        ),
    }
}

/// A file name for a bundle of this name: its words joined with underscores, as project files
/// are named.
fn bundle_file_name(name: &str) -> String {
    let stem: String = name
        .trim()
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { '_' })
        .collect::<String>()
        .trim_matches('_')
        .to_string();
    let stem = if stem.is_empty() { "automation".to_string() } else { stem };
    format!("{stem}.json")
}

/// "Export...": the native dialog, then the bundle is written there.
fn export_selection(app: &mut App) {
    let (bundle, suggested) = selection_as_bundle(app);
    let Some(path) = rfd::FileDialog::new()
        .set_title("Export an automation bundle")
        .add_filter("Automation bundle", &["json"])
        .set_file_name(&suggested)
        .save_file()
    else {
        return;
    };
    app.automation_msg = match crate::tooling::write_bundle(&bundle, &path) {
        Ok(()) => format!(
            "Wrote {} {} and {} {} to {}.",
            bundle.tools.len(),
            if bundle.tools.len() == 1 { "program" } else { "programs" },
            bundle.plans.len(),
            if bundle.plans.len() == 1 { "pipeline" } else { "pipelines" },
            path.display()
        ),
        Err(e) => e,
    };
}

/// "Import...": the native dialog, then what the file holds goes up for review.
fn choose_bundle_to_import(app: &mut App) {
    let Some(path) = rfd::FileDialog::new()
        .set_title("Import an automation bundle")
        .add_filter("Automation bundle", &["json"])
        .pick_file()
    else {
        return;
    };
    match crate::tooling::read_bundle(&path) {
        Ok(bundle) => {
            app.automation_msg.clear();
            app.automation_import = Some(ImportPreview {
                path: path.display().to_string(),
                bundle,
                policy: ConflictPolicy::default(),
            });
        }
        Err(e) => app.automation_msg = e,
    }
}

// ---------------------------------------------------------------- editor

fn editor(app: &mut App, ui: &mut Ui, p: &Palette) {
    egui::Frame::new().inner_margin(egui::Margin { left: 8, right: 4, top: 2, bottom: 4 }).show(ui, |ui| {
        match app.automation_sel {
            AutomationSel::Program(i) if i < app.settings.external_tools.len() => program_editor(app, ui, p, i),
            AutomationSel::Pipeline(i) if i < app.settings.automation_plans.len() => pipeline_editor(app, ui, p, i),
            _ => {
                // an index left behind by a deletion counts as nothing selected
                app.automation_sel = AutomationSel::None;
                // a notice of its own height rather than one of the cards that claim the rest of
                // the pane, so the target bar below it stays where it always is
                let mut add_preset: Option<&'static ToolPreset> = None;
                egui::Frame::new()
                    .fill(p.deep)
                    .stroke(egui::Stroke::new(1.0_f32, p.border_subtle))
                    .corner_radius(p.corner)
                    .inner_margin(egui::Margin::same(12))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(bold("Nothing selected", theme::FONT_TITLE).color(p.strong));
                        ui.add_space(2.0);
                        ui.label(
                            RichText::new("Select a program or pipeline on the left, or add one to configure and run it.")
                                .size(theme::FONT_CAPTION)
                                .color(p.disabled),
                        );
                        ui.add_space(8.0);
                        ui.label(bold("Start from a preset", theme::FONT_CAPTION).color(p.strong));
                        ui.add_space(4.0);
                        ui.horizontal_wrapped(|ui| {
                            for preset in &STARTER_PRESETS {
                                let tip = format!(
                                    "{} {}\nInput: {}\n{}",
                                    preset.command,
                                    preset.args,
                                    preset.stdin_mode.label(),
                                    preset.description
                                );
                                if theme::plain_button(ui, p, &format!("+ {}", preset.name), true)
                                    .on_hover_text(tip)
                                    .clicked()
                                {
                                    add_preset = Some(preset);
                                }
                            }
                        });
                    });
                if let Some(preset) = add_preset {
                    apply_sidebar_edit(app, SidebarEdit::AddPreset(preset));
                }
            }
        }
        // the target bar stays whatever is selected, so the Run button is always where it was
        // and says why it did nothing rather than disappearing
        ui.add_space(8.0);
        target_bar(app, ui, p);
    });
}

/// Configuration for [`arguments_field_with_chips`].
struct ArgsFieldConfig<'a> {
    id: egui::Id,
    width: f32,
    hint: &'a str,
    chips: &'a [(&'a str, &'a str)],
    show_insert_label: bool,
}

/// Render an `Arguments` single-line `TextEdit` paired with an `Insert:` placeholder chip bar.
///
/// Tracks the `TextEdit`'s `CCursorRange` via a stable `egui::Id` so clicking a chip inserts
/// verbatim at the cursor (or replaces the selection), restores focus to the text box, and
/// places the cursor immediately after the inserted placeholder.
fn arguments_field_with_chips(
    ui: &mut Ui,
    p: &Palette,
    args: &mut String,
    cfg: ArgsFieldConfig<'_>,
) {
    let prev_range = egui::TextEdit::load_state(ui.ctx(), cfg.id)
        .and_then(|s| s.cursor.char_range())
        .map(|r| (r.primary.index, r.secondary.index));
    let output = egui::TextEdit::singleline(args)
        .id(cfg.id)
        .desired_width(cfg.width)
        .hint_text(cfg.hint)
        .show(ui);
    let cursor_range = output
        .state
        .cursor
        .char_range()
        .map(|r| (r.primary.index, r.secondary.index))
        .or(prev_range);

    ui.add_space(if cfg.show_insert_label { 3.0 } else { 2.0 });
    let mut clicked_token: Option<&str> = None;
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing =
            egui::vec2(4.0, if cfg.show_insert_label { 3.0 } else { 2.0 });
        if cfg.show_insert_label {
            ui.label(RichText::new("Insert:").size(theme::FONT_CAPTION).color(p.disabled));
        }
        for &(token, meaning) in cfg.chips {
            let btn = theme::compact_button(ui, p, token, true);
            let btn = if meaning.is_empty() {
                btn
            } else {
                btn.on_hover_text(format!("Insert {token} — {meaning}"))
            };
            if btn.clicked() {
                clicked_token = Some(token);
            }
        }
    });

    if let Some(token) = clicked_token {
        let new_pos = insert_placeholder_at_cursor(args, token, cursor_range);
        let mut state = output.state;
        state.cursor.set_char_range(Some(egui::text::CCursorRange::one(
            egui::text::CCursor::new(new_pos),
        )));
        state.store(ui.ctx(), cfg.id);
        ui.ctx().memory_mut(|m| m.request_focus(cfg.id));
    }
}

fn program_editor(app: &mut App, ui: &mut Ui, p: &Palette, index: usize) {
    ui.horizontal_wrapped(|ui| {
        theme::status_badge(ui, p, "PROGRAM", p.accent)
            .widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Label, true, "PROGRAM"));
        ui.label(bold("Program", theme::FONT_TITLE - 1.0).color(p.strong));
        ui.label(
            RichText::new("Single executable invoked directly (no shell).")
                .size(theme::FONT_CAPTION)
                .color(p.disabled),
        );
    });
    ui.add_space(4.0);
    let mut browse = false;
    let mut copy_schema = false;
    let field_w = (ui.available_width() - 150.0).clamp(180.0, 420.0);
    // the name before this frame's editing, so a rename can be followed into the pipelines
    // whose steps name this program
    let was_called = app.settings.external_tools[index].name.clone();
    {
        let tool = &mut app.settings.external_tools[index];
        egui::Grid::new("automation_tool_edit").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
            theme::grid_label(ui, p, "Menu label:");
            ui.add(egui::TextEdit::singleline(&mut tool.name).desired_width(field_w).hint_text("Inspect in script"));
            ui.end_row();

            theme::grid_label(ui, p, "Description:");
            ui.add(
                egui::TextEdit::singleline(&mut tool.description)
                    .desired_width(field_w)
                    .hint_text("what it does, for exported bundles"),
            );
            ui.end_row();

            theme::grid_label(ui, p, "Program:");
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut tool.command)
                        .desired_width((field_w - 78.0).max(120.0))
                        .hint_text("name on PATH or full path"),
                );
                if theme::plain_button(ui, p, "Browse…", true).clicked() {
                    browse = true;
                }
            });
            ui.end_row();

            theme::grid_label(ui, p, "Arguments:");
            ui.vertical(|ui| {
                let args_id = egui::Id::new(("automation_tool_args", index));
                arguments_field_with_chips(
                    ui,
                    p,
                    &mut tool.args,
                    ArgsFieldConfig {
                        id: args_id,
                        width: field_w,
                        hint: "-r --url {url} {req_file}",
                        chips: &PROGRAM_PLACEHOLDERS,
                        show_insert_label: true,
                    },
                );
            });
            ui.end_row();

            theme::grid_label(ui, p, "Give it on input:");
            egui::ComboBox::from_id_salt("automation_tool_stdin")
                .selected_text(tool.stdin_mode.label())
                .show_ui(ui, |ui| {
                    for mode in ToolStdinMode::ALL {
                        ui.selectable_value(&mut tool.stdin_mode, mode, mode.label());
                    }
                });
            ui.end_row();

            theme::grid_label(ui, p, "Timeout (seconds):");
            ui.add(egui::DragValue::new(&mut tool.timeout_secs).range(crate::tooling::TIMEOUT_RANGE).speed(1.0))
                .on_hover_text("How long it runs before being stopped.");
            ui.end_row();

            theme::grid_label(ui, p, "Findings:");
            ui.checkbox(&mut tool.import_findings, "Import JSON findings from standard output")
                .on_hover_text("Parse stdout as a findings document and add reported issues.");
            ui.end_row();

            theme::grid_label(ui, p, "Menus:");
            ui.checkbox(&mut tool.show_in_menu, MENU_VISIBILITY_LABEL).on_hover_text(
                "Show in right-click menus on traffic items. Turn off for pipeline-only helpers.",
            );
            ui.end_row();

            theme::grid_label(ui, p, "Terminal:");
            ui.checkbox(&mut tool.interactive, "Interactive (run in system terminal)").on_hover_text(
                "Launch in your native system terminal instead of the embedded console (for interactive TUIs or prompts).",
            );
            ui.end_row();
        });
    }
    if browse {
        if let Some(path) = rfd::FileDialog::new().set_title("Choose a program").pick_file() {
            app.settings.external_tools[index].command = path.display().to_string();
        }
    }
    // a program renamed here keeps the pipelines and Match & Replace rules that run it
    let now_called = app.settings.external_tools[index].name.clone();
    if !was_called.trim().is_empty() && !now_called.trim().is_empty() && now_called.trim() != was_called.trim() {
        crate::tooling::rename_in_steps(&mut app.settings.automation_plans, &was_called, &now_called);
        for rule in &mut app.mr_rules {
            if rule.action == crate::rewrite::RuleAction::TransformCommand
                && rule.program.trim() == was_called.trim()
            {
                rule.program = now_called.trim().to_string();
            }
        }
    }

    ui.add_space(6.0);
    ui.horizontal_wrapped(|ui| {
        if theme::plain_button(ui, p, "Copy sample JSON schema", true)
            .on_hover_text("Copy an example findings document to the clipboard.")
            .clicked()
        {
            copy_schema = true;
        }
    });
    if copy_schema {
        ui.ctx().copy_text(crate::tooling::SAMPLE_FINDINGS_JSON.to_string());
        app.automation_msg = "A sample findings document is on the clipboard.".into();
    }
    ui.add_space(4.0);
    egui::CollapsingHeader::new(
        RichText::new("Placeholder reference").size(theme::FONT_CAPTION).color(p.strong),
    )
    .id_salt("automation_placeholder_ref")
    .default_open(false)
    .show(ui, |ui| {
        egui::Grid::new("automation_placeholders").num_columns(2).spacing([10.0, 2.0]).show(ui, |ui| {
            for (token, meaning) in crate::tooling::PLACEHOLDERS {
                ui.label(RichText::new(token).size(theme::FONT_CAPTION).monospace().color(p.badge_info));
                ui.label(RichText::new(meaning).size(theme::FONT_CAPTION).color(p.disabled));
                ui.end_row();
            }
        });
    });
}

/// One change to a step list, carried out once the list has been drawn.
enum StepEdit {
    Add,
    Remove(usize),
    Up(usize),
    Down(usize),
}

fn pipeline_editor(app: &mut App, ui: &mut Ui, p: &Palette, index: usize) {
    ui.horizontal_wrapped(|ui| {
        theme::status_badge(ui, p, "PIPELINE", p.badge_info)
            .widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Label, true, "PIPELINE"));
        ui.label(bold("Pipeline", theme::FONT_TITLE - 1.0).color(p.strong));
        ui.label(
            RichText::new("Multi-step sequence; each step's stdout can feed the next via {prev_out_file}.")
                .size(theme::FONT_CAPTION)
                .color(p.disabled),
        );
    });
    ui.add_space(4.0);
    let field_w = (ui.available_width() - 140.0).clamp(180.0, 420.0);
    let names: Vec<String> = app
        .settings
        .external_tools
        .iter()
        .enumerate()
        .map(|(i, t)| format!("{}. {}", i + 1, t.display_name()))
        .collect();
    // the registered names as they are, for the step that is picked to hold
    let raw_names: Vec<String> =
        app.settings.external_tools.iter().map(|t| t.name.trim().to_string()).collect();
    let tools_snapshot = app.settings.external_tools.clone();
    let chain = pipeline_chain_nodes(&app.settings.automation_plans[index], &tools_snapshot);
    let next_uses_prev: Vec<bool> = app.settings.automation_plans[index]
        .steps
        .windows(2)
        .map(|pair| pipeline_step_uses_prev_out(&pair[1], &tools_snapshot))
        .collect();
    let mut edit: Option<StepEdit> = None;
    {
        let plan = &mut app.settings.automation_plans[index];
        egui::Grid::new("automation_plan_meta").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
            theme::grid_label(ui, p, "Pipeline name:");
            ui.add(egui::TextEdit::singleline(&mut plan.name).desired_width(field_w).hint_text("Collect and report"));
            ui.end_row();

            theme::grid_label(ui, p, "Description:");
            ui.add(
                egui::TextEdit::singleline(&mut plan.description)
                    .desired_width(field_w)
                    .hint_text("what this pipeline is for"),
            )
            .on_hover_text("Included when exported as a bundle.");
            ui.end_row();
        });
        ui.add_space(8.0);
        if !chain.is_empty() {
            egui::Frame::new()
                .fill(p.deep)
                .stroke(egui::Stroke::new(1.0_f32, p.border_subtle))
                .corner_radius(p.corner)
                .inner_margin(egui::Margin::symmetric(8, 5))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = egui::vec2(6.0, 3.0);
                        ui.label(bold("Flow:", theme::FONT_CAPTION).color(p.disabled));
                        for (i, node) in chain.iter().enumerate() {
                            if i > 0 {
                                let (arrow, col) = if node.reads_prev_out {
                                    ("--({prev_out_file})-->", p.badge_info)
                                } else {
                                    ("-->", p.disabled)
                                };
                                ui.label(RichText::new(arrow).size(theme::FONT_CAPTION).monospace().color(col));
                            }
                            let label_col = if node.resolved { p.strong } else { p.error };
                            ui.label(
                                RichText::new(format!("{}. {}", node.step_index + 1, node.label))
                                    .size(theme::FONT_CAPTION)
                                    .strong()
                                    .color(label_col),
                            );
                        }
                    });
                });
            ui.add_space(6.0);
        }
        if plan.steps.is_empty() {
            ui.label(
                RichText::new("No steps yet. Each step runs one registered program in order.")
                    .size(theme::FONT_CAPTION)
                    .color(p.disabled),
            );
        }
        let last = plan.steps.len().saturating_sub(1);
        for (n, step) in plan.steps.iter_mut().enumerate() {
            egui::Frame::new()
                .fill(p.deep)
                .stroke(egui::Stroke::new(1.0_f32, p.border_subtle))
                .corner_radius(p.corner)
                .inner_margin(egui::Margin::same(8))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(bold(format!("Step {}", n + 1), theme::FONT_UI).color(p.strong));
                        let at = if step.tool_name.trim().is_empty() {
                            Some(step.tool_index).filter(|i| *i < names.len())
                        } else {
                            raw_names.iter().position(|known| known == step.tool_name.trim())
                        };
                        let selected = match at {
                            Some(i) => names[i].clone(),
                            None => format!("{} (not registered here)", step.display_target()),
                        };
                        let combo_w = (ui.available_width() - 210.0).clamp(110.0, 220.0);
                        egui::ComboBox::from_id_salt(("automation_step_tool", index, n))
                            .selected_text(selected)
                            .width(combo_w)
                            .show_ui(ui, |ui| {
                                for (i, name) in names.iter().enumerate() {
                                    if ui.selectable_label(at == Some(i), name).clicked() {
                                        step.tool_index = i;
                                        step.tool_name = raw_names[i].clone();
                                    }
                                }
                            });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if theme::plain_button(ui, p, "Remove", true).clicked() {
                                edit = Some(StepEdit::Remove(n));
                            }
                            if theme::plain_button(ui, p, "Down", n < last).clicked() {
                                edit = Some(StepEdit::Down(n));
                            }
                            if theme::plain_button(ui, p, "Up", n > 0).clicked() {
                                edit = Some(StepEdit::Up(n));
                            }
                        });
                    });
                    ui.add_space(4.0);
                    egui::Grid::new(("automation_step_grid", index, n)).num_columns(2).spacing([10.0, 4.0]).show(ui, |ui| {
                        theme::grid_label(ui, p, "Arguments:");
                        ui.vertical(|ui| {
                            let step_w = (ui.available_width() - 8.0).clamp(160.0, 360.0);
                            let step_args_id =
                                egui::Id::new(("automation_step_args", index, n));
                            let chips: &[(&str, &str)] = if n > 0 {
                                &PLACEHOLDERS
                            } else {
                                &PROGRAM_PLACEHOLDERS
                            };
                            arguments_field_with_chips(
                                ui,
                                p,
                                &mut step.args_override,
                                ArgsFieldConfig {
                                    id: step_args_id,
                                    width: step_w,
                                    hint: "blank: use the program's template",
                                    chips,
                                    show_insert_label: false,
                                },
                            );
                        });
                        ui.end_row();

                        theme::grid_label(ui, p, "On failure:");
                        ui.horizontal_wrapped(|ui| {
                            for policy in StepFailurePolicy::ALL {
                                if theme::pill(ui, p, policy.label(), step.on_failure == policy).clicked() {
                                    step.on_failure = policy;
                                }
                            }
                            ui.add_space(8.0);
                            ui.checkbox(&mut step.import_findings, "Import findings");
                        });
                        ui.end_row();
                    });
                });
            if n < last {
                let uses_prev = next_uses_prev.get(n).copied().unwrap_or(false);
                let policy_note = match step.on_failure {
                    StepFailurePolicy::Stop => "stop on error",
                    StepFailurePolicy::Continue => "continue on error",
                };
                ui.horizontal(|ui| {
                    ui.add_space(12.0);
                    if uses_prev {
                        ui.label(
                            RichText::new("|  stdout -> {prev_out_file}")
                                .size(theme::FONT_CAPTION)
                                .monospace()
                                .color(p.badge_info),
                        );
                    } else {
                        ui.label(
                            RichText::new("|  then")
                                .size(theme::FONT_CAPTION)
                                .monospace()
                                .color(p.disabled),
                        );
                    }
                    ui.label(
                        RichText::new(format!("({policy_note})"))
                            .size(theme::FONT_CAPTION)
                            .color(p.disabled),
                    );
                });
            } else {
                ui.add_space(4.0);
            }
        }
        if theme::plain_button(ui, p, "+ Add step", !names.is_empty())
            .on_disabled_hover_text("Register a program first; a step runs one of them.")
            .clicked()
        {
            edit = Some(StepEdit::Add);
        }
    }
    if let Some(edit) = edit {
        let first = app.settings.external_tools.first().map(|t| t.name.trim().to_string());
        let steps = &mut app.settings.automation_plans[index].steps;
        match edit {
            // a new step runs the first registered program until it is pointed at another
            StepEdit::Add => steps.push(PipelineStep { tool_name: first.unwrap_or_default(), ..Default::default() }),
            StepEdit::Remove(n) if n < steps.len() => {
                steps.remove(n);
            }
            StepEdit::Up(n) if n > 0 && n < steps.len() => steps.swap(n, n - 1),
            StepEdit::Down(n) if n + 1 < steps.len() => steps.swap(n, n + 1),
            _ => {}
        }
    }
    // the name is what binds a step; the place beside it is brought back into line here
    let tools = app.settings.external_tools.clone();
    crate::tooling::bind_steps(&tools, &mut app.settings.automation_plans);
}

// ---------------------------------------------------------------- target and run

/// Build a lightweight preview context from in-memory history metadata (no SQLite body loads).
fn preview_context(app: &App) -> (crate::tooling::ToolContext, Option<usize>) {
    let url = app.automation_target.trim().to_string();
    let picked = app.automation_source.filter(|id| app.history.row(*id).is_some());
    let id = picked.or_else(|| {
        (!url.is_empty())
            .then(|| {
                app.history
                    .rows()
                    .iter()
                    .rev()
                    .find(|e| crate::actions::entry_url(e) == url)
                    .map(|e| e.id)
            })
            .flatten()
    });
    if let Some(entry_id) = id {
        if let Some(row) = app.history.row(entry_id) {
            let target = if url.is_empty() {
                crate::actions::entry_url(&row)
            } else {
                url
            };
            let mut ctx = crate::tooling::tool_context(&target, "", "");
            if !row.method.trim().is_empty() {
                ctx.method = row.method.clone();
            }
            ctx.request = "captured".to_string();
            if !row.status.is_empty() || row.length > 0 {
                ctx.response = "captured".to_string();
            }
            return (ctx, Some(entry_id));
        }
    }
    (crate::tooling::tool_context(&url, "", ""), None)
}

fn format_preview_line(preview: &CommandPreview) -> String {
    match &preview.stdin_summary {
        Some(stdin) => format!("$ {}  <-  {stdin}", preview.command_line),
        None => format!("$ {}", preview.command_line),
    }
}

fn render_command_preview(app: &App, ui: &mut Ui, p: &Palette) {
    let (ctx, source_id) = preview_context(app);
    match app.automation_sel {
        AutomationSel::Program(i) if i < app.settings.external_tools.len() => {
            let prev = preview_tool_command(&app.settings.external_tools[i], &ctx, source_id);
            egui::Frame::new()
                .fill(p.deep)
                .stroke(egui::Stroke::new(1.0_f32, p.border_subtle))
                .corner_radius(p.corner)
                .inner_margin(egui::Margin::symmetric(8, 6))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(bold("Command preview", theme::FONT_CAPTION).color(p.strong));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let mode_label = if app.settings.external_tools[i].interactive {
                                "System terminal (interactive)"
                            } else {
                                "Direct exec (no shell)"
                            };
                            ui.label(
                                RichText::new(mode_label)
                                    .size(theme::FONT_CAPTION)
                                    .color(p.disabled),
                            );
                        });
                    });
                    let cmd_col = if prev.severity == PreviewSeverity::Error { p.error } else { p.ed_text };
                    ui.add(
                        egui::Label::new(
                            RichText::new(format_preview_line(&prev))
                                .size(theme::FONT_CAPTION)
                                .monospace()
                                .color(cmd_col),
                        )
                        .wrap(),
                    );
                    if prev.severity == PreviewSeverity::Error {
                        if let Some(ref err) = prev.warning {
                            ui.add_space(2.0);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(err)
                                        .size(theme::FONT_CAPTION)
                                        .color(p.error),
                                )
                                .wrap(),
                            );
                        }
                    }
                });
        }
        AutomationSel::Pipeline(i) if i < app.settings.automation_plans.len() => {
            let plan = &app.settings.automation_plans[i];
            let step_previews: Vec<CommandPreview> = plan
                .steps
                .iter()
                .enumerate()
                .map(|(n, step)| preview_pipeline_step(step, n, &app.settings.external_tools, &ctx, source_id))
                .collect();
            egui::Frame::new()
                .fill(p.deep)
                .stroke(egui::Stroke::new(1.0_f32, p.border_subtle))
                .corner_radius(p.corner)
                .inner_margin(egui::Margin::symmetric(8, 6))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        bold(format!("Pipeline preview ({} steps)", plan.steps.len()), theme::FONT_CAPTION)
                            .color(p.strong),
                    );
                    if step_previews.is_empty() {
                        ui.label(
                            RichText::new("No steps configured yet.")
                                .size(theme::FONT_CAPTION)
                                .color(p.disabled),
                        );
                    } else {
                        for (n, sp) in step_previews.iter().enumerate() {
                            let line_col = if sp.severity == PreviewSeverity::Error { p.error } else { p.ed_text };
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!("{}. {}", n + 1, format_preview_line(sp)))
                                        .size(theme::FONT_CAPTION)
                                        .monospace()
                                        .color(line_col),
                                )
                                .wrap(),
                            );
                            if sp.severity == PreviewSeverity::Error {
                                if let Some(ref err) = sp.warning {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(format!("   {err}"))
                                                .size(theme::FONT_CAPTION)
                                                .color(p.error),
                                        )
                                        .wrap(),
                                    );
                                }
                            } else if plan
                                .steps
                                .get(n)
                                .and_then(|s| s.resolve(&app.settings.external_tools))
                                .is_some_and(|t| t.interactive)
                            {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(
                                            "   Note: marked interactive, but pipeline steps run piped (non-interactive).",
                                        )
                                        .size(theme::FONT_CAPTION)
                                        .color(p.warning),
                                    )
                                    .wrap(),
                                );
                            }
                        }
                    }
                });
        }
        _ => {}
    }
}

fn target_bar(app: &mut App, ui: &mut Ui, p: &Palette) {
    ui.separator();
    ui.add_space(4.0);
    let recent = recent_targets(app);
    let mut run = false;
    let mut run_in_terminal = false;
    ui.horizontal_wrapped(|ui| {
        ui.label(bold("Target", theme::FONT_UI).color(p.strong));
        let target_w = (ui.available_width() * 0.45).clamp(160.0, 340.0);
        let typed = ui.add(
            egui::TextEdit::singleline(&mut app.automation_target)
                .desired_width(target_w)
                .hint_text("https://example.com"),
        );
        if typed.changed() {
            // an address typed by hand is no longer the exchange that was picked
            app.automation_source = None;
        }
        let picked = recent
            .iter()
            .find(|(id, _)| Some(*id) == app.automation_source)
            .map(|(_, label)| label.clone())
            .unwrap_or_else(|| "Recent exchanges…".to_string());
        egui::ComboBox::from_id_salt("automation_quick_pick")
            .selected_text(picked)
            .width(220.0)
            .show_ui(ui, |ui| {
                if recent.is_empty() {
                    ui.label(RichText::new("Nothing recorded yet.").size(theme::FONT_CAPTION).color(p.disabled));
                }
                for (id, label) in &recent {
                    if ui.selectable_label(app.automation_source == Some(*id), label).clicked() {
                        app.automation_source = Some(*id);
                        if let Some(url) = target_url_of(app, *id) {
                            app.automation_target = url;
                        }
                    }
                }
            });
    });

    if !matches!(app.automation_sel, AutomationSel::None) {
        ui.add_space(6.0);
        render_command_preview(app, ui, p);
    }

    ui.add_space(6.0);
    ui.horizontal_wrapped(|ui| {
        let can_run = !matches!(app.automation_sel, AutomationSel::None);
        let is_program = matches!(app.automation_sel, AutomationSel::Program(_));
        if theme::action_button(ui, p, "Run", can_run, egui::vec2(56.0, theme::CONTROL_H))
            .on_disabled_hover_text("Select a program or pipeline on the left first")
            .clicked()
        {
            run = true;
        }
        if is_program
            && theme::plain_button(ui, p, "Run in Terminal", true)
                .on_hover_text("Launch this program in your native system terminal.")
                .clicked()
        {
            run_in_terminal = true;
        }
        if app.automation_msg.starts_with("Running ") && app.runs.running() == 0 {
            app.automation_msg.clear();
        }
        if !app.automation_msg.is_empty() {
            let lower = app.automation_msg.to_ascii_lowercase();
            let is_err = lower.starts_with("couldn't")
                || lower.starts_with("cannot")
                || lower.starts_with("failed")
                || lower.contains("error")
                || lower.starts_with("no ");
            let col = if is_err { p.error } else { p.text };
            ui.add(egui::Label::new(RichText::new(&app.automation_msg).size(theme::FONT_CAPTION).color(col)).wrap());
        }
    });
    if run {
        crate::actions::run_automation_selection(app);
    }
    if run_in_terminal {
        crate::actions::run_automation_in_terminal(app);
    }
}

/// The last few recorded exchanges, newest first, as (history id, label).
fn recent_targets(app: &App) -> Vec<(usize, String)> {
    app.history
        .rows()
        .iter()
        .rev()
        .take(QUICK_PICK_ROWS)
        .map(|e| (e.id, format!("#{} {} {}", e.id, e.method, crate::actions::entry_url(e))))
        .collect()
}

fn target_url_of(app: &App, id: usize) -> Option<String> {
    app.history.row(id).map(|e| crate::actions::entry_url(&e))
}

// ---------------------------------------------------------------- console

fn console(app: &mut App, ui: &mut Ui, p: &Palette) {
    let runs = app.runs.snapshot();
    // the newest run is the one being watched, so the history reads top-down from it
    let rows: Vec<ToolRun> = runs.into_iter().rev().collect();
    let selected = app
        .automation_run_sel
        .and_then(|id| rows.iter().find(|r| r.id == id).cloned())
        .or_else(|| rows.first().cloned());

    let mut cancel: Option<u64> = None;
    let mut rerun: Option<u64> = None;
    let mut clear = false;
    let mut pick: Option<u64> = None;

    ui.horizontal(|ui| {
        ui.label(bold("Run history", theme::FONT_UI).color(p.strong));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let running = selected.as_ref().is_some_and(|r| !r.status.finished());
            if theme::plain_button(ui, p, "Clear", rows.iter().any(|r| r.status.finished()))
                .on_hover_text("Drop the runs that have finished.")
                .clicked()
            {
                clear = true;
            }
            if theme::plain_button(ui, p, "Re-run", selected.is_some()).clicked() {
                rerun = selected.as_ref().map(|r| r.id);
            }
            if theme::plain_button(ui, p, "Cancel", running).clicked() {
                cancel = selected.as_ref().map(|r| r.id);
            }
        });
    });
    ui.add_space(2.0);

    // the two halves of the console: what has been run, and what the selected run said
    let pane_h = (ui.available_height() - 4.0).max(40.0);
    theme::columns(ui, 2, |cols| {
        run_history(&mut cols[0], p, &rows, selected.as_ref().map(|r| r.id), pane_h, &mut pick);
        console::output_pane(app, &mut cols[1], p, selected.as_ref(), pane_h);
    });

    if let Some(id) = pick {
        app.automation_run_sel = Some(id);
    }
    if let Some(id) = cancel {
        app.runs.request_cancel(id);
    }
    if clear {
        app.runs.clear_finished();
        app.automation_run_sel = None;
    }
    if let Some(id) = rerun {
        crate::actions::rerun_automation(app, id);
    }
}

fn run_history(
    ui: &mut Ui,
    p: &Palette,
    rows: &[ToolRun],
    selected: Option<u64>,
    height: f32,
    pick: &mut Option<u64>,
) {
    // (minimum width, share of the spare width): Status, What, Target, Took, Issues
    const COLS: [(f32, f32); 5] = [(80.0, 0.0), (120.0, 0.35), (150.0, 0.65), (60.0, 0.0), (50.0, 0.0)];
    theme::fitted_table(ui, p, "automation_runs", height, &COLS, |ui, w| {
        theme::table_header(
            ui,
            p,
            &[("Status", w[0]), ("What", w[1]), ("Target", w[2]), ("Took", w[3]), ("Issues", w[4])],
        );
        if rows.is_empty() {
            egui::Frame::new().inner_margin(egui::Margin::symmetric(8, 6)).show(ui, |ui| {
                ui.label(RichText::new("Nothing has been run yet.").size(theme::FONT_CAPTION).color(p.disabled));
            });
            return;
        }
        egui::ScrollArea::vertical().id_salt("automation_runs_scroll").auto_shrink([false, false]).show(ui, |ui| {
            for (k, run) in rows.iter().enumerate() {
                let open = selected == Some(run.id);
                let muted = if open { None } else { Some(p.disabled) };
                let row = theme::table_row(
                    ui,
                    p,
                    &[
                        (run.status_text(), w[0], Some(run_status_colour(run.status, p))),
                        (run.label.clone(), w[1], None),
                        (run.target_url.clone(), w[2], muted),
                        (run.elapsed_text(), w[3], muted),
                        (run.imported_count.to_string(), w[4], muted),
                    ],
                    open,
                    k % 2 == 1,
                );
                let label = format!("Run {} {}", run.label, run.status.label());
                row.widget_info(|| {
                    egui::WidgetInfo::selected(egui::WidgetType::Button, true, open, label.clone())
                });
                if row.clicked() {
                    *pick = Some(run.id);
                }
            }
        });
    });
}

fn rhai_highlight_job(p: &Palette, src: &str, font_size: f32) -> egui::text::LayoutJob {
    let mut job = egui::text::LayoutJob::default();
    let fmt = |color: egui::Color32| egui::TextFormat {
        font_id: egui::FontId::monospace(font_size),
        color,
        ..Default::default()
    };
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut plain_start = 0usize;
    let flush_plain = |job: &mut egui::text::LayoutJob, start: usize, end: usize| {
        if end > start {
            job.append(&src[start..end], 0.0, fmt(p.ed_text));
        }
    };
    while i < n {
        // Line comment `// ...`
        if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            flush_plain(&mut job, plain_start, i);
            let start = i;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            job.append(&src[start..i], 0.0, fmt(p.disabled));
            plain_start = i;
            continue;
        }
        // String literal `"..."` or `'...'`
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            flush_plain(&mut job, plain_start, i);
            let start = i;
            i += 1;
            while i < n {
                if bytes[i] == b'\\' && i + 1 < n {
                    i += 2;
                    continue;
                }
                if bytes[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            job.append(&src[start..i], 0.0, fmt(p.syn_string));
            plain_start = i;
            continue;
        }
        // Identifier or keyword
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            i += 1;
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &src[start..i];
            let col = match word {
                "fn" | "let" | "const" | "if" | "else" | "for" | "in" | "while" | "loop"
                | "break" | "continue" | "return" | "switch" | "try" | "catch" | "throw"
                | "import" | "export" | "as" | "private" => Some(p.syn_key),
                "true" | "false" | "null" => Some(p.syn_literal),
                _ => None,
            };
            if let Some(c) = col {
                flush_plain(&mut job, plain_start, start);
                job.append(word, 0.0, fmt(c));
                plain_start = i;
            }
            continue;
        }
        // Number literal
        if bytes[i].is_ascii_digit() {
            flush_plain(&mut job, plain_start, i);
            let start = i;
            i += 1;
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'.' || bytes[i] == b'_') {
                i += 1;
            }
            job.append(&src[start..i], 0.0, fmt(p.syn_number));
            plain_start = i;
            continue;
        }
        i += 1;
    }
    flush_plain(&mut job, plain_start, n);
    if job.text.is_empty() {
        job.append("", 0.0, fmt(p.ed_text));
    }
    job
}

/// Open the Automation tab, from wherever asked (Settings, the command palette).
pub fn open(app: &mut App) {
    app.tab = Tab::Automation;
    app.show_settings = false;
}


#[cfg(test)]
mod tests;

#[cfg(test)]
mod highlight_tests {
    use super::*;

    #[test]
    fn rhai_highlight_preserves_text_and_colours_tokens() {
        let p = &theme::DARK_WORKSTATION;
        let src = "// comment\nfn check(req) {\n    let n = 42;\n    let s = \"ok\";\n    return true;\n}\n";
        let job = rhai_highlight_job(p, src, 12.0);
        assert_eq!(job.text, src);
        assert!(job.sections.iter().any(|s| s.format.color == p.disabled));
        assert!(job.sections.iter().any(|s| s.format.color == p.syn_key));
        assert!(job.sections.iter().any(|s| s.format.color == p.syn_number));
        assert!(job.sections.iter().any(|s| s.format.color == p.syn_string));
        assert!(job.sections.iter().any(|s| s.format.color == p.syn_literal));
    }
}
