//! The Automation tab: the external tool registry, the target a run is started on,
//! and the console the run writes into while it works.
//!
//! Three panes, two splitters. The sidebar lists registered tools; the editor above the fold
//! sets up whichever tool is selected; the console below it holds the run history and the
//! output. Both splitters are bounded against the region the tab was given -- never against
//! the height still unspent in it, which falls as a pane grows and so would let a pane chase
//! its own ceiling down the screen.

use crate::state::{App, Tab};
use crate::theme::{self, bold, Palette};
use crate::tooling::{
    add_preset_tool, insert_placeholder_at_cursor, preview_tool_command, CommandPreview,
    ExternalTool, FindingsFormat, PreviewSeverity, ToolLaunchMode, ToolPreset,
    ToolStdinMode, PLACEHOLDERS, STARTER_PRESETS,
};
use eframe::egui;
use egui::{RichText, Ui};

/// The status colour for an automation run, sourced from the active palette.
fn run_status_colour(status: crate::tooling::RunStatus, p: &Palette) -> egui::Color32 {
    match status {
        crate::tooling::RunStatus::Running => p.badge_info,
        crate::tooling::RunStatus::Succeeded => p.success,
        crate::tooling::RunStatus::Detached => p.badge_info,
        crate::tooling::RunStatus::Failed => p.error,
        crate::tooling::RunStatus::TimedOut => p.warning,
        crate::tooling::RunStatus::Cancelled => p.disabled,
    }
}

pub mod console;
pub use console::{ConsoleState, ConsoleTab};

/// Inline caption shown next to the disabled Findings format selector when `launch_mode == Terminal`.
pub const TERMINAL_FINDINGS_GUARD_CAPTION: &str = "Available in Console mode only";

/// Ephemeral state for the Quick-Launch modal (never mutates the saved `ExternalTool`).
#[derive(Clone, Debug)]
pub struct QuickLaunchState {
    pub tool_index: usize,
    pub tool_name: String,
    pub command: String,
    pub args: String,
    pub route_via_proxy: bool,
    pub stdin_mode: ToolStdinMode,
    pub findings_format: FindingsFormat,
    pub timeout_secs: u64,
    pub ctx: crate::tooling::ToolContext,
}

impl QuickLaunchState {
    pub fn from_tool(tool_index: usize, tool: &ExternalTool, ctx: crate::tooling::ToolContext) -> Self {
        Self {
            tool_index,
            tool_name: tool.display_name(),
            command: tool.command.clone(),
            args: tool.args.clone(),
            route_via_proxy: tool.route_via_proxy,
            stdin_mode: tool.stdin_mode,
            findings_format: tool.findings_format,
            timeout_secs: tool.timeout_secs,
            ctx,
        }
    }

    pub fn as_temp_tool(&self, launch_mode: ToolLaunchMode) -> ExternalTool {
        ExternalTool {
            name: self.tool_name.clone(),
            description: String::new(),
            command: self.command.clone(),
            args: self.args.clone(),
            stdin_mode: self.stdin_mode,
            launch_mode,
            edit_before_run: false,
            route_via_proxy: self.route_via_proxy,
            findings_format: self.findings_format,
            timeout_secs: self.timeout_secs,
        }
    }
}

/// Insert a file path at the cursor in an arguments string, quoting it if it contains
/// whitespace or quotes so `tokenize_strict` keeps it as a single argument.
pub fn insert_file_path_at_cursor(
    args: &mut String,
    path: &std::path::Path,
    cursor: Option<(usize, usize)>,
) -> usize {
    let raw = path.to_string_lossy();
    let token = if raw.chars().any(|c| c.is_whitespace() || c == '"' || c == '\'') {
        format!("\"{}\"", raw.replace('"', "\\\""))
    } else {
        raw.into_owned()
    };
    insert_placeholder_at_cursor(args, &token, cursor)
}

/// What the editor is showing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AutomationSel {
    None,
    /// A registered program, by its place in the registry.
    Program(usize),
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

/// One edit the sidebar's buttons ask for, carried out after the list has been drawn (a
/// list cannot be added to or removed from while it is being walked).
enum SidebarEdit {
    NewProgram,
    AddPreset(&'static ToolPreset),
    Duplicate,
    Delete,
    /// Choose a JSON file and put its tools up for review.
    Import,
    /// Write whatever is selected -- or the whole registry -- out as a JSON file.
    Export,
}

/// External tools loaded from a JSON file, held while the user reviews them before registering.
#[derive(Clone, Debug, PartialEq)]
pub struct ImportPreview {
    /// Where it was read from, to show which file is being considered.
    pub path: String,
    pub tools: Vec<ExternalTool>,
}

/// What the preview dialog warns about. An imported file names programs to start on this machine.
const IMPORT_WARNING: &str = "This file came from somewhere else and names programs to run on \
     this machine, with the arguments below. Read them over before importing, and import only \
     from someone you trust.";

pub fn automation(app: &mut App, ui: &mut Ui, p: &Palette) {
    header(app, ui, p);

    if app.global.automation_subtab == 1 {
        scripts_view(app, ui, p);
        return;
    }

    let avail_w = ui.available_width().max(0.0);
    let side_range = theme::panel_width_range(avail_w, SIDEBAR_MIN, 380.0, SIDEBAR_SHARE, 280.0);
    egui::SidePanel::left("automation_sidebar")
        .resizable(true)
        .default_width(SIDEBAR_DEFAULT.clamp(*side_range.start(), *side_range.end()))
        .width_range(side_range)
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
            .show_separator_line(true)
            .show_inside(ui, |ui| {
                ui.set_min_height(ui.max_rect().height());
                console(app, ui, p);
            });
        egui::ScrollArea::vertical().id_salt("automation_editor_scroll").auto_shrink([false, false]).show(
            ui,
            |ui| editor(app, ui, p),
        );
    });
    import_dialog(app, ui, p);
}

/// Column minimums and flex weights in the preview dialog's table: (Name, Program, Arguments).
const PREVIEW_PROG_COLS: [(f32, f32); 3] = [(160.0, 0.25), (170.0, 0.3), (240.0, 0.45)];
/// What the dialog is called, and what its confirm button says.
pub const IMPORT_TITLE: &str = "Import External Tools";
pub const IMPORT_CONFIRM: &str = "Import";

/// What a painted table row says about itself: its cells, in order, with the empty ones left
/// out so a row reads as a sentence rather than as a run of separators.
fn row_label(cells: &[(String, f32, Option<egui::Color32>)]) -> String {
    let said: Vec<&str> = cells.iter().map(|(text, _, _)| text.trim()).filter(|t| !t.is_empty()).collect();
    said.join(" — ")
}

/// Compact review modal for tools chosen with "Import...": lists (Name, Program, Arguments)
/// and registers them with unique names only when confirmed.
fn import_dialog(app: &mut App, ui: &mut Ui, p: &Palette) {
    let Some(preview) = app.global.automation_import.clone() else { return };
    enum Choice {
        Import,
        Cancel,
    }
    let modal = egui::Modal::new(egui::Id::new("automation_import_preview")).show(ui.ctx(), |ui| {
        ui.set_width(theme::modal_width(ui.ctx(), 680.0));
        ui.label(bold(IMPORT_TITLE, theme::FONT_TITLE).color(p.strong));
        ui.add(egui::Label::new(RichText::new(&preview.path).size(theme::FONT_CAPTION).monospace().color(p.disabled)).truncate());
        ui.add_space(6.0);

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

        let preview_max_h = (ui.ctx().screen_rect().height() - 280.0).clamp(110.0, 280.0);
        egui::ScrollArea::vertical().id_salt("automation_import_rows").max_height(preview_max_h).show(ui, |ui| {
            let h = 22.0 + (preview.tools.len() as f32) * theme::ROW_HEIGHT + 4.0;
            theme::fitted_table(ui, p, "import_preview_tools", h, &PREVIEW_PROG_COLS, |ui, w| {
                theme::table_header(ui, p, &[("Name", w[0]), ("Program", w[1]), ("Arguments", w[2])]);
                for (n, tool) in preview.tools.iter().enumerate() {
                    let cells = [
                        (tool.display_name(), w[0], None),
                        (tool.command.clone(), w[1], None),
                        (tool.args.clone(), w[2], None),
                    ];
                    let said = row_label(&cells);
                    let row = theme::table_row(ui, p, &cells, false, n % 2 == 1);
                    row.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Label, true, &said));
                }
            });
        });

        ui.add_space(10.0);
        let mut chosen = None;
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if theme::primary_button(ui, p, IMPORT_CONFIRM).clicked() {
                chosen = Some(Choice::Import);
            }
            if theme::plain_button(ui, p, "Cancel", true).clicked() {
                chosen = Some(Choice::Cancel);
            }
        });
        chosen
    });

    let closed = modal.should_close();
    match modal.inner.or_else(|| closed.then_some(Choice::Cancel)) {
        Some(Choice::Import) => {
            let registered = crate::tooling::import_tools(&mut app.global.settings.external_tools, &preview.tools);
            if !registered.is_empty() {
                app.mark_config_dirty();
            }
            app.global.automation_import = None;
            app.global.automation_sel = app
                .global
                .settings
                .external_tools
                .len()
                .checked_sub(1)
                .map(AutomationSel::Program)
                .unwrap_or(AutomationSel::None);
            app.automation_msg = format!(
                "Imported {} {} from {}: {}",
                registered.len(),
                if registered.len() == 1 { "program" } else { "programs" },
                preview.path,
                registered.join(", ")
            );
        }
        Some(Choice::Cancel) => {
            app.global.automation_import = None;
            app.automation_msg = "Nothing was imported.".into();
        }
        None => {}
    }
}

fn header(app: &mut App, ui: &mut Ui, p: &Palette) {
    let row_top = ui.cursor().top();
    let row_left = ui.max_rect().left();
    let row_right = ui.max_rect().right().max(row_left + ui.available_width());
    let y = row_top + theme::TOOLBAR_H - 0.5;
    ui.painter().line_segment(
        [egui::pos2(row_left, y), egui::pos2(row_right, y)],
        egui::Stroke::new(1.0_f32, p.border_subtle),
    );
    let mut open_help_slug: Option<&'static str> = None;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        theme::underline_tabs(
            ui,
            p,
            &[(0, "External tools"), (1, "Scripts")],
            &mut app.global.automation_subtab,
            theme::TOOLBAR_H,
        );
        ui.add_space(6.0);
        if app.global.automation_subtab == 0 {
            if theme::icon_help(ui, p)
                .on_hover_text(
                    "Register an external program and run it on a recorded exchange. Programs run \
                     directly with their arguments (no shell), and JSON findings written to stdout \
                     can be imported into the issue store. Click to open documentation.",
                )
                .clicked()
            {
                open_help_slug = Some("automation");
            }
        } else if theme::icon_help(ui, p)
            .on_hover_text(
                "Author sandboxed Rhai scripts for live proxy hooks, custom passive/active scanner \
                 checks, traffic filters, and lazy Intruder input generators. Scripts have no \
                 filesystem, environment, or process access and require explicit per-script permissions. \
                 Click to open documentation.",
            )
            .clicked()
        {
            open_help_slug = Some("scripting");
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if app.global.automation_subtab == 0 {
                let going = app.runs.running();
                if going > 0 {
                    let badge = match going {
                        1 => "1 run in progress".to_string(),
                        n => format!("{n} runs in progress"),
                    };
                    theme::status_badge(ui, p, &badge, p.badge_info);
                }
            } else {
                let active = app.global.settings.scripts.iter().filter(|s| s.enabled).count();
                let (badge, colour) = match active {
                    0 => ("0 scripts active".to_string(), p.disabled),
                    1 => ("1 script active".to_string(), p.success),
                    n => (format!("{n} scripts active"), p.success),
                };
                theme::status_badge(ui, p, &badge, colour);
            }
        });
    });
    if let Some(slug) = open_help_slug {
        crate::actions::open_docs_page(app, slug);
    }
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
    let id = next_script_id(&app.global.settings.scripts);
    let script = crate::script::UserScript::blank(id, kind);
    app.global.settings.scripts.push(script);
    app.global.script_sel = Some(app.global.settings.scripts.len() - 1);
    app.script_test_outcome = None;
    app.global.script_msg = format!("Created blank {} script.", kind.label());
    app.global.script_revision = app.global.script_revision.wrapping_add(1);
    app.mark_config_dirty();
}

fn add_script_from_example(app: &mut App, example: &crate::script::ScriptExample) {
    let id = next_script_id(&app.global.settings.scripts);
    let script = crate::script::UserScript::from_example(id, example);
    app.global.settings.scripts.push(script);
    app.global.script_sel = Some(app.global.settings.scripts.len() - 1);
    app.script_test_outcome = None;
    app.global.script_msg = format!("Added example '{}'.", example.name);
    app.global.script_revision = app.global.script_revision.wrapping_add(1);
    app.mark_config_dirty();
}

#[cfg(test)]
fn add_script_from_template(app: &mut App, kind: crate::script::ScriptKind) {
    add_script_from_example(app, crate::script::ScriptExample::default_for_kind(kind));
}

fn import_script_source(app: &mut App, name: String, description: String, raw_source: &str) {
    let id = next_script_id(&app.global.settings.scripts);
    let imported = crate::script::import_rhai_source(id, name.clone(), description, raw_source);
    let kind_label = imported.script.kind.label();
    let elevated = imported.requested_permissions.is_some_and(|p| {
        p.modify_traffic || p.report_findings || p.network_send
    });
    app.global.settings.scripts.push(imported.script);
    app.global.script_sel = Some(app.global.settings.scripts.len() - 1);
    app.script_test_outcome = None;
    app.global.script_msg = if elevated {
        format!(
            "Imported '{name}' as {kind_label} (disabled, read-only). Elevated @permissions were kept off—review before enabling."
        )
    } else {
        format!(
            "Imported '{name}' as {kind_label} (disabled, read-only). Review the code and permissions before enabling."
        )
    };
    app.global.script_revision = app.global.script_revision.wrapping_add(1);
    app.mark_config_dirty();
}

fn scripts_view(app: &mut App, ui: &mut Ui, p: &Palette) {
    let avail_w = ui.available_width().max(0.0);
    let side_range = theme::panel_width_range(avail_w, SIDEBAR_MIN, 380.0, SIDEBAR_SHARE, 280.0);

    egui::SidePanel::left("scripts_sidebar")
        .resizable(true)
        .default_width(SIDEBAR_DEFAULT.clamp(*side_range.start(), *side_range.end()))
        .width_range(side_range)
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
        let has_sel = app.global.script_sel.is_some_and(|i| i < app.global.settings.scripts.len());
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
        let has_sel = app.global.script_sel.is_some_and(|i| i < app.global.settings.scripts.len());
        if theme::plain_button(ui, p, "Export .rhai…", has_sel)
            .on_hover_text("Save the selected script source to a .rhai file with @kind and @permissions metadata.")
            .clicked()
        {
            export_file = true;
        }
    });
    ui.add_space(6.0);

    let mut changed = false;
    let mut pick = app.global.script_sel;
    egui::ScrollArea::vertical()
        .id_salt("scripts_list_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            if app.global.settings.scripts.is_empty() {
                ui.label(
                    RichText::new("No scripts yet. Use '+ New script' or 'Examples' to get started.")
                        .size(theme::FONT_CAPTION)
                        .color(p.disabled),
                );
                return;
            }
            for (idx, script) in app.global.settings.scripts.iter_mut().enumerate() {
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

    if pick != app.global.script_sel {
        app.global.script_sel = pick;
        app.script_test_outcome = None;
    }
    if changed {
        app.global.script_revision = app.global.script_revision.wrapping_add(1);
        app.mark_config_dirty();
    }

    if let Some(kind) = create_blank_kind {
        add_blank_script(app, kind);
    }
    if let Some(ex) = create_example {
        add_script_from_example(app, ex);
    }
    if delete_sel {
        if let Some(idx) = app.global.script_sel.filter(|&i| i < app.global.settings.scripts.len()) {
            let removed = app.global.settings.scripts.remove(idx);
            app.global.script_sel = if app.global.settings.scripts.is_empty() {
                None
            } else {
                Some(idx.min(app.global.settings.scripts.len() - 1))
            };
            app.script_test_outcome = None;
            app.global.script_msg = format!("Deleted script '{}'.", removed.name);
            app.global.script_revision = app.global.script_revision.wrapping_add(1);
            app.mark_config_dirty();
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
                    app.global.script_msg = format!("Failed to read {}: {e}", path.display());
                }
            }
        }
    }
    if export_file {
        if let Some(script) = app.global.script_sel.and_then(|i| app.global.settings.scripts.get(i)) {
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
                    Ok(()) => app.global.script_msg = format!("Exported script to {}.", path.display()),
                    Err(e) => app.global.script_msg = format!("Failed to write {}: {e}", path.display()),
                }
            }
        }
    }
}

fn scripts_editor(app: &mut App, ui: &mut Ui, p: &Palette) {
    let Some(sel) = app.global.script_sel.filter(|&i| i < app.global.settings.scripts.len()) else {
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
                if !app.global.script_msg.is_empty() {
                    let col = if app.global.script_msg.starts_with("Failed") { p.error } else { p.disabled };
                    ui.add_space(8.0);
                    ui.add(egui::Label::new(RichText::new(&app.global.script_msg).size(theme::FONT_CAPTION).color(col)).wrap());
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
            let script = &mut app.global.settings.scripts[sel];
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
                        .project
                        .script_test_exchange
                        .and_then(|id| recent_exchanges.iter().find(|(eid, _)| *eid == id).map(|(_, l)| l.clone()))
                        .unwrap_or_else(|| "Test against recent exchange…".to_string());
                    egui::ComboBox::from_id_salt(("script_test_exchange", script.id))
                        .selected_text(picked_label)
                        .width(240.0)
                        .show_ui(ui, |ui| {
                            if ui
                                .selectable_label(app.project.script_test_exchange.is_none(), "Synthetic sample (example.test)")
                                .clicked()
                            {
                                app.project.script_test_exchange = None;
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
                                    if ui.selectable_label(app.project.script_test_exchange == Some(*id), label).clicked() {
                                        app.project.script_test_exchange = Some(*id);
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
                        let pal_hash = crate::editor::palette_syntax_hash(p);
                        let script_id = script.id;
                        let mut layouter = |ui: &Ui, s: &str, _wrap: f32| {
                            crate::editor::cached_highlighted_galley(
                                ui,
                                ("rhai_script", script_id),
                                s,
                                pal_hash,
                                font_size,
                                f32::INFINITY,
                                || rhai_highlight_job(p, s, font_size),
                            )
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

            if !app.global.script_msg.is_empty() {
                let col = if app.global.script_msg.starts_with("Failed") { p.error } else { p.disabled };
                ui.add_space(4.0);
                ui.add(egui::Label::new(RichText::new(&app.global.script_msg).size(theme::FONT_CAPTION).color(col)).wrap());
            }

            if let Some(outcome) = &app.project.script_test_outcome {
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
        app.global.settings.scripts[sel].source = ex.source.into();
        if app.global.settings.scripts[sel].description.trim().is_empty() {
            app.global.settings.scripts[sel].description = ex.description.into();
        }
        app.script_test_outcome = None;
        app.global.script_msg = format!("Loaded example '{}'.", ex.name);
        edited = true;
    }
    if run_test {
        let exchange = app.script_test_exchange.and_then(|id| app.global.history.load(id));
        if app.script_test_exchange.is_some() && exchange.is_none() {
            app.script_test_exchange = None;
        }
        let outcome = crate::script::test_script_dry_run_with_exchange(
            &app.global.settings.scripts[sel],
            exchange.as_deref(),
        );
        app.script_test_outcome = Some(outcome);
    }
    if open_scripting_docs {
        crate::actions::open_docs_page(app, "scripting");
    }
    if edited {
        app.global.script_revision = app.global.script_revision.wrapping_add(1);
        app.mark_config_dirty();
    }
}

// ---------------------------------------------------------------- sidebar

fn sidebar(app: &mut App, ui: &mut Ui, p: &Palette) {
    let mut edit: Option<SidebarEdit> = None;
    let mut pick: Option<AutomationSel> = None;

    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        if theme::plain_button(ui, p, "+ New", true).on_hover_text("Create a new external tool").clicked() {
            edit = Some(SidebarEdit::NewProgram);
        }
        theme::menu_button(ui, p, "automation_presets", "Preset", |ui| {
            for preset in &STARTER_PRESETS {
                let tip = format!(
                    "{} {}\nInput: {}\n{}",
                    preset.command,
                    preset.args,
                    preset.stdin_mode.label(),
                    preset.description
                );
                if theme::context_menu_item(ui, p, preset.name, None, true).on_hover_text(tip).clicked() {
                    edit = Some(SidebarEdit::AddPreset(preset));
                    theme::close_bar_popup(ui);
                }
            }
        });
        let chosen = app.global.automation_sel != AutomationSel::None;
        theme::menu_button(ui, p, "automation_more", "…", |ui| {
            if theme::context_menu_item(ui, p, "Duplicate", None, chosen).clicked() {
                edit = Some(SidebarEdit::Duplicate);
                theme::close_bar_popup(ui);
            }
            if theme::context_menu_item(ui, p, "Delete", None, chosen).clicked() {
                edit = Some(SidebarEdit::Delete);
                theme::close_bar_popup(ui);
            }
            ui.separator();
            if theme::context_menu_item(ui, p, "Import…", None, true)
                .on_hover_text("Read external tools from a JSON file. Tools are shown for review before registering.")
                .clicked()
            {
                edit = Some(SidebarEdit::Import);
                theme::close_bar_popup(ui);
            }
            let what = match app.global.automation_sel {
                AutomationSel::Program(_) => "Write the selected program out as a JSON file.",
                AutomationSel::None => "Write every registered program out as a JSON file.",
            };
            if theme::context_menu_item(ui, p, "Export…", None, true).on_hover_text(what).clicked() {
                edit = Some(SidebarEdit::Export);
                theme::close_bar_popup(ui);
            }
        }).on_hover_text("More tool actions (Duplicate, Delete, Import, Export)");
    });
    search_box(app, ui);
    ui.add_space(6.0);

    let query = app.global.automation_filter.trim().to_lowercase();
    egui::ScrollArea::vertical().id_salt("automation_sidebar_scroll").auto_shrink([false, false]).show(ui, |ui| {
        let programs: Vec<(usize, &ExternalTool)> = app
            .global
            .settings
            .external_tools
            .iter()
            .enumerate()
            .filter(|(_, t)| program_matches(t, &query))
            .collect();

        ui.label(bold("Registered programs", theme::FONT_UI).color(p.strong));
        if app.global.settings.external_tools.is_empty() {
            ui.label(RichText::new("None yet. \"+ New tool\" adds one.").size(theme::FONT_CAPTION).color(p.disabled));
        } else if programs.is_empty() {
            ui.label(RichText::new("No program matches the search.").size(theme::FONT_CAPTION).color(p.disabled));
        }
        for (i, tool) in programs {
            let sel = app.global.automation_sel == AutomationSel::Program(i);
            let colour = if tool.is_runnable() { p.text } else { p.disabled };
            if list_row(ui, p, &tool.display_name(), &tool.command, sel, colour, p.accent).clicked() {
                pick = Some(AutomationSel::Program(i));
            }
        }
    });

    if let Some(sel) = pick {
        app.global.automation_sel = sel;
    }
    if let Some(edit) = edit {
        apply_sidebar_edit(app, edit);
    }
}

/// The sidebar's search box: one line, with a button to empty it again.
fn search_box(app: &mut App, ui: &mut Ui) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        let room = (ui.available_width() - 26.0).max(60.0);
        ui.add(
            egui::TextEdit::singleline(&mut app.global.automation_filter)
                .id_salt("automation_sidebar_search")
                .hint_text("Search…")
                .desired_width(room),
        )
        .on_hover_text("Matches a name or executable, ignoring case");
        if !app.global.automation_filter.is_empty()
            && theme::close_button_sized(ui, &theme::palette_for(ui), 18.0, "Clear the search").clicked()
        {
            app.global.automation_filter.clear();
        }
    });
}

/// Does `text` hold `query`, ignoring case?
fn holds(text: &str, query: &str) -> bool {
    query.is_empty() || text.to_lowercase().contains(query)
}

/// Is this program one the search is looking for: by the name on its menu entry, or by the
/// program it runs?
fn program_matches(tool: &ExternalTool, query: &str) -> bool {
    holds(&tool.name, query) || holds(&tool.command, query)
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
            app.global.settings.external_tools.push(ExternalTool { name: "New tool".into(), ..Default::default() });
            app.global.automation_sel = AutomationSel::Program(app.global.settings.external_tools.len() - 1);
            app.mark_config_dirty();
        }
        SidebarEdit::AddPreset(preset) => {
            let idx = add_preset_tool(&mut app.global.settings.external_tools, preset);
            let added_name = app.global.settings.external_tools[idx].name.clone();
            app.global.automation_sel = AutomationSel::Program(idx);
            app.automation_msg = format!("Added preset \"{added_name}\".");
            app.mark_config_dirty();
        }
        SidebarEdit::Duplicate => match app.global.automation_sel {
            AutomationSel::Program(i) => {
                if let Some(tool) = app.global.settings.external_tools.get(i).cloned() {
                    let copy = ExternalTool { name: format!("{} copy", tool.display_name()), ..tool };
                    app.global.settings.external_tools.insert(i + 1, copy);
                    app.global.automation_sel = AutomationSel::Program(i + 1);
                    app.mark_config_dirty();
                }
            }
            AutomationSel::None => {}
        },
        SidebarEdit::Delete => match app.global.automation_sel {
            AutomationSel::Program(i) if i < app.global.settings.external_tools.len() => {
                app.global.settings.external_tools.remove(i);
                app.global.automation_sel = AutomationSel::None;
                app.mark_config_dirty();
            }
            _ => app.global.automation_sel = AutomationSel::None,
        },
        SidebarEdit::Import => choose_tools_to_import(app),
        SidebarEdit::Export => export_selection(app),
    }
}

/// What the selected program -- or the whole registry -- exports as, and its suggested filename.
fn selection_for_export(app: &App) -> (Vec<ExternalTool>, String) {
    let tools = &app.global.settings.external_tools;
    match app.global.automation_sel {
        AutomationSel::Program(i) if i < tools.len() => {
            (vec![tools[i].clone()], export_file_name(&tools[i].display_name()))
        }
        _ => (tools.clone(), "forgeproxy-tools.json".to_string()),
    }
}

/// A filename for exported tools: words joined with underscores.
fn export_file_name(name: &str) -> String {
    let stem: String = name
        .trim()
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { '_' })
        .collect::<String>()
        .trim_matches('_')
        .to_string();
    let stem = if stem.is_empty() { "tools".to_string() } else { stem };
    format!("{stem}.json")
}

/// "Export...": the native dialog, then the tools JSON is written there.
fn export_selection(app: &mut App) {
    let (tools, suggested) = selection_for_export(app);
    let Some(path) = rfd::FileDialog::new()
        .set_title("Export external tools")
        .add_filter("External tools JSON", &["json"])
        .set_file_name(&suggested)
        .save_file()
    else {
        return;
    };
    app.automation_msg = match crate::tooling::write_tools_json(&tools, &path) {
        Ok(()) => format!(
            "Wrote {} {} to {}.",
            tools.len(),
            if tools.len() == 1 { "program" } else { "programs" },
            path.display()
        ),
        Err(e) => e,
    };
}

/// "Import...": the native dialog, then what the file holds goes up for review.
fn choose_tools_to_import(app: &mut App) {
    let Some(path) = rfd::FileDialog::new()
        .set_title("Import external tools")
        .add_filter("External tools JSON", &["json"])
        .pick_file()
    else {
        return;
    };
    match crate::tooling::read_tools_json(&path) {
        Ok(tools) => {
            app.automation_msg.clear();
            app.global.automation_import = Some(ImportPreview {
                path: path.display().to_string(),
                tools,
            });
        }
        Err(e) => app.automation_msg = e,
    }
}

// ---------------------------------------------------------------- editor

fn editor(app: &mut App, ui: &mut Ui, p: &Palette) {
    egui::Frame::new().inner_margin(egui::Margin { left: 8, right: 4, top: 2, bottom: 4 }).show(ui, |ui| {
        match app.global.automation_sel {
            AutomationSel::Program(i) if i < app.global.settings.external_tools.len() => program_editor(app, ui, p, i),
            _ => {
                // an index left behind by a deletion counts as nothing selected
                app.global.automation_sel = AutomationSel::None;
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
                            RichText::new("Select a program on the left, or add one to configure and run it.")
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
    let before = app.global.settings.external_tools[index].clone();
    let mut browse = false;
    let mut copy_schema = false;
    let field_w = (ui.available_width() - 150.0).clamp(180.0, 420.0);
    {
        let tool = &mut app.global.settings.external_tools[index];
        egui::Grid::new("automation_tool_edit").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
            theme::grid_label(ui, p, "Menu label:");
            ui.add(egui::TextEdit::singleline(&mut tool.name).desired_width(field_w).hint_text("Inspect in script"));
            ui.end_row();

            theme::grid_label(ui, p, "Description:");
            ui.add(
                egui::TextEdit::singleline(&mut tool.description)
                    .desired_width(field_w)
                    .hint_text("short description of what this tool does"),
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
                        chips: &PLACEHOLDERS,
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

            theme::grid_label(ui, p, "Launch in:");
            let mut launch_idx = match tool.launch_mode {
                ToolLaunchMode::Console => 0u8,
                ToolLaunchMode::Terminal => 1u8,
            };
            theme::segmented(ui, p, &["Console", "Terminal"], &mut launch_idx);
            tool.launch_mode = if launch_idx == 1 {
                ToolLaunchMode::Terminal
            } else {
                ToolLaunchMode::Console
            };
            ui.end_row();

            theme::grid_label(ui, p, "Options:");
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut tool.edit_before_run, "Edit args before running")
                    .on_hover_text("Open the Quick-Launch dialog to tweak arguments before launching.");
                ui.checkbox(&mut tool.route_via_proxy, "Route via ForgeProxy")
                    .on_hover_text("Inject HTTP_PROXY, HTTPS_PROXY, SSL_CERT_FILE, and REQUESTS_CA_BUNDLE when the proxy listener is active.");
            });
            ui.end_row();

            theme::grid_label(ui, p, "Timeout (seconds):");
            ui.add(egui::DragValue::new(&mut tool.timeout_secs).range(crate::tooling::TIMEOUT_RANGE).speed(1.0))
                .on_hover_text("How long it runs before being stopped.");
            ui.end_row();

            theme::grid_label(ui, p, "Findings format:");
            let is_terminal = tool.launch_mode == ToolLaunchMode::Terminal;
            ui.horizontal_wrapped(|ui| {
                ui.add_enabled_ui(!is_terminal, |ui| {
                    egui::ComboBox::from_id_salt("automation_tool_findings_format")
                        .selected_text(tool.findings_format.label())
                        .show_ui(ui, |ui| {
                            for fmt in FindingsFormat::ALL {
                                ui.selectable_value(&mut tool.findings_format, fmt, fmt.label());
                            }
                        });
                });
                if is_terminal {
                    ui.label(
                        RichText::new(TERMINAL_FINDINGS_GUARD_CAPTION)
                            .size(theme::FONT_CAPTION)
                            .color(p.disabled),
                    );
                }
            });
            ui.end_row();
        });
    }
    if browse {
        if let Some(path) = rfd::FileDialog::new().set_title("Choose a program").pick_file() {
            app.global.settings.external_tools[index].command = path.display().to_string();
        }
    }
    if app.global.settings.external_tools[index] != before {
        app.mark_config_dirty();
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

// ---------------------------------------------------------------- target and run

/// Build a lightweight preview context from in-memory history metadata (no SQLite body loads).
fn preview_context(app: &App) -> (crate::tooling::ToolContext, Option<usize>) {
    let url = app.automation_target.trim().to_string();
    let picked = app.automation_source.filter(|id| app.global.history.row(*id).is_some());
    let id = picked.or_else(|| {
        (!url.is_empty())
            .then(|| {
                app.global.history
                    .rows()
                    .iter()
                    .rev()
                    .find(|e| crate::actions::entry_url(e) == url)
                    .map(|e| e.id)
            })
            .flatten()
    });
    if let Some(entry_id) = id {
        if let Some(row) = app.global.history.row(entry_id) {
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
            crate::actions::enrich_tool_context(app, &mut ctx);
            return (ctx, Some(entry_id));
        }
    }
    let mut ctx = crate::tooling::tool_context(&url, "", "");
    crate::actions::enrich_tool_context(app, &mut ctx);
    (ctx, None)
}

fn format_preview_line(preview: &CommandPreview) -> String {
    match &preview.stdin_summary {
        Some(stdin) => format!("$ {}  <-  {stdin}", preview.command_line),
        None => format!("$ {}", preview.command_line),
    }
}

fn render_command_preview(app: &App, ui: &mut Ui, p: &Palette) {
    let (ctx, source_id) = preview_context(app);
    match app.global.automation_sel {
        AutomationSel::Program(i) if i < app.global.settings.external_tools.len() => {
            let prev = preview_tool_command(&app.global.settings.external_tools[i], &ctx, source_id);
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
                            ui.label(
                                RichText::new("Direct exec (no shell)")
                                    .size(theme::FONT_CAPTION)
                                    .color(p.disabled),
                            );
                        });
                    });
                    let cmd_col = match prev.severity {
                        PreviewSeverity::Error => p.error,
                        PreviewSeverity::Warning | PreviewSeverity::Ok => p.ed_text,
                    };
                    ui.add(
                        egui::Label::new(
                            RichText::new(format_preview_line(&prev))
                                .size(theme::FONT_CAPTION)
                                .monospace()
                                .color(cmd_col),
                        )
                        .wrap(),
                    );
                    if let Some(ref msg) = prev.warning {
                        let msg_col = match prev.severity {
                            PreviewSeverity::Error => Some(p.error),
                            PreviewSeverity::Warning => Some(p.warning),
                            PreviewSeverity::Ok => None,
                        };
                        if let Some(col) = msg_col {
                            ui.add_space(2.0);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(msg)
                                        .size(theme::FONT_CAPTION)
                                        .color(col),
                                )
                                .wrap(),
                            );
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
    let bar_w = ui.available_width().max(0.0);
    theme::wrapping_toolbar(ui, p, "automation_target_bar", 6.0, 4.0, |ui, bar| {
        bar.item(ui, |ui| {
            ui.label(bold("Target", theme::FONT_UI).color(p.strong));
            let target_w = (bar_w * 0.45).clamp(140.0, 340.0).min((bar_w - 64.0).max(100.0));
            let typed = ui.add(
                egui::TextEdit::singleline(&mut app.automation_target)
                    .desired_width(target_w)
                    .hint_text("https://example.com"),
            );
            if typed.changed() {
                // an address typed by hand is no longer the exchange that was picked
                app.automation_source = None;
            }
        });
        bar.item(ui, |ui| {
            let picked = recent
                .iter()
                .find(|(id, _)| Some(*id) == app.automation_source)
                .map(|(_, label)| label.clone())
                .unwrap_or_else(|| "Recent exchanges…".to_string());
            let pick_w = (bar_w * 0.35).clamp(140.0, 220.0).min((bar_w - 20.0).max(120.0));
            egui::ComboBox::from_id_salt("automation_quick_pick")
                .selected_text(picked)
                .width(pick_w)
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
    });

    if !matches!(app.global.automation_sel, AutomationSel::None) {
        ui.add_space(6.0);
        render_command_preview(app, ui, p);
    }

    ui.add_space(6.0);
    ui.horizontal_wrapped(|ui| {
        let selected_tool = match app.global.automation_sel {
            AutomationSel::Program(i) => app.global.settings.external_tools.get(i),
            AutomationSel::None => None,
        };
        let can_run = selected_tool.is_some();
        let run_hint = match selected_tool.map(|t| t.launch_mode) {
            Some(ToolLaunchMode::Terminal) => "Launch this program in your native system terminal.",
            _ => "Run this program in the integrated console.",
        };
        if theme::action_button(ui, p, "Run", can_run, egui::vec2(56.0, theme::CONTROL_H))
            .on_hover_text(run_hint)
            .on_disabled_hover_text("Select a program on the left first")
            .clicked()
        {
            run = true;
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
}

/// The last few recorded exchanges, newest first, as (history id, label).
fn recent_targets(app: &App) -> Vec<(usize, String)> {
    app.global.history
        .rows()
        .iter()
        .rev()
        .take(QUICK_PICK_ROWS)
        .map(|e| (e.id, format!("#{} {} {}", e.id, e.method, crate::actions::entry_url(e))))
        .collect()
}

fn target_url_of(app: &App, id: usize) -> Option<String> {
    app.global.history.row(id).map(|e| crate::actions::entry_url(&e))
}

// ---------------------------------------------------------------- console

fn console(app: &mut App, ui: &mut Ui, p: &Palette) {
    console_inner(app, ui, p, "automation");
}

/// Reusable Runs console for the global bottom drawer.
pub(crate) fn console_drawer(app: &mut App, ui: &mut Ui, p: &Palette) {
    console_inner(app, ui, p, "drawer_runs");
}

fn console_inner(app: &mut App, ui: &mut Ui, p: &Palette, id_salt_prefix: &str) {
    // Snapshot lightweight metadata only so inactive runs' output buffers aren't cloned per frame.
    let rows = app.runs.snapshot_meta_rev();
    let selected_id = app
        .automation_run_sel
        .filter(|id| rows.iter().any(|r| r.id == *id))
        .or_else(|| rows.first().map(|r| r.id));
    let selected = selected_id.and_then(|id| app.runs.get(id));

    let mut cancel: Option<u64> = None;
    let mut clear = false;
    let mut pick: Option<u64> = None;

    let avail_w = ui.available_width().max(0.0);
    let runs_range = theme::panel_width_range(avail_w, 180.0, 380.0, 0.45, 240.0);
    egui::SidePanel::left(egui::Id::new((id_salt_prefix, "automation_runs_panel")))
        .resizable(true)
        .default_width(260.0_f32.clamp(*runs_range.start(), *runs_range.end()))
        .width_range(runs_range)
        .frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin { right: 6, ..Default::default() }))
        .show_separator_line(true)
        .show_inside(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(bold("Run history", theme::FONT_UI).color(p.strong));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let running = selected.as_ref().is_some_and(|r| !r.status.finished());
                    if theme::compact_button(ui, p, "Clear", rows.iter().any(|r| r.status.finished()))
                        .on_hover_text("Drop the runs that have finished.")
                        .clicked()
                    {
                        clear = true;
                    }
                    if theme::compact_button(ui, p, "Cancel", running).clicked() {
                        cancel = selected.as_ref().map(|r| r.id);
                    }
                });
            });
            ui.add_space(2.0);
            let hist_h = (ui.available_height() - 2.0).max(40.0);
            run_history(
                ui,
                p,
                &rows,
                selected.as_ref().map(|r| r.id),
                hist_h,
                &mut pick,
                id_salt_prefix,
            );
        });
    egui::CentralPanel::default()
        .frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin { left: 6, ..Default::default() }))
        .show_inside(ui, |ui| {
            let pane_h = (ui.available_height() - 2.0).max(40.0);
            console::output_pane(app, ui, p, selected.as_ref(), pane_h, id_salt_prefix);
        });

    if let Some(id) = pick {
        app.automation_run_sel = Some(id);
    }
    if let Some(id) = cancel {
        app.runs.request_cancel(id);
    }
    if clear {
        app.runs.clear_finished();
        let _ = app.global.history.clear_tool_runs();
        app.automation_run_sel = None;
    }
}

/// Global Quick-Launch modal for one-off argument edits before running an external tool.
pub(crate) fn quick_launch_modal(app: &mut App, ctx: &egui::Context, p: &Palette) {
    if app.quick_launch.is_none() {
        return;
    }

    let mut action: Option<ToolLaunchMode> = None;
    let mut close = false;
    let mut insert_file = false;
    let args_id = egui::Id::new("quick_launch_args_input");

    if let Some(ql) = app.quick_launch.as_mut() {
        let title = format!("Run {} — Quick-Launch", ql.tool_name);
        let dlg_w = theme::modal_width(ctx, 560.0);
        let modal = egui::Modal::new(egui::Id::new("quick_launch_modal")).show(ctx, |ui| {
            ui.set_width(dlg_w);
            ui.horizontal(|ui| {
                ui.label(bold(&title, theme::FONT_TITLE).color(p.strong));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if theme::close_button(ui, p, "Close").clicked() {
                        close = true;
                    }
                });
            });
            ui.add_space(6.0);
            // Target summary
            let target_summary = if !ql.ctx.urls.is_empty() || !ql.ctx.hosts.is_empty() {
                format!(
                    "Batch: {} URL(s), {} host(s)",
                    ql.ctx.urls.len(),
                    ql.ctx.hosts.len()
                )
            } else if !ql.ctx.url.trim().is_empty() {
                ql.ctx.url.trim().to_string()
            } else {
                "(no target URL)".to_string()
            };
            ui.horizontal_wrapped(|ui| {
                ui.label(bold("Target:", theme::FONT_CAPTION).color(p.strong));
                ui.label(
                    RichText::new(target_summary)
                        .size(theme::FONT_CAPTION)
                        .monospace()
                        .color(p.ed_text),
                );
                if !ql.ctx.selection.is_empty() {
                    ui.label(
                        RichText::new(format!("({} B selection)", ql.ctx.selection.len()))
                            .size(theme::FONT_CAPTION)
                            .color(p.badge_info),
                    );
                }
            });
            ui.add_space(6.0);

            ui.horizontal(|ui| {
                ui.label(bold("Arguments:", theme::FONT_CAPTION).color(p.strong));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if theme::compact_button(ui, p, "Insert file…", true)
                        .on_hover_text("Pick a file (e.g., wordlist) and insert its path at the cursor")
                        .clicked()
                    {
                        insert_file = true;
                    }
                });
            });
            ui.add_space(2.0);
            arguments_field_with_chips(
                ui,
                p,
                &mut ql.args,
                ArgsFieldConfig {
                    id: args_id,
                    width: (dlg_w - 16.0).max(200.0),
                    hint: "-u {url} -w /path/to/wordlist.txt",
                    chips: &PLACEHOLDERS,
                    show_insert_label: true,
                },
            );

            ui.add_space(6.0);
            ui.checkbox(&mut ql.route_via_proxy, "Route via ForgeProxy")
                .on_hover_text("Inject HTTP_PROXY, HTTPS_PROXY, SSL_CERT_FILE, and REQUESTS_CA_BUNDLE when the proxy listener is active.");

            ui.add_space(6.0);
            let preview_tool = ql.as_temp_tool(ToolLaunchMode::Console);
            let prev = preview_tool_command(&preview_tool, &ql.ctx, None);
            egui::Frame::new()
                .fill(p.deep)
                .stroke(egui::Stroke::new(1.0_f32, p.border_subtle))
                .corner_radius(p.corner)
                .inner_margin(egui::Margin::symmetric(8, 6))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(bold("Command preview", theme::FONT_CAPTION).color(p.strong));
                    let cmd_col = match prev.severity {
                        PreviewSeverity::Error => p.error,
                        PreviewSeverity::Warning | PreviewSeverity::Ok => p.ed_text,
                    };
                    ui.add(
                        egui::Label::new(
                            RichText::new(format_preview_line(&prev))
                                .size(theme::FONT_CAPTION)
                                .monospace()
                                .color(cmd_col),
                        )
                        .wrap(),
                    );
                    if let Some(ref msg) = prev.warning {
                        let col = match prev.severity {
                            PreviewSeverity::Error => Some(p.error),
                            PreviewSeverity::Warning => Some(p.warning),
                            PreviewSeverity::Ok => None,
                        };
                        if let Some(col) = col {
                            ui.add_space(2.0);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(msg).size(theme::FONT_CAPTION).color(col),
                                )
                                .wrap(),
                            );
                        }
                    }
                });

            ui.add_space(10.0);
            let can_run = prev.severity != PreviewSeverity::Error;
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if theme::action_button(ui, p, "Run", can_run, egui::vec2(64.0, theme::CONTROL_H))
                    .on_hover_text("Run in the integrated console")
                    .clicked()
                {
                    action = Some(ToolLaunchMode::Console);
                }
                ui.add_space(4.0);
                if theme::plain_button(ui, p, "Run in Terminal", can_run)
                    .on_hover_text("Launch in your native system terminal")
                    .clicked()
                {
                    action = Some(ToolLaunchMode::Terminal);
                }
                ui.add_space(4.0);
                if theme::plain_button(ui, p, "Cancel", true).clicked() {
                    close = true;
                }
            });
        });
        if modal.should_close() {
            close = true;
        }
    }

    if insert_file {
        if let Some(path) = rfd::FileDialog::new()
            .set_title("Choose a file to insert")
            .pick_file()
        {
            if let Some(ql) = app.quick_launch.as_mut() {
                let cursor = egui::TextEdit::load_state(ctx, args_id)
                    .and_then(|s| s.cursor.char_range())
                    .map(|r| (r.primary.index, r.secondary.index));
                let new_pos = insert_file_path_at_cursor(&mut ql.args, &path, cursor);
                if let Some(mut state) = egui::TextEdit::load_state(ctx, args_id) {
                    state.cursor.set_char_range(Some(egui::text::CCursorRange::one(
                        egui::text::CCursor::new(new_pos),
                    )));
                    state.store(ctx, args_id);
                }
                ctx.memory_mut(|m| m.request_focus(args_id));
            }
        }
    }

    if let Some(mode) = action {
        if let Some(ql) = app.quick_launch.take() {
            let temp_tool = ql.as_temp_tool(mode);
            crate::actions::dispatch_tool_with_context(app, &temp_tool, &ql.ctx);
        }
    } else if close {
        app.quick_launch = None;
    }
}

/// Run history table columns as `(header, min_width, spare_weight)`.
const RUN_HISTORY_COLUMNS: [(&str, f32, f32); 5] = [
    ("Status", 80.0, 0.0),
    ("Tool", 120.0, 0.35),
    ("Target", 150.0, 0.65),
    ("Duration", 72.0, 0.0),
    ("Findings", 68.0, 0.0),
];

fn run_history(
    ui: &mut Ui,
    p: &Palette,
    rows: &[crate::tooling::ToolRunMeta],
    selected: Option<u64>,
    height: f32,
    pick: &mut Option<u64>,
    id_salt_prefix: &str,
) {
    let cols: [(f32, f32); 5] = RUN_HISTORY_COLUMNS.map(|(_, min_w, weight)| (min_w, weight));
    theme::fitted_table(ui, p, (id_salt_prefix, "automation_runs"), height, &cols, |ui, w| {
        let headers: [(&str, f32); 5] = std::array::from_fn(|i| (RUN_HISTORY_COLUMNS[i].0, w[i]));
        theme::table_header(ui, p, &headers);
        if rows.is_empty() {
            egui::Frame::new().inner_margin(egui::Margin::symmetric(8, 6)).show(ui, |ui| {
                ui.label(RichText::new("Nothing has been run yet.").size(theme::FONT_CAPTION).color(p.disabled));
            });
            return;
        }
        egui::ScrollArea::vertical().id_salt((id_salt_prefix, "automation_runs_scroll")).auto_shrink([false, false]).show(ui, |ui| {
            for (k, run) in rows.iter().enumerate() {
                let open = selected == Some(run.id);
                let fg = if open { p.selection_text } else { p.text };
                let muted = if open { p.selection_text } else { p.disabled };
                let (row, cells) = theme::table_row_cells(ui, p, (id_salt_prefix, "run_row", run.id), w, theme::ROW_HEIGHT, open, k % 2 == 1, None);
                theme::cell_text(ui, cells[0], &run.status_text(), if open { p.selection_text } else { run_status_colour(run.status, p) });
                theme::cell_text(ui, cells[1], &run.label, fg);
                theme::cell_text(ui, cells[2], &run.target_url, muted);
                theme::cell_text_right(ui, cells[3], &run.elapsed_text(), muted);
                theme::cell_text_right(ui, cells[4], &run.imported_count.to_string(), muted);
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
    app.global.tab = Tab::Automation;
    app.global.show_settings = false;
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
