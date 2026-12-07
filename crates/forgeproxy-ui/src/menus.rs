//! The shell's menus: only items that do something in this app.
//!
//! There is no longer a strip of menu titles across the window. The workstation shell has one
//! command bar, so every menu is reached through the `...` overflow on it ([`overflow`]) or,
//! for the project, through the chip that names the open project ([`project_items`]).
//!
//! Both are single-level popups opened by a click (see [`theme::bar_popup`]): the overflow's
//! groups are flat sections under a caption, never submenus that open on hover. Nothing here
//! repeats a control the command bar already shows -- Settings, the browser, the project and
//! the command palette each have their own place on the bar.
//!
//! The overflow holds global workspace actions only. What belongs to one tool lives in that
//! tool, and what the rail or the status bar already offers (collapsing the rail, the Event
//! log) is not offered twice.

use crate::state::{App, Tab};
use crate::theme::{self, ThemeMode};
use eframe::egui;
use egui::Ui;

/// An item has done what it was chosen for: close the popup it was chosen from.
fn close(ui: &Ui) {
    theme::close_bar_popup(ui);
}

/// Everything the shell's `...` overflow holds, as flat sections, one level deep: View, Help
/// and Session.
pub fn overflow(app: &mut App, ui: &mut Ui) {
    let look = if ui.visuals().dark_mode { ThemeMode::DarkWorkstation } else { ThemeMode::LightWorkstation };
    let p = &theme::palette(look);
    theme::menu_section(ui, p, "View", true);
    view_items(app, ui);
    theme::menu_section(ui, p, "Help", false);
    help_items(app, ui, p);
    theme::menu_section(ui, p, "Session", false);
    if theme::menu_item(ui, p, "Exit", None).clicked() {
        close(ui);
        ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
    }
}

/// The Project menu: what the chip naming the open project opens.
pub fn project_items(app: &mut App, ui: &mut Ui) {
    let look = if ui.visuals().dark_mode { ThemeMode::DarkWorkstation } else { ThemeMode::LightWorkstation };
    let p = &theme::palette(look);
    let save_sc = crate::hotkeys::label_for(&app.settings.hotkeys, crate::hotkeys::Action::SaveProject);
    use crate::ui_core::{load_config_native, open_project_native, save_project, save_project_as_native};
    if theme::menu_item(ui, p, "New project...", None).clicked() {
        close(ui);
        app.show_new_project_dialog = true;
    }
    if theme::menu_item(ui, p, "Open project...", None).clicked() {
        close(ui);
        open_project_native(app);
    }
    if theme::menu_item(ui, p, "Save project", save_sc.as_deref()).clicked() {
        close(ui);
        save_project(app);
    }
    if theme::menu_item(ui, p, "Save project as...", None).clicked() {
        close(ui);
        save_project_as_native(app);
    }
    if theme::menu_item(ui, p, "Load configuration file...", None).clicked() {
        close(ui);
        load_config_native(app);
    }
    ui.separator();
    if theme::menu_item(ui, p, "Scope", None).clicked() {
        app.tab = Tab::Target;
        app.target_sub = 1;
        close(ui);
    }
}

/// The View menu. The twelve tools are not listed: the rail shows every one of them, and the
/// command palette finds them by name.
pub fn view_items(app: &mut App, ui: &mut Ui) {
    let look = if ui.visuals().dark_mode { ThemeMode::DarkWorkstation } else { ThemeMode::LightWorkstation };
    let p = &theme::palette(look);
    let chord = crate::hotkeys::label_for(&app.settings.hotkeys, crate::hotkeys::Action::ToggleInspector)
        .unwrap_or_else(|| crate::hotkeys::command_chord("Shift+N"));
    let label = format!("Inspector panel   {chord}");
    ui.checkbox(&mut app.inspector.show_inspector, label)
        .on_hover_text("The request/response Inspector in Repeater, Intercept and HTTP history");
    let current = app.eff().theme;
    let other = if current == ThemeMode::DarkWorkstation { "Light theme" } else { "Dark theme" };
    if theme::menu_item(ui, p, other, None).clicked() {
        app.set_theme(if current == ThemeMode::DarkWorkstation { ThemeMode::LightWorkstation } else { ThemeMode::DarkWorkstation });
        theme::apply_theme(ui.ctx(), app.eff().theme);
        close(ui);
    }
}

pub fn help_items(app: &mut App, ui: &mut Ui, p: &theme::Palette) {
    let docs_sc = crate::hotkeys::label_for(&app.settings.hotkeys, crate::hotkeys::Action::OpenDocs);
    if theme::menu_item(ui, p, "Documentation", docs_sc.as_deref()).clicked() {
        crate::actions::open_docs(app);
        close(ui);
    }
    let settings_sc = crate::hotkeys::label_for(&app.settings.hotkeys, crate::hotkeys::Action::OpenSettings);
    if theme::menu_item(ui, p, "Keyboard shortcuts", settings_sc.as_deref()).clicked() {
        app.show_settings = true;
        app.settings_page = crate::state::SettingsPage::Hotkeys;
        close(ui);
    }
    ui.add_space(2.0);
    ui.label(egui::RichText::new(about_line()).size(theme::FONT_CAPTION).color(p.disabled));
}

/// "About ForgeProxy v1.0.0": the name and version this binary was built as.
pub fn about_line() -> String {
    format!("About ForgeProxy v{}", env!("CARGO_PKG_VERSION"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_about_line_names_this_build() {
        assert_eq!(super::about_line(), format!("About ForgeProxy v{}", env!("CARGO_PKG_VERSION")));
    }
}
