//! Keyboard shortcuts: the actions the app binds keys to, the keys each one is bound to, and
//! the dispatch that runs them.
//!
//! One table, [`ACTIONS`], is the single source for all three. Settings draws the table, the
//! dispatch walks it, and a binding the user has changed is read from
//! [`crate::state::UserSettings::hotkeys`] by the action's id. There is no second list to
//! drift out of step with this one.

use crate::actions::{self, SendTo};
use crate::state::{App, Tab};
use crate::ui_proxy;
use eframe::egui;
use egui::{Key, KeyboardShortcut, Modifiers};

/// Something a key can be bound to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Action {
    SendToRepeater,
    SendToIntruder,
    SendToOrganizer,
    SendRequest,
    ToggleIntercept,
    ForwardHeld,
    DropHeld,
    CommandPalette,
    NextTab,
    PreviousTab,
    ToggleInspector,
    FindInMessage,
    SaveProject,
    OpenSettings,
    OpenDocs,
    ToggleRail,
    ToggleDrawer,
    GoTo(Tab),
}

/// A key and the modifiers held with it.
///
/// Kept as its own type rather than egui's shortcut so it can be written to and read back
/// from a settings file as a phrase a person can edit, like `Ctrl+Shift+R`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Binding {
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
    pub key: Key,
}

/// The command modifier as this platform names it: `Cmd` on macOS, `Ctrl` elsewhere.
pub const COMMAND_KEY: &str = if cfg!(target_os = "macos") { "Cmd" } else { "Ctrl" };

/// A chord on the command modifier as shown to the user, as "Ctrl+K" or, on macOS, "Cmd+K".
/// `rest` is what follows the modifier ("K", "Shift+N").
pub fn command_chord(rest: &str) -> String {
    format!("{COMMAND_KEY}+{rest}")
}

impl Binding {
    pub const fn plain(key: Key) -> Self {
        Binding { ctrl: false, alt: false, shift: false, key }
    }

    pub const fn ctrl(key: Key) -> Self {
        Binding { ctrl: true, alt: false, shift: false, key }
    }

    pub const fn ctrl_shift(key: Key) -> Self {
        Binding { ctrl: true, alt: false, shift: true, key }
    }

    /// `Ctrl+Shift+R`: how the binding is written to the settings file (portable across OSes).
    pub fn label(&self) -> String {
        let mut out = String::new();
        for (on, name) in [(self.ctrl, "Ctrl"), (self.alt, "Alt"), (self.shift, "Shift")] {
            if on {
                out.push_str(name);
                out.push('+');
            }
        }
        out.push_str(self.key.name());
        out
    }

    /// How the binding is shown to the user (`Cmd+...` on macOS, `Ctrl+...` elsewhere).
    pub fn display_label(&self) -> String {
        let mut out = String::new();
        for (on, name) in [(self.ctrl, COMMAND_KEY), (self.alt, "Alt"), (self.shift, "Shift")] {
            if on {
                out.push_str(name);
                out.push('+');
            }
        }
        out.push_str(self.key.name());
        out
    }

    /// Read a binding back from its phrase. `None` for anything that is not one, so a
    /// hand-edited settings file cannot stop the app starting.
    pub fn parse(text: &str) -> Option<Self> {
        let mut out = Binding { ctrl: false, alt: false, shift: false, key: Key::Space };
        let mut key = None;
        for part in text.split('+').map(str::trim).filter(|s| !s.is_empty()) {
            match part.to_ascii_lowercase().as_str() {
                "ctrl" | "control" | "cmd" | "command" => out.ctrl = true,
                "alt" | "option" => out.alt = true,
                "shift" => out.shift = true,
                _ => {
                    // the key itself, and only one of them
                    if key.is_some() {
                        return None;
                    }
                    key = key_from_name(part);
                    key?;
                }
            }
        }
        out.key = key?;
        Some(out)
    }

    /// What egui matches a key press against.
    pub fn shortcut(&self) -> KeyboardShortcut {
        let mut m = Modifiers::NONE;
        if self.ctrl {
            // the platform's own command modifier: Ctrl on Windows and Linux, Cmd on macOS
            m |= Modifiers::COMMAND;
        }
        if self.alt {
            m |= Modifiers::ALT;
        }
        if self.shift {
            m |= Modifiers::SHIFT;
        }
        KeyboardShortcut::new(m, self.key)
    }

    /// Why this binding cannot be used, or `None` when it can.
    ///
    /// Two things are turned down. A binding with no command or alt modifier would swallow
    /// ordinary typing, and the handful of combinations every text box needs -- copy, cut,
    /// paste, undo, redo, select-all -- belong to the text box, whatever the app would rather
    /// do with them.
    pub fn refusal(&self) -> Option<&'static str> {
        let is_function_key = matches!(
            self.key,
            Key::F1
                | Key::F2
                | Key::F3
                | Key::F4
                | Key::F5
                | Key::F6
                | Key::F7
                | Key::F8
                | Key::F9
                | Key::F10
                | Key::F11
                | Key::F12
                | Key::F13
                | Key::F14
                | Key::F15
                | Key::F16
                | Key::F17
                | Key::F18
                | Key::F19
                | Key::F20
        );
        if !self.ctrl && !self.alt && !is_function_key {
            return Some("Needs Ctrl or Alt: a key on its own would be caught instead of typed.");
        }
        let editing = matches!(self.key, Key::C | Key::X | Key::V | Key::Z | Key::Y | Key::A);
        if self.ctrl && !self.shift && !self.alt && editing {
            return Some("Belongs to the text boxes: copy, cut, paste, undo, redo and select-all.");
        }
        if matches!(self.key, Key::Backspace | Key::Delete | Key::Enter | Key::Escape | Key::Tab) {
            return Some("Belongs to the text boxes and the dialogs.");
        }
        None
    }
}

/// A key by name, spelled as the label writes it or as a person would type it by hand:
/// `Space`, `space`, `BACKSPACE`. Names with a capital inside them, such as `ArrowLeft`, are
/// matched as written.
fn key_from_name(name: &str) -> Option<Key> {
    if let Some(k) = Key::from_name(name) {
        return Some(k);
    }
    let mut chars = name.chars();
    let titled: String = match chars.next() {
        Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str().to_ascii_lowercase()),
        None => return None,
    };
    Key::from_name(&titled)
}

/// An action, how it is named, and the keys it carries unless the user says otherwise.
pub struct ActionInfo {
    pub action: Action,
    /// The name this action is saved under. Never shown, and never changed once in use: a
    /// settings file written by an older build is read by it.
    pub id: &'static str,
    pub label: &'static str,
    pub default: Binding,
}

const fn info(action: Action, id: &'static str, label: &'static str, default: Binding) -> ActionInfo {
    ActionInfo { action, id, label, default }
}

/// Every action, in the order Settings lists them.
pub const ACTIONS: &[ActionInfo] = &[
    info(Action::SendToRepeater, "send_to_repeater", "Send to Repeater", Binding::ctrl(Key::R)),
    info(Action::SendToIntruder, "send_to_intruder", "Send to Intruder", Binding::ctrl(Key::I)),
    info(Action::SendToOrganizer, "send_to_organizer", "Send to Organizer", Binding::ctrl(Key::O)),
    info(Action::SendRequest, "send_request", "Send request (Repeater)", Binding::ctrl(Key::Space)),
    info(Action::ToggleIntercept, "toggle_intercept", "Toggle Proxy interception", Binding::ctrl(Key::T)),
    info(Action::ForwardHeld, "forward_held", "Forward intercepted message", Binding::ctrl(Key::F)),
    info(Action::DropHeld, "drop_held", "Drop intercepted message", Binding::ctrl(Key::D)),
    info(Action::CommandPalette, "command_palette", "Open command palette", Binding::ctrl(Key::K)),
    info(Action::ToggleInspector, "toggle_inspector", "Toggle Inspector panel", Binding::ctrl_shift(Key::N)),
    info(Action::FindInMessage, "find_in_message", "Find in message", Binding::ctrl_shift(Key::F)),
    info(Action::SaveProject, "save_project", "Save project", Binding::ctrl(Key::S)),
    info(Action::OpenSettings, "open_settings", "Open Settings", Binding::ctrl(Key::Comma)),
    info(Action::OpenDocs, "open_docs", "Open documentation", Binding::plain(Key::F1)),
    info(Action::ToggleRail, "toggle_rail", "Toggle navigation rail", Binding::ctrl(Key::B)),
    info(Action::ToggleDrawer, "toggle_drawer", "Toggle bottom drawer", Binding::ctrl(Key::J)),
    info(Action::NextTab, "next_tab", "Go to next tab", Binding::ctrl(Key::Equals)),
    info(Action::PreviousTab, "previous_tab", "Go to previous tab", Binding::ctrl(Key::Minus)),
    info(Action::GoTo(Tab::Dashboard), "go_dashboard", "Switch to Dashboard", Binding::ctrl_shift(Key::D)),
    info(Action::GoTo(Tab::Target), "go_target", "Switch to Target", Binding::ctrl_shift(Key::T)),
    info(Action::GoTo(Tab::Proxy), "go_proxy", "Switch to Proxy", Binding::ctrl_shift(Key::P)),
    info(Action::GoTo(Tab::Intruder), "go_intruder", "Switch to Intruder", Binding::ctrl_shift(Key::I)),
    info(Action::GoTo(Tab::Repeater), "go_repeater", "Switch to Repeater", Binding::ctrl_shift(Key::R)),
    info(Action::GoTo(Tab::Interactor), "go_interactor", "Switch to Interactor", Binding::ctrl_shift(Key::C)),
    info(Action::GoTo(Tab::Sequencer), "go_sequencer", "Switch to Sequencer", Binding::ctrl_shift(Key::S)),
    info(Action::GoTo(Tab::Decoder), "go_decoder", "Switch to Decoder", Binding::ctrl_shift(Key::E)),
    info(Action::GoTo(Tab::Comparer), "go_comparer", "Switch to Comparer", Binding::ctrl_shift(Key::M)),
    info(Action::GoTo(Tab::Organizer), "go_organizer", "Switch to Organizer", Binding::ctrl_shift(Key::O)),
    info(Action::GoTo(Tab::Automation), "go_automation", "Switch to Automation", Binding::ctrl_shift(Key::A)),
];

/// The binding in force for every action: its default, unless the settings hold an override
/// that reads back as a usable binding.
///
/// An override naming an action this build does not have, or a phrase that is not a binding,
/// is passed over and the default stands. A settings file is hand-editable, and one bad line
/// in it must cost at most the one shortcut.
pub fn bindings(overrides: &std::collections::BTreeMap<String, String>) -> Vec<(&'static ActionInfo, Binding)> {
    ACTIONS
        .iter()
        .map(|a| {
            let chosen = overrides
                .get(a.id)
                .and_then(|text| Binding::parse(text))
                .filter(|b| b.refusal().is_none());
            (a, chosen.unwrap_or(a.default))
        })
        .collect()
}

/// The actions whose bindings are the same key as another's. Both sides of a clash are
/// named, so the table can mark each of them.
pub fn clashes(overrides: &std::collections::BTreeMap<String, String>) -> Vec<&'static str> {
    let all = bindings(overrides);
    let mut out = Vec::new();
    for (a, binding) in &all {
        if all.iter().any(|(b, other)| b.id != a.id && other == binding) {
            out.push(a.id);
        }
    }
    out
}

/// The display label (`Cmd+...` on macOS, `Ctrl+...` elsewhere) currently bound to `action`,
/// honoring any valid user override in `overrides`.
pub fn label_for(overrides: &std::collections::BTreeMap<String, String>, action: Action) -> Option<String> {
    bindings(overrides)
        .into_iter()
        .find(|(info, _)| info.action == action)
        .map(|(_, b)| b.display_label())
}

fn selected(app: &App) -> Option<std::sync::Arc<crate::http::HttpEntry>> {
    let id = match app.global.tab {
        Tab::Target => app.target_selected_history_id?,
        Tab::Proxy if app.proxy_sub == 1 => app.history_sel?,
        _ => return None,
    };
    app.global.history.load(id)
}

pub fn handle(app: &mut App, ctx: &egui::Context) {
    // the shortcut editor is waiting for keys: they are being offered as a binding, not
    // pressed to do something, and consuming them here would make a shortcut that is already
    // in use impossible to move
    if app.global.hotkey_capturing.is_some() {
        return;
    }
    // Do not fire workspace shortcuts behind any blocking modal or overlay rail.
    // While the command palette is open (with no blocking modal on top), only its own toggle
    // shortcut is honoured; while Settings is open, only OpenSettings (Ctrl/Cmd+,) is honoured.
    if app.has_blocking_modal() {
        return;
    }
    let modal_or_overlay = app.has_modal_or_overlay();
    let fired: Vec<Action> = bindings(&app.global.settings.hotkeys)
        .into_iter()
        .filter(|(a, _)| {
            if !modal_or_overlay {
                true
            } else if app.global.show_palette {
                a.action == Action::CommandPalette
            } else if app.global.show_settings {
                a.action == Action::OpenSettings
            } else {
                false
            }
        })
        .filter(|(_, b)| ctx.input_mut(|i| i.consume_shortcut(&b.shortcut())))
        .map(|(a, _)| a.action)
        .collect();
    for action in fired {
        perform(app, action);
    }
}

/// Carry out one action.
///
/// Public because the shell's navigation rail, the View menu and the command palette all
/// switch tools by asking for the same action a shortcut would, rather than each assigning
/// `app.global.tab` for itself. There is one dispatch, and this is it.
pub fn perform(app: &mut App, action: Action) {
    match action {
        Action::GoTo(tab) => app.global.tab = tab,
        Action::SendToRepeater => send_somewhere(app, SendTo::Repeater),
        Action::SendToIntruder => send_somewhere(app, SendTo::Intruder),
        Action::SendToOrganizer => send_somewhere(app, SendTo::Organizer),
        Action::ToggleIntercept => ui_proxy::toggle_intercept(app),
        Action::ForwardHeld => {
            let has_held = app.global.tab == Tab::Proxy
                && app.proxy_sub == 0
                && !app.global.proxy.held.lock().unwrap_or_else(|e| e.into_inner()).is_empty();
            if has_held {
                ui_proxy::forward(app);
            } else {
                app.global.find_in_message = true;
            }
        }
        Action::DropHeld => {
            if app.global.tab == Tab::Proxy && app.proxy_sub == 0 {
                ui_proxy::drop_held(app);
            }
        }
        Action::ToggleInspector => app.global.inspector.show_inspector = !app.global.inspector.show_inspector,
        // the pane is found by the window, which this has no hold of: see `App::update`
        Action::FindInMessage => app.global.find_in_message = true,
        Action::SaveProject => crate::ui_core::save_project(app),
        Action::OpenSettings => app.global.show_settings = !app.global.show_settings,
        Action::OpenDocs => actions::open_docs(app),
        Action::ToggleRail => app.global.rail_collapsed = !app.global.rail_collapsed,
        Action::ToggleDrawer => {
            app.global.drawer = if app.global.drawer.is_some() {
                None
            } else {
                Some(crate::state::DrawerTab::EventLog)
            };
        }
        Action::CommandPalette => {
            app.global.show_palette = !app.global.show_palette;
            app.global.palette_query.clear();
        }
        Action::SendRequest => {
            if app.global.tab == Tab::Repeater {
                if app.rep_ws_mode {
                    if actions::ws_replay_can_send(app) {
                        actions::ws_replay_send_draft(app);
                    }
                } else if app.rep().can_send() {
                    actions::send_repeater(app);
                }
            }
        }
        Action::NextTab | Action::PreviousTab => {
            let idx = Tab::ALL.iter().position(|t| *t == app.global.tab).unwrap_or(0);
            let step = if action == Action::NextTab { 1 } else { Tab::ALL.len() - 1 };
            app.global.tab = Tab::ALL[(idx + step) % Tab::ALL.len()];
        }
    }
}

/// Whether the current tab has a message that `SendTo*` hotkeys / palette commands can act on.
pub fn has_sendable_message(app: &App) -> bool {
    if app.global.tab == Tab::Repeater {
        return !app.rep().request.trim().is_empty();
    }
    if app.global.tab == Tab::Proxy && app.proxy_sub == 0 {
        return !app.global.proxy.held.lock().unwrap_or_else(|e| e.into_inner()).is_empty();
    }
    if app.global.tab == Tab::Organizer {
        return app.org_sel.is_some_and(|id| app.organizer.iter().any(|it| it.id == id));
    }
    selected(app).is_some()
}

/// Hand whatever the current tab counts as "the message" to another tool: the Repeater tab's
/// own request, the request Intercept is holding, or the selected row of a traffic table.
fn send_somewhere(app: &mut App, to: SendTo) {
    let dest = match to {
        SendTo::Repeater => "Repeater",
        SendTo::Intruder => "Intruder",
        SendTo::Organizer => "Organizer",
        _ => return,
    };
    if app.global.tab == Tab::Repeater {
        let tab = app.rep().clone();
        if tab.request.trim().is_empty() {
            return;
        }
        match to {
            SendTo::Repeater => actions::send_to_repeater(app, &tab.method, &tab.url, &tab.request),
            SendTo::Intruder => actions::send_to_intruder(app, &tab.url, &tab.request),
            SendTo::Organizer => actions::send_to_organizer(app, &tab.url, &tab.request, tab.response.as_deref().unwrap_or("")),
            _ => {}
        }
        app.toast(crate::theme::NoticeKind::Info, format!("Sent to {dest}"));
        return;
    }
    if app.global.tab == Tab::Proxy && app.proxy_sub == 0 {
        let held_req = app.global.proxy.held.lock().unwrap_or_else(|e| e.into_inner()).first().map(|h| (h.id, h.url.clone(), h.raw.clone()));
        if let Some((id, url, raw)) = held_req {
            let req = if app.held_loaded == Some(id) && !app.held_edit.trim().is_empty() {
                app.held_edit.clone()
            } else {
                raw
            };
            let method = actions::request_method(&req).unwrap_or_else(|| "GET".to_string());
            match to {
                SendTo::Repeater => actions::send_to_repeater(app, &method, &url, &req),
                SendTo::Intruder => actions::send_to_intruder(app, &url, &req),
                SendTo::Organizer => actions::send_to_organizer(app, &url, &req, ""),
                _ => {}
            }
            app.toast(crate::theme::NoticeKind::Info, format!("Sent to {dest}"));
            return;
        }
    }
    if app.global.tab == Tab::Organizer {
        if let Some(it) = app.org_sel.and_then(|id| app.organizer.iter().find(|it| it.id == id)).cloned() {
            let url = actions::org_item_url(&it);
            let req = actions::org_item_request(&it);
            match to {
                SendTo::Repeater => actions::send_to_repeater(app, &it.method, &url, &req),
                SendTo::Intruder => actions::send_to_intruder(app, &url, &req),
                SendTo::Organizer => actions::send_to_organizer(app, &url, &req, &it.response),
                _ => {}
            }
            app.toast(crate::theme::NoticeKind::Info, format!("Sent to {dest}"));
        }
        return;
    }
    if let Some(e) = selected(app) {
        actions::send_to(app, &e, to);
        app.toast(crate::theme::NoticeKind::Info, format!("Sent to {dest}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::assert_table;
    use std::collections::BTreeMap;

    /// A binding writes itself as a phrase and reads back as itself, which is what lets the
    /// settings file be edited by hand.
    #[test]
    fn a_binding_survives_being_written_and_read_matrix() {
        let cases: [(&str, Binding); 5] = [
            ("Ctrl+R", Binding::ctrl(Key::R)),
            ("Ctrl+Shift+R", Binding::ctrl_shift(Key::R)),
            ("Ctrl+Space", Binding::ctrl(Key::Space)),
            ("Ctrl+Equals", Binding::ctrl(Key::Equals)),
            ("Ctrl+Alt+Shift+F", Binding { ctrl: true, alt: true, shift: true, key: Key::F }),
        ];
        assert_table!(cases, |idx, (phrase, binding)| {
            assert_eq!(binding.label(), phrase, "case #{idx}: written");
            assert_eq!(Binding::parse(phrase), Some(binding), "case #{idx}: read back");
            // and the phrase a person is likely to type by hand
            assert_eq!(Binding::parse(&phrase.to_lowercase()), Some(binding), "case #{idx}: lower case");
        });
    }

    /// Anything that is not a binding is turned down rather than guessed at.
    #[test]
    fn what_is_not_a_binding_is_refused_matrix() {
        let bad = ["", "Ctrl", "Ctrl+", "Ctrl+Nonsense", "Ctrl+R+T", "Shift", "++", "Ctrl Shift R"];
        assert_table!(bad, |idx, text| {
            assert_eq!(Binding::parse(text), None, "case #{idx}: {text:?} is not a binding");
        });
    }

    /// The combinations that belong to the text boxes, and keys with no modifier at all, are
    /// refused with a reason.
    #[test]
    fn bindings_that_would_break_typing_are_refused_matrix() {
        let refused: [Binding; 10] = [
            Binding { ctrl: false, alt: false, shift: false, key: Key::R },
            Binding { ctrl: false, alt: false, shift: true, key: Key::R },
            Binding::ctrl(Key::C),
            Binding::ctrl(Key::X),
            Binding::ctrl(Key::V),
            Binding::ctrl(Key::Z),
            Binding::ctrl(Key::Y),
            Binding::ctrl(Key::A),
            Binding::ctrl(Key::Backspace),
            Binding::ctrl(Key::Enter),
        ];
        assert_table!(refused, |idx, binding| {
            assert!(binding.refusal().is_some(), "case #{idx}: {} should be refused", binding.label());
        });

        // the same letters are free again once Shift is held: the text box only owns the plain ones
        for key in [Key::C, Key::X, Key::V, Key::Z, Key::A] {
            let with_shift = Binding::ctrl_shift(key);
            assert!(with_shift.refusal().is_none(), "{} is the app's to bind", with_shift.label());
        }
    }

    /// Every action ships with a usable binding, no two of them collide, and every tab can be
    /// reached by one.
    #[test]
    fn the_default_bindings_are_usable_and_distinct() {
        for a in ACTIONS {
            assert!(a.default.refusal().is_none(), "{} ships with {}, which is refused", a.id, a.default.label());
        }
        for a in ACTIONS {
            let same: Vec<&str> = ACTIONS.iter().filter(|b| b.id != a.id && b.default == a.default).map(|b| b.id).collect();
            assert!(same.is_empty(), "{} shares {} with {same:?}", a.id, a.default.label());
        }
        assert!(clashes(&BTreeMap::new()).is_empty(), "the defaults do not clash with each other");

        // every tab is reachable, including the four that had no shortcut before
        for tab in Tab::ALL {
            assert!(
                ACTIONS.iter().any(|a| a.action == Action::GoTo(tab)),
                "{} has no shortcut",
                tab.label()
            );
        }
        // and every id is written once
        for a in ACTIONS {
            assert_eq!(ACTIONS.iter().filter(|b| b.id == a.id).count(), 1, "{} is listed twice", a.id);
        }
    }

    /// An override is honoured; one that cannot be used, or names something this build does
    /// not have, is passed over and the default stands. One bad line costs one shortcut.
    #[test]
    fn overrides_are_honoured_and_bad_ones_are_passed_over_matrix() {
        struct Case {
            name: &'static str,
            id: &'static str,
            phrase: &'static str,
            want: Option<Binding>,
        }
        let cases = [
            Case { name: "a usable override", id: "send_to_repeater", phrase: "Ctrl+Alt+R", want: Some(Binding { ctrl: true, alt: true, shift: false, key: Key::R }) },
            Case { name: "a phrase that is not a binding", id: "send_to_repeater", phrase: "Ctrl+Nonsense", want: None },
            Case { name: "one that belongs to the text boxes", id: "send_to_repeater", phrase: "Ctrl+C", want: None },
            Case { name: "one with no modifier", id: "send_to_repeater", phrase: "R", want: None },
            Case { name: "an action this build does not have", id: "go_somewhere_removed", phrase: "Ctrl+Alt+Q", want: None },
        ];
        assert_table!(cases, |idx, case| {
            let mut overrides = BTreeMap::new();
            overrides.insert(case.id.to_string(), case.phrase.to_string());
            let all = bindings(&overrides);
            // nothing is ever lost: every action still has a binding
            assert_eq!(all.len(), ACTIONS.len(), "case #{idx} ({})", case.name);
            let repeater = all.iter().find(|(a, _)| a.id == "send_to_repeater").expect("the action");
            let expected = case.want.unwrap_or(Binding::ctrl(Key::R));
            assert_eq!(repeater.1, expected, "case #{idx} ({})", case.name);
        });
    }

    /// Two actions given the same keys are both reported, so the table can mark each of them
    /// rather than leaving the user to guess which one wins.
    #[test]
    fn both_sides_of_a_clash_are_reported() {
        let mut overrides = BTreeMap::new();
        // the Repeater's send-to put onto the keys that forward a held message
        overrides.insert("send_to_repeater".to_string(), "Ctrl+F".to_string());
        let clashing = clashes(&overrides);
        assert!(clashing.contains(&"send_to_repeater"), "the one that moved: {clashing:?}");
        assert!(clashing.contains(&"forward_held"), "and the one it landed on: {clashing:?}");
        assert_eq!(clashing.len(), 2, "and nothing else: {clashing:?}");
    }

    /// Modifiers tell bindings apart: the keys that drop a held message and the keys that
    /// switch to the Dashboard share a letter and must not be read as the same shortcut.
    #[test]
    fn a_shift_makes_a_different_shortcut() {
        let plain = Binding::ctrl(Key::D);
        let shifted = Binding::ctrl_shift(Key::D);
        assert_ne!(plain, shifted);
        assert_ne!(plain.label(), shifted.label());
        assert!(clashes(&BTreeMap::new()).is_empty(), "both ship by default and do not clash");
    }

    /// The command chord is named the way this platform names its command key.
    #[test]
    fn the_command_chord_follows_the_platform() {
        let want = if cfg!(target_os = "macos") { "Cmd+K" } else { "Ctrl+K" };
        assert_eq!(command_chord("K"), want);
        assert_eq!(command_chord("Shift+N"), format!("{COMMAND_KEY}+Shift+N"));
        // and a label written either way reads back as the same binding
        assert_eq!(Binding::parse(&command_chord("K")), Some(Binding::ctrl(Key::K)));
    }

    #[test]
    fn f1_opens_docs_by_default() {
        let docs = ACTIONS.iter().find(|a| a.action == Action::OpenDocs).expect("OpenDocs in ACTIONS");
        assert_eq!(docs.id, "open_docs");
        assert_eq!(docs.default, Binding::plain(Key::F1));
        assert!(!docs.default.ctrl && !docs.default.alt && !docs.default.shift);
        assert!(docs.default.refusal().is_none(), "F1 must be accepted without modifiers");
        let f1_count = ACTIONS.iter().filter(|a| a.default.key == Key::F1).count();
        assert_eq!(f1_count, 1, "no other default action should use F1");
    }

    #[test]
    fn every_default_shortcut_is_documented() {
        let html = forgeproxy_manual::page("shortcuts").expect("manual should contain shortcuts.html");
        for info in ACTIONS {
            let label = info.default.label();
            assert!(
                html.contains(&label),
                "shortcuts.html is missing default binding {label} (for {})",
                info.label
            );
            assert!(
                html.contains(info.label),
                "shortcuts.html is missing action label {:?}",
                info.label
            );
        }
    }

    #[test]
    fn hotkeys_blocked_behind_quick_launch_manual_finding_and_rail_overlay() {
        let ctx = egui::Context::default();
        let mut app = crate::test_utils::MockAppBuilder::new().with_tab(Tab::Dashboard).build();
        let press_proxy = || egui::RawInput {
            events: vec![egui::Event::Key {
                key: Key::P,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: Modifiers::COMMAND | Modifiers::SHIFT,
            }],
            ..Default::default()
        };

        // Quick-Launch open: shortcut must not switch tabs.
        let dummy_tool = crate::tooling::ExternalTool {
            name: "echo".into(),
            command: "echo".into(),
            ..Default::default()
        };
        app.quick_launch = Some(crate::ui_automation::QuickLaunchState::from_tool(
            0,
            &dummy_tool,
            crate::tooling::ToolContext::default(),
        ));
        let _ = ctx.run(press_proxy(), |ctx| handle(&mut app, ctx));
        assert_eq!(app.global.tab, Tab::Dashboard, "Quick-Launch must block global shortcuts");
        app.quick_launch = None;

        // Rail overlay open: shortcut must not switch tabs.
        app.global.rail_overlay = true;
        let _ = ctx.run(press_proxy(), |ctx| handle(&mut app, ctx));
        assert_eq!(app.global.tab, Tab::Dashboard, "Rail overlay must block global shortcuts");
        app.global.rail_overlay = false;

        // Manual finding modal open: shortcut must not switch tabs.
        app.manual_finding = Some(crate::state::ManualFindingDraft::blank());
        let _ = ctx.run(press_proxy(), |ctx| handle(&mut app, ctx));
        assert_eq!(app.global.tab, Tab::Dashboard, "Manual finding modal must block global shortcuts");
        app.manual_finding = None;

        // With no modal open, shortcut fires normally.
        let _ = ctx.run(press_proxy(), |ctx| handle(&mut app, ctx));
        assert_eq!(app.global.tab, Tab::Proxy);
    }

    #[test]
    fn send_request_hotkey_does_not_fire_hidden_http_repeater_in_ws_mode() {
        let mut app = crate::test_utils::MockAppBuilder::new().with_tab(Tab::Repeater).build();
        app.rep_mut().url = "http://127.0.0.1:1/test".into();
        app.rep_mut().request = "GET /test HTTP/1.1\nHost: 127.0.0.1:1\n\n".into();
        app.rep_ws_mode = true;
        app.ws_rep_connected = false;
        app.ws_rep_draft = "ping".into();

        perform(&mut app, Action::SendRequest);
        assert!(
            !app.rep().waiting,
            "Ctrl+Space in WebSocket Replay mode must not fire the hidden HTTP Repeater tab"
        );
    }

    #[test]
    fn drop_held_and_sendto_ignore_hidden_proxy_state_on_other_tabs() {
        let mut app = crate::test_utils::MockAppBuilder::new().with_tab(Tab::Dashboard).build();
        let (tx, rx) = std::sync::mpsc::channel();
        app.global.proxy.held.lock().unwrap().push(crate::proxy::Held {
            id: 42,
            kind: crate::proxy::HeldKind::Request,
            note: String::new(),
            url: "https://example.com/held".into(),
            raw: "GET /held HTTP/1.1\r\nHost: example.com\r\n\r\n".into(),
            reply: tx,
        });
        app.global.history.push(crate::http::HttpEntry {
            row: crate::http::EntryRow {
                id: 1,
                tool: "Proxy".into(),
                method: "GET".into(),
                url: "https://example.com/hist".into(),
                host: "example.com".into(),
                path: "/hist".into(),
                status: "200 OK".into(),
                ..Default::default()
            },
            request: Default::default(),
            response: Default::default(),
        });
        app.history_sel = Some(1);

        // Off Proxy > Intercept, DropHeld must do nothing.
        perform(&mut app, Action::DropHeld);
        assert!(rx.try_recv().is_err(), "DropHeld must not drop a held request from Dashboard");
        assert_eq!(app.global.proxy.held.lock().unwrap().len(), 1);

        // Off Proxy > HTTP history / Target / Repeater / Organizer, SendTo must not read stale history_sel.
        assert!(!has_sendable_message(&app));
        let tabs_before = app.repeater_tabs.len();
        perform(&mut app, Action::SendToRepeater);
        assert_eq!(app.repeater_tabs.len(), tabs_before, "SendToRepeater must ignore stale history_sel on Dashboard");
    }

    #[test]
    fn reauth_prompt_and_interactor_self_host_block_global_hotkeys() {
        let mut app = crate::test_utils::MockAppBuilder::new().with_tab(Tab::Dashboard).build();
        app.project.reauth_prompt = Some(crate::state::ReauthPrompt {
            reason: "expired".into(),
            scan_task_id: None,
            intruder_attack_id: None,
        });
        assert!(app.has_blocking_modal());
        app.project.reauth_prompt = None;

        app.project.show_interactor_self_host = true;
        assert!(app.has_blocking_modal());
    }
}
