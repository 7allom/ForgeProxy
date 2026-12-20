//! Command palette (Ctrl+K, or the ">_" icon): a drop-down under the tab row with a search
//! field and one row per command: icon, title, shortcut, category. With an empty query it
//! lists the action commands sorted by category; navigation ("Switch tab") and settings
//! deep links appear once you type. Up/Down move, Enter runs, Escape or a click outside closes.

use crate::actions;
use crate::state::{App, SettingsPage, Tab};
use crate::theme::Palette;
use crate::ui_proxy;
use eframe::egui;
use egui::{Align2, FontId, Key, Modifiers, Sense};

pub struct PaletteCommand {
    pub title: &'static str,
    pub category: &'static str,
    pub shortcut: Option<&'static str>,
    pub hotkey: Option<crate::hotkeys::Action>,
    pub icon: &'static str,
    pub action: fn(&mut App),
    pub is_available: fn(&App) -> bool,
}

const SWITCH_TAB: &str = "Switch tab";
const WIDTH: f32 = 520.0;
const ROW_H: f32 = 26.0;
const MAX_ROWS: usize = 14;

fn always(_: &App) -> bool { true }
fn has_held(a: &App) -> bool { !a.global.proxy.held.lock().unwrap_or_else(|e| e.into_inner()).is_empty() }

/// Settings deep links: the page to open and the card to scroll to.
pub const SETTINGS_LINKS: &[(SettingsPage, &str)] = &[
    (SettingsPage::Proxy, "Proxy listeners"),
    (SettingsPage::Proxy, "HTTP match and replace rules"),
    (SettingsPage::Display, "Display scaling"),
    (SettingsPage::Hotkeys, "Keyboard shortcuts"),
];

fn settings(a: &mut App, link: usize) {
    let (page, card) = SETTINGS_LINKS[link];
    a.global.show_settings = true;
    a.global.settings_page = page;
    a.global.settings_focus = Some(card);
}

/// Every command, in no particular order (the palette sorts them).
pub fn default_commands() -> Vec<PaletteCommand> {
    use crate::hotkeys::Action;
    let cmd = |title, category, shortcut, hotkey, icon, action: fn(&mut App), is_available: fn(&App) -> bool| PaletteCommand {
        title,
        category,
        shortcut,
        hotkey,
        icon,
        action,
        is_available,
    };
    let go = |title, shortcut, hotkey, action: fn(&mut App)| cmd(title, SWITCH_TAB, shortcut, hotkey, "⇄", action, always);
    vec![
        go("Go to Dashboard", Some("Ctrl+Shift+D"), Some(Action::GoTo(Tab::Dashboard)), |a| a.global.tab = Tab::Dashboard),
        go("Go to Dashboard > Findings", None, None, |a| { a.global.tab = Tab::Dashboard; a.dash_sub = 1; }),
        go("Go to Target", Some("Ctrl+Shift+T"), Some(Action::GoTo(Tab::Target)), |a| a.global.tab = Tab::Target),
        go("Go to Target > Site map", None, None, |a| { a.global.tab = Tab::Target; a.target_sub = 0; }),
        go("Go to Target > Scope", None, None, |a| { a.global.tab = Tab::Target; a.target_sub = 1; }),
        go("Go to Proxy", Some("Ctrl+Shift+P"), Some(Action::GoTo(Tab::Proxy)), |a| a.global.tab = Tab::Proxy),
        go("Go to Proxy > Intercept", None, None, |a| { a.global.tab = Tab::Proxy; a.proxy_sub = 0; }),
        go("Go to Proxy > HTTP history", None, None, |a| { a.global.tab = Tab::Proxy; a.proxy_sub = 1; }),
        go("Go to Proxy > WebSockets", None, None, |a| { a.global.tab = Tab::Proxy; a.proxy_sub = 2; }),
        go("Go to Proxy > Match and replace", None, None, |a| { a.global.tab = Tab::Proxy; a.proxy_sub = 3; }),
        go("Go to Intruder", Some("Ctrl+Shift+I"), Some(Action::GoTo(Tab::Intruder)), |a| a.global.tab = Tab::Intruder),
        go("Go to Repeater", Some("Ctrl+Shift+R"), Some(Action::GoTo(Tab::Repeater)), |a| a.global.tab = Tab::Repeater),
        go("Go to Interactor", Some("Ctrl+Shift+C"), Some(Action::GoTo(Tab::Interactor)), |a| a.global.tab = Tab::Interactor),
        go("Go to Sequencer", Some("Ctrl+Shift+S"), Some(Action::GoTo(Tab::Sequencer)), |a| a.global.tab = Tab::Sequencer),
        go("Go to Decoder", Some("Ctrl+Shift+E"), Some(Action::GoTo(Tab::Decoder)), |a| { a.global.tab = Tab::Decoder; a.dec_view = 0; }),
        go("Go to Decoder > JWT Inspector", None, None, |a| { a.global.tab = Tab::Decoder; a.dec_view = 1; }),
        go("Go to Comparer", Some("Ctrl+Shift+M"), Some(Action::GoTo(Tab::Comparer)), |a| a.global.tab = Tab::Comparer),
        go("Go to Organizer", Some("Ctrl+Shift+O"), Some(Action::GoTo(Tab::Organizer)), |a| a.global.tab = Tab::Organizer),
        go("Go to Automation", Some("Ctrl+Shift+A"), Some(Action::GoTo(Tab::Automation)), |a| a.global.tab = Tab::Automation),
        cmd("Forward intercepted message", "Intercept", Some("Ctrl+F"), Some(Action::ForwardHeld), "→", ui_proxy::forward, has_held),
        cmd("Drop intercepted message", "Intercept", Some("Ctrl+D"), Some(Action::DropHeld), "↓", ui_proxy::drop_held, has_held),
        cmd("Toggle interception on/off", "Intercept", Some("Ctrl+T"), Some(Action::ToggleIntercept), "eye", ui_proxy::toggle_intercept, always),
        cmd("Send Repeater request", "Repeater", Some("Ctrl+Space"), Some(Action::SendRequest), "→",
            |a| { a.global.tab = Tab::Repeater; actions::send_repeater(a); },
            |a| a.rep().can_send()),
        cmd("Send to Repeater", "Send", Some("Ctrl+R"), Some(Action::SendToRepeater), "→",
            |a| crate::hotkeys::perform(a, Action::SendToRepeater), crate::hotkeys::has_sendable_message),
        cmd("Send to Intruder", "Send", Some("Ctrl+I"), Some(Action::SendToIntruder), "→",
            |a| crate::hotkeys::perform(a, Action::SendToIntruder), crate::hotkeys::has_sendable_message),
        cmd("Send to Organizer", "Send", Some("Ctrl+O"), Some(Action::SendToOrganizer), "→",
            |a| crate::hotkeys::perform(a, Action::SendToOrganizer), crate::hotkeys::has_sendable_message),
        cmd("Find in message", "Message", Some("Ctrl+Shift+F"), Some(Action::FindInMessage), "eye",
            |a| a.global.find_in_message = true, always),
        cmd("New project", "Project", None, None, "+",
            |a| a.global.show_new_project_dialog = true, always),
        cmd("Open project", "Project", None, None, "⇄",
            crate::ui_core::open_project_native, always),
        cmd("Save project", "Project", Some("Ctrl+S"), Some(Action::SaveProject), "→",
            crate::ui_core::save_project, always),
        cmd("Start Intruder attack", "Intruder", None, None, "▷", actions::start_attack,
            |a| !a.int_running && actions::attack_problem_cached(a).is_none()),
        cmd("Auto-add § payload positions", "Intruder", None, None, "§",
            |a| { a.int_template = crate::intruder::auto_positions(&a.int_template); a.global.tab = Tab::Intruder; },
            |a| !a.int_running && !a.int_template.trim().is_empty()),
        cmd("Clear § payload positions", "Intruder", None, None, "§",
            |a| { a.int_template = a.int_template.replace('§', ""); a.global.tab = Tab::Intruder; },
            |a| !a.int_running && a.int_template.contains('§')),
        cmd("Proxy listener", "Settings > Proxy", None, None, "gear", |a| settings(a, 0), always),
        cmd("Match and replace rules", "Settings > Proxy", None, None, "gear", |a| settings(a, 1), always),
        cmd("Display & scaling", "Settings > Display", None, None, "gear", |a| settings(a, 2), always),
        cmd("Hotkeys", "Settings > Hotkeys", None, None, "gear", |a| settings(a, 3), always),
        cmd("Compare last two items", "Comparer", None, None, "⇄",
            |a| {
                let n = a.comparer_items.len();
                a.comparer_sel_a = Some(n - 2);
                a.comparer_sel_b = Some(n - 1);
                crate::ui_comparer::compare_selected(a, crate::comparer::DiffMode::Words);
                a.global.tab = Tab::Comparer;
            },
            |a| a.comparer_items.len() >= 2),
        cmd("Open settings window", "Open", Some("Ctrl+Comma"), Some(Action::OpenSettings), "gear", |a| a.global.show_settings = true, always),
        cmd("Open documentation", "Open", Some("F1"), Some(Action::OpenDocs), "globe", crate::actions::open_docs, always),
        cmd("Open Event log panel", "Open", None, None, "log", |a| a.global.drawer = Some(crate::state::DrawerTab::EventLog), always),
        cmd("Open Findings panel", "Open", None, None, "warn", |a| a.global.drawer = Some(crate::state::DrawerTab::Findings), always),
        cmd("Open Runs panel", "Open", None, None, "run", |a| a.global.drawer = Some(crate::state::DrawerTab::Runs), always),
        cmd("Toggle Inspector panel", "View", Some("Ctrl+Shift+N"), Some(Action::ToggleInspector), "bars",
            |a| a.global.inspector.show_inspector = !a.global.inspector.show_inspector, always),
        cmd("Toggle navigation rail", "View", Some("Ctrl+B"), Some(Action::ToggleRail), "bars",
            |a| a.global.rail_collapsed = !a.global.rail_collapsed, always),
        cmd("Toggle bottom drawer", "View", Some("Ctrl+J"), Some(Action::ToggleDrawer), "log",
            |a| crate::hotkeys::perform(a, Action::ToggleDrawer), always),
        cmd("Toggle Dark/Light theme", "View", None, None, "eye",
            |a| {
                let next = if a.eff().theme == crate::theme::ThemeMode::DarkWorkstation {
                    crate::theme::ThemeMode::LightWorkstation
                } else {
                    crate::theme::ThemeMode::DarkWorkstation
                };
                a.set_theme(next);
            }, always),
        cmd("Open browser", "Open in browser", None, None, "globe", ui_proxy::open_browser, always),
        cmd("New scan", "Scan", None, None, "+", |a| { a.global.tab = Tab::Dashboard; a.show_new_scan = true; }, always),
        cmd("Audit captured traffic (passive)", "Scan", None, None, "warn", crate::actions::audit_traffic_passively, |a| a.has_traffic()),
    ]
}

/// Fuzzy subsequence score for `needle` in `haystack` (both lowercase). Higher is better.
/// Rewards contiguous runs and word-boundary hits.
fn fuzzy_subseq(haystack: &str, needle: &str) -> Option<(i32, Vec<usize>)> {
    let h: Vec<char> = haystack.chars().collect();
    let n: Vec<char> = needle.chars().collect();
    if n.is_empty() {
        return Some((0, Vec::new()));
    }
    let mut idxs = Vec::with_capacity(n.len());
    let mut hi = 0usize;
    let mut score = 0i32;
    let mut prev: Option<usize> = None;
    for &nc in &n {
        let mut found = None;
        while hi < h.len() {
            if h[hi] == nc {
                found = Some(hi);
                hi += 1;
                break;
            }
            hi += 1;
        }
        let pos = found?;
        idxs.push(pos);
        if pos == 0 || matches!(h[pos - 1], ' ' | '>' | '/' | '-' | '_') {
            score += 12;
        }
        if prev.is_some_and(|p| p + 1 == pos) {
            score += 8;
        }
        score += 2;
        prev = Some(pos);
    }
    score -= (h.len() as i32 - n.len() as i32).max(0) / 4;
    Some((score, idxs))
}

/// Score a command against `query`. Multi-word queries require every word to match (substring
/// or fuzzy subsequence); exact substring matches outrank scattered fuzzy matches.
fn score_command(c: &PaletteCommand, words: &[String]) -> Option<(i32, Vec<usize>)> {
    let title_lo = c.title.to_lowercase();
    let hay = format!("{title_lo} {}", c.category.to_lowercase());
    let mut total = 0i32;
    let mut title_hits = Vec::new();
    for w in words {
        if let Some(pos) = title_lo.find(w.as_str()) {
            let char_start = title_lo[..pos].chars().count();
            let char_len = w.chars().count();
            title_hits.extend(char_start..char_start + char_len);
            total += 40 + if char_start == 0 { 20 } else { 0 };
        } else if hay.contains(w.as_str()) {
            total += 20;
        } else if let Some((s, idxs)) = fuzzy_subseq(&title_lo, w) {
            title_hits.extend(idxs);
            total += s;
        } else if let Some((s, _)) = fuzzy_subseq(&hay, w) {
            total += s - 5;
        } else {
            return None;
        }
    }
    title_hits.sort_unstable();
    title_hits.dedup();
    Some((total, title_hits))
}

/// Commands shown for `query`. An empty query hides navigation and settings entries and sorts
/// by category then title; non-empty queries rank by fuzzy/substring relevance.
pub fn matching(commands: Vec<PaletteCommand>, query: &str) -> Vec<PaletteCommand> {
    matching_with_mru(commands, query, None, &[])
}

fn matching_with_mru(
    commands: Vec<PaletteCommand>,
    query: &str,
    app: Option<&App>,
    mru: &[&'static str],
) -> Vec<PaletteCommand> {
    let words: Vec<String> = query.split_whitespace().map(|w| w.to_lowercase()).collect();
    if words.is_empty() {
        let mut out: Vec<PaletteCommand> = commands
            .into_iter()
            .filter(|c| c.category != SWITCH_TAB && !c.category.starts_with("Settings"))
            .collect();
        out.sort_by_key(|c| (c.category.to_lowercase(), c.title.to_lowercase()));
        return out;
    }
    let mut scored: Vec<(bool, i32, PaletteCommand)> = commands
        .into_iter()
        .filter_map(|c| {
            let (mut s, _) = score_command(&c, &words)?;
            if let Some(pos) = mru.iter().position(|t| *t == c.title) {
                s += (16 - (pos as i32) * 2).max(2);
            }
            let unavailable = app.is_some_and(|a| !(c.is_available)(a));
            Some((unavailable, s, c))
        })
        .collect();
    scored.sort_by(|(ua, sa, a), (ub, sb, b)| {
        ua.cmp(ub)
            .then_with(|| sb.cmp(sa))
            .then_with(|| a.category.to_lowercase().cmp(&b.category.to_lowercase()))
            .then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase()))
    });
    scored.into_iter().map(|(_, _, c)| c).collect()
}

/// Next available row from `from` in direction `step` (wrapping), or `from` if none is.
fn step_selection(avail: &[bool], from: usize, step: isize) -> usize {
    let n = avail.len() as isize;
    for k in 1..=n {
        let i = ((from as isize + step * k) % n + n) % n;
        if avail[i as usize] {
            return i as usize;
        }
    }
    from
}

pub fn show(app: &mut App, ctx: &egui::Context, p: &Palette) {
    if !app.global.show_palette {
        return;
    }
    let opened_id = egui::Id::new("palette_opened_pass");
    let pass = ctx.cumulative_pass_nr();
    let opened = ctx.data(|d| d.get_temp::<u64>(opened_id));
    let first_frame = opened.is_none();
    if first_frame {
        ctx.data_mut(|d| d.insert_temp(opened_id, pass));
        app.global.palette_query.clear();
    }

    // keys the search field must not see
    let (up, down, enter, escape) = ctx.input_mut(|i| (
        i.consume_key(Modifiers::NONE, Key::ArrowUp),
        i.consume_key(Modifiers::NONE, Key::ArrowDown),
        i.consume_key(Modifiers::NONE, Key::Enter),
        i.consume_key(Modifiers::NONE, Key::Escape),
    ));

    let mru_id = egui::Id::new("palette_mru");
    let mut mru: Vec<&'static str> = ctx.data(|d| d.get_temp(mru_id)).unwrap_or_default();
    let mut commands = matching_with_mru(default_commands(), &app.global.palette_query, Some(app), &mru);
    let mut avail: Vec<bool> = commands.iter().map(|c| (c.is_available)(app)).collect();
    let first_available = |avail: &[bool]| avail.iter().position(|a| *a).unwrap_or(0);
    if first_frame {
        app.global.palette_sel = first_available(&avail);
    }
    let mut keyed = false;
    if !commands.is_empty() {
        app.global.palette_sel = app.global.palette_sel.min(commands.len() - 1);
        if down { app.global.palette_sel = step_selection(&avail, app.global.palette_sel, 1); keyed = true; }
        if up { app.global.palette_sel = step_selection(&avail, app.global.palette_sel, -1); keyed = true; }
    }

    let screen = ctx.screen_rect();
    let width = crate::theme::modal_width(ctx, WIDTH);
    let top = ctx.available_rect().top() + 4.0; // cleanly below the command bar
    let left = (screen.center().x - width / 2.0).max(screen.left() + 12.0);
    let mut run: Option<usize> = if enter { Some(app.global.palette_sel) } else { None };
    let mut close = escape;

    let area = egui::Area::new(egui::Id::new("command_palette"))
        .order(egui::Order::Foreground)
        .fixed_pos(egui::pos2(left, top))
        .show(ctx, |ui| {
            ui.set_min_width(width);
            ui.set_max_width(width);
            egui::Frame::new()
                .fill(p.panel)
                .stroke(egui::Stroke::new(1.0_f32, p.border_subtle))
                .corner_radius(egui::CornerRadius::same(p.corner))
                .shadow(ui.visuals().popup_shadow)
                .show(ui, |ui| {
                    ui.set_min_width(width);
                    ui.set_max_width(width);
                    ui.set_width(width);
                    ui.spacing_mut().item_spacing.y = 0.0;
                    // search row: magnifier, input, close (explicit height so it never expands inside Area)
                    egui::Frame::new().fill(p.bg_input).inner_margin(egui::Margin::symmetric(10, 6)).show(ui, |ui| {
                        ui.allocate_ui_with_layout(
                            egui::vec2((width - 20.0).max(120.0), crate::theme::TOOLBAR_H),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                let (mr, _) = ui.allocate_exact_size(egui::vec2(16.0, 16.0), Sense::hover());
                                crate::theme::paint_search(ui.painter(), mr.center(), 5.5, p.disabled);
                                let edit = ui.add(egui::TextEdit::singleline(&mut app.global.palette_query)
                                    .desired_width((width - 68.0).max(120.0))
                                    .frame(false)
                                    .hint_text("Type a command..."));
                                edit.request_focus();
                                if edit.changed() {
                                    commands = matching_with_mru(default_commands(), &app.global.palette_query, Some(app), &mru);
                                    avail = commands.iter().map(|c| (c.is_available)(app)).collect();
                                    app.global.palette_sel = first_available(&avail);
                                    run = None;
                                }
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if crate::theme::close_button_sized(ui, p, 18.0, "Close (Esc)").clicked() {
                                        close = true;
                                    }
                                });
                            },
                        );
                    });
                    ui.separator();
                    if commands.is_empty() {
                        egui::Frame::new().inner_margin(egui::Margin::symmetric(12, 10)).show(ui, |ui| {
                            ui.set_width((width - 24.0).max(120.0));
                            ui.label(egui::RichText::new("No matching commands").size(crate::theme::FONT_UI).color(p.disabled));
                        });
                        return;
                    }
                    let max_list_h = (screen.bottom() - top - 64.0).clamp(ROW_H * 3.0, ROW_H * MAX_ROWS as f32);
                    let list_h = (commands.len() as f32 * ROW_H).min(max_list_h);
                    let query_words: Vec<String> = app.global.palette_query.split_whitespace().map(|w| w.to_lowercase()).collect();
                    egui::ScrollArea::vertical()
                        .min_scrolled_height(list_h)
                        .max_height(list_h)
                        .max_width(width)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                        ui.set_min_width(width);
                        ui.set_max_width(width);
                        for (i, c) in commands.iter().enumerate() {
                            let (rect, resp) = ui.allocate_exact_size(egui::vec2(width, ROW_H), Sense::click());
                            let moved = ui.input(|inp| inp.pointer.delta() != egui::Vec2::ZERO);
                            if resp.hovered() && moved && avail[i] { app.global.palette_sel = i; }
                            if resp.clicked() && avail[i] { run = Some(i); }
                            let sel = i == app.global.palette_sel && avail[i];
                            if sel {
                                ui.painter().rect_filled(rect, 0.0, p.selection);
                                let bar = egui::Rect::from_min_max(rect.left_top(), egui::pos2(rect.left() + 3.0, rect.bottom()));
                                ui.painter().rect_filled(bar, 0.0, p.accent);
                                if keyed { resp.scroll_to_me(None); }
                            }
                            draw_row(ui, p, rect, c, &query_words, &app.global.settings.hotkeys, (avail[i], sel));
                        }
                    });
                });
        });

    // a click outside closes it (but not the click that opened it this frame)
    let clicked_outside = ctx.input(|i| {
        i.pointer.any_click() && i.pointer.interact_pos().is_some_and(|pos| !area.response.rect.contains(pos))
    });
    if clicked_outside && opened.is_some_and(|o| o != pass) {
        close = true;
    }
    if let Some(i) = run {
        if let Some(c) = commands.get(i).filter(|_| avail.get(i) == Some(&true)) {
            mru.retain(|t| *t != c.title);
            mru.insert(0, c.title);
            mru.truncate(8);
            ctx.data_mut(|d| d.insert_temp(mru_id, mru));
            (c.action)(app);
            close = true;
        }
    }
    if close || !app.global.show_palette {
        app.global.show_palette = false;
        ctx.data_mut(|d| d.remove::<u64>(opened_id));
    }
}

/// Resolve the live hotkey label for a palette command so user overrides in Settings > Hotkeys
/// and macOS `Cmd+` labels are reflected immediately.
fn live_shortcut(c: &PaletteCommand, overrides: &std::collections::BTreeMap<String, String>) -> Option<String> {
    c.hotkey
        .and_then(|a| crate::hotkeys::label_for(overrides, a))
        .or_else(|| c.shortcut.map(str::to_string))
}

/// Icon, title (with matched query characters highlighted), shortcut badge right after the title,
/// category right-aligned — each clipped to its own horizontal band.
fn draw_row(
    ui: &egui::Ui,
    p: &Palette,
    rect: egui::Rect,
    c: &PaletteCommand,
    words: &[String],
    overrides: &std::collections::BTreeMap<String, String>,
    (available, selected): (bool, bool),
) {
    let painter = ui.painter();
    let y = rect.center().y;
    let main = if !available { p.disabled } else if selected { p.selection_text } else { p.text };
    let hit_col = if !available { p.disabled } else if selected { p.selection_text } else { p.accent };
    let dim = if selected { crate::theme::blend(p.selection, p.selection_text, 0.78) } else { p.disabled };
    paint_icon(painter, egui::pos2(rect.left() + 17.0, y), c.icon, main);
    let cat_galley = painter.layout_no_wrap(c.category.to_string(), FontId::proportional(crate::theme::FONT_CAPTION), dim);
    let cat_left = (rect.right() - 10.0 - cat_galley.size().x).max(rect.left() + 140.0);
    let sc_info = live_shortcut(c, overrides).map(|sc| {
        let sc_galley = painter.layout_no_wrap(sc, FontId::proportional(crate::theme::FONT_CAPTION), dim);
        let badge_w = sc_galley.size().x + 8.0;
        (sc_galley, badge_w)
    });
    let title_right = match &sc_info {
        Some((_, bw)) => (cat_left - 8.0 - *bw - 8.0).max(rect.left() + 32.0),
        None => (cat_left - 8.0).max(rect.left() + 32.0),
    };
    let left_clip = egui::Rect::from_min_max(
        egui::pos2(rect.left() + 32.0, rect.top()),
        egui::pos2(title_right, rect.bottom()),
    )
    .intersect(ui.clip_rect());
    let hits: Vec<usize> = if words.is_empty() {
        Vec::new()
    } else {
        score_command(c, words).map(|(_, h)| h).unwrap_or_default()
    };
    let hit_font = crate::theme::bold_font(ui, crate::theme::FONT_UI);
    let mut job = egui::text::LayoutJob::default();
    let mut run_start = 0usize;
    let mut run_hit = false;
    let flush_run = |job: &mut egui::text::LayoutJob, text: &str, is_hit: bool| {
        if !text.is_empty() {
            let col = if is_hit { hit_col } else { main };
            let font_id = if is_hit { hit_font.clone() } else { FontId::proportional(crate::theme::FONT_UI) };
            let underline = if is_hit && selected { egui::Stroke::new(1.0_f32, hit_col) } else { egui::Stroke::NONE };
            job.append(text, 0.0, egui::text::TextFormat { font_id, color: col, underline, ..Default::default() });
        }
    };
    for (ci, (byte_idx, _)) in c.title.char_indices().enumerate() {
        let is_hit = hits.binary_search(&ci).is_ok();
        if ci == 0 {
            run_hit = is_hit;
        } else if is_hit != run_hit {
            flush_run(&mut job, &c.title[run_start..byte_idx], run_hit);
            run_start = byte_idx;
            run_hit = is_hit;
        }
    }
    flush_run(&mut job, &c.title[run_start..], run_hit);
    let title_galley = painter.layout_job(job);
    if left_clip.is_positive() {
        let title_pos = Align2::LEFT_CENTER.anchor_size(egui::pos2(rect.left() + 32.0, y), title_galley.size()).min;
        painter.with_clip_rect(left_clip).galley(title_pos, title_galley, main);
    }
    if let Some((sc_galley, badge_w)) = sc_info {
        let bx = cat_left - 8.0 - badge_w;
        if bx >= rect.left() + 32.0 {
            let badge = egui::Rect::from_min_max(egui::pos2(bx, y - 8.0), egui::pos2(bx + badge_w, y + 8.0));
            painter.rect_filled(badge, egui::CornerRadius::same(2), if selected { p.deep } else { p.header });
            painter.galley(Align2::CENTER_CENTER.anchor_size(badge.center(), sc_galley.size()).min, sc_galley, dim);
        }
    }
    painter.galley(Align2::RIGHT_CENTER.anchor_size(egui::pos2(rect.right() - 10.0, y), cat_galley.size()).min, cat_galley, dim);
}

/// Vector icons for every command palette row (no raw emojis or missing Unicode glyphs).
fn paint_icon(painter: &egui::Painter, c: egui::Pos2, icon: &str, col: egui::Color32) {
    let s = egui::Stroke::new(1.3_f32, col);
    let v = egui::vec2;
    let arrow = |from: egui::Pos2, to: egui::Pos2| {
        let dir = (to - from).normalized();
        let back = to - dir * 3.5;
        let side = v(-dir.y, dir.x) * 3.5;
        painter.line_segment([from, to], s);
        painter.line_segment([to, back + side], s);
        painter.line_segment([to, back - side], s);
    };
    match icon {
        "→" => arrow(c + v(-5.0, 0.0), c + v(5.0, 0.0)),
        "↓" => arrow(c + v(0.0, -5.0), c + v(0.0, 5.0)),
        "⇄" => {
            arrow(c + v(-5.0, -2.5), c + v(5.0, -2.5));
            arrow(c + v(5.0, 2.5), c + v(-5.0, 2.5));
        }
        "▷" => {
            painter.circle_stroke(c, 5.5, s);
            painter.add(egui::Shape::closed_line(vec![c + v(-1.6, -2.8), c + v(2.8, 0.0), c + v(-1.6, 2.8)], s));
        }
        "gear" => crate::theme::paint_gear(painter, c, 5.5, col),
        "globe" => crate::theme::paint_globe(painter, c, 5.5, col),
        "eye" => crate::theme::paint_eye_icon(painter, c, col),
        "log" => crate::theme::paint_log_icon(painter, c, col),
        "warn" => crate::theme::paint_warning_icon(painter, c, col),
        "bars" => crate::theme::paint_rail_handle(painter, c, col),
        "run" => {
            let frame = egui::Rect::from_center_size(c, v(11.0, 9.5));
            painter.rect_stroke(frame, egui::CornerRadius::same(1), s, egui::StrokeKind::Middle);
            painter.line_segment([c + v(-3.0, -2.0), c + v(-0.5, 0.0)], s);
            painter.line_segment([c + v(-0.5, 0.0), c + v(-3.0, 2.0)], s);
            painter.line_segment([c + v(0.5, 2.0), c + v(3.5, 2.0)], s);
        }
        _ => { painter.text(c, Align2::CENTER_CENTER, icon, FontId::proportional(crate::theme::FONT_UI), col); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn titles(q: &str) -> Vec<&'static str> {
        matching(default_commands(), q).iter().map(|c| c.title).collect()
    }

    #[test]
    fn empty_query_lists_actions_by_category() {
        let cmds = matching(default_commands(), "");
        assert!(cmds.iter().all(|c| c.category != SWITCH_TAB && !c.category.starts_with("Settings")));
        let cats: Vec<&str> = cmds.iter().map(|c| c.category).collect();
        let mut sorted = cats.clone();
        sorted.sort_by_key(|c| c.to_lowercase());
        assert_eq!(cats, sorted);
        assert_eq!(cmds[0].category, "Comparer"); // alphabetical: Comparer, Intercept, Intruder, ...
    }

    #[test]
    fn every_word_must_match() {
        assert_eq!(titles("go proxy history"), ["Go to Proxy > HTTP history"]);
        // category text matches too
        assert!(titles("settings proxy").contains(&"Proxy listener"));
        assert!(titles("zzz").is_empty());
    }

    #[test]
    fn selection_skips_unavailable_and_wraps() {
        let avail = [true, false, true, false];
        assert_eq!(step_selection(&avail, 0, 1), 2);
        assert_eq!(step_selection(&avail, 2, 1), 0);
        assert_eq!(step_selection(&avail, 0, -1), 2);
        assert_eq!(step_selection(&[false, false], 0, 1), 0);
    }

    #[test]
    fn listed_shortcuts_are_real_hotkeys() {
        for c in default_commands() {
            if let Some(sc) = c.shortcut {
                assert!(
                    crate::hotkeys::ACTIONS.iter().any(|a| a.default.label() == sc),
                    "{} advertises {sc}, which no action is bound to by default",
                    c.title
                );
            }
        }
    }

    #[test]
    fn command_palette_stays_compact_and_does_not_fill_the_viewport() {
        let (ctx, mut app) = crate::test_utils::MockAppBuilder::new().build_with_ctx();
        app.global.show_palette = true;
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1400.0, 900.0));
        let p = app.p();
        for _ in 0..2 {
            let _ = ctx.run(egui::RawInput { screen_rect: Some(screen), ..Default::default() }, |ctx| {
                show(&mut app, ctx, &p);
            });
        }
        let rect = egui::AreaState::load(&ctx, egui::Id::new("command_palette"))
            .expect("palette area rendered")
            .rect();
        assert!(rect.height() < 460.0, "palette should be a compact dropdown, got height {:.1}", rect.height());
        assert!(rect.height() > 100.0, "palette should display commands, got height {:.1}", rect.height());
    }

    #[test]
    fn fuzzy_matching_and_mru_ranking_work() {
        // Subsequence fuzzy match finds "Toggle Dark/Light theme" from "tdlt" and "Go to Proxy > HTTP history" from "gph"
        assert!(titles("tdlt").contains(&"Toggle Dark/Light theme"));
        assert!(titles("save").contains(&"Save project"));
        assert!(titles("rail").contains(&"Toggle navigation rail"));
        // MRU promotes recently used commands among matches
        let ranked = matching_with_mru(default_commands(), "toggle", None, &["Toggle bottom drawer"]);
        assert_eq!(ranked.first().map(|c| c.title), Some("Toggle bottom drawer"));
    }

    #[test]
    fn palette_lists_open_documentation() {
        let cmds = default_commands();
        let entry = cmds.iter().find(|c| c.title == "Open documentation").expect("Open documentation in palette");
        assert_eq!(entry.hotkey, Some(crate::hotkeys::Action::OpenDocs));
        assert_eq!(entry.shortcut, Some("F1"));
        let app = crate::test_utils::MockAppBuilder::new().build();
        assert!((entry.is_available)(&app), "Open documentation should always be available");
    }

    #[test]
    fn all_palette_command_icons_are_supported() {
        const KNOWN_MULTI: &[&str] = &["gear", "globe", "eye", "log", "warn", "bars", "run"];
        for c in default_commands() {
            let is_single = c.icon.chars().count() == 1;
            assert!(
                is_single || KNOWN_MULTI.contains(&c.icon),
                "command {:?} uses unhandled multi-char icon {:?}",
                c.title,
                c.icon
            );
        }
    }

    #[test]
    fn command_palette_width_stays_fixed_across_queries() {
        let (ctx, mut app) = crate::test_utils::MockAppBuilder::new().build_with_ctx();
        app.global.show_palette = true;
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1400.0, 900.0));
        let p = app.p();
        let mut widths = Vec::new();
        for q in ["", "save", "zzzz_no_match", ""] {
            app.global.palette_query = q.to_string();
            for _ in 0..2 {
                let _ = ctx.run(egui::RawInput { screen_rect: Some(screen), ..Default::default() }, |ctx| {
                    show(&mut app, ctx, &p);
                });
            }
            let rect = egui::AreaState::load(&ctx, egui::Id::new("command_palette"))
                .expect("palette area rendered")
                .rect();
            widths.push((q, rect.width()));
        }
        let base_w = widths[0].1;
        for (q, w) in widths {
            assert!((w - base_w).abs() <= 1.0, "palette width drifted for query {q:?}: {w:.1} vs {base_w:.1}");
        }
    }

    #[test]
    fn command_palette_height_expands_when_deleting_query_chars() {
        let (ctx, mut app) = crate::test_utils::MockAppBuilder::new().build_with_ctx();
        app.global.show_palette = true;
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1400.0, 900.0));
        let p = app.p();
        let run_query = |ctx: &egui::Context, app: &mut App, q: &str| -> f32 {
            app.global.palette_query = q.to_string();
            for _ in 0..2 {
                let _ = ctx.run(egui::RawInput { screen_rect: Some(screen), ..Default::default() }, |ctx| {
                    show(app, ctx, &p);
                });
            }
            egui::AreaState::load(ctx, egui::Id::new("command_palette"))
                .expect("palette area rendered")
                .rect()
                .height()
        };

        let initial_h = run_query(&ctx, &mut app, "");
        let narrow_h = run_query(&ctx, &mut app, "save");
        assert!(narrow_h < initial_h, "narrowed query should shrink height: {narrow_h:.1} vs {initial_h:.1}");

        let expanded_h = run_query(&ctx, &mut app, "proxy");
        assert!(expanded_h > narrow_h, "deleting chars to broaden matches should expand height: {expanded_h:.1} vs {narrow_h:.1}");

        let restored_h = run_query(&ctx, &mut app, "");
        assert!(
            (restored_h - initial_h).abs() <= 1.0,
            "clearing query should restore full height: {restored_h:.1} vs {initial_h:.1}"
        );
    }
}
