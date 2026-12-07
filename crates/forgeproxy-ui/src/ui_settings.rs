//! Settings window: a sidebar (search, User/Project scope, page tree) and a page of
//! setting cards with a breadcrumb header. Only settings this app honours are interactive;
//! behaviour the app can't change is shown disabled, in its fixed state, with the reason.
//!
//! "Project setting" cards are saved in the project file; "User setting" cards are saved in
//! settings.json and used by every project. A card marked [User | Project] is saved globally
//! until a project overrides it.

use crate::state::{App, SettingsPage};
use crate::theme::{self, bold, ThemeMode, Palette};
use crate::ui_proxy;
use eframe::egui;
use egui::{Align2, FontId, RichText, Sense, Ui};
use std::sync::atomic::Ordering;

/// Where a setting lives. `User` persists globally to settings.json; `Project` lives in the
/// project file; `Override` lives globally but a project can override it (shown as a
/// [User | Project] toggle, the others as a fixed label).
#[derive(Clone, Copy, PartialEq)]
enum Home { User, Project, Override }

struct Card { title: &'static str, description: &'static str, home: Home }

struct PageInfo {
    page: SettingsPage,
    group: Option<&'static str>,
    name: &'static str,
    cards: &'static [Card],
}

const fn card(title: &'static str, description: &'static str, home: Home) -> Card {
    Card { title, description, home }
}

/// Every page and its cards, in sidebar order. The single source for the sidebar, search,
/// breadcrumb and the cards each page draws.
const PAGES: &[PageInfo] = &[
    PageInfo { page: SettingsPage::Proxy, group: Some("Tools"), name: "Proxy", cards: &[
        card("Proxy listeners", "The proxy receives requests from your browser on this interface and port.", Home::User),
        card("Connection timeouts", "How long the proxy waits for data from the browser or the target before closing the connection.", Home::Override),
        card("TLS pass-through", "Hosts in this list will be tunneled directly as opaque TCP without TLS decryption (useful for services with certificate pinning).", Home::Project),
        card("Request interception rules", "Which requests Intercept holds, and how forwarded requests are fixed up.", Home::User),
        card("Skipped file extensions", "Requests for files with these extensions pass through Intercept without being held.", Home::Project),
        card("HTTP match and replace rules", "Automatically replace parts of requests and responses passing through the Proxy (and sent from Repeater).", Home::Project),
        card("Default Proxy interception state", "Whether Intercept is on when this project is opened.", Home::Project),
        card("Storage and limits", "How much traffic is kept in memory, how much of a body is read, and what gives way when the store is full.", Home::User),
        card("Browser", "Which browser the Open browser button launches, and how.", Home::User),
    ]},
    PageInfo { page: SettingsPage::Scanner, group: Some("Tools"), name: "Scanner", cards: &[
        card("Audit intensity", "How hard a new scan probes: passive only, or increasingly thorough active checks.", Home::User),
        card("Crawl limits", "How far a crawl follows same-site links, and the most pages one scan visits.", Home::User),
        card("Request pacing", "The least time between two of a scan's requests, for a target that can't take a steady stream.", Home::User),
        card("Retries and backing off", "What happens when a request gets no response, or the target says it is overloaded (429, 503). Shared by the Scanner and Intruder.", Home::User),
        card("Scan profiles & checks", "Named scan configurations saved with the project, including per-check enable/disable toggles.", Home::Project),
        card("Login credentials", "Credentials the crawler submits to the first login form it finds, so it can audit pages behind a login. Kept with this project.", Home::Project),
    ]},
    PageInfo { page: SettingsPage::Intruder, group: Some("Tools"), name: "Intruder", cards: &[
        card("Attack execution", "How many requests an attack sends at once, and the pause between them.", Home::User),
        card("Automatic payload placement", "How each filled-in request is addressed.", Home::User),
        card("Retries and backing off", "What happens when a request gets no response, or the target says it is overloaded (429, 503). Shared by the Scanner and Intruder.", Home::User),
    ]},
    PageInfo { page: SettingsPage::Repeater, group: Some("Tools"), name: "Repeater", cards: &[
        card("Connections", "How long requests sent by the tools (Repeater, Intruder, Scanner, Sequencer) wait for the target.", Home::Override),
        card("Message modification", "Changes made to requests before sending and to responses before showing them.", Home::User),
        card("Redirects", "Whether Repeater follows redirect responses.", Home::User),
    ]},
    PageInfo { page: SettingsPage::Sequencer, group: Some("Tools"), name: "Sequencer", cards: &[
        card("Live capture", "How many requests live capture sends at once.", Home::User),
    ]},
    PageInfo { page: SettingsPage::Interactor, group: Some("Tools"), name: "Interactor", cards: &[
        card("Default relay server", "The relay a new project starts on. A project that names its own relay keeps it.", Home::User),
        card("Polling", "How often the Interactor tab asks its relay what has come in, while its timer is on.", Home::User),
    ]},
    PageInfo { page: SettingsPage::ExternalTools, group: Some("Tools"), name: "External tools", cards: &[
        card("Registered programs", "Programs offered on the \"Send to\" menus, and the pipelines built from them. Each one is run directly with its arguments; no shell is involved. The Automation tab is where they are set up and run.", Home::User),
    ]},
    PageInfo { page: SettingsPage::NetworkConnections, group: Some("Network"), name: "Connections", cards: &[
        card("Upstream proxy", "Send outgoing traffic through another proxy: the Proxy's connections to targets (including HTTPS and pass-through tunnels) and requests from Repeater, Intruder, Scanner and Sequencer.", Home::Override),
        card("Platform authentication", "Per-host HTTP authentication (Basic, Bearer, Digest, or NTLM) applied automatically by the Proxy and tools.", Home::Override),
        card("Session handling", "Project cookie jar and automatic session rules that detect logged-out responses, re-run a login macro, and retry for Scanner, Repeater, and Intruder.", Home::Project),
        card("Login macros", "Recorded multi-step login sequences with response extractors (regex, header, JSON pointer) feeding {{var}} placeholders.", Home::Project),
        card("User identities", "Secondary user and anonymous identities used by the Scanner for access-control (IDOR) comparison.", Home::Project),
    ]},
    PageInfo { page: SettingsPage::NetworkTls, group: Some("Network"), name: "TLS / Protocols", cards: &[
        card("Upstream TLS", "How ForgeProxy treats the certificates of the servers it connects to.", Home::Override),
        card("HTTP/2", "Negotiate HTTP/2 (ALPN h2) on browser and upstream TLS connections.", Home::User),
        card("Client TLS certificates", "Per-host PEM client certificates and private keys presented during mutual TLS (mTLS) handshakes.", Home::Override),
    ]},
    PageInfo { page: SettingsPage::Display, group: Some("User interface"), name: "Display", cards: &[
        card("Display scaling", "Zoom the whole interface.", Home::User),
        card("Editor font size", "Text size in the HTTP request and response editors.", Home::User),
        card("Default message view", "Which way a request or response pane opens before it is switched.", Home::User),
        card("Theme", "Dark Workstation or Light Workstation.", Home::Override),
    ]},
    PageInfo { page: SettingsPage::Hotkeys, group: None, name: "Hotkeys", cards: &[
        card("Keyboard shortcuts", "Keys for the actions this app supports. Copy, paste, undo, redo and select-all also work in every text box.", Home::User),
    ]},
];

fn info(page: SettingsPage) -> &'static PageInfo {
    PAGES.iter().find(|i| i.page == page).unwrap_or(&PAGES[0])
}

/// Does the sidebar show this page for the current search text? With no search every page is
/// shown (the tree is static — there is no scope filter that can hide pages).
fn page_visible(info: &PageInfo, query: &str) -> bool {
    let q = query.trim().to_lowercase();
    q.is_empty()
        || info.name.to_lowercase().contains(&q)
        || info.group.is_some_and(|g| g.to_lowercase().contains(&q))
        || info.cards.iter().any(|c| c.title.to_lowercase().contains(&q) || c.description.to_lowercase().contains(&q))
}

const SIDEBAR_W: f32 = 170.0;

pub fn show(app: &mut App, ctx: &egui::Context, p: &Palette) {
    if !app.show_settings {
        // a capture left open by a window that was closed would hold every shortcut down
        app.hotkey_capturing = None;
        app.ca_confirm_regenerate = false;
        return;
    }
    // and so would one left behind by walking off the page it belongs to
    if app.settings_page != SettingsPage::Hotkeys {
        app.hotkey_capturing = None;
    }
    if app.settings_page != SettingsPage::Proxy {
        app.ca_confirm_regenerate = false;
    }
    let search_id = egui::Id::new("settings_search");
    let mut search: String = ctx.data(|d| d.get_temp(search_id)).unwrap_or_default();
    let mut open = true;
    theme::show_resizable_window(ctx, egui::Id::new("settings_window"), bold("Settings", theme::FONT_TITLE).color(p.strong), &mut open, |ui| {
            // Fixed rectangles for the two panes, then claim exactly the window's area: the
            // window keeps its size (and can be resized) instead of growing with its content.
            let rect = ui.available_rect_before_wrap();
            let side_w = SIDEBAR_W.min((rect.width() * 0.34).max(120.0));
            let side = egui::Rect::from_min_size(rect.min, egui::vec2(side_w, rect.height()));
            let main = egui::Rect::from_min_max(egui::pos2(side.right() + 12.0, rect.top() + 4.0), rect.max);
            ui.painter().rect_filled(side, 0.0, p.deep);
            ui.painter().vline(side.right(), rect.y_range(), egui::Stroke::new(1.0_f32, p.border_subtle));
            // detached child UIs: whatever the panes lay out, the window's size is `rect`
            let mut side_ui = ui.new_child(egui::UiBuilder::new().max_rect(side.shrink(8.0)));
            side_ui.set_clip_rect(side.intersect(ui.clip_rect()));
            sidebar(app, &mut side_ui, p, &mut search);
            let mut main_ui = ui.new_child(egui::UiBuilder::new().max_rect(main));
            main_ui.set_clip_rect(main.intersect(ui.clip_rect()));
            main_area(app, &mut main_ui, p, &search);
            ui.allocate_rect(rect, Sense::hover());
        });
    ctx.data_mut(|d| {
        d.insert_temp(search_id, search);
    });
    if !open {
        app.show_settings = false;
    }
}

fn sidebar(app: &mut App, ui: &mut Ui, p: &Palette, search: &mut String) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        let w = (ui.available_width() - if search.is_empty() { 0.0 } else { 20.0 }).max(40.0);
        ui.add(egui::TextEdit::singleline(search).desired_width(w).hint_text("Search"));
        if !search.is_empty()
            && ui
                .add(egui::Button::new(RichText::new("×").size(theme::FONT_UI).color(p.disabled)).frame(false))
                .on_hover_text("Clear search")
                .clicked()
        {
            search.clear();
        }
    });
    ui.add_space(8.0);
    let mut groups: Vec<Option<&str>> = Vec::new();
    for i in PAGES {
        if !groups.contains(&i.group) { groups.push(i.group); }
    }
    // the tree scrolls: a window dragged short used to clip the pages at the bottom of it
    // with no way to reach them
    egui::ScrollArea::vertical().id_salt("settings_nav").auto_shrink([false, false]).show(ui, |ui| {
        ui.spacing_mut().item_spacing.y = 2.0;
        for group in groups {
            let pages: Vec<&PageInfo> = PAGES.iter().filter(|i| i.group == group && page_visible(i, search)).collect();
            if pages.is_empty() {
                continue;
            }
            match group {
                Some(g) => {
                    egui::CollapsingHeader::new(RichText::new(g).size(theme::FONT_UI).color(p.strong))
                        .id_salt(g)
                        .default_open(true)
                        .show(ui, |ui| {
                            for i in pages { nav_item(app, ui, p, i); }
                        });
                }
                None => for i in pages { nav_item(app, ui, p, i); },
            }
        }
    });
}

/// Sidebar row with the highlight pill when it's the open page.
fn nav_item(app: &mut App, ui: &mut Ui, p: &Palette, info: &PageInfo) {
    let selected = app.settings_page == info.page;
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(ui.available_width(), theme::ROW_HEIGHT + 2.0), Sense::click());
    resp.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::Button, true, selected, info.name));
    if selected {
        ui.painter().rect_filled(rect, p.corner as f32, p.selection);
    } else if resp.hovered() {
        ui.painter().rect_filled(rect, p.corner as f32, p.hover);
    }
    let col = if selected { p.selection_text } else { p.text };
    let clip = rect.shrink2(egui::vec2(4.0, 0.0)).intersect(ui.clip_rect());
    if clip.is_positive() {
        ui.painter().with_clip_rect(clip).text(
            egui::pos2(rect.left() + 8.0, rect.center().y),
            Align2::LEFT_CENTER,
            info.name,
            FontId::proportional(theme::FONT_UI),
            col,
        );
    }
    if resp.clicked() {
        app.settings_page = info.page;
    }
}

use theme::pill;

/// Is this Override card currently overridden by the project?
fn card_overridden(app: &App, title: &str) -> bool {
    let o = &app.overrides;
    match title {
        "Theme" => o.theme.is_some(),
        "Connection timeouts" => o.proxy_read_timeout_secs.is_some(),
        "Connections" => o.http_timeout_secs.is_some(),
        "Upstream proxy" => o.upstream_proxy.is_some(),
        "Platform authentication" => o.platform_auth.is_some(),
        "Client TLS certificates" => o.client_certs.is_some(),
        "Upstream TLS" => o.verify_upstream_tls.is_some(),
        _ => false,
    }
}

/// Flip an Override card between Project (copy the current global value into the project) and
/// User (drop the override so it inherits the global value again).
fn set_override(app: &mut App, title: &str, project: bool) {
    match title {
        "Theme" => app.overrides.theme = project.then_some(app.settings.theme),
        "Connection timeouts" => app.overrides.proxy_read_timeout_secs = project.then_some(app.settings.proxy_read_timeout_secs),
        "Connections" => app.overrides.http_timeout_secs = project.then_some(app.settings.http_timeout_secs),
        "Upstream proxy" => app.overrides.upstream_proxy = project.then(|| app.settings.upstream_proxy.clone()),
        "Platform authentication" => app.overrides.platform_auth = project.then(|| app.settings.platform_auth.clone()),
        "Client TLS certificates" => app.overrides.client_certs = project.then(|| app.settings.client_certs.clone()),
        "Upstream TLS" => app.overrides.verify_upstream_tls = project.then_some(app.settings.protocol.verify_upstream_tls),
        _ => {}
    }
}

fn main_area(app: &mut App, ui: &mut Ui, p: &Palette, search: &str) {
    let info = info(app.settings_page);
    let q = search.trim().to_ascii_lowercase();
    let card_matches = |c: &Card| -> bool {
        !q.is_empty()
            && (c.title.to_ascii_lowercase().contains(&q) || c.description.to_ascii_lowercase().contains(&q))
    };
    let any_card_matches = !q.is_empty() && info.cards.iter().any(card_matches);
    ui.horizontal(|ui| {
        let crumb = match info.group { Some(g) => format!("{g}  >  {}", info.name), None => info.name.to_string() };
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.add_space(8.0);
            theme::menu_button_aligned(ui, p, "settings_manage", "Manage settings", theme::PopupEdge::Right, |ui| {
                if ui.button("Load settings from a configuration file…").clicked() {
                    theme::close_bar_popup(ui);
                    crate::ui_core::load_config_native(app);
                }
                if ui.button("Save project (includes project settings)").clicked() {
                    theme::close_bar_popup(ui);
                    crate::ui_core::save_project(app);
                }
            });
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                ui.add(egui::Label::new(bold(&crumb, theme::FONT_TITLE).color(p.strong)).truncate());
            });
        });
    });
    ui.separator();
    let focus = app.settings_focus.take();
    // vertical only: cards fit the pane's width (wide tables scroll inside their own area)
    egui::ScrollArea::vertical().id_salt(("settings_page_scroll", info.group, info.name)).hscroll(false).auto_shrink([false, false]).show(ui, |ui| {
        egui::Frame::new().inner_margin(egui::Margin { left: 0, right: 12, top: 0, bottom: 12 }).show(ui, |ui| {
            ui.set_max_width(ui.available_width());
            let visible_cards: Vec<&Card> = if any_card_matches {
                info.cards.iter().filter(|c| card_matches(c)).collect()
            } else {
                info.cards.iter().collect()
            };
            let last = visible_cards.len().saturating_sub(1);
            for (idx, c) in visible_cards.iter().enumerate() {
                let top = ui.cursor().min;
                let matched = any_card_matches && card_matches(c);
                let mut draw_card = |ui: &mut Ui| {
                    match c.home {
                        Home::Override => {
                            let mut project = card_overridden(app, c.title);
                            let before = project;
                            setting_card_toggle(ui, p, c.title, c.description, &mut project, |ui| card_body(app, ui, p, info.page, c.title));
                            if project != before {
                                set_override(app, c.title, project);
                                if c.title == "Theme" {
                                    theme::apply_theme(ui.ctx(), app.eff().theme);
                                }
                            }
                        }
                        home => {
                            let label = if home == Home::Project { "Project" } else { "User" };
                            card_shell(ui, p, c.title, c.description, |ui| label_badge(ui, p, label), |ui| card_body(app, ui, p, info.page, c.title));
                        }
                    }
                };
                if matched {
                    egui::Frame::new()
                        .fill(p.panel)
                        .stroke(egui::Stroke::new(1.0_f32, p.accent))
                        .corner_radius(egui::CornerRadius::same(p.corner))
                        .inner_margin(egui::Margin::symmetric(8, 2))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            draw_card(ui);
                        });
                } else {
                    draw_card(ui);
                }
                if idx < last {
                    ui.separator();
                }
                if focus == Some(c.title) {
                    ui.scroll_to_rect(egui::Rect::from_min_size(top, egui::vec2(10.0, 60.0)), Some(egui::Align::TOP));
                }
            }
        });
    });
}

/// Draw a fixed, non-interactive badge pill (for User- and Project-fixed cards).
fn label_badge(ui: &mut Ui, p: &Palette, text: &str) {
    let tip = if text.contains("Project") {
        "Saved in the project file (.forge)."
    } else {
        "Saved in settings.json and used by every project."
    };
    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
        let galley = ui.painter().layout_no_wrap(text.to_string(), FontId::proportional(theme::FONT_CAPTION), p.text);
        let (rect, resp) = ui.allocate_exact_size(galley.size() + egui::vec2(12.0, 4.0), Sense::hover());
        ui.painter().rect_filled(rect, p.corner as f32, p.header);
        ui.painter().rect_stroke(rect, p.corner as f32, egui::Stroke::new(1.0_f32, p.border_subtle), egui::StrokeKind::Inside);
        ui.painter().galley(rect.center() - galley.size() / 2.0, galley, p.text);
        resp.on_hover_text(tip);
    });
}

/// Draw the interactive `[ User | Project ]` segmented toggle. Flips `project` on click.
fn toggle_badge(ui: &mut Ui, p: &Palette, project: &mut bool) {
    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
        ui.spacing_mut().item_spacing.x = 3.0;
        if pill(ui, p, "Project", *project).on_hover_text("Override this setting for the current project (.forge)").clicked() {
            *project = true;
        }
        if pill(ui, p, "User", !*project).on_hover_text("Use the global value from settings.json").clicked() {
            *project = false;
        }
    });
}

/// The shared card frame: bold title, a header control drawn on the right, the description
/// line, and the padded body.
fn card_shell<R>(ui: &mut Ui, p: &Palette, title: &str, description: &str, header: impl FnOnce(&mut Ui), add_contents: impl FnOnce(&mut Ui) -> R) -> R {
    ui.add_space(10.0);
    ui.horizontal(|ui| {
        ui.label(bold(title, theme::FONT_TITLE).color(p.strong));
        header(ui);
    });
    if !description.is_empty() {
        ui.add_space(2.0);
        ui.add(egui::Label::new(RichText::new(description).size(theme::FONT_CAPTION).color(p.disabled)).wrap());
    }
    ui.add_space(8.0);
    let r = add_contents(ui);
    ui.add_space(10.0);
    r
}

/// One settings card with a fixed badge label (or none). Used by the Target > Scope view.
pub(crate) fn setting_card<R>(
    ui: &mut Ui,
    title: &str,
    description: &str,
    scope_badge: Option<&str>,
    add_contents: impl FnOnce(&mut Ui) -> R,
) -> R {
    let p = if ui.visuals().dark_mode {
        &theme::DARK_WORKSTATION
    } else {
        &theme::LIGHT_WORKSTATION
    };
    let r = card_shell(
        ui,
        p,
        title,
        description,
        |ui| {
            if let Some(badge) = scope_badge {
                label_badge(ui, p, badge);
            }
        },
        add_contents,
    );
    ui.separator();
    r
}

/// One settings card whose header is the interactive `[ User | Project ]` override toggle.
fn setting_card_toggle<R>(ui: &mut Ui, p: &Palette, title: &str, description: &str, project: &mut bool, add_contents: impl FnOnce(&mut Ui) -> R) -> R {
    card_shell(ui, p, title, description, |ui| toggle_badge(ui, p, project), add_contents)
}


fn card_body(app: &mut App, ui: &mut Ui, p: &Palette, page: SettingsPage, title: &str) {
    match (page, title) {
        (SettingsPage::Proxy, "Proxy listeners") => proxy_listeners(app, ui, p),
        (SettingsPage::Proxy, "Request interception rules") => {
            let mut req_on = app.proxy.intercept_requests.load(Ordering::SeqCst);
            if ui.checkbox(&mut req_on, "Intercept HTTP requests").changed() {
                app.proxy.intercept_requests.store(req_on, Ordering::SeqCst);
            }
            let mut rules = app.proxy.use_rules.load(Ordering::SeqCst);
            if ui.checkbox(&mut rules, "Skip extensions listed under Skipped file extensions below").changed() {
                app.proxy.use_rules.store(rules, Ordering::SeqCst);
            }
            if !rules {
                ui.label(RichText::new("Rules off: Intercept holds every request.").size(theme::FONT_CAPTION).color(p.disabled));
            }
            ui.add_space(4.0);
            let mut resp_on = app.proxy.intercept_responses.load(Ordering::SeqCst);
            if ui.checkbox(&mut resp_on, "Intercept HTTP responses").on_hover_text("Hold responses from servers before they reach the browser").changed() {
                app.proxy.intercept_responses.store(resp_on, Ordering::SeqCst);
            }
            let mut skip_media = app.proxy.intercept_response_skip_media.load(Ordering::SeqCst);
            if ui.checkbox(&mut skip_media, "Skip media/binary responses (images, fonts, audio, video, octet-stream)").changed() {
                app.proxy.intercept_response_skip_media.store(skip_media, Ordering::SeqCst);
            }
            ui.add_space(4.0);
            let mut ws_c2s = app.proxy.intercept_ws_c2s.load(Ordering::SeqCst);
            if ui.checkbox(&mut ws_c2s, "Intercept WebSocket client -> server messages").changed() {
                app.proxy.intercept_ws_c2s.store(ws_c2s, Ordering::SeqCst);
            }
            let mut ws_s2c = app.proxy.intercept_ws_s2c.load(Ordering::SeqCst);
            if ui.checkbox(&mut ws_s2c, "Intercept WebSocket server -> client messages").changed() {
                app.proxy.intercept_ws_s2c.store(ws_s2c, Ordering::SeqCst);
            }
            ui.add_space(4.0);
            let mut fix = app.proxy.fix_length.load(Ordering::SeqCst);
            if ui.checkbox(&mut fix, "Automatically update Content-Length header").on_hover_text("Recalculate Content-Length from the body of each forwarded request or response").changed() {
                app.proxy.fix_length.store(fix, Ordering::SeqCst);
            }
        }
        (SettingsPage::Proxy, "HTTP match and replace rules") => ui_proxy::rules_editor(app, ui, p, "mr_settings", true),
        (SettingsPage::Proxy, "TLS pass-through") => tls_passthrough(app, ui, p),
        (SettingsPage::Proxy, "Skipped file extensions") => skip_extensions(app, ui, p),
        (SettingsPage::Proxy, "Connection timeouts") => {
            let timeout = match &mut app.overrides.proxy_read_timeout_secs {
                Some(v) => v,
                None => &mut app.settings.proxy_read_timeout_secs,
            };
            ui.horizontal(|ui| {
                theme::grid_label(ui, p, "Proxy read timeout:");
                ui.add(egui::DragValue::new(timeout).range(crate::state::UserSettings::PROXY_TIMEOUT_RANGE).speed(1.0).suffix(" s"));
                if theme::plain_button(ui, p, "Reset", *timeout != crate::state::DEFAULT_PROXY_READ_TIMEOUT).clicked() {
                    *timeout = crate::state::DEFAULT_PROXY_READ_TIMEOUT;
                }
            });
            ui.label(RichText::new("Applies to new connections.").size(theme::FONT_CAPTION).color(p.disabled));
        }
        (SettingsPage::Proxy, "Default Proxy interception state") => {
            ui.horizontal(|ui| {
                ui.radio_value(&mut app.intercept_default, true, "Enable interception");
                ui.radio_value(&mut app.intercept_default, false, "Disable interception");
            });
        }
        (SettingsPage::Scanner, "Audit intensity") => {
            use crate::checks::Intensity;
            ui.horizontal_wrapped(|ui| {
                for level in [Intensity::PassiveOnly, Intensity::Light, Intensity::Standard, Intensity::Thorough] {
                    ui.radio_value(&mut app.settings.scan_intensity, level, level.label());
                }
            });
            let note = match app.settings.scan_intensity {
                Intensity::PassiveOnly => "Passive checks only: headers, cookies, and body inspected with no active requests.",
                Intensity::Light => "Passive checks plus a light active pass over each page's parameters.",
                Intensity::Standard => "Balanced active fuzzing with confirmation and out-of-band checks when a relay is configured.",
                Intensity::Thorough => "Everything in Standard plus slower timing-based probes and a prototype-pollution probe that can change the running target.",
            };
            ui.label(RichText::new(note).size(theme::FONT_CAPTION).color(p.disabled));
        }
        (SettingsPage::Scanner, "Scan profiles & checks") => {
            if app.scan_profiles.is_empty() {
                app.scan_profiles = crate::scan::ScanProfile::builtins();
            }
            app.active_scan_profile = app.active_scan_profile.min(app.scan_profiles.len() - 1);
            let cur_name = app.scan_profiles[app.active_scan_profile].name.clone();
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                egui::ComboBox::from_id_salt("settings_scan_profile")
                    .selected_text(&cur_name)
                    .width(190.0)
                    .show_ui(ui, |ui| {
                        for (idx, prof) in app.scan_profiles.iter().enumerate() {
                            ui.selectable_value(&mut app.active_scan_profile, idx, &prof.name);
                        }
                    });
                ui.add(egui::TextEdit::singleline(&mut app.new_profile_name).desired_width(140.0).hint_text("New profile name"));
                if theme::plain_button(ui, p, "Add", !app.new_profile_name.trim().is_empty()).clicked() {
                    let mut p_new = app.scan_profiles[app.active_scan_profile].clone();
                    p_new.name = app.new_profile_name.trim().to_string();
                    app.scan_profiles.push(p_new);
                    app.active_scan_profile = app.scan_profiles.len() - 1;
                    app.new_profile_name.clear();
                }
                if theme::plain_button(ui, p, "Delete", app.scan_profiles.len() > 1).clicked() {
                    app.scan_profiles.remove(app.active_scan_profile);
                    app.active_scan_profile = app.active_scan_profile.min(app.scan_profiles.len() - 1);
                }
            });
            ui.add_space(6.0);
            let prof = &mut app.scan_profiles[app.active_scan_profile];
            egui::Grid::new("settings_profile_fields").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
                theme::grid_label(ui, p, "Intensity:");
                ui.horizontal_wrapped(|ui| {
                    for level in [
                        crate::checks::Intensity::PassiveOnly,
                        crate::checks::Intensity::Light,
                        crate::checks::Intensity::Standard,
                        crate::checks::Intensity::Thorough,
                    ] {
                        ui.radio_value(&mut prof.intensity, level, level.label());
                    }
                });
                ui.end_row();
                theme::grid_label(ui, p, "Depth / Max pages:");
                ui.horizontal(|ui| {
                    ui.add(egui::DragValue::new(&mut prof.depth).range(0..=crate::state::UserSettings::SCAN_DEPTH_MAX));
                    ui.label(RichText::new("/").color(p.disabled));
                    ui.add(egui::DragValue::new(&mut prof.max_pages).range(1..=crate::state::UserSettings::SCAN_MAX_PAGES_MAX).speed(5.0));
                });
                ui.end_row();
                theme::grid_label(ui, p, "Delay:");
                ui.add(egui::DragValue::new(&mut prof.delay_ms).range(0..=60000).suffix(" ms"));
                ui.end_row();
            });
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Enabled checks:").size(theme::FONT_CAPTION).color(p.disabled));
                ui.add(egui::TextEdit::singleline(&mut app.scan_check_filter).desired_width(180.0).hint_text("Filter checks…"));
                let needle_now = app.scan_check_filter.trim().to_ascii_lowercase();
                let matching_names: Vec<&str> = crate::scan::ALL_CHECKS
                    .iter()
                    .filter(|&&(cwe, name, _)| {
                        needle_now.is_empty()
                            || name.to_ascii_lowercase().contains(&needle_now)
                            || format!("cwe-{cwe}").contains(&needle_now)
                    })
                    .map(|&(_, name, _)| name)
                    .collect();
                if theme::compact_button(ui, p, "Enable all", !matching_names.is_empty())
                    .on_hover_text("Enable all shown checks")
                    .clicked()
                {
                    prof.disabled_checks.retain(|d| !matching_names.contains(&d.as_str()));
                }
                if theme::compact_button(ui, p, "Disable all", !matching_names.is_empty())
                    .on_hover_text("Disable all shown checks")
                    .clicked()
                {
                    for name in &matching_names {
                        if !prof.disabled_checks.iter().any(|d| d == name) {
                            prof.disabled_checks.push((*name).to_string());
                        }
                    }
                }
                let disabled_count = prof.disabled_checks.len();
                ui.label(RichText::new(format!("{}/{} active", crate::scan::ALL_CHECKS.len().saturating_sub(disabled_count), crate::scan::ALL_CHECKS.len())).size(theme::FONT_CAPTION).color(p.disabled));
            });
            ui.add_space(4.0);
            let needle = app.scan_check_filter.trim().to_ascii_lowercase();
            theme::input_frame(p).inner_margin(egui::Margin::same(6)).show(ui, |ui| {
                ui.set_width(ui.available_width());
                egui::ScrollArea::vertical()
                    .id_salt("settings_check_toggles")
                    .max_height(150.0)
                    .min_scrolled_height(120.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        for &(cwe, name, _) in crate::scan::ALL_CHECKS {
                            if !needle.is_empty() && !name.to_ascii_lowercase().contains(&needle) && !format!("cwe-{cwe}").contains(&needle) {
                                continue;
                            }
                            let mut enabled = !prof.disabled_checks.iter().any(|d| d == name);
                            if ui.checkbox(&mut enabled, format!("{name} (CWE-{cwe})")).changed() {
                                if enabled {
                                    prof.disabled_checks.retain(|d| d != name);
                                } else if !prof.disabled_checks.iter().any(|d| d == name) {
                                    prof.disabled_checks.push(name.to_string());
                                }
                            }
                        }
                    });
            });
        }
        (SettingsPage::Scanner, "Login credentials") => {
            egui::Grid::new("settings_scan_login").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
                theme::grid_label(ui, p, "Username:");
                ui.add(egui::TextEdit::singleline(&mut app.scan_login_user).desired_width(220.0).hint_text("account the crawler logs in as"));
                ui.end_row();
                theme::grid_label(ui, p, "Password:");
                ui.add(egui::TextEdit::singleline(&mut app.scan_login_password).password(true).desired_width(220.0));
                ui.end_row();
            });
            ui.add_space(2.0);
            ui.label(RichText::new("Leave blank to crawl without logging in.").size(theme::FONT_CAPTION).color(p.disabled));
        }
        (SettingsPage::Scanner, "Crawl limits") => {
            egui::Grid::new("settings_crawl_limits").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
                theme::grid_label(ui, p, "Link depth:");
                ui.add(egui::Slider::new(&mut app.settings.scan_depth, 0..=crate::state::UserSettings::SCAN_DEPTH_MAX));
                ui.end_row();
                theme::grid_label(ui, p, "Maximum pages:");
                ui.add(egui::DragValue::new(&mut app.settings.scan_max_pages).range(1..=crate::state::UserSettings::SCAN_MAX_PAGES_MAX).speed(5.0));
                ui.end_row();
            });
            ui.add_space(2.0);
            ui.label(RichText::new("Depth 0 audits only the start page.").size(theme::FONT_CAPTION).color(p.disabled));
        }
        (SettingsPage::Scanner, "Request pacing") => {
            egui::Grid::new("settings_scan_pacing").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
                theme::grid_label(ui, p, "Delay between requests:");
                ui.add(egui::DragValue::new(&mut app.settings.scan_delay_ms).range(0..=60000).suffix(" ms"));
                ui.end_row();
            });
            ui.add_space(2.0);
            ui.label(RichText::new("A scan sends one request at a time; 0 sends the next as soon as the last is answered.").size(theme::FONT_CAPTION).color(p.disabled));
        }
        (SettingsPage::Scanner | SettingsPage::Intruder, "Retries and backing off") => {
            egui::Grid::new(("settings_pool", title)).num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
                theme::grid_label(ui, p, "Retries on network failure:");
                ui.add(egui::DragValue::new(&mut app.settings.pool_retries).range(0..=10));
                ui.end_row();
                theme::grid_label(ui, p, "Longest pause:");
                ui.add(egui::DragValue::new(&mut app.settings.pool_max_backoff_secs).range(1..=600).suffix(" s"));
                ui.end_row();
            });
            ui.checkbox(&mut app.settings.pool_back_off, "Pause and retry when the target answers 429 or 503")
                .on_hover_text("Every request waits: for the Retry-After the target gave, or a pause that doubles each time");
            ui.add_space(2.0);
            ui.label(RichText::new("A request that got no response is tried again after 0.5 s, then 1 s, 2 s…; the delay between requests applies across every worker.").size(theme::FONT_CAPTION).color(p.disabled));
        }
        (SettingsPage::Intruder, "Attack execution") => {
            egui::Grid::new("settings_intruder_exec").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
                theme::grid_label(ui, p, "Concurrent connections:");
                ui.add(egui::Slider::new(&mut app.int_concurrency, 1..=50));
                ui.end_row();
                theme::grid_label(ui, p, "Delay between requests:");
                ui.add(egui::DragValue::new(&mut app.int_delay_ms).range(0..=60000).suffix(" ms"));
                ui.end_row();
            });
        }
        (SettingsPage::Intruder, "Automatic payload placement") => {
            ui.checkbox(&mut app.int_update_host, "Update Host header to match target")
                .on_hover_text("Off: send the Host header written in the request template");
        }
        (SettingsPage::Repeater, "Connections") => {
            let timeout = match &mut app.overrides.http_timeout_secs {
                Some(v) => v,
                None => &mut app.settings.http_timeout_secs,
            };
            ui.horizontal(|ui| {
                theme::grid_label(ui, p, "HTTP client timeout:");
                ui.add(egui::DragValue::new(timeout).range(crate::state::UserSettings::HTTP_TIMEOUT_RANGE).speed(0.5).suffix(" s"));
                if theme::plain_button(ui, p, "Reset", *timeout != crate::state::DEFAULT_HTTP_TIMEOUT).clicked() {
                    *timeout = crate::state::DEFAULT_HTTP_TIMEOUT;
                }
            });
            ui.label(RichText::new("Raise for slow or time-based tests.").size(theme::FONT_CAPTION).color(p.disabled));
        }
        (SettingsPage::Repeater, "Message modification") => {
            ui.checkbox(&mut app.rep_unpack, "Unpack compressed responses")
                .on_hover_text("Decompress gzip and deflate response bodies. Brotli is shown as received.");
            ui.label(RichText::new("Content-Length is calculated from the body and requests use CRLF line endings.").size(theme::FONT_CAPTION).color(p.disabled));
        }
        (SettingsPage::Repeater, "Redirects") => {
            ui.horizontal(|ui| {
                ui.radio_value(&mut app.rep_follow, false, "Never");
                ui.radio_value(&mut app.rep_follow, true, "Always").on_hover_text("Follow up to 5 redirects");
            });
        }
        (SettingsPage::Sequencer, "Live capture") => {
            ui.horizontal(|ui| {
                theme::grid_label(ui, p, "Capture threads:");
                ui.add(egui::Slider::new(&mut app.sequencer_threads, 1..=20));
            });
        }
        (SettingsPage::NetworkConnections, "Upstream proxy") => upstream_proxy(app, ui, p),
        (SettingsPage::NetworkConnections, "Platform authentication") => platform_auth(app, ui, p),
        (SettingsPage::NetworkConnections, "Session handling") => session_handling(app, ui, p),
        (SettingsPage::NetworkConnections, "Login macros") => login_macros(app, ui, p),
        (SettingsPage::NetworkConnections, "User identities") => user_identities(app, ui, p),
        (SettingsPage::NetworkTls, "Client TLS certificates") => client_certs(app, ui, p),
        (SettingsPage::NetworkTls, "Upstream TLS") => {
            let verify = match &mut app.overrides.verify_upstream_tls {
                Some(v) => v,
                None => &mut app.settings.protocol.verify_upstream_tls,
            };
            ui.checkbox(verify, "Verify upstream server certificates")
                .on_hover_text("On: require a trusted certificate matching the host. Off: accept any certificate (e.g. self-signed targets).");
            let (text, col) = if *verify {
                ("Self-signed, expired, or mismatched certificates are rejected (502 Bad Gateway).", p.disabled)
            } else {
                ("Any certificate is accepted so internal/self-signed targets work (no upstream MITM verification).", p.medium)
            };
            ui.add(egui::Label::new(RichText::new(text).size(theme::FONT_CAPTION).color(col)).wrap());
        }
        (SettingsPage::NetworkTls, "HTTP/2") => {
            ui.checkbox(&mut app.settings.protocol.enable_http2, "Enable HTTP/2 (ALPN h2)")
                .on_hover_text("Negotiate HTTP/2 over TLS ALPN with browsers and upstream servers, and in Repeater Auto mode.");
            let h2_note = if app.settings.protocol.enable_http2 {
                "ALPN advertises h2 and http/1.1 on both browser and upstream TLS connections."
            } else {
                "HTTP/2 disabled; all TLS connections advertise http/1.1 only."
            };
            ui.add(egui::Label::new(RichText::new(h2_note).size(theme::FONT_CAPTION).color(p.disabled)).wrap());
        }
        (SettingsPage::Display, "Display scaling") => {
            let zoom = ui.ctx().zoom_factor();
            ui.horizontal(|ui| {
                theme::grid_label(ui, p, "Zoom:");
                for z in [0.8_f32, 1.0, 1.25, 1.5] {
                    let on = (zoom - z).abs() < 0.01;
                    if pill(ui, p, &format!("{z}x"), on).clicked() {
                        app.settings.zoom_factor = z;
                        ui.ctx().set_zoom_factor(z);
                    }
                }
            });
        }
        (SettingsPage::Display, "Editor font size") => {
            ui.horizontal(|ui| {
                theme::grid_label(ui, p, "Font size:");
                ui.add(egui::DragValue::new(&mut app.settings.editor_font_size).range(crate::state::UserSettings::FONT_RANGE).speed(0.25).fixed_decimals(1).suffix(" pt"));
                if theme::plain_button(ui, p, "Reset", (app.settings.editor_font_size - crate::editor::DEFAULT_FONT).abs() > 0.01).clicked() {
                    app.settings.editor_font_size = crate::editor::DEFAULT_FONT;
                }
            });
        }
        (SettingsPage::Proxy, "Storage and limits") => storage_limits(app, ui, p),
        (SettingsPage::Proxy, "Browser") => browser_profile(app, ui, p),
        (SettingsPage::ExternalTools, _) => external_tools(app, ui, p),
        (SettingsPage::Interactor, "Default relay server") => {
            ui.horizontal(|ui| {
                theme::grid_label(ui, p, "Relay:");
                ui.add(
                    egui::TextEdit::singleline(&mut app.settings.interactor_default_server)
                        .desired_width(240.0)
                        .hint_text("relay.example.com"),
                );
                if theme::plain_button(ui, p, "Clear", !app.settings.interactor_default_server.is_empty()).clicked() {
                    app.settings.interactor_default_server.clear();
                }
            });
        }
        (SettingsPage::Interactor, "Polling") => {
            ui.horizontal(|ui| {
                theme::grid_label(ui, p, "Poll every:");
                ui.add(
                    egui::DragValue::new(&mut app.settings.interactor_poll_secs)
                        .range(crate::state::UserSettings::INTERACTOR_POLL_RANGE)
                        .speed(0.25)
                        .suffix(" s"),
                );
                let changed = app.settings.interactor_poll_secs != crate::state::DEFAULT_INTERACTOR_POLL_SECS;
                if theme::plain_button(ui, p, "Reset", changed).clicked() {
                    app.settings.interactor_poll_secs = crate::state::DEFAULT_INTERACTOR_POLL_SECS;
                }
            });
        }
        (SettingsPage::Display, "Default message view") => {
            let mut mode = app.settings.default_message_view;
            ui.horizontal(|ui| {
                for m in crate::viewer::MessageViewMode::ALL {
                    ui.radio_value(&mut mode, m, m.label());
                }
            });
            app.settings.default_message_view = mode;
        }
        (SettingsPage::Display, "Theme") => {
            let mut mode = app.eff().theme;
            ui.horizontal(|ui| {
                for m in ThemeMode::ALL {
                    ui.radio_value(&mut mode, m, m.label());
                }
            });
            if mode != app.eff().theme {
                app.set_theme(mode);
                theme::apply_theme(ui.ctx(), mode);
            }
        }
        (SettingsPage::Hotkeys, _) => hotkeys_editor(app, ui, p),
        _ => {}
    }
}


mod app_pages;
mod network_pages;

use app_pages::{browser_profile, ca_controls, external_tools, hotkeys_editor, storage_limits};
use network_pages::{
    client_certs, login_macros, platform_auth, proxy_listeners, session_handling,
    skip_extensions, tls_passthrough, upstream_proxy, user_identities,
};

#[cfg(test)]
mod tests;
