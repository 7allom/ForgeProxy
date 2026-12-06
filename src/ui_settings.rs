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
            main_area(app, &mut main_ui, p);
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

fn main_area(app: &mut App, ui: &mut Ui, p: &Palette) {
    let info = info(app.settings_page);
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
            let last = info.cards.len().saturating_sub(1);
            for (idx, c) in info.cards.iter().enumerate() {
                let top = ui.cursor().min;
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

fn proxy_listeners(app: &mut App, ui: &mut Ui, p: &Palette) {
    let edit_id = egui::Id::new("listener_edit");
    let mut editing: bool = ui.data(|d| d.get_temp(edit_id)).unwrap_or(false);
    let running = app.proxy.running.load(Ordering::SeqCst);
    ui.horizontal_top(|ui| {
        ui.vertical(|ui| {
            if theme::side_button(ui, p, if editing { "Done" } else { "Edit" }, true).clicked() {
                editing = !editing;
            }
        });
        // (minimum width, share of the spare width) for Running, Interface, Mode, Status
        const COLS: [(f32, f32); 4] = [(70.0, 0.0), (150.0, 0.55), (86.0, 0.0), (96.0, 0.45)];
        theme::fitted_table(ui, p, "listener_table", 22.0 + theme::WIDGET_ROW_HEIGHT + 2.0, &COLS, |ui, w| {
            theme::table_header(ui, p, &[("Running", w[0]), ("Interface", w[1]), ("Mode", w[2]), ("Status", w[3])]);
            let (_, cells) = theme::table_row_cells(ui, p, "proxy_listener_row", w, theme::WIDGET_ROW_HEIGHT, false, false, None);
            let mut on = running;
            let cb = egui::Rect::from_center_size(cells[0].center(), egui::vec2(18.0, 18.0));
            if ui.put(cb, egui::Checkbox::without_text(&mut on)).changed() {
                if on { ui_proxy::start_listener(app); } else { app.proxy.stop.store(true, Ordering::SeqCst); }
            }
            let iface = format!("{}:{}", app.proxy_host.trim(), app.proxy_port.trim());
            let mode = if app.settings.proxy_invisible { "Invisible" } else { "Standard" };
            let status = if running { "Running" } else { "Stopped" };
            theme::cell_text(ui, cells[1], &iface, p.text);
            theme::cell_text(ui, cells[2], mode, p.disabled);
            theme::cell_text(ui, cells[3], status, if running { p.st_done } else { p.disabled });
        });
    });
    if editing {
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            theme::grid_label(ui, p, "Interface:");
            ui.add_enabled(!running, egui::TextEdit::singleline(&mut app.proxy_host).desired_width(140.0));
            theme::grid_label(ui, p, "Port:");
            ui.add_enabled(!running, egui::TextEdit::singleline(&mut app.proxy_port).desired_width(64.0));
            ui.add_enabled(!running, egui::Checkbox::new(&mut app.settings.proxy_invisible, "Invisible / transparent mode"))
                .on_hover_text("Accept origin-form HTTP (via Host header) and direct TLS (via SNI) from non-proxy-aware clients");
        });
        if running {
            ui.label(RichText::new("Stop the listener to change its address or mode.").size(theme::FONT_CAPTION).color(p.disabled));
        }
    }
    if !app.proxy_msg.is_empty() {
        let lower = app.proxy_msg.to_ascii_lowercase();
        let col = if lower.contains("failed") || lower.contains("error") || lower.contains("couldn't") { p.error } else { p.text };
        ui.add(egui::Label::new(RichText::new(&app.proxy_msg).size(theme::FONT_CAPTION).color(col)).wrap());
    }
    // a listener other machines can reach: say so plainly, whether or not it's running
    if !crate::proxy::is_loopback_interface(&app.proxy_host) {
        ui.add_space(6.0);
        egui::Frame::new().fill(p.high.gamma_multiply(0.14)).stroke(egui::Stroke::new(1.0_f32, p.high))
            .corner_radius(p.corner).inner_margin(egui::Margin::symmetric(10, 6)).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    let (icon_r, _) = ui.allocate_exact_size(egui::vec2(14.0, 14.0), Sense::hover());
                    theme::paint_warning_icon(ui.painter(), icon_r.center(), p.high);
                    ui.label(bold("Listening beyond this machine", theme::FONT_UI).color(p.high));
                });
                ui.add(egui::Label::new(RichText::new(crate::proxy::exposed_listener_warning(&app.proxy_host)).size(theme::FONT_CAPTION).color(p.strong)).wrap());
            });
    }
    ui.data_mut(|d| d.insert_temp(edit_id, editing));

    ui.add_space(10.0);
    ui.label(bold("Additional listeners", theme::FONT_UI).color(p.strong));
    ui.label(RichText::new("Run extra interfaces or ports (including invisible/transparent listeners for non-proxy-aware clients).").size(theme::FONT_CAPTION).color(p.disabled));
    ui.add_space(4.0);
    let extra_sel_id = egui::Id::new("extra_listener_sel");
    let mut sel: Option<usize> = ui.data(|d| d.get_temp(extra_sel_id));
    sel = sel.filter(|&i| i < app.settings.extra_listeners.len());
    let mut toggle_action: Option<(usize, bool)> = None;
    ui.horizontal_top(|ui| {
        ui.vertical(|ui| {
            if theme::side_button(ui, p, "Add", true).clicked() {
                let next_id = app.settings.extra_listeners.iter().map(|l| l.id).max().unwrap_or(0) + 1;
                let next_port = app.settings.extra_listeners.iter().map(|l| l.port).max().unwrap_or(8080).saturating_add(1);
                app.settings.extra_listeners.push(crate::proxy::ListenerConfig { id: next_id, port: next_port, ..Default::default() });
                sel = Some(app.settings.extra_listeners.len() - 1);
            }
            if theme::side_button(ui, p, "Remove", sel.is_some()).clicked() {
                if let Some(i) = sel {
                    ui_proxy::stop_extra_listener(app, i);
                    let id = app.settings.extra_listeners.remove(i).id;
                    app.extra_listeners.retain(|r| r.id != id);
                    sel = None;
                }
            }
        });
        const ECOLS: [(f32, f32); 5] = [(64.0, 0.0), (140.0, 0.4), (78.0, 0.0), (130.0, 0.4), (80.0, 0.2)];
        theme::fitted_table(ui, p, "extra_listeners_table", 120.0, &ECOLS, |ui, w| {
            theme::table_header(ui, p, &[("Running", w[0]), ("Interface", w[1]), ("Mode", w[2]), ("Redirect", w[3]), ("Status", w[4])]);
            egui::ScrollArea::vertical().id_salt("extra_listeners_rows").max_height(96.0).min_scrolled_height(96.0).auto_shrink([false, false]).show(ui, |ui| {
                if app.settings.extra_listeners.is_empty() {
                    egui::Frame::new().inner_margin(egui::Margin::symmetric(8, 6)).show(ui, |ui| {
                        ui.label(RichText::new("No additional listeners configured.").size(theme::FONT_CAPTION).color(p.disabled));
                    });
                }
                for (i, cfg) in app.settings.extra_listeners.iter().enumerate() {
                    let rt_running = app.extra_listeners.iter().find(|r| r.id == cfg.id).is_some_and(|r| r.running.load(Ordering::SeqCst));
                    let (row, cells) = theme::table_row_cells(ui, p, ("extra_l", cfg.id), w, theme::WIDGET_ROW_HEIGHT, sel == Some(i), i % 2 == 1, None);
                    let mut on = rt_running;
                    let cb = egui::Rect::from_center_size(cells[0].center(), egui::vec2(18.0, 18.0));
                    if ui.put(cb, egui::Checkbox::without_text(&mut on)).changed() {
                        toggle_action = Some((i, on));
                    }
                    let iface = crate::upstream::authority(cfg.host.trim(), cfg.port);
                    let mode = if cfg.invisible { "Invisible" } else { "Standard" };
                    let redir = if cfg.redirect_host.trim().is_empty() {
                        "—".to_string()
                    } else if cfg.redirect_port != 0 {
                        format!("{}:{}", cfg.redirect_host.trim(), cfg.redirect_port)
                    } else {
                        cfg.redirect_host.trim().to_string()
                    };
                    let fg = if sel == Some(i) { p.selection_text } else { p.text };
                    theme::cell_text(ui, cells[1], &iface, fg);
                    theme::cell_text(ui, cells[2], mode, if sel == Some(i) { p.selection_text } else { p.disabled });
                    theme::cell_text(ui, cells[3], &redir, fg);
                    let st_col = if rt_running { p.st_done } else if sel == Some(i) { p.selection_text } else { p.disabled };
                    theme::cell_text(ui, cells[4], if rt_running { "Running" } else { "Stopped" }, st_col);
                    if row.clicked() {
                        sel = Some(i);
                    }
                }
            });
        });
    });
    if let Some((i, start_it)) = toggle_action {
        if start_it {
            ui_proxy::start_extra_listener(app, i);
        } else {
            ui_proxy::stop_extra_listener(app, i);
        }
    }
    if let Some(i) = sel.filter(|&i| i < app.settings.extra_listeners.len()) {
        let id = app.settings.extra_listeners[i].id;
        let rt_running = app.extra_listeners.iter().find(|r| r.id == id).is_some_and(|r| r.running.load(Ordering::SeqCst));
        let rt_err = app.extra_listeners.iter().find(|r| r.id == id).map(|r| r.error.clone()).unwrap_or_default();
        let cfg = &mut app.settings.extra_listeners[i];
        ui.add_space(6.0);
        if rt_running {
            ui.label(RichText::new("Stop this listener to edit its interface, port, or redirect settings.").size(theme::FONT_CAPTION).color(p.disabled));
            ui.add_space(2.0);
        }
        ui.add_enabled_ui(!rt_running, |ui| {
            egui::Grid::new("extra_listener_edit").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
                theme::grid_label(ui, p, "Interface / Port:");
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut cfg.host).desired_width(140.0).hint_text("127.0.0.1"));
                    ui.add(egui::DragValue::new(&mut cfg.port).range(1..=65535));
                });
                ui.end_row();
                theme::grid_label(ui, p, "Mode:");
                ui.checkbox(&mut cfg.invisible, "Invisible / transparent mode (Host header & TLS SNI)");
                ui.end_row();
                if cfg.invisible {
                    theme::grid_label(ui, p, "Redirect to host / port:");
                    ui.horizontal(|ui| {
                        ui.add(egui::TextEdit::singleline(&mut cfg.redirect_host).desired_width(160.0).hint_text("optional fixed target"));
                        ui.add(egui::DragValue::new(&mut cfg.redirect_port).range(0..=65535))
                            .on_hover_text("0 = use port from Host header (or 80/443)");
                    });
                    ui.end_row();
                    theme::grid_label(ui, p, "Upstream TLS:");
                    ui.checkbox(&mut cfg.force_tls, "Force HTTPS to target");
                    ui.end_row();
                }
            });
        });
        if !rt_err.is_empty() {
            ui.label(RichText::new(rt_err).size(theme::FONT_CAPTION).color(p.error));
        }
    }
    ui.data_mut(|d| d.insert_temp(extra_sel_id, sel));

    ui.add_space(10.0);
    ca_controls(app, ui, p);
}

/// Upstream proxy: on/off, HTTP CONNECT or SOCKS5, host, port, optional credentials, and
/// per-host routing rules evaluated before the default proxy.
fn upstream_proxy(app: &mut App, ui: &mut Ui, p: &Palette) {
    use crate::state::UpstreamProxyType;
    use crate::upstream::UpstreamRule;
    let up = match &mut app.overrides.upstream_proxy {
        Some(v) => v,
        None => &mut app.settings.upstream_proxy,
    };
    ui.checkbox(&mut up.enabled, "Use a default upstream proxy");
    ui.indent("upstream_proxy_fields", |ui| {
        ui.add_enabled_ui(up.enabled, |ui| {
            ui.horizontal(|ui| {
                if up.proxy_type == UpstreamProxyType::Direct {
                    up.proxy_type = UpstreamProxyType::HttpConnect;
                }
                ui.radio_value(&mut up.proxy_type, UpstreamProxyType::HttpConnect, "HTTP (CONNECT)")
                    .on_hover_text("HTTPS/tunnels via CONNECT host:port; plain HTTP sent with full URL");
                ui.radio_value(&mut up.proxy_type, UpstreamProxyType::Socks5, "SOCKS5")
                    .on_hover_text("Host names resolved by the proxy; supports RFC 1929 username/password");
            });
            ui.horizontal_wrapped(|ui| {
                theme::grid_label(ui, p, "Host:");
                let w = (ui.available_width() - 120.0).clamp(120.0, 220.0);
                ui.add(egui::TextEdit::singleline(&mut up.host).desired_width(w).hint_text("127.0.0.1"));
                theme::grid_label(ui, p, "Port:");
                ui.add(egui::DragValue::new(&mut up.port).range(1..=65535));
            });
            ui.horizontal_wrapped(|ui| {
                theme::grid_label(ui, p, "Username:");
                ui.add(egui::TextEdit::singleline(&mut up.username).desired_width(140.0).hint_text("optional"));
                theme::grid_label(ui, p, "Password:");
                ui.add(egui::TextEdit::singleline(&mut up.password).password(true).desired_width(140.0).hint_text("optional"));
            });
        });
    });
    match up.route() {
        Err(e) => { ui.label(RichText::new(e).size(theme::FONT_CAPTION).color(p.error)); }
        Ok(Some(r)) => {
            let kind = if r.kind == UpstreamProxyType::Socks5 { "SOCKS5" } else { "HTTP" };
            let auth = if r.username.is_empty() { "" } else { " (authenticated)" };
            ui.label(RichText::new(format!("Default: {kind} proxy at {}{auth}.", crate::upstream::authority(&r.host, r.port))).size(theme::FONT_CAPTION).color(p.disabled));
        }
        Ok(None) => { ui.label(RichText::new("Default: connecting to targets directly.").size(theme::FONT_CAPTION).color(p.disabled)); }
    }

    ui.add_space(10.0);
    ui.label(bold("Per-host routing rules", theme::FONT_UI).color(p.strong));
    ui.label(RichText::new("Matched top to bottom before the default proxy (e.g. localhost -> Direct, *.corp.internal -> HTTP proxy).").size(theme::FONT_CAPTION).color(p.disabled));
    ui.add_space(4.0);
    let sel_id = egui::Id::new("upstream_rule_sel");
    let mut sel: Option<usize> = ui.data(|d| d.get_temp(sel_id));
    sel = sel.filter(|&i| i < up.rules.len());
    ui.horizontal_top(|ui| {
        ui.vertical(|ui| {
            if theme::side_button(ui, p, "Add", true).clicked() {
                up.rules.push(UpstreamRule::default());
                sel = Some(up.rules.len() - 1);
            }
            if theme::side_button(ui, p, "Remove", sel.is_some()).clicked() {
                if let Some(i) = sel {
                    up.rules.remove(i);
                    sel = None;
                }
            }
            if theme::side_button(ui, p, "Up", sel.is_some_and(|i| i > 0)).clicked() {
                if let Some(i) = sel {
                    up.rules.swap(i, i - 1);
                    sel = Some(i - 1);
                }
            }
            if theme::side_button(ui, p, "Down", sel.is_some_and(|i| i + 1 < up.rules.len())).clicked() {
                if let Some(i) = sel {
                    up.rules.swap(i, i + 1);
                    sel = Some(i + 1);
                }
            }
        });
        const COLS: [(f32, f32); 4] = [(56.0, 0.0), (160.0, 0.45), (105.0, 0.0), (160.0, 0.55)];
        theme::fitted_table(ui, p, "upstream_rules_table", 140.0, &COLS, |ui, w| {
            theme::table_header(ui, p, &[("On", w[0]), ("Destination", w[1]), ("Route", w[2]), ("Upstream", w[3])]);
            egui::ScrollArea::vertical().id_salt("upstream_rules_rows").max_height(116.0).min_scrolled_height(116.0).auto_shrink([false, false]).show(ui, |ui| {
                if up.rules.is_empty() {
                    egui::Frame::new().inner_margin(egui::Margin::symmetric(8, 6)).show(ui, |ui| {
                        ui.label(RichText::new("No per-host routing rules — all traffic uses the default route above.").size(theme::FONT_CAPTION).color(p.disabled));
                    });
                }
                for (i, r) in up.rules.iter().enumerate() {
                    let kind = match r.proxy_type {
                        UpstreamProxyType::Direct => "Direct",
                        UpstreamProxyType::HttpConnect => "HTTP",
                        UpstreamProxyType::Socks5 => "SOCKS5",
                    };
                    let target = if r.proxy_type == UpstreamProxyType::Direct {
                        "—".to_string()
                    } else if r.host.trim().is_empty() {
                        "(unset)".to_string()
                    } else if r.username.is_empty() {
                        crate::upstream::authority(r.host.trim(), r.port)
                    } else {
                        format!("{}@{}", r.username, crate::upstream::authority(r.host.trim(), r.port))
                    };
                    let cells = [
                        (if r.enabled { "Yes" } else { "" }.to_string(), w[0], None),
                        (r.destination.clone(), w[1], None),
                        (kind.to_string(), w[2], None),
                        (target, w[3], None),
                    ];
                    if theme::table_row(ui, p, &cells, sel == Some(i), i % 2 == 1).clicked() {
                        sel = Some(i);
                    }
                }
            });
        });
    });
    if let Some(i) = sel.filter(|&i| i < up.rules.len()) {
        let r = &mut up.rules[i];
        ui.add_space(6.0);
        egui::Grid::new("upstream_rule_edit").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
            theme::grid_label(ui, p, "Enabled:");
            ui.checkbox(&mut r.enabled, "");
            ui.end_row();
            theme::grid_label(ui, p, "Destination host:");
            ui.add(egui::TextEdit::singleline(&mut r.destination).desired_width(220.0).hint_text("*.internal, localhost, or *"));
            ui.end_row();
            theme::grid_label(ui, p, "Route:");
            ui.horizontal(|ui| {
                ui.radio_value(&mut r.proxy_type, UpstreamProxyType::Direct, "Direct");
                ui.radio_value(&mut r.proxy_type, UpstreamProxyType::HttpConnect, "HTTP (CONNECT)");
                ui.radio_value(&mut r.proxy_type, UpstreamProxyType::Socks5, "SOCKS5");
            });
            ui.end_row();
            if r.proxy_type != UpstreamProxyType::Direct {
                theme::grid_label(ui, p, "Proxy host / port:");
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut r.host).desired_width(160.0).hint_text("127.0.0.1"));
                    ui.add(egui::DragValue::new(&mut r.port).range(1..=65535));
                });
                ui.end_row();
                theme::grid_label(ui, p, "Username / password:");
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut r.username).desired_width(120.0).hint_text("optional"));
                    ui.add(egui::TextEdit::singleline(&mut r.password).password(true).desired_width(120.0).hint_text("optional"));
                });
                ui.end_row();
            }
        });
    }
    ui.data_mut(|d| d.insert_temp(sel_id, sel));
}

/// Project-scoped cookie jar and automatic session-handling rules.
fn session_handling(app: &mut App, ui: &mut Ui, p: &Palette) {
    let mut mgr = app.session.lock().unwrap_or_else(|e| e.into_inner());
    let macro_names: Vec<String> = mgr.macros.iter().map(|m| m.name.clone()).collect();
    ui.horizontal(|ui| {
        ui.label(bold(format!("Cookie jar ({} cookies)", mgr.cookie_jar.entries.len()), theme::FONT_UI).color(p.strong));
        if theme::plain_button(ui, p, "Clear jar", !mgr.cookie_jar.entries.is_empty()).clicked() {
            mgr.cookie_jar.clear();
        }
    });
    if !mgr.cookie_jar.entries.is_empty() {
        ui.add_space(4.0);
        theme::input_frame(p).inner_margin(egui::Margin::same(6)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            egui::ScrollArea::vertical().id_salt("settings_cookie_jar").max_height(100.0).min_scrolled_height(80.0).auto_shrink([false, true]).show(ui, |ui| {
                for c in &mgr.cookie_jar.entries {
                    ui.label(
                        RichText::new(format!(
                            "{} = {} ({}{}){}{}",
                            c.name,
                            if c.value.len() > 28 { format!("{}…", &c.value[..c.value.floor_char_boundary(28)]) } else { c.value.clone() },
                            c.domain,
                            c.path,
                            if c.secure { " [Secure]" } else { "" },
                            if c.http_only { " [HttpOnly]" } else { "" },
                        ))
                        .size(theme::FONT_CAPTION)
                        .monospace()
                        .color(p.text),
                    );
                }
            });
        });
    }
    if !mgr.vars.is_empty() {
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label(bold(format!("Extracted variables ({})", mgr.vars.len()), theme::FONT_UI).color(p.strong));
            if theme::plain_button(ui, p, "Clear vars", true).clicked() {
                mgr.vars.clear();
            }
        });
        let mut pairs: Vec<(&String, &String)> = mgr.vars.iter().collect();
        pairs.sort_by_key(|(k, _)| *k);
        theme::input_frame(p).inner_margin(egui::Margin::same(6)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            egui::ScrollArea::vertical().id_salt("settings_extracted_vars").max_height(100.0).auto_shrink([false, true]).show(ui, |ui| {
                for (k, v) in pairs {
                    ui.label(
                        RichText::new(format!(
                            "{{{{{k}}}}} = {}",
                            if v.len() > 36 { format!("{}…", &v[..v.floor_char_boundary(36)]) } else { v.clone() },
                        ))
                        .size(theme::FONT_CAPTION)
                        .monospace()
                        .color(p.text),
                    );
                }
            });
        });
    }
    ui.add_space(8.0);
    ui.horizontal(|ui| {
        ui.label(bold("Session rules", theme::FONT_UI).color(p.strong));
        if theme::plain_button(ui, p, "Add rule", true).clicked() {
            let n = mgr.rules.len() + 1;
            mgr.rules.push(crate::session::SessionRule { name: format!("Rule {n}"), ..Default::default() });
        }
    });
    let mut remove_idx = None;
    for (idx, rule) in mgr.rules.iter_mut().enumerate() {
        ui.add_space(4.0);
        ui.push_id(("sess_rule_card", idx), |ui| {
            egui::Frame::new()
                .fill(p.deep)
                .stroke(egui::Stroke::new(1.0_f32, p.border_subtle))
                .corner_radius(egui::CornerRadius::same(p.corner))
                .inner_margin(egui::Margin::same(8))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        ui.checkbox(&mut rule.enabled, "");
                        ui.add(egui::TextEdit::singleline(&mut rule.name).desired_width(130.0).hint_text("Rule name"));
                        ui.label(RichText::new("Host:").size(theme::FONT_CAPTION).color(p.disabled));
                        ui.add(egui::TextEdit::singleline(&mut rule.host_pattern).desired_width(110.0).hint_text("* or *.host"));
                        egui::ComboBox::from_id_salt(("sess_rule_macro", idx))
                            .selected_text(if rule.macro_name.is_empty() { "No macro" } else { &rule.macro_name })
                            .width(130.0)
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut rule.macro_name, String::new(), "No macro");
                                for mn in &macro_names {
                                    ui.selectable_value(&mut rule.macro_name, mn.clone(), mn);
                                }
                            });
                        if theme::plain_button(ui, p, "Remove", true).clicked() {
                            remove_idx = Some(idx);
                        }
                    });
                    ui.horizontal_wrapped(|ui| {
                        ui.checkbox(&mut rule.use_cookie_jar, "Cookie jar");
                        ui.checkbox(&mut rule.apply_scanner, "Scanner");
                        ui.checkbox(&mut rule.apply_repeater, "Repeater");
                        ui.checkbox(&mut rule.apply_intruder, "Intruder");
                    });
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("Status codes:").size(theme::FONT_CAPTION).color(p.disabled));
                        // Keep a raw draft in ctx.data so typing partial numbers or trailing commas
                        // isn't wiped on the next frame before a valid 3-digit code is finished.
                        let draft_id = egui::Id::new(("sess_rule_codes_draft", idx));
                        let canonical = crate::session::format_status_codes(&rule.invalid_status_codes);
                        let mut draft: (String, String) = ui
                            .data(|d| d.get_temp(draft_id))
                            .unwrap_or((canonical.clone(), canonical.clone()));
                        if draft.1 != canonical {
                            draft = (canonical.clone(), canonical.clone());
                        }
                        let resp = ui.add(
                            egui::TextEdit::singleline(&mut draft.0)
                                .id_salt(("sess_rule_codes_edit", idx))
                                .desired_width(96.0)
                                .hint_text("401, 403"),
                        );
                        if resp.changed() {
                            let parsed = crate::session::parse_status_codes(&draft.0);
                            draft.1 = crate::session::format_status_codes(&parsed);
                            rule.invalid_status_codes = parsed;
                        }
                        if resp.lost_focus() {
                            draft.0 = draft.1.clone();
                        }
                        ui.data_mut(|d| d.insert_temp(draft_id, draft));
                        ui.label(RichText::new("Location:").size(theme::FONT_CAPTION).color(p.disabled));
                        ui.add(egui::TextEdit::singleline(&mut rule.invalid_location_contains).desired_width(90.0).hint_text("/login"));
                        ui.label(RichText::new("Body:").size(theme::FONT_CAPTION).color(p.disabled));
                        ui.add(egui::TextEdit::singleline(&mut rule.invalid_body_contains).desired_width(100.0).hint_text("Sign in"));
                    });
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("Inject header:").size(theme::FONT_CAPTION).color(p.disabled));
                        ui.add(egui::TextEdit::singleline(&mut rule.inject_header_name).desired_width(100.0).hint_text("Authorization"));
                        ui.add(egui::TextEdit::singleline(&mut rule.inject_header_template).desired_width(150.0).hint_text("Bearer {{token}}"));
                    });
                });
        });
    }
    if let Some(i) = remove_idx {
        mgr.rules.remove(i);
    }
}

/// Recorded login macros with response extractors (regex, header, JSON pointer).
fn login_macros(app: &mut App, ui: &mut Ui, p: &Palette) {
    let mut run_macro: Option<crate::session::LoginMacro> = None;
    let mut record_from_history = false;
    {
        let mut mgr = app.session.lock().unwrap_or_else(|e| e.into_inner());
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            if !mgr.macros.is_empty() {
                app.sess_macro_sel = app.sess_macro_sel.min(mgr.macros.len() - 1);
                let cur = mgr.macros[app.sess_macro_sel].name.clone();
                egui::ComboBox::from_id_salt("settings_login_macro_sel")
                    .selected_text(&cur)
                    .width(160.0)
                    .show_ui(ui, |ui| {
                        for (idx, m) in mgr.macros.iter().enumerate() {
                            ui.selectable_value(&mut app.sess_macro_sel, idx, &m.name);
                        }
                    });
            }
            ui.add(egui::TextEdit::singleline(&mut app.sess_new_macro_name).desired_width(130.0).hint_text("New macro name"));
            if theme::plain_button(ui, p, "Add", !app.sess_new_macro_name.trim().is_empty()).clicked() {
                mgr.macros.push(crate::session::LoginMacro { name: app.sess_new_macro_name.trim().to_string(), steps: Vec::new() });
                app.sess_macro_sel = mgr.macros.len() - 1;
                app.sess_new_macro_name.clear();
            }
            if !mgr.macros.is_empty() && theme::plain_button(ui, p, "Delete", true).clicked() {
                mgr.macros.remove(app.sess_macro_sel);
                app.sess_macro_sel = app.sess_macro_sel.min(mgr.macros.len().saturating_sub(1));
            }
            if !mgr.macros.is_empty() && theme::plain_button(ui, p, "Add last Proxy req", true).clicked() {
                record_from_history = true;
            }
            if !mgr.macros.is_empty()
                && theme::plain_button(
                    ui,
                    p,
                    if app.sess_macro_running { "Running..." } else { "Test macro" },
                    !app.sess_macro_running && !mgr.macros[app.sess_macro_sel].steps.is_empty(),
                )
                .clicked()
            {
                run_macro = Some(mgr.macros[app.sess_macro_sel].clone());
            }
        });
        if !app.sess_msg.is_empty() {
            ui.add_space(4.0);
            ui.label(RichText::new(&app.sess_msg).size(theme::FONT_CAPTION).color(p.disabled));
        }
        if let Some(m) = mgr.macros.get_mut(app.sess_macro_sel) {
            ui.add_space(6.0);
            if theme::plain_button(ui, p, "Add step", true).clicked() {
                m.steps.push(crate::session::MacroStep { method: "POST".into(), ..Default::default() });
            }
            let mut rem_step = None;
            for (si, step) in m.steps.iter_mut().enumerate() {
                ui.add_space(4.0);
                ui.push_id(("macro_step_card", app.sess_macro_sel, si), |ui| {
                    egui::Frame::new()
                        .fill(p.deep)
                        .stroke(egui::Stroke::new(1.0_f32, p.border_subtle))
                        .corner_radius(egui::CornerRadius::same(p.corner))
                        .inner_margin(egui::Margin::same(6))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.add(egui::TextEdit::singleline(&mut step.method).desired_width(54.0).hint_text("POST"));
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if theme::plain_button(ui, p, "×", true).on_hover_text("Remove step").clicked() {
                                        rem_step = Some(si);
                                    }
                                    let url_w = (ui.available_width() - 4.0).max(80.0);
                                    ui.add(egui::TextEdit::singleline(&mut step.url).desired_width(url_w).hint_text("https://target/login"));
                                });
                            });
                            // Preserve raw header draft while typing so partial header names and trailing
                            // newlines are not stripped on the next frame before `:` is entered.
                            let hdr_draft_id = egui::Id::new(("macro_step_hdr_draft", app.sess_macro_sel, si));
                            let canonical_hdr = crate::session::format_header_lines(&step.headers);
                            let mut hdr_draft: (String, String) = ui
                                .data(|d| d.get_temp(hdr_draft_id))
                                .unwrap_or((canonical_hdr.clone(), canonical_hdr.clone()));
                            if hdr_draft.1 != canonical_hdr {
                                hdr_draft = (canonical_hdr.clone(), canonical_hdr.clone());
                            }
                            let hdr_resp = ui.add(
                                egui::TextEdit::multiline(&mut hdr_draft.0)
                                    .id_salt(("macro_step_hdr_edit", app.sess_macro_sel, si))
                                    .desired_rows(2)
                                    .desired_width(f32::INFINITY)
                                    .hint_text("Headers (one Name: value per line, e.g. Content-Type: application/json)"),
                            );
                            if hdr_resp.changed() {
                                let parsed = crate::session::parse_header_lines(&hdr_draft.0);
                                hdr_draft.1 = crate::session::format_header_lines(&parsed);
                                step.headers = parsed;
                            }
                            if hdr_resp.lost_focus() {
                                hdr_draft.0 = hdr_draft.1.clone();
                            }
                            ui.data_mut(|d| d.insert_temp(hdr_draft_id, hdr_draft));
                            ui.add(egui::TextEdit::singleline(&mut step.body).desired_width(f32::INFINITY).hint_text("Body (may use {{var}} from earlier steps)"));
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("Extractors:").size(theme::FONT_CAPTION).color(p.disabled));
                                if theme::plain_button(ui, p, "+ Extractor", true).clicked() {
                                    step.extractors.push(crate::session::MacroExtractor::default());
                                }
                            });
                            let mut rem_ext = None;
                            for (ei, ext) in step.extractors.iter_mut().enumerate() {
                                ui.push_id(("macro_ext_row", si, ei), |ui| {
                                    ui.horizontal_wrapped(|ui| {
                                        ui.add(egui::TextEdit::singleline(&mut ext.var_name).desired_width(78.0).hint_text("var"));
                                        egui::ComboBox::from_id_salt(("macro_ext_tgt", si, ei))
                                            .selected_text(ext.target.label())
                                            .width(105.0)
                                            .show_ui(ui, |ui| {
                                                for t in [
                                                    crate::session::ExtractorTarget::BodyRegex,
                                            crate::session::ExtractorTarget::Header,
                                            crate::session::ExtractorTarget::JsonPointer,
                                        ] {
                                            ui.selectable_value(&mut ext.target, t, t.label());
                                        }
                                    });
                                        ui.add(egui::TextEdit::singleline(&mut ext.pattern).desired_width(140.0).hint_text("regex / header / /ptr"));
                                        if theme::plain_button(ui, p, "×", true).clicked() {
                                            rem_ext = Some(ei);
                                        }
                                    });
                                });
                            }
                            if let Some(ei) = rem_ext {
                                step.extractors.remove(ei);
                            }
                        });
                });
            }
            if let Some(si) = rem_step {
                m.steps.remove(si);
            }
        }
    }
    if record_from_history {
        if let Some(row) = app.history.rows().iter().rev().find(|r| r.tool == "Proxy").cloned() {
            if let Some(entry) = app.history.load(row.id) {
                let raw = entry.request.text();
                let base = crate::insertion::BaseRequest::from_raw(&entry.url, &raw);
                let mut mgr = app.session.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(m) = mgr.macros.get_mut(app.sess_macro_sel) {
                    m.steps.push(crate::session::MacroStep {
                        method: base.method,
                        url: base.url,
                        headers: base.headers,
                        body: base.body,
                        extractors: Vec::new(),
                    });
                    app.sess_msg = format!("Added step {} {} from Proxy history.", entry.method, entry.path);
                }
            }
        } else {
            app.sess_msg = "No Proxy history request found to record.".into();
        }
    }
    if let Some(m) = run_macro {
        crate::actions::test_login_macro(app, m);
    }
}

/// Secondary user and anonymous identities for multi-user access-control comparison.
fn user_identities(app: &mut App, ui: &mut Ui, p: &Palette) {
    let mut mgr = app.session.lock().unwrap_or_else(|e| e.into_inner());
    let macro_names: Vec<String> = mgr.macros.iter().map(|m| m.name.clone()).collect();
    ui.horizontal_wrapped(|ui| {
        if theme::plain_button(ui, p, "Add identity", true).clicked() {
            let n = mgr.identities.len() + 1;
            mgr.identities.push(crate::session::UserIdentity {
                name: format!("User {n}"),
                enabled: true,
                role: "low-priv".into(),
                ..Default::default()
            });
        }
        if theme::plain_button(ui, p, "Add Anonymous", true).clicked() {
            mgr.identities.push(crate::session::UserIdentity {
                name: "Anonymous".into(),
                enabled: true,
                role: "anonymous".into(),
                ..Default::default()
            });
        }
    });
    let mut rem = None;
    for (idx, id) in mgr.identities.iter_mut().enumerate() {
        ui.add_space(4.0);
        ui.push_id(("user_identity_card", idx), |ui| {
            egui::Frame::new()
                .fill(p.deep)
                .stroke(egui::Stroke::new(1.0_f32, p.border_subtle))
                .corner_radius(egui::CornerRadius::same(p.corner))
                .inner_margin(egui::Margin::same(6))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        ui.checkbox(&mut id.enabled, "");
                        ui.add(egui::TextEdit::singleline(&mut id.name).desired_width(110.0).hint_text("Name"));
                        ui.add(egui::TextEdit::singleline(&mut id.role).desired_width(85.0).hint_text("role"));
                        egui::ComboBox::from_id_salt(("user_id_macro", idx))
                            .selected_text(if id.macro_name.is_empty() { "Static creds" } else { &id.macro_name })
                            .width(120.0)
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut id.macro_name, String::new(), "Static creds");
                                for mn in &macro_names {
                                    ui.selectable_value(&mut id.macro_name, mn.clone(), mn);
                                }
                            });
                        if theme::plain_button(ui, p, "Remove", true).clicked() {
                            rem = Some(idx);
                        }
                    });
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("Cookie:").size(theme::FONT_CAPTION).color(p.disabled));
                        ui.add(egui::TextEdit::singleline(&mut id.cookie_header).desired_width(140.0).hint_text("sid=user_b"));
                        ui.label(RichText::new("Auth:").size(theme::FONT_CAPTION).color(p.disabled));
                        ui.add(egui::TextEdit::singleline(&mut id.auth_header).desired_width(140.0).hint_text("Bearer ..."));
                    });
                });
        });
    }
    if let Some(i) = rem {
        mgr.identities.remove(i);
    }
}

/// Settings > Network > Connections > Platform authentication: per-host Basic/Bearer/Digest/NTLM.
fn platform_auth(app: &mut App, ui: &mut Ui, p: &Palette) {
    use crate::auth::{AuthScheme, PlatformAuthRule};
    let rules = match &mut app.overrides.platform_auth {
        Some(v) => v,
        None => &mut app.settings.platform_auth,
    };
    let sel_id = egui::Id::new("platform_auth_sel");
    let mut sel: Option<usize> = ui.data(|d| d.get_temp(sel_id));
    sel = sel.filter(|&i| i < rules.len());
    ui.horizontal_top(|ui| {
        ui.vertical(|ui| {
            if theme::side_button(ui, p, "Add", true).clicked() {
                rules.push(PlatformAuthRule::default());
                sel = Some(rules.len() - 1);
            }
            if theme::side_button(ui, p, "Remove", sel.is_some()).clicked() {
                if let Some(i) = sel {
                    rules.remove(i);
                    sel = None;
                }
            }
            if theme::side_button(ui, p, "Up", sel.is_some_and(|i| i > 0)).clicked() {
                if let Some(i) = sel {
                    rules.swap(i, i - 1);
                    sel = Some(i - 1);
                }
            }
            if theme::side_button(ui, p, "Down", sel.is_some_and(|i| i + 1 < rules.len())).clicked() {
                if let Some(i) = sel {
                    rules.swap(i, i + 1);
                    sel = Some(i + 1);
                }
            }
        });
        const COLS: [(f32, f32); 4] = [(56.0, 0.0), (160.0, 0.5), (90.0, 0.0), (140.0, 0.5)];
        theme::fitted_table(ui, p, "platform_auth_table", 140.0, &COLS, |ui, w| {
            theme::table_header(ui, p, &[("On", w[0]), ("Host", w[1]), ("Scheme", w[2]), ("Identity", w[3])]);
            egui::ScrollArea::vertical().id_salt("platform_auth_rows").max_height(116.0).min_scrolled_height(116.0).auto_shrink([false, false]).show(ui, |ui| {
                if rules.is_empty() {
                    egui::Frame::new().inner_margin(egui::Margin::symmetric(8, 6)).show(ui, |ui| {
                        ui.label(RichText::new("No platform authentication rules configured.").size(theme::FONT_CAPTION).color(p.disabled));
                    });
                }
                for (i, r) in rules.iter().enumerate() {
                    let ident = match r.scheme {
                        AuthScheme::Bearer => if r.token.trim().is_empty() { "(unset)".into() } else { "Bearer token".into() },
                        AuthScheme::Ntlm if !r.domain.trim().is_empty() => format!("{}\\{}", r.domain.trim(), r.username),
                        _ => r.username.clone(),
                    };
                    let cells = [
                        (if r.enabled { "Yes" } else { "" }.to_string(), w[0], None),
                        (r.host.clone(), w[1], None),
                        (r.scheme.label().to_string(), w[2], None),
                        (ident, w[3], None),
                    ];
                    if theme::table_row(ui, p, &cells, sel == Some(i), i % 2 == 1).clicked() {
                        sel = Some(i);
                    }
                }
            });
        });
    });
    if let Some(i) = sel.filter(|&i| i < rules.len()) {
        let r = &mut rules[i];
        ui.add_space(6.0);
        egui::Grid::new("platform_auth_edit").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
            theme::grid_label(ui, p, "Enabled:");
            ui.checkbox(&mut r.enabled, "");
            ui.end_row();
            theme::grid_label(ui, p, "Destination host:");
            ui.add(egui::TextEdit::singleline(&mut r.host).desired_width(220.0).hint_text("api.internal, *.corp.local, or *"));
            ui.end_row();
            theme::grid_label(ui, p, "Scheme:");
            egui::ComboBox::from_id_salt("platform_auth_scheme")
                .selected_text(r.scheme.label())
                .show_ui(ui, |ui| {
                    for s in AuthScheme::ALL {
                        ui.selectable_value(&mut r.scheme, s, s.label());
                    }
                });
            ui.end_row();
            if r.scheme == AuthScheme::Bearer {
                theme::grid_label(ui, p, "Token:");
                ui.add(egui::TextEdit::singleline(&mut r.token).password(true).desired_width(240.0).hint_text("eyJ..."));
                ui.end_row();
            } else {
                if r.scheme == AuthScheme::Ntlm {
                    theme::grid_label(ui, p, "Domain:");
                    ui.add(egui::TextEdit::singleline(&mut r.domain).desired_width(180.0).hint_text("optional (e.g. CORP)"));
                    ui.end_row();
                }
                theme::grid_label(ui, p, "Username:");
                ui.add(egui::TextEdit::singleline(&mut r.username).desired_width(180.0));
                ui.end_row();
                theme::grid_label(ui, p, "Password:");
                ui.add(egui::TextEdit::singleline(&mut r.password).password(true).desired_width(180.0));
                ui.end_row();
            }
        });
    }
    ui.data_mut(|d| d.insert_temp(sel_id, sel));
}

/// Settings > Network > TLS / Protocols > Client TLS certificates: per-host PEM mTLS credentials.
fn client_certs(app: &mut App, ui: &mut Ui, p: &Palette) {
    use crate::auth::ClientCertRule;
    let certs = match &mut app.overrides.client_certs {
        Some(v) => v,
        None => &mut app.settings.client_certs,
    };
    let sel_id = egui::Id::new("client_cert_sel");
    let mut sel: Option<usize> = ui.data(|d| d.get_temp(sel_id));
    sel = sel.filter(|&i| i < certs.len());
    ui.horizontal_top(|ui| {
        ui.vertical(|ui| {
            if theme::side_button(ui, p, "Add", true).clicked() {
                certs.push(ClientCertRule::default());
                sel = Some(certs.len() - 1);
            }
            if theme::side_button(ui, p, "Remove", sel.is_some()).clicked() {
                if let Some(i) = sel {
                    certs.remove(i);
                    sel = None;
                }
            }
        });
        const COLS: [(f32, f32); 3] = [(56.0, 0.0), (160.0, 0.4), (220.0, 0.6)];
        theme::fitted_table(ui, p, "client_certs_table", 130.0, &COLS, |ui, w| {
            theme::table_header(ui, p, &[("On", w[0]), ("Host", w[1]), ("Certificate PEM", w[2])]);
            egui::ScrollArea::vertical().id_salt("client_certs_rows").max_height(106.0).min_scrolled_height(106.0).auto_shrink([false, false]).show(ui, |ui| {
                if certs.is_empty() {
                    egui::Frame::new().inner_margin(egui::Margin::symmetric(8, 6)).show(ui, |ui| {
                        ui.label(RichText::new("No client TLS certificates configured.").size(theme::FONT_CAPTION).color(p.disabled));
                    });
                }
                for (i, c) in certs.iter().enumerate() {
                    let cells = [
                        (if c.enabled { "Yes" } else { "" }.to_string(), w[0], None),
                        (c.host.clone(), w[1], None),
                        (c.cert_path.clone(), w[2], None),
                    ];
                    if theme::table_row(ui, p, &cells, sel == Some(i), i % 2 == 1).clicked() {
                        sel = Some(i);
                    }
                }
            });
        });
    });
    if let Some(i) = sel.filter(|&i| i < certs.len()) {
        let c = &mut certs[i];
        ui.add_space(6.0);
        let path_w = (ui.available_width() - 240.0).clamp(130.0, 260.0);
        let mut revalidate = false;
        egui::Grid::new("client_cert_edit").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
            theme::grid_label(ui, p, "Enabled:");
            ui.checkbox(&mut c.enabled, "");
            ui.end_row();
            theme::grid_label(ui, p, "Destination host:");
            ui.add(egui::TextEdit::singleline(&mut c.host).desired_width(path_w).hint_text("mtls.internal, *.corp.local, or *"));
            ui.end_row();
            theme::grid_label(ui, p, "Certificate (PEM):");
            ui.horizontal(|ui| {
                if ui.add(egui::TextEdit::singleline(&mut c.cert_path).desired_width(path_w).hint_text("client.pem or cert.crt")).changed() {
                    revalidate = true;
                }
                if theme::plain_button(ui, p, "Browse…", true).clicked() {
                    if let Some(path) = rfd::FileDialog::new().add_filter("PEM", &["pem", "crt", "cer"]).pick_file() {
                        c.cert_path = path.to_string_lossy().into_owned();
                        revalidate = true;
                    }
                }
            });
            ui.end_row();
            theme::grid_label(ui, p, "Private key (PEM):");
            ui.horizontal(|ui| {
                if ui.add(egui::TextEdit::singleline(&mut c.key_path).desired_width(path_w).hint_text("leave empty if inside cert file")).changed() {
                    revalidate = true;
                }
                if theme::plain_button(ui, p, "Browse…", true).clicked() {
                    if let Some(path) = rfd::FileDialog::new().add_filter("PEM key", &["pem", "key"]).pick_file() {
                        c.key_path = path.to_string_lossy().into_owned();
                        revalidate = true;
                    }
                }
            });
            ui.end_row();
        });
        if !c.cert_path.trim().is_empty() {
            // Cache disk + rustls PEM validation by (cert_path, key_path) so we do not hit the
            // filesystem and X.509 parser on every 60 Hz frame.
            let cache_id = egui::Id::new("client_cert_validation_cache");
            let key = (c.cert_path.clone(), c.key_path.clone());
            let cached: Option<(String, String, Result<String, String>)> = ui.ctx().data(|d| d.get_temp(cache_id));
            let result = match cached {
                Some((cp, kp, res)) if !revalidate && cp == key.0 && kp == key.1 => res,
                _ => {
                    let res = crate::auth::validate_client_cert(c);
                    ui.ctx().data_mut(|d| d.insert_temp(cache_id, (key.0, key.1, res.clone())));
                    res
                }
            };
            ui.horizontal(|ui| {
                match &result {
                    Ok(msg) => { ui.label(RichText::new(msg).size(theme::FONT_CAPTION).color(p.success)); }
                    Err(e) => { ui.label(RichText::new(e).size(theme::FONT_CAPTION).color(p.error)); }
                }
                if theme::compact_button(ui, p, "Re-check", true).clicked() {
                    ui.ctx().data_mut(|d| d.remove::<(String, String, Result<String, String>)>(cache_id));
                }
            });
        }
    }
    ui.data_mut(|d| d.insert_temp(sel_id, sel));
}

/// Skipped file extensions: list + inline add input.
fn skip_extensions(app: &mut App, ui: &mut Ui, p: &Palette) {
    let n = app.skip_extensions.len();
    let sel = app.skip_extensions_sel.filter(|&i| i < n);
    let ext = app.skip_extensions_new.trim().trim_start_matches('.').to_ascii_lowercase();
    let valid = !ext.is_empty() && ext.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    let duplicate = app.skip_extensions.iter().any(|e| e.eq_ignore_ascii_case(&ext));
    let mut add = false;
    ui.horizontal_top(|ui| {
        ui.vertical(|ui| {
            if theme::side_button(ui, p, "Remove", sel.is_some()).clicked() {
                if let Some(i) = sel {
                    app.skip_extensions.remove(i);
                    app.skip_extensions_sel = None;
                }
            }
            if theme::side_button(ui, p, "Defaults", app.skip_extensions != crate::rules::default_skip_extensions())
                .on_hover_text("Restore the default list").clicked() {
                app.skip_extensions = crate::rules::default_skip_extensions();
                app.skip_extensions_sel = None;
            }
        });
        const COLS: [(f32, f32); 1] = [(200.0, 1.0)];
        let rows_h = theme::ROW_HEIGHT * 6.0;
        theme::fitted_table(ui, p, "skip_extensions_table", 22.0 + rows_h + 2.0, &COLS, |ui, w| {
            theme::table_header(ui, p, &[("Extension", w[0])]);
            egui::ScrollArea::vertical().id_salt("skip_extensions_rows").max_height(rows_h).min_scrolled_height(rows_h).auto_shrink([false, false]).show(ui, |ui| {
                if app.skip_extensions.is_empty() {
                    egui::Frame::new().inner_margin(egui::Margin::symmetric(8, 6)).show(ui, |ui| {
                        ui.label(RichText::new("No extensions — Intercept holds every request.").size(theme::FONT_CAPTION).color(p.disabled));
                    });
                }
                for (i, e) in app.skip_extensions.iter().enumerate() {
                    if theme::table_row(ui, p, &[(format!(".{e}"), w[0], None)], sel == Some(i), i % 2 == 1).clicked() {
                        app.skip_extensions_sel = Some(i);
                    }
                }
            });
        });
    });
    ui.add_space(6.0);
    ui.horizontal_wrapped(|ui| {
        theme::grid_label(ui, p, "Extension:");
        let field = ui.add(egui::TextEdit::singleline(&mut app.skip_extensions_new).desired_width(160.0).hint_text("png or .woff2"));
        if field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) && valid && !duplicate {
            add = true;
        }
        if theme::plain_button(ui, p, "Add", valid && !duplicate)
            .on_disabled_hover_text("Enter an extension such as png or .woff2")
            .clicked()
        {
            add = true;
        }
        if duplicate {
            ui.label(RichText::new("already listed").size(theme::FONT_CAPTION).color(p.disabled));
        }
    });
    if !app.proxy.use_rules.load(Ordering::SeqCst) {
        ui.label(RichText::new("Request interception rules are off, so this list is currently inactive.").size(theme::FONT_CAPTION).color(p.disabled));
    }
    if add {
        app.skip_extensions.push(ext);
        app.skip_extensions_new.clear();
        app.skip_extensions_sel = Some(app.skip_extensions.len() - 1);
    }
}

/// TLS pass-through: list + inline add input.
fn tls_passthrough(app: &mut App, ui: &mut Ui, p: &Palette) {
    let n = app.tls_passthrough.len();
    let sel = app.tls_passthrough_sel.filter(|&i| i < n);
    let pattern = app.tls_passthrough_new.trim().to_ascii_lowercase();
    let valid = !pattern.is_empty() && !pattern.contains(char::is_whitespace) && !pattern.contains('/')
        && pattern != "*." && pattern != ".";
    let duplicate = app.tls_passthrough.iter().any(|r| r.eq_ignore_ascii_case(&pattern));
    let mut add = false;
    ui.horizontal_top(|ui| {
        ui.vertical(|ui| {
            if theme::side_button(ui, p, "Remove", sel.is_some()).clicked() {
                if let Some(i) = sel {
                    app.tls_passthrough.remove(i);
                    app.tls_passthrough_sel = None;
                }
            }
        });
        const COLS: [(f32, f32); 1] = [(200.0, 1.0)];
        let rows_h = theme::ROW_HEIGHT * 5.0;
        theme::fitted_table(ui, p, "tls_passthrough_table", 22.0 + rows_h + 2.0, &COLS, |ui, w| {
            theme::table_header(ui, p, &[("Host pattern", w[0])]);
            egui::ScrollArea::vertical().id_salt("tls_passthrough_rows").max_height(rows_h).min_scrolled_height(rows_h).auto_shrink([false, false]).show(ui, |ui| {
                if app.tls_passthrough.is_empty() {
                    egui::Frame::new().inner_margin(egui::Margin::symmetric(8, 6)).show(ui, |ui| {
                        ui.label(RichText::new("No hosts — all HTTPS hosts are decrypted while Intercept HTTPS is on.").size(theme::FONT_CAPTION).color(p.disabled));
                    });
                }
                for (i, rule) in app.tls_passthrough.iter().enumerate() {
                    if theme::table_row(ui, p, &[(rule.clone(), w[0], None)], sel == Some(i), i % 2 == 1).clicked() {
                        app.tls_passthrough_sel = Some(i);
                    }
                }
            });
        });
    });
    ui.add_space(6.0);
    ui.horizontal_wrapped(|ui| {
        theme::grid_label(ui, p, "Host:");
        let w = (ui.available_width() - 120.0).clamp(160.0, 260.0);
        let field = ui.add(egui::TextEdit::singleline(&mut app.tls_passthrough_new).desired_width(w).hint_text("api.example.com or *.example.com"));
        if field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) && valid && !duplicate {
            add = true;
        }
        if theme::plain_button(ui, p, "Add", valid && !duplicate)
            .on_disabled_hover_text("Enter a host name or *.domain")
            .clicked()
        {
            add = true;
        }
        if duplicate {
            ui.label(RichText::new("already listed").size(theme::FONT_CAPTION).color(p.disabled));
        }
    });
    ui.label(RichText::new("\"*.example.com\" matches subdomains only, not example.com itself.").size(theme::FONT_CAPTION).color(p.disabled));
    if add {
        app.tls_passthrough.push(pattern);
        app.tls_passthrough_new.clear();
        app.tls_passthrough_sel = Some(app.tls_passthrough.len() - 1);
    }
}

/// Settings > Proxy > Storage and limits: the budget a long engagement runs within.
fn storage_limits(app: &mut App, ui: &mut Ui, p: &Palette) {
    let s = &mut app.settings;
    egui::Grid::new("storage_limits").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
        theme::grid_label(ui, p, "Keep at most:");
        ui.horizontal_wrapped(|ui| {
            ui.add(
                egui::DragValue::new(&mut s.max_entries)
                    .range(crate::rules::ENTRY_LIMIT_RANGE)
                    .speed(50.0)
                    .suffix(" entries"),
            );
            if theme::plain_button(ui, p, "Reset", s.max_entries != crate::rules::MAX_RECORDED_REQUESTS).clicked() {
                s.max_entries = crate::rules::MAX_RECORDED_REQUESTS;
            }
        });
        ui.end_row();

        theme::grid_label(ui, p, "When that is reached:");
        ui.horizontal_wrapped(|ui| {
            ui.radio_value(&mut s.pause_when_full, false, "Evict oldest")
                .on_hover_text("Keep recording; the oldest entries are dropped as new ones arrive.");
            ui.radio_value(&mut s.pause_when_full, true, "Pause capture")
                .on_hover_text("Stop recording and keep what is already there. Resume from the Logger.");
        });
        ui.end_row();

        theme::grid_label(ui, p, "Read at most, per body:");
        ui.horizontal_wrapped(|ui| {
            ui.add(
                egui::DragValue::new(&mut s.max_body_kib)
                    .range(crate::rules::BODY_LIMIT_KIB_RANGE)
                    .speed(64.0)
                    .suffix(" KiB"),
            );
            ui.label(RichText::new(format!("~ {:.1} MiB", s.max_body_kib as f32 / 1024.0)).size(theme::FONT_CAPTION).color(p.disabled));
        });
        ui.end_row();

        theme::grid_label(ui, p, "Show at most, per message:");
        ui.horizontal_wrapped(|ui| {
            ui.add(
                egui::DragValue::new(&mut s.display_limit_kib)
                    .range(crate::rules::DISPLAY_LIMIT_KIB_RANGE)
                    .speed(32.0)
                    .suffix(" KiB"),
            );
            ui.label(RichText::new("a longer message opens cut short, and read-only").size(theme::FONT_CAPTION).color(p.disabled));
        });
        ui.end_row();
    });
    ui.add_space(2.0);
    ui.label(
        RichText::new("Applies to everything recording from now on, including senders already running.")
            .size(theme::FONT_CAPTION)
            .color(p.disabled),
    );
}

/// Settings > Proxy > Browser: what the Open browser button launches.
fn browser_profile(app: &mut App, ui: &mut Ui, p: &Palette) {
    let s = &mut app.settings;
    let field_w = (ui.available_width() - 250.0).clamp(140.0, 320.0);
    egui::Grid::new("browser_profile").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
        theme::grid_label(ui, p, "Browser:");
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut s.browser_binary)
                    .desired_width(field_w)
                    .hint_text("found automatically when empty"),
            );
            if theme::plain_button(ui, p, "Choose…", true).clicked() {
                if let Some(path) = rfd::FileDialog::new().pick_file() {
                    s.browser_binary = path.display().to_string();
                }
            }
            if theme::plain_button(ui, p, "Clear", !s.browser_binary.is_empty()).clicked() {
                s.browser_binary.clear();
            }
        });
        ui.end_row();

        theme::grid_label(ui, p, "Profile folder:");
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut s.browser_profile_dir)
                    .desired_width(field_w)
                    .hint_text("temporary profile when empty"),
            );
            if theme::plain_button(ui, p, "Choose…", true).clicked() {
                if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                    s.browser_profile_dir = dir.display().to_string();
                }
            }
            if theme::plain_button(ui, p, "Clear", !s.browser_profile_dir.is_empty()).clicked() {
                s.browser_profile_dir.clear();
            }
        });
        ui.end_row();

        theme::grid_label(ui, p, "Extra arguments:");
        ui.add(
            egui::TextEdit::singleline(&mut s.browser_extra_args)
                .desired_width((field_w + 80.0).min(ui.available_width() - 8.0).max(140.0))
                .hint_text("--window-size=1280,900"),
        );
        ui.end_row();

        theme::grid_label(ui, p, "Open at:");
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut s.browser_start_url)
                    .desired_width(field_w)
                    .hint_text(crate::browser::DEFAULT_START_URL),
            );
            let changed = s.browser_start_url != crate::browser::DEFAULT_START_URL;
            if theme::plain_button(ui, p, "Reset", changed).clicked() {
                s.browser_start_url = crate::browser::DEFAULT_START_URL.to_string();
            }
        });
        ui.end_row();
    });
    ui.add_space(4.0);
    ui.label(
        RichText::new("Set a profile folder to persist cookies across launches. Arguments are split on spaces (no shell).")
            .size(theme::FONT_CAPTION)
            .color(p.disabled),
    );
}

/// Settings > External tools: what is registered, and the way to the tab that edits it.
fn external_tools(app: &mut App, ui: &mut Ui, p: &Palette) {
    let tools = &app.settings.external_tools;
    let plans = &app.settings.automation_plans;
    let runnable = tools.iter().filter(|t| t.is_runnable()).count();
    let count = |n: usize, one: &str, many: &str| if n == 1 { format!("1 {one}") } else { format!("{n} {many}") };
    ui.label(
        RichText::new(format!(
            "{} registered, {} of them ready to run; {}.",
            count(tools.len(), "program", "programs"),
            runnable,
            count(plans.len(), "pipeline", "pipelines")
        ))
        .size(theme::FONT_UI)
        .color(p.text),
    );
    ui.add_space(6.0);

    if tools.is_empty() && plans.is_empty() {
        ui.label(
            RichText::new("Nothing registered yet. Add programs and pipelines in the Automation tab.")
                .size(theme::FONT_CAPTION)
                .color(p.disabled),
        );
    } else {
        // (minimum width, share of the spare width) for Name, Program or steps, Input, Timeout
        const COLS: [(f32, f32); 4] = [(140.0, 0.3), (190.0, 0.45), (100.0, 0.25), (70.0, 0.0)];
        let rows = tools.len() + plans.len();
        let height = 22.0 + (rows as f32) * theme::ROW_HEIGHT + 4.0;
        let listing: Vec<(String, String, String, String, bool)> = tools
            .iter()
            .map(|t| {
                (
                    t.display_name(),
                    t.command.clone(),
                    t.stdin_mode.label().to_string(),
                    format!("{}s", t.timeout_secs),
                    t.is_runnable(),
                )
            })
            .chain(plans.iter().map(|pl| {
                let steps = if pl.steps.len() == 1 {
                    "1 step".to_string()
                } else {
                    format!("{} steps", pl.steps.len())
                };
                (pl.display_name(), steps, "Pipeline".to_string(), String::new(), pl.is_runnable())
            }))
            .collect();
        theme::fitted_table(ui, p, "ext_tools_summary", height, &COLS, |ui, w| {
            theme::table_header(
                ui,
                p,
                &[("Name", w[0]), ("Program or steps", w[1]), ("Input", w[2]), ("Timeout", w[3])],
            );
            for (i, (name, what, input, timeout, ready)) in listing.iter().enumerate() {
                let fg = if *ready { p.text } else { p.disabled };
                let row = theme::table_row(
                    ui,
                    p,
                    &[
                        (name.clone(), w[0], Some(fg)),
                        (what.clone(), w[1], Some(fg)),
                        (input.clone(), w[2], Some(p.disabled)),
                        (timeout.clone(), w[3], Some(p.disabled)),
                    ],
                    false,
                    i % 2 == 1,
                );
                let spoken = [name.as_str(), what.as_str(), input.as_str(), timeout.as_str()]
                    .iter()
                    .filter(|part| !part.is_empty())
                    .cloned()
                    .collect::<Vec<&str>>()
                    .join(", ");
                row.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Label, true, &spoken));
            }
        });
    }

    ui.add_space(8.0);
    if theme::primary_button(ui, p, "Open Automation tab").clicked() {
        crate::ui_automation::open(app);
    }
}

/// Settings > Hotkeys: every action, the keys it carries, and the means to change them.
fn hotkeys_editor(app: &mut App, ui: &mut Ui, p: &Palette) {
    let mut capturing: Option<String> = app.hotkey_capturing.clone();
    let note_id = egui::Id::new("hotkey_note");
    let mut note: String = ui.data(|d| d.get_temp(note_id)).unwrap_or_default();

    let pressed = capturing.as_ref().and_then(|_| {
        ui.input(|i| {
            i.events.iter().find_map(|e| match e {
                egui::Event::Key { key, pressed: true, modifiers, .. } => Some(crate::hotkeys::Binding {
                    ctrl: if cfg!(target_os = "macos") { modifiers.command } else { modifiers.command || modifiers.ctrl },
                    alt: modifiers.alt,
                    shift: modifiers.shift,
                    key: *key,
                }),
                _ => None,
            })
        })
    });

    ui.horizontal_wrapped(|ui| {
        let customized = !app.settings.hotkeys.is_empty();
        if theme::plain_button(ui, p, "Reset all to defaults", customized).clicked() {
            app.settings.hotkeys.clear();
            note = "Every shortcut is back to its default.".into();
            capturing = None;
        }
        if capturing.is_some() {
            ui.label(RichText::new("Press keys… (Esc to cancel)").size(theme::FONT_CAPTION).color(p.accent));
        } else if !note.is_empty() {
            let col = if note.contains("back to its default") { p.success } else { p.warning };
            ui.add(egui::Label::new(RichText::new(&note).size(theme::FONT_CAPTION).color(col)).wrap());
        }
    });
    ui.add_space(4.0);

    let clashing = crate::hotkeys::clashes(&app.settings.hotkeys);
    let rows = crate::hotkeys::bindings(&app.settings.hotkeys);
    const COLS: [(f32, f32); 3] = [(220.0, 0.6), (140.0, 0.4), (72.0, 0.0)];
    let height = 22.0 + (rows.len() as f32) * theme::WIDGET_ROW_HEIGHT + 4.0;
    let mut set: Option<(String, crate::hotkeys::Binding)> = None;
    let mut reset: Option<String> = None;
    theme::fitted_table(ui, p, "hotkeys_table", height, &COLS, |ui, w| {
        theme::table_header(ui, p, &[("Action", w[0]), ("Shortcut", w[1]), ("", w[2])]);
        for (i, (meta, binding)) in rows.iter().enumerate() {
            let listening = capturing.as_deref() == Some(meta.id);
            let clash = clashing.contains(&meta.id);
            let (row, cells) = theme::table_row_cells(ui, p, ("hotkey", meta.id), w, theme::WIDGET_ROW_HEIGHT, listening, i % 2 == 1, None);
            theme::cell_text(ui, cells[0], meta.label, if listening { p.selection_text } else { p.text });
            let shown = if listening { "Press keys…".to_string() } else { binding.display_label() };
            let colour = if listening {
                p.selection_text
            } else if clash {
                p.error
            } else {
                p.strong
            };
            theme::cell_text(ui, cells[1], &shown, colour);
            let changed = app.settings.hotkeys.contains_key(meta.id);
            if changed {
                let r = ui.put(
                    cells[2].shrink2(egui::vec2(2.0, 2.0)),
                    egui::Button::new(RichText::new("Reset").size(theme::FONT_CAPTION).color(p.text))
                        .fill(p.header)
                        .stroke(egui::Stroke::new(1.0_f32, p.border_subtle))
                        .corner_radius(p.corner)
                        .min_size(egui::vec2(0.0, 18.0)),
                );
                if r.on_hover_text(format!("Back to {}", meta.default.display_label())).clicked() {
                    reset = Some(meta.id.to_string());
                }
            }
            row.widget_info(|| {
                egui::WidgetInfo::selected(egui::WidgetType::Button, true, listening, format!("{} ({shown})", meta.label))
            });
            if row.clicked() {
                capturing = Some(meta.id.to_string());
                note.clear();
            }
            if clash && !listening {
                row.on_hover_text("Another action has these keys as well. Change one of them.");
            }
            if listening {
                if let Some(binding) = pressed {
                    capturing = None;
                    if binding.key == egui::Key::Escape {
                        // gave up: the binding is left as it was
                    } else if let Some(reason) = binding.refusal() {
                        note = format!("{} cannot be used. {reason}", binding.display_label());
                    } else if let Some(taken) = rows.iter().find(|(o, b)| o.id != meta.id && *b == binding) {
                        note = format!("{} is already {}.", binding.display_label(), taken.0.label);
                    } else {
                        set = Some((meta.id.to_string(), binding));
                        note.clear();
                    }
                }
            }
        }
    });
    if let Some((id, binding)) = set {
        let default = crate::hotkeys::ACTIONS.iter().find(|a| a.id == id).map(|a| a.default);
        if default == Some(binding) {
            app.settings.hotkeys.remove(&id);
        } else {
            app.settings.hotkeys.insert(id, binding.label());
        }
    }
    if let Some(id) = reset {
        app.settings.hotkeys.remove(&id);
    }
    app.hotkey_capturing = capturing;
    ui.data_mut(|d| d.insert_temp(note_id, note));
}

/// Root CA: status, export (certificate only) and regenerate, under the listener table.
fn ca_controls(app: &mut App, ui: &mut Ui, p: &Palette) {
    ui.label(bold("Root CA certificate", theme::FONT_UI).color(p.strong));
    ui.add_space(2.0);
    match (&app.ca, &app.ca_error) {
        (Some(ca), _) => {
            ui.add(egui::Label::new(RichText::new(format!("CN={} · SHA-256 {}", crate::ca::COMMON_NAME, ca.fingerprint())).size(theme::FONT_CAPTION).monospace().color(p.text)).wrap());
            ui.add(egui::Label::new(RichText::new(format!("Stored in {}", crate::ca::config_dir().display())).size(theme::FONT_CAPTION).color(p.disabled)).wrap());
            match ca.not_after() {
                Some(expiry) => {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs() as i64);
                    let days = expiry.days_left(now);
                    let (text, colour) = if days < 0 {
                        (format!("Expired on {}", expiry.date()), p.error)
                    } else if expiry.needs_attention(now) {
                        (format!("Expires {} — in {days} days", expiry.date()), p.warning)
                    } else {
                        (format!("Expires {}", expiry.date()), p.disabled)
                    };
                    ui.label(RichText::new(text).size(theme::FONT_CAPTION).color(colour))
                        .on_hover_text("Past this date intercepted sites show a certificate error until a new root is generated and trusted.");
                }
                None => {
                    ui.label(RichText::new("Expires: unavailable").size(theme::FONT_CAPTION).color(p.disabled));
                }
            }
            if let Some(cache) = &app.tls_cache {
                ui.label(RichText::new(format!("Host certificates issued this session: {}", cache.len())).size(theme::FONT_CAPTION).color(p.disabled));
            }
            ui.label(
                RichText::new(format!(
                    "Phone / device download page: http://forgeproxy/ (via proxy) or http://{}:{}/",
                    app.proxy_host.trim(),
                    app.proxy_port.trim()
                ))
                .size(theme::FONT_CAPTION)
                .color(p.disabled),
            );
        }
        (None, Some(e)) => { ui.label(RichText::new(format!("Unavailable: {e}")).size(theme::FONT_CAPTION).color(p.error)); }
        (None, None) => { ui.label(RichText::new("Not loaded.").size(theme::FONT_CAPTION).color(p.disabled)); }
    }
    let have = app.ca.is_some();
    ui.add_space(4.0);
    let mut on = app.proxy.decrypt_https.load(Ordering::SeqCst);
    let cb = ui.add_enabled(have, egui::Checkbox::new(&mut on, "Intercept HTTPS (decrypt with this root CA)"))
        .on_hover_text("On: decrypt HTTPS for HTTP history, Intercept, and match-and-replace. Off: pass HTTPS through unopened.")
        .on_disabled_hover_text("Needs a root CA certificate");
    if cb.changed() {
        app.proxy.decrypt_https.store(on, Ordering::SeqCst);
        crate::proxy::log(&app.proxy.events, if on { "HTTPS interception turned on" } else { "HTTPS interception turned off" });
    }
    let note = if on && have {
        "Install this certificate as a trusted root in your proxy browser to avoid TLS warnings. Remove it after testing."
    } else {
        "HTTPS interception is off; traffic passes through unopened."
    };
    ui.add(egui::Label::new(RichText::new(note).size(theme::FONT_CAPTION).color(if on && have { p.medium } else { p.disabled })).wrap());
    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        theme::grid_label(ui, p, "Export folder:");
        let w = (ui.available_width() - 210.0).clamp(120.0, 280.0);
        ui.add(egui::TextEdit::singleline(&mut app.ca_export_dir).desired_width(w));
        for (label, ext) in [("Export DER", "der"), ("Export PEM", "pem")] {
            if theme::plain_button(ui, p, label, have).on_hover_text(format!("Write forgeproxy-ca.{ext} (certificate only, never private key)")).clicked() {
                if let Some(ca) = app.ca.clone() {
                    let dir = app.ca_export_dir.trim();
                    let base = if dir.is_empty() {
                        crate::paths::documents_dir()
                    } else {
                        std::path::PathBuf::from(dir)
                    };
                    let dest = base.join(format!("forgeproxy-ca.{ext}"));
                    let result = if ext == "der" { ca.export_cert_der(&dest) } else { ca.export_cert_pem(&dest) };
                    app.ca_msg = match result {
                        Ok(()) => { let m = format!("Exported the CA certificate to {}", dest.display()); crate::proxy::log(&app.proxy.events, m.clone()); m }
                        Err(e) => { let m = format!("Couldn't export to {}: {e}", dest.display()); crate::proxy::log_error(&app.proxy.events, m.clone()); m }
                    };
                }
            }
        }
    });
    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        let label = if have { "Regenerate CA certificate" } else { "Create a new CA certificate" };
        if theme::plain_button(ui, p, label, true).clicked() {
            app.ca_confirm_regenerate = true;
        }
        if theme::plain_button(ui, p, "Import CA…", true)
            .on_hover_text("Import an existing CA certificate (PEM) and matching private key (PEM)")
            .clicked()
        {
            if let Some(cert_path) = rfd::FileDialog::new()
                .set_title("Select CA certificate (PEM)")
                .add_filter("PEM certificate", &["pem", "crt", "cer"])
                .add_filter("All files", &["*"])
                .pick_file()
            {
                if let Some(key_path) = rfd::FileDialog::new()
                    .set_title("Select matching CA private key (PEM)")
                    .add_filter("PEM private key", &["key", "pem"])
                    .add_filter("All files", &["*"])
                    .pick_file()
                {
                    app.import_ca(&cert_path, &key_path);
                }
            }
        }
        if !app.ca_msg.is_empty() {
            let col = if app.ca_msg.starts_with("Couldn't") { p.error } else { p.text };
            ui.add(egui::Label::new(RichText::new(&app.ca_msg).size(theme::FONT_CAPTION).color(col)).wrap());
        }
    });
    if app.ca_confirm_regenerate {
        let modal = egui::Modal::new(egui::Id::new("ca_regenerate_confirm")).show(ui.ctx(), |ui| {
            ui.set_width(theme::modal_width(ui.ctx(), 420.0));
            ui.label(bold("Regenerate the root CA certificate?", theme::FONT_TITLE).color(p.strong));
            ui.add_space(6.0);
            ui.add(egui::Label::new(RichText::new("Regenerating will invalidate the previously trusted certificate in browsers. Continue?").color(p.text)).wrap());
            ui.add_space(4.0);
            ui.add(egui::Label::new(RichText::new(format!("The current certificate and key in {} will be overwritten.", crate::ca::config_dir().display())).size(theme::FONT_CAPTION).color(p.disabled)).wrap());
            ui.add_space(10.0);
            let mut choice = None;
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if theme::primary_button(ui, p, "Regenerate").clicked() { choice = Some(true); }
                if theme::plain_button(ui, p, "Cancel", true).clicked() { choice = Some(false); }
            });
            choice
        });
        match modal.inner {
            Some(true) => { app.ca_confirm_regenerate = false; app.regenerate_ca(); }
            Some(false) => app.ca_confirm_regenerate = false,
            None if modal.should_close() => app.ca_confirm_regenerate = false,
            None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_page_is_listed_once() {
        // the list is written out rather than taken from PAGES, so a page added to the enum
        // and forgotten in the sidebar is a failure here rather than a page nobody can reach
        for page in [
            SettingsPage::Proxy,
            SettingsPage::Scanner,
            SettingsPage::Intruder,
            SettingsPage::Repeater,
            SettingsPage::Sequencer,
            SettingsPage::Interactor,
            SettingsPage::ExternalTools,
            SettingsPage::NetworkConnections,
            SettingsPage::NetworkTls,
            SettingsPage::Display,
            SettingsPage::Hotkeys,
        ] {
            assert_eq!(PAGES.iter().filter(|i| i.page == page).count(), 1, "{page:?}");
        }
        // and every card on every page draws something: a card with no body is a title that
        // promises a setting and shows none
        for page in PAGES {
            assert!(!page.cards.is_empty(), "{:?} has no cards", page.page);
        }
    }

    #[test]
        fn search_pages() {
            let proxy = info(SettingsPage::Proxy);
            assert!(page_visible(proxy, ""));
            assert!(page_visible(proxy, "match and replace")); // card title
            assert!(page_visible(proxy, "tools")); // group
            assert!(!page_visible(proxy, "zoom"));
            assert!(page_visible(info(SettingsPage::Hotkeys), ""));
        }

    #[test]
    fn columns_fit_or_keep_their_minimums() {
        let cols = [(64.0, 0.0), (100.0, 1.0), (100.0, 3.0)];
        // room to spare: fixed column stays, the rest is shared 1:3
        assert_eq!(theme::fit_columns(664.0, &cols), vec![64.0, 200.0, 400.0]);
        // too narrow: minimums (the table then scrolls inside its own area)
        assert_eq!(theme::fit_columns(100.0, &cols), vec![64.0, 100.0, 100.0]);
    }

    #[test]
    fn deep_link_targets_exist() {
        // the command palette scrolls to these cards
        for (page, title) in crate::ui_palette::SETTINGS_LINKS {
            assert!(info(*page).cards.iter().any(|c| c.title == *title), "{title}");
        }
    }

    /// The Interactor page is in the sidebar and findable by what its cards are about.
    #[test]
    fn the_interactor_page_is_listed_and_searchable() {
        assert_eq!(PAGES.iter().filter(|i| i.page == SettingsPage::Interactor).count(), 1);
        let page = info(SettingsPage::Interactor);
        assert!(page_visible(page, "relay"), "found by what its card is about");
        assert!(page_visible(page, "poll"));
        assert!(!page_visible(page, "zoom"));
        // and the new Display card is reachable the same way
        assert!(page_visible(info(SettingsPage::Display), "message view"));
    }

    /// Driving the shortcut editor: a row listens, the key pressed becomes the binding, keys
    /// the text boxes own are refused, a binding another action holds is refused, and the
    /// resets put things back.
    #[test]
    fn the_shortcut_editor_captures_refuses_and_resets() {
        use crate::state::Tab;
        use crate::test_utils::MockAppBuilder;
        use eframe::egui;

        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Dashboard).build_with_ctx();
        ctx.enable_accesskit();
        app.show_settings = true;
        app.settings_page = SettingsPage::Hotkeys;

        let frame = |ctx: &egui::Context, app: &mut App, events: Vec<egui::Event>| {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1500.0, 950.0))),
                events,
                ..Default::default()
            };
            ctx.run(input, |ctx| crate::ui_core::frame(app, ctx)).platform_output.accesskit_update
        };
        let find = |update: &Option<egui::accesskit::TreeUpdate>, want: &str| -> Option<egui::Rect> {
            let nodes = &update.as_ref().expect("accesskit output").nodes;
            nodes
                .iter()
                .filter(|(_, n)| n.label().as_deref() == Some(want) || n.value().as_deref() == Some(want))
                .find_map(|(_, n)| n.bounds())
                .map(|b| egui::Rect::from_min_max(egui::pos2(b.x0 as f32, b.y0 as f32), egui::pos2(b.x1 as f32, b.y1 as f32)))
        };
        let key = |k: egui::Key, ctrl: bool, shift: bool| {
            let mut modifiers = egui::Modifiers::NONE;
            if ctrl {
                modifiers |= egui::Modifiers::COMMAND;
            }
            if shift {
                modifiers |= egui::Modifiers::SHIFT;
            }
            vec![egui::Event::Key { key: k, physical_key: None, pressed: true, repeat: false, modifiers }]
        };
        let click = |ctx: &egui::Context, app: &mut App, at: egui::Pos2| {
            let button = |pressed| egui::Event::PointerButton { pos: at, button: egui::PointerButton::Primary, pressed, modifiers: egui::Modifiers::NONE };
            frame(ctx, app, vec![egui::Event::PointerMoved(at)]);
            frame(ctx, app, vec![button(true)]);
            frame(ctx, app, vec![button(false)]);
            frame(ctx, app, vec![]);
        };

        frame(&ctx, &mut app, vec![]);
        let update = frame(&ctx, &mut app, vec![]);
        let row = find(&update, &format!("Send to Repeater ({}+R)", crate::hotkeys::COMMAND_KEY)).expect("the row is drawn with its keys");

        // click it, then press something usable
        click(&ctx, &mut app, row.center());
        frame(&ctx, &mut app, key(egui::Key::J, true, true));
        frame(&ctx, &mut app, vec![]);
        assert_eq!(
            app.settings.hotkeys.get("send_to_repeater").map(String::as_str),
            Some("Ctrl+Shift+J"),
            "the keys pressed became the binding"
        );

        // keys the text boxes own are refused, and the binding is left alone
        let update = frame(&ctx, &mut app, vec![]);
        let row = find(&update, &format!("Send to Repeater ({}+Shift+J)", crate::hotkeys::COMMAND_KEY)).expect("the row shows its new keys");
        click(&ctx, &mut app, row.center());
        frame(&ctx, &mut app, key(egui::Key::C, true, false));
        frame(&ctx, &mut app, vec![]);
        assert_eq!(
            app.settings.hotkeys.get("send_to_repeater").map(String::as_str),
            Some("Ctrl+Shift+J"),
            "Ctrl+C was refused"
        );

        // so is one another action already holds
        let update = frame(&ctx, &mut app, vec![]);
        let row = find(&update, &format!("Send to Repeater ({}+Shift+J)", crate::hotkeys::COMMAND_KEY)).expect("the row");
        click(&ctx, &mut app, row.center());
        frame(&ctx, &mut app, key(egui::Key::F, true, false));
        frame(&ctx, &mut app, vec![]);
        assert_eq!(
            app.settings.hotkeys.get("send_to_repeater").map(String::as_str),
            Some("Ctrl+Shift+J"),
            "the keys that forward a held message were not taken"
        );

        // Escape gives up without changing anything
        let update = frame(&ctx, &mut app, vec![]);
        let row = find(&update, &format!("Send to Repeater ({}+Shift+J)", crate::hotkeys::COMMAND_KEY)).expect("the row");
        click(&ctx, &mut app, row.center());
        frame(&ctx, &mut app, key(egui::Key::Escape, false, false));
        frame(&ctx, &mut app, vec![]);
        assert_eq!(app.settings.hotkeys.get("send_to_repeater").map(String::as_str), Some("Ctrl+Shift+J"));

        // and the reset puts every shortcut back
        let update = frame(&ctx, &mut app, vec![]);
        let reset_all = find(&update, "Reset all to defaults").expect("the reset button");
        click(&ctx, &mut app, reset_all.center());
        assert!(app.settings.hotkeys.is_empty(), "every override is gone");
        let update = frame(&ctx, &mut app, vec![]);
        assert!(find(&update, &format!("Send to Repeater ({}+R)", crate::hotkeys::COMMAND_KEY)).is_some(), "the row is back on its default");
    }

    /// A capture is never left holding the shortcuts down: closing the window, or walking off
    /// the page, gives the keys back to the app.
    #[test]
    fn a_capture_does_not_outlive_the_page_it_was_started_on() {
        use crate::state::Tab;
        use crate::test_utils::MockAppBuilder;
        use eframe::egui;
        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Dashboard).build_with_ctx();
        let draw = |ctx: &egui::Context, app: &mut App| {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1400.0, 900.0))),
                ..Default::default()
            };
            let _ = ctx.run(input, |ctx| crate::ui_core::frame(app, ctx));
        };

        // the window is closed while a row is listening
        app.show_settings = true;
        app.settings_page = SettingsPage::Hotkeys;
        app.hotkey_capturing = Some("send_to_repeater".into());
        app.show_settings = false;
        draw(&ctx, &mut app);
        assert!(app.hotkey_capturing.is_none(), "closing the window ended the capture");

        // or the page is changed while a row is listening
        app.show_settings = true;
        app.settings_page = SettingsPage::Hotkeys;
        app.hotkey_capturing = Some("send_to_repeater".into());
        app.settings_page = SettingsPage::Display;
        draw(&ctx, &mut app);
        assert!(app.hotkey_capturing.is_none(), "leaving the page ended it too");
    }

    /// The External tools page is in the sidebar, findable by what it is for, says what is
    /// registered, and goes to the one place that edits it -- with no second set of editing
    /// controls of its own to drift out of step with the Automation tab.
    #[test]
    fn the_external_tools_page_summarises_the_registry_and_opens_the_automation_tab() {
        use crate::state::Tab;
        use crate::test_utils::MockAppBuilder;
        use eframe::egui;
        assert_eq!(PAGES.iter().filter(|i| i.page == SettingsPage::ExternalTools).count(), 1);
        let page = info(SettingsPage::ExternalTools);
        assert!(page_visible(page, "external"), "found by name");
        assert!(page_visible(page, "send to"), "and by what its card is about");
        assert!(page_visible(page, "automation"), "and by where the editing happens");

        let (ctx, mut app) = MockAppBuilder::new().with_tab(Tab::Dashboard).build_with_ctx();
        ctx.enable_accesskit();
        app.show_settings = true;
        app.settings_page = SettingsPage::ExternalTools;
        let draw = |ctx: &egui::Context, app: &mut App| {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1500.0, 950.0))),
                ..Default::default()
            };
            ctx.run(input, |ctx| crate::ui_core::frame(app, ctx)).platform_output.accesskit_update
        };
        let labels = |u: &Option<egui::accesskit::TreeUpdate>| -> Vec<String> {
            u.as_ref()
                .expect("accesskit output")
                .nodes
                .iter()
                .filter_map(|(_, n)| n.label().or_else(|| n.value()).map(|s| s.to_string()))
                .collect()
        };
        // an empty registry still draws, and says what the page is for
        draw(&ctx, &mut app);
        let seen = labels(&draw(&ctx, &mut app));
        assert!(seen.iter().any(|l| l == "Open Automation tab"), "the way to the editor is there: {seen:?}");
        assert!(seen.iter().any(|l| l.starts_with("0 programs registered")), "the count is shown: {seen:?}");
        // and none of the editing controls that used to live here
        for gone in ["Add", "Menu label:", "Arguments:", "Give it on input:"] {
            assert!(!seen.iter().any(|l| l == gone), "{gone:?} belongs to the Automation tab now: {seen:?}");
        }

        // with a program and a pipeline registered, both are listed with what they are
        app.settings.external_tools = vec![crate::tooling::ExternalTool {
            name: "Inspect in script".into(),
            command: "python3".into(),
            args: "-u check.py {url}".into(),
            stdin_mode: crate::tooling::ToolStdinMode::JsonEnvelope,
            timeout_secs: 90,
            import_findings: true,
            show_in_menu: true,
            description: "Reads the response and reports what it finds.".into(),
        }];
        app.settings.automation_plans = vec![crate::tooling::AutomationPlan {
            name: "Collect and report".into(),
            steps: vec![crate::tooling::PipelineStep::default()],
            ..Default::default()
        }];
        draw(&ctx, &mut app);
        let seen = labels(&draw(&ctx, &mut app));
        assert!(
            seen.iter().any(|l| l == "Inspect in script, python3, JSON envelope, 90s"),
            "the program is listed with its program, input and timeout: {seen:?}"
        );
        assert!(
            seen.iter().any(|l| l == "Collect and report, 1 step, Pipeline"),
            "and the pipeline with how many steps it has: {seen:?}"
        );
        assert!(
            seen.iter().any(|l| l == "1 program registered, 1 of them ready to run; 1 pipeline."),
            "the counts read as a sentence: {seen:?}"
        );

        // the button goes to the Automation tab and closes the window behind it
        crate::ui_automation::open(&mut app);
        assert_eq!(app.tab, Tab::Automation);
        assert!(!app.show_settings, "and the Settings window is out of the way");
    }
}
